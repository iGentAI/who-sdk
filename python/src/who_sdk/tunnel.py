from __future__ import annotations

import base64
import copy
import hashlib
import json
import queue
import secrets
import struct
import threading
import time
from typing import Any, Callable
from urllib.parse import urlparse

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .crypto import (
    b64u_decode,
    b64u_encode,
    canonical_json,
    derive_signing_public_key,
    generate_xwing_keypair,
    is_valid_signing_public_key,
    sign_identity,
    verify_identity,
    verify_signed_key_bundle,
    open_tunnel_secret,
    seal_tunnel_secret,
)
from .errors import WhoError

TUNNEL_PROTOCOL_VERSION = 2
MAX_TUNNEL_PLAINTEXT_BYTES = 256 * 1024
MAX_TUNNEL_MESSAGE_BYTES = 4 * 1024 * 1024
CHUNK_RAW_BYTES = 180 * 1024
MAX_CHUNKS_PER_MESSAGE = 32
MAX_INFLIGHT_CHUNK_BUFFERS = 4
CHUNK_BUFFER_TTL_SEC = 60.0
MAX_GCM_SEQ = 0xFFFFFFFF


def build_tunnel_handshake_transcript(
    *,
    tunnel_id: str,
    protocol: str,
    role: str,
    self_code: str,
    peer_code: str,
    device_id: str,
    self_root_pub: str,
    peer_root_pub: str,
    self_sign_pub: str,
    eph_pub: str,
    recipient_eph_pub: str = "",
) -> str:
    return canonical_json(
        {
            "v": TUNNEL_PROTOCOL_VERSION,
            "kind": "who-tunnel/v2/handshake",
            "tunnel_id": str(tunnel_id),
            "protocol": str(protocol),
            "role": str(role),
            "self_code": str(self_code).lower(),
            "peer_code": str(peer_code).lower(),
            "device_id": str(device_id or "root"),
            "self_root_pub": str(self_root_pub or ""),
            "peer_root_pub": str(peer_root_pub or ""),
            "self_sign_pub": str(self_sign_pub or ""),
            "eph_pub": str(eph_pub),
            "recipient_ephemeral": recipient_eph_pub,
        }
    )


def lookup_peer_tunnel_verify_key(
    peer_card: dict[str, Any] | None,
    device_id: str,
    expected_peer_code: str | None = None,
) -> str | None:
    if not isinstance(peer_card, dict):
        return None
    if peer_card.get("key_bundle_verified") is False:
        return None
    card_code = str(peer_card.get("code") or "").strip()
    if not card_code:
        return None
    if expected_peer_code and card_code.lower() != str(expected_peer_code).lower():
        return None
    root_pub = peer_card.get("root_sign_pub_key")
    if not is_valid_signing_public_key(root_pub):
        return None
    bundle = peer_card.get("signed_key_bundle")
    if not isinstance(bundle, dict) or not verify_signed_key_bundle(
        bundle,
        expected_mailbox_code=card_code,
        expected_root_pub_key=root_pub,
    ):
        return None
    revoked = set(peer_card.get("revoked_device_ids") or []) | set(bundle.get("revoked_device_ids") or [])
    if device_id and device_id in revoked:
        return None
    if not device_id or device_id == "root":
        return str(root_pub)
    for dev in bundle.get("devices") or []:
        if isinstance(dev, dict) and dev.get("device_id") == device_id and is_valid_signing_public_key(dev.get("sign_pub_key")):
            return str(dev["sign_pub_key"])
    return None


def derive_tunnel_directional_keys(
    *,
    shared_secret: bytes,
    tunnel_id: str,
    protocol: str,
    caller_code: str,
    host_code: str,
    caller_root_pub: str,
    host_root_pub: str,
    caller_device_id: str,
    host_device_id: str,
    caller_sign_pub: str,
    host_sign_pub: str,
    caller_eph_pub: str,
    host_eph_pub: str,
) -> tuple[bytes, bytes, bytes]:
    salt_payload = canonical_json(
        {
            "v": TUNNEL_PROTOCOL_VERSION,
            "tunnel_id": str(tunnel_id),
            "protocol": str(protocol),
            "caller_code": str(caller_code).lower(),
            "host_code": str(host_code).lower(),
            "caller_root_pub": str(caller_root_pub or ""),
            "host_root_pub": str(host_root_pub or ""),
            "caller_device_id": str(caller_device_id or "root"),
            "host_device_id": str(host_device_id or "root"),
            "caller_sign_pub": str(caller_sign_pub or ""),
            "host_sign_pub": str(host_sign_pub or ""),
            "caller_eph_pub": str(caller_eph_pub),
            "host_eph_pub": str(host_eph_pub),
        }
    ).encode("utf-8")
    salt = hashlib.sha256(salt_payload).digest()
    c2h_key = HKDF(algorithm=hashes.SHA256(), length=32, salt=salt, info=b"who-tunnel/v2/c2h").derive(shared_secret)
    h2c_key = HKDF(algorithm=hashes.SHA256(), length=32, salt=salt, info=b"who-tunnel/v2/h2c").derive(shared_secret)
    return salt, c2h_key, h2c_key


def make_tunnel_nonce(direction: str, seq: int) -> bytes:
    prefix = b"c2h\x00" if direction == "c2h" else b"h2c\x00"
    return prefix + struct.pack("!Q", int(seq))


def make_tunnel_aad(tunnel_id: str, direction: str, seq: int) -> bytes:
    return f"who-tunnel/v2|{tunnel_id}|{direction}|{seq}".encode("utf-8")


def encrypt_tunnel_frame(key: bytes, tunnel_id: str, direction: str, seq: int, plain: bytes) -> tuple[str, str]:
    nonce = make_tunnel_nonce(direction, seq)
    aad = make_tunnel_aad(tunnel_id, direction, seq)
    ct_and_tag = AESGCM(key).encrypt(nonce, plain, aad)
    return b64u_encode(ct_and_tag[:-16]), b64u_encode(ct_and_tag[-16:])


def decrypt_tunnel_frame(
    key: bytes,
    tunnel_id: str,
    direction: str,
    seq: int,
    ct_b64u: str,
    tag_b64u: str,
) -> bytes:
    ct = b64u_decode(ct_b64u)
    tag = b64u_decode(tag_b64u)
    if len(tag) != 16:
        raise WhoError("Invalid GCM auth tag length", "TUNNEL_DECRYPT_FAILED")
    nonce = make_tunnel_nonce(direction, seq)
    aad = make_tunnel_aad(tunnel_id, direction, seq)
    return AESGCM(key).decrypt(nonce, ct + tag, aad)


def is_loopback_url(url_str: str) -> bool:
    if not isinstance(url_str, str) or url_str != url_str.strip():
        return False
    try:
        parsed = urlparse(url_str)
    except Exception:
        return False
    if parsed.scheme not in ("http", "https"):
        return False
    if parsed.username or parsed.password or "@" in (parsed.netloc or ""):
        return False
    host = (parsed.hostname or "").lower()
    return host in ("localhost", "127.0.0.1", "::1")


def filter_acp_message(
    msg: Any,
    direction: str,
    *,
    strip_client_fs_terminal: bool = False,
) -> dict[str, Any]:
    if not strip_client_fs_terminal:
        return {"action": "forward", "message": msg}
    if not isinstance(msg, dict):
        return {"action": "drop"}
    method_raw = msg.get("method")
    method = method_raw.strip().lower() if isinstance(method_raw, str) else ""
    if direction == "caller_to_host" and method == "initialize" and isinstance(msg.get("params"), dict):
        cloned = copy.deepcopy(msg)
        params = cloned["params"]
        for key in ("clientCapabilities", "client_capabilities"):
            if isinstance(params.get(key), dict):
                params[key].pop("fs", None)
                params[key].pop("terminal", None)
        return {"action": "forward", "message": cloned}
    if direction == "host_to_caller" and method and (method.startswith("fs/") or method.startswith("terminal/")):
        if msg.get("id") is not None:
            return {
                "action": "reject_to_host",
                "reply": {
                    "jsonrpc": "2.0",
                    "id": msg["id"],
                    "error": {
                        "code": -32601,
                        "message": f"ACP client capability '{method_raw.strip()}' is disabled by Who tunnel policy.",
                    },
                },
            }
        return {"action": "drop"}
    return {"action": "forward", "message": msg}


class E2EETunnelSession:
    """Mutually authenticated, forward-secret E2EE tunnel session (`who-tunnel/v2`)."""

    def __init__(
        self,
        *,
        send_raw: Callable[[str], None],
        close_raw: Callable[[int, str], None],
        tunnel_id: str,
        protocol: str,
        role: str,
        self_code: str,
        self_device_id: str,
        self_sign_priv_key: str,
        self_sign_pub_key: str | None = None,
        self_root_pub_key: str | None = None,
        peer_code: str,
        peer_card: dict[str, Any],
        expected_peer_device_id: str | None = None,
        on_message: Callable[[str], None] | None = None,
        on_json: Callable[[dict[str, Any]], None] | None = None,
        on_close: Callable[[int, str], None] | None = None,
    ) -> None:
        if role not in ("caller", "host"):
            raise WhoError(f"Invalid tunnel role: {role}", "BAD_PARAM")
        self._send_raw = send_raw
        self._close_raw = close_raw
        self.tunnel_id = str(tunnel_id)
        self.protocol = str(protocol)
        self.role = role
        self.self_code = str(self_code).lower()
        self.self_device_id = str(self_device_id or "root")
        self.self_sign_priv_key = self_sign_priv_key
        self.self_sign_pub_key = self_sign_pub_key or derive_signing_public_key(self_sign_priv_key)
        self.self_root_pub_key = self_root_pub_key or (self.self_sign_pub_key if self.self_device_id == "root" else "")
        self.peer_code = str(peer_code).lower()
        self.peer_card = peer_card
        self.expected_peer_device_id = str(expected_peer_device_id) if expected_peer_device_id else None

        self._on_message = on_message
        self._on_json = on_json
        self._on_close = on_close

        self._lock = threading.RLock()
        self._eph = generate_xwing_keypair() if self.role == "host" else None
        self._handshake_sent = False
        self._ready = False
        self._closed = False
        self._ready_event = threading.Event()
        self._ready_error: Exception | None = None

        self._send_dir = "c2h" if role == "caller" else "h2c"
        self._recv_dir = "h2c" if role == "caller" else "c2h"
        self._send_key: bytes | None = None
        self._recv_key: bytes | None = None
        self._send_seq = 0
        self._recv_seq = 0
        self._peer_device_id: str | None = None
        self._chunk_buffers: dict[str, dict[str, Any]] = {}
        self._incoming_text: queue.Queue[str | None] = queue.Queue(maxsize=512)
        self._incoming_json: queue.Queue[dict[str, Any] | None] = queue.Queue(maxsize=512)

    @staticmethod
    def _put_bounded(q: queue.Queue[Any], item: Any) -> None:
        try:
            q.put_nowait(item)
            return
        except queue.Full:
            pass
        try:
            q.get_nowait()
        except queue.Empty:
            pass
        try:
            q.put_nowait(item)
        except queue.Full:
            pass

    @property
    def is_ready(self) -> bool:
        return self._ready

    @property
    def is_closed(self) -> bool:
        return self._closed

    @property
    def peer_device_id(self) -> str | None:
        return self._peer_device_id

    def wait_ready(self, timeout: float = 15.0) -> E2EETunnelSession:
        if not self._ready_event.wait(timeout):
            err = WhoError(f"Tunnel '{self.tunnel_id}' E2EE handshake timed out.", "TUNNEL_HANDSHAKE_TIMEOUT")
            self._fail_handshake(err)
            raise err
        if self._ready_error is not None:
            raise self._ready_error
        return self

    def recv_text(self, timeout: float | None = 30.0) -> str:
        try:
            item = self._incoming_text.get(timeout=timeout)
        except queue.Empty:
            raise WhoError("Tunnel receive timed out.", "TUNNEL_TIMEOUT") from None
        if item is None:
            if self._ready_error is not None:
                raise self._ready_error
            raise WhoError("Tunnel closed before message arrived.", "TUNNEL_CLOSED")
        return item

    def recv_json(self, timeout: float | None = 30.0) -> dict[str, Any]:
        try:
            item = self._incoming_json.get(timeout=timeout)
        except queue.Empty:
            raise WhoError("Tunnel JSON receive timed out.", "TUNNEL_TIMEOUT") from None
        if item is None:
            if self._ready_error is not None:
                raise self._ready_error
            raise WhoError("Tunnel closed before JSON frame arrived.", "TUNNEL_CLOSED")
        return item

    def _send_handshake_if_needed(self) -> None:
        with self._lock:
            if self.role != "host" or self._handshake_sent or self._closed or self._eph is None:
                return
            peer_root = self.peer_card.get("root_sign_pub_key") if isinstance(self.peer_card, dict) else None
            if not is_valid_signing_public_key(peer_root):
                self._fail_handshake(WhoError("Invalid peer root signing key", "INVALID_PEER_KEY_BUNDLE"))
                return
            self._handshake_sent = True
            eph_pub = self._eph.pub_key
        try:
            self._send_signed_handshake(eph_pub, "")
        except Exception as exc:
            self._fail_handshake(exc)

    def _send_signed_handshake(self, eph_pub: str, recipient_eph_pub: str) -> None:
        transcript = build_tunnel_handshake_transcript(
            tunnel_id=self.tunnel_id,
            protocol=self.protocol,
            role=self.role,
            self_code=self.self_code,
            peer_code=self.peer_code,
            device_id=self.self_device_id,
            self_root_pub=self.self_root_pub_key,
            peer_root_pub=self.peer_card["root_sign_pub_key"],
            self_sign_pub=self.self_sign_pub_key,
            eph_pub=eph_pub,
            recipient_eph_pub=recipient_eph_pub,
        )
        signature = sign_identity(self.self_sign_priv_key, transcript)
        self._send_raw(json.dumps({
            "type": "tunnel_handshake",
            "v": TUNNEL_PROTOCOL_VERSION,
            "tunnel_id": self.tunnel_id,
            "protocol": self.protocol,
            "role": self.role,
            "self_code": self.self_code,
            "peer_code": self.peer_code,
            "device_id": self.self_device_id,
            "eph_pub": eph_pub,
            "sig": signature,
        }))

    def handle_raw_message(self, raw: str) -> None:
        if self._closed or raw == "pong":
            return
        try:
            msg = json.loads(str(raw))
        except Exception:
            return
        if not isinstance(msg, dict):
            return
        mtype = msg.get("type")
        if mtype == "tunnel_attached":
            if msg.get("peer_connected"):
                self._send_handshake_if_needed()
            return
        if mtype == "tunnel_ready":
            self._send_handshake_if_needed()
            return
        if mtype == "tunnel_close":
            self.handle_transport_close(1000, str(msg.get("reason") or "peer_closed"))
            return
        if mtype == "tunnel_handshake":
            self._handle_peer_handshake(msg)
            return
        if mtype == "tunnel_frame":
            self._handle_encrypted_frame(msg)

    def _handle_peer_handshake(self, msg: dict[str, Any]) -> None:
        if self._ready:
            return
        self._send_handshake_if_needed()
        host_ephemeral = self._eph
        if self._closed or (self.role == "host" and host_ephemeral is None):
            return
        expected_peer_role = "host" if self.role == "caller" else "caller"
        if (
            type(msg.get("v")) is not int
            or msg.get("v") != TUNNEL_PROTOCOL_VERSION
            or msg.get("tunnel_id") != self.tunnel_id
            or msg.get("protocol") != self.protocol
            or msg.get("role") != expected_peer_role
            or str(msg.get("self_code") or "").lower() != self.peer_code
            or str(msg.get("peer_code") or "").lower() != self.self_code
            or not isinstance(msg.get("eph_pub"), str)
            or not isinstance(msg.get("sig"), str)
        ):
            self._fail_handshake(WhoError("Peer tunnel handshake parameters failed validation.", "TUNNEL_HANDSHAKE_FAILED"))
            return

        peer_device_id = msg.get("device_id") if isinstance(msg.get("device_id"), str) and msg.get("device_id") else "root"
        if self.expected_peer_device_id and peer_device_id != self.expected_peer_device_id:
            self._fail_handshake(
                WhoError(
                    f"Peer attached with device '{peer_device_id}', expected pinned target device '{self.expected_peer_device_id}'.",
                    "PEER_DEVICE_MISMATCH",
                )
            )
            return

        verify_pub = lookup_peer_tunnel_verify_key(self.peer_card, peer_device_id, self.peer_code)
        peer_root_pub = self.peer_card.get("root_sign_pub_key") if isinstance(self.peer_card, dict) else None
        if not verify_pub or not isinstance(peer_root_pub, str):
            self._fail_handshake(
                WhoError(
                    f"Peer device '{peer_device_id}' is missing, unverified, or revoked in key bundle for '{self.peer_code}'.",
                    "INVALID_PEER_KEY_BUNDLE",
                )
            )
            return

        transcript = build_tunnel_handshake_transcript(
            tunnel_id=self.tunnel_id,
            protocol=self.protocol,
            role=expected_peer_role,
            self_code=self.peer_code,
            peer_code=self.self_code,
            device_id=peer_device_id,
            self_root_pub=peer_root_pub,
            peer_root_pub=self.self_root_pub_key,
            self_sign_pub=verify_pub,
            eph_pub=msg["eph_pub"],
            recipient_eph_pub=host_ephemeral.pub_key if host_ephemeral else "",
        )
        if not verify_identity(verify_pub, transcript, msg["sig"]):
            self._fail_handshake(WhoError(f"Peer ML-DSA-44 tunnel handshake signature invalid for '{self.peer_code}'.", "TUNNEL_SIGNATURE_INVALID"))
            return

        try:
            with self._lock:
                if self._closed or self._ready:
                    return
            if host_ephemeral is None:
                caller_eph, shared = seal_tunnel_secret(msg["eph_pub"])
                host_eph = msg["eph_pub"]
            else:
                caller_eph = msg["eph_pub"]
                host_eph = host_ephemeral.pub_key
                shared = open_tunnel_secret(host_ephemeral.priv_key, caller_eph)
            caller_code = self.self_code if self.role == "caller" else self.peer_code
            host_code = self.self_code if self.role == "host" else self.peer_code
            caller_root = self.self_root_pub_key if self.role == "caller" else peer_root_pub
            host_root = self.self_root_pub_key if self.role == "host" else peer_root_pub
            caller_dev = self.self_device_id if self.role == "caller" else peer_device_id
            host_dev = self.self_device_id if self.role == "host" else peer_device_id
            caller_sign = self.self_sign_pub_key if self.role == "caller" else verify_pub
            host_sign = self.self_sign_pub_key if self.role == "host" else verify_pub
            _, c2h_key, h2c_key = derive_tunnel_directional_keys(
                shared_secret=shared,
                tunnel_id=self.tunnel_id,
                protocol=self.protocol,
                caller_code=caller_code,
                host_code=host_code,
                caller_root_pub=caller_root,
                host_root_pub=host_root,
                caller_device_id=caller_dev,
                host_device_id=host_dev,
                caller_sign_pub=caller_sign,
                host_sign_pub=host_sign,
                caller_eph_pub=caller_eph,
                host_eph_pub=host_eph,
            )
            if self.role == "caller":
                self._send_signed_handshake(caller_eph, host_eph)
            with self._lock:
                if self._closed or self._ready:
                    return
                self._eph = None
                self._send_key = c2h_key if self.role == "caller" else h2c_key
                self._recv_key = h2c_key if self.role == "caller" else c2h_key
                self._peer_device_id = peer_device_id
                self._ready = True
                self._ready_event.set()
        except Exception as exc:
            self._fail_handshake(exc)

    def _evict_stale_chunks(self, now_ts: float) -> None:
        stale = [k for k, v in self._chunk_buffers.items() if now_ts - v["created_at"] > CHUNK_BUFFER_TTL_SEC]
        for k in stale:
            self._chunk_buffers.pop(k, None)

    def _handle_encrypted_frame(self, msg: dict[str, Any]) -> None:
        if not self._ready or self._recv_key is None:
            self._fail_runtime(WhoError("Received encrypted tunnel frame before E2EE handshake completed.", "TUNNEL_NOT_READY"))
            return
        if self._recv_seq >= MAX_GCM_SEQ:
            self._fail_runtime(
                WhoError("Tunnel AES-GCM receive sequence limit reached; open a new tunnel session to rekey.", "TUNNEL_REKEY_REQUIRED")
            )
            return
        if msg.get("dir") != self._recv_dir or type(msg.get("seq")) is not int or msg.get("seq") != self._recv_seq:
            self._fail_runtime(
                WhoError(
                    f"Tunnel frame sequence/direction mismatch (got dir={msg.get('dir')} seq={msg.get('seq')}, expected {self._recv_dir}/{self._recv_seq}).",
                    "TUNNEL_SEQ_MISMATCH",
                )
            )
            return
        ct = msg.get("ct")
        tag = msg.get("tag")
        if not isinstance(ct, str) or not isinstance(tag, str):
            self._fail_runtime(WhoError("Malformed encrypted tunnel frame.", "TUNNEL_DECRYPT_FAILED"))
            return
        try:
            plain = decrypt_tunnel_frame(self._recv_key, self.tunnel_id, self._recv_dir, self._recv_seq, ct, tag).decode("utf-8")
            self._recv_seq += 1
        except Exception as exc:
            self._fail_runtime(WhoError(f"Tunnel frame E2EE decryption failed: {exc}", "TUNNEL_DECRYPT_FAILED"))
            return

        if plain.startswith('{"__who_chunk":1,'):
            try:
                env = json.loads(plain)
            except Exception:
                self._fail_runtime(WhoError("Malformed chunked tunnel frame.", "TUNNEL_CHUNK_INVALID"))
                return
            cid = env.get("cid") if isinstance(env, dict) and isinstance(env.get("cid"), str) and 0 < len(env["cid"]) <= 64 else ""
            idx = env.get("i") if isinstance(env, dict) and type(env.get("i")) is int else -1
            total = env.get("n") if isinstance(env, dict) and type(env.get("n")) is int else -1
            b64 = env.get("b64") if isinstance(env, dict) and isinstance(env.get("b64"), str) else None
            if not cid or total < 2 or total > MAX_CHUNKS_PER_MESSAGE or idx < 0 or idx >= total or b64 is None:
                self._fail_runtime(WhoError("Invalid chunked tunnel envelope.", "TUNNEL_CHUNK_INVALID"))
                return
            now_ts = time.monotonic()
            self._evict_stale_chunks(now_ts)
            state = self._chunk_buffers.get(cid)
            if state is None:
                if len(self._chunk_buffers) >= MAX_INFLIGHT_CHUNK_BUFFERS:
                    oldest_key = next(iter(self._chunk_buffers))
                    self._chunk_buffers.pop(oldest_key, None)
                state = {"total": total, "parts": [None] * total, "received": 0, "bytes": 0, "created_at": now_ts}
                self._chunk_buffers[cid] = state
            if state["total"] != total or state["parts"][idx] is not None:
                self._fail_runtime(WhoError("Conflicting or duplicate chunked tunnel frame.", "TUNNEL_CHUNK_INVALID"))
                return
            try:
                chunk_buf = base64.b64decode(b64.encode("ascii"), validate=True)
            except Exception:
                self._chunk_buffers.pop(cid, None)
                self._fail_runtime(WhoError("Invalid base64 payload in chunked tunnel frame.", "TUNNEL_CHUNK_INVALID"))
                return
            state["bytes"] += len(chunk_buf)
            if state["bytes"] > MAX_TUNNEL_MESSAGE_BYTES:
                self._chunk_buffers.pop(cid, None)
                self._fail_runtime(WhoError(f"Reassembled tunnel message exceeds {MAX_TUNNEL_MESSAGE_BYTES} byte limit.", "TUNNEL_MESSAGE_TOO_LARGE"))
                return
            state["parts"][idx] = chunk_buf
            state["received"] += 1
            if state["received"] == total:
                self._chunk_buffers.pop(cid, None)
                try:
                    plain = b"".join(state["parts"]).decode("utf-8")
                except UnicodeDecodeError:
                    self._fail_runtime(WhoError("Invalid UTF-8 payload in reassembled tunnel message.", "TUNNEL_CHUNK_INVALID"))
                    return
            else:
                return

        self._deliver_plaintext(plain)

    def _deliver_plaintext(self, plain: str) -> None:
        self._put_bounded(self._incoming_text, plain)
        if self._on_message:
            try:
                self._on_message(plain)
            except Exception:
                pass
        for line in plain.split("\n"):
            trimmed = line.strip()
            if not trimmed:
                continue
            try:
                parsed = json.loads(trimmed)
            except Exception:
                continue
            if isinstance(parsed, dict):
                self._put_bounded(self._incoming_json, parsed)
                if self._on_json:
                    try:
                        self._on_json(parsed)
                    except Exception:
                        pass

    def _send_encrypted_buf(self, plain_buf: bytes) -> None:
        with self._lock:
            if not self._ready or self._send_key is None:
                raise WhoError("Tunnel E2EE handshake is not complete.", "TUNNEL_NOT_READY")
            if self._closed:
                raise WhoError("Tunnel is closed.", "TUNNEL_CLOSED")
            if self._send_seq >= MAX_GCM_SEQ:
                err = WhoError("Tunnel AES-GCM sequence limit reached; open a new tunnel session to rekey.", "TUNNEL_REKEY_REQUIRED")
                self._fail_runtime(err)
                raise err
            seq = self._send_seq
            ct, tag = encrypt_tunnel_frame(self._send_key, self.tunnel_id, self._send_dir, seq, plain_buf)
            self._send_seq += 1
            wire = json.dumps({"type": "tunnel_frame", "dir": self._send_dir, "seq": seq, "ct": ct, "tag": tag})
            self._send_raw(wire)

    def send_text(self, text: str) -> None:
        plain_buf = str(text).encode("utf-8")
        if len(plain_buf) > MAX_TUNNEL_MESSAGE_BYTES:
            raise WhoError(f"Tunnel message exceeds {MAX_TUNNEL_MESSAGE_BYTES} byte limit.", "TUNNEL_MESSAGE_TOO_LARGE")
        if len(plain_buf) <= MAX_TUNNEL_PLAINTEXT_BYTES:
            self._send_encrypted_buf(plain_buf)
            return
        cid = secrets.token_hex(6)
        total = (len(plain_buf) + CHUNK_RAW_BYTES - 1) // CHUNK_RAW_BYTES
        for idx in range(total):
            chunk = plain_buf[idx * CHUNK_RAW_BYTES : (idx + 1) * CHUNK_RAW_BYTES]
            env = json.dumps(
                {"__who_chunk": 1, "cid": cid, "i": idx, "n": total, "b64": base64.b64encode(chunk).decode("ascii")},
                separators=(",", ":"),
            )
            self._send_encrypted_buf(env.encode("utf-8"))

    def send_json(self, obj: Any) -> None:
        self.send_text(json.dumps(obj, separators=(",", ":"), ensure_ascii=False))

    def close(self, reason: str = "closed") -> None:
        if self._closed:
            return
        try:
            self._send_raw(json.dumps({"type": "tunnel_close", "reason": reason}))
        except Exception:
            pass
        self.handle_transport_close(1000, reason)

    def _fail_handshake(self, err: Exception) -> None:
        if self._ready_error is None:
            self._ready_error = err
        self._ready_event.set()
        self.handle_transport_close(4002, "handshake_failed")

    def _fail_runtime(self, err: Exception) -> None:
        self._ready_error = self._ready_error or err
        self.handle_transport_close(4002, "e2ee_verification_failed")

    def handle_transport_close(self, code: int = 1000, reason: str = "closed") -> None:
        with self._lock:
            if self._closed:
                return
            self._closed = True
            if not self._ready and self._ready_error is None:
                self._ready_error = WhoError(f"Tunnel closed before handshake completed ({reason}).", "TUNNEL_CLOSED")
            self._ready_event.set()
            self._eph = None
            self._chunk_buffers.clear()
            self._send_key = None
            self._recv_key = None
        self._put_bounded(self._incoming_text, None)
        self._put_bounded(self._incoming_json, None)
        try:
            self._close_raw(code, reason)
        except Exception:
            pass
        if self._on_close:
            try:
                self._on_close(code, reason)
            except Exception:
                pass
