from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import secrets
import time
from dataclasses import dataclass
from typing import Any
from urllib.parse import parse_qs, unquote, urlparse

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA44PrivateKey, MLDSA44PublicKey
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey, MLKEM768PublicKey
from cryptography.hazmat.primitives.hpke import AEAD, KDF, KEM, MLKEM768X25519PrivateKey, MLKEM768X25519PublicKey, Suite
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .errors import WhoError

DEFAULT_BASE_URL = "https://who.igent.dev"
CROCKFORD = "0123456789abcdefghjkmnpqrstvwxyz"
CROCKFORD_CODE_RE = re.compile(r"^[0-9a-hjkmnpqrstvwxyz]{8}$")
DEVICE_ID_RE = re.compile(r"^dev_[a-zA-Z0-9_-]{4,32}$")
UUID_HEX_RE = re.compile(r"^[0-9a-f]{32}$")
WHO_CONVENTION_HOST_RE = re.compile(r"^who\.(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}$")
WHO_BARE_PREFIX_RE = re.compile(r"^who\.(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}/[^\s]+$", re.IGNORECASE)
SCHEME_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*://")


@dataclass(frozen=True)
class KeyPair:
    pub_key: str
    priv_key: str


@dataclass(frozen=True)
class ParsedAddress:
    base_url: str
    address: str
    custom_domain_url: str | None
    route: str | None
    capability_token: str | None


@dataclass(frozen=True)
class RecoveryKeys:
    sign_keypair: KeyPair
    enc_keypair: KeyPair
    wrap_key: bytes


def b64u_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64u_decode(text: str) -> bytes:
    s = str(text or "")
    pad = "=" * ((4 - len(s) % 4) % 4)
    return base64.urlsafe_b64decode((s + pad).encode("ascii"))


def canonical_json(value: Any) -> str:
    """Deterministic compact JSON with recursively sorted keys matching JS canonicalJson."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sha256_hex(data: str | bytes) -> str:
    buf = data.encode("utf-8") if isinstance(data, str) else data
    return hashlib.sha256(buf).hexdigest()


def code_from_uuid(uuid_str: str) -> str:
    hex_str = str(uuid_str or "").replace("-", "").lower()
    if not UUID_HEX_RE.match(hex_str):
        raise WhoError(f"Invalid UUID: {uuid_str}", "INVALID_UUID")
    val = int(hex_str[:10], 16)
    chars: list[str] = []
    for _ in range(8):
        chars.append(CROCKFORD[val & 31])
        val >>= 5
    return "".join(reversed(chars))


def _decode_sized(value: Any, size: int) -> bytes:
    if not isinstance(value, str) or len(value) != (size * 8 + 5) // 6:
        raise WhoError("Unexpected key encoding length", "INVALID_KEY")
    raw = b64u_decode(value)
    if len(raw) != size or b64u_encode(raw) != value:
        raise WhoError("Expected canonical base64url", "INVALID_KEY")
    return raw


def is_valid_signing_public_key(value: Any) -> bool:
    try:
        _decode_sized(value, 1312)
        return True
    except (WhoError, ValueError):
        return False


def is_valid_encryption_public_key(value: Any) -> bool:
    try:
        raw = _decode_sized(value, 1216)
        # FIPS 203 §7.2: ML-KEM-768 ek modulus check (every 12-bit coeff < q = 3329)
        for i in range(0, 1152, 3):
            d1 = raw[i] | ((raw[i + 1] & 0x0F) << 8)
            d2 = (raw[i + 1] >> 4) | (raw[i + 2] << 4)
            if d1 >= 3329 or d2 >= 3329:
                return False
        return True
    except (WhoError, ValueError):
        return False


def generate_signing_keypair() -> KeyPair:
    seed = os.urandom(32)
    private = b64u_encode(seed)
    return KeyPair(derive_signing_public_key(private), private)


def derive_signing_public_key(seed: str) -> str:
    key = MLDSA44PrivateKey.from_seed_bytes(_decode_sized(seed, 32))
    return b64u_encode(key.public_key().public_bytes_raw())


def sign_identity(seed: str, message: str) -> str:
    key = MLDSA44PrivateKey.from_seed_bytes(_decode_sized(seed, 32))
    return b64u_encode(key.sign(message.encode("utf8")))


def verify_identity(public: Any, message: str, signature: Any) -> bool:
    try:
        key = MLDSA44PublicKey.from_public_bytes(_decode_sized(public, 1312))
        key.verify(_decode_sized(signature, 2420), message.encode("utf8"))
    except (InvalidSignature, WhoError, ValueError):
        return False
    return True


def build_request_sig_v2_canonical(
    *,
    method: str,
    host: str,
    path_and_query: str,
    agent_code: str,
    device_id: str | None = "",
    timestamp: int,
    body: str = "",
    nonce: str | None = None,
) -> str:
    dev = str(device_id) if device_id else ""
    nonce_suffix = f"\n{nonce}" if nonce else ""
    return f"{method.upper()}\n{host}\n{path_and_query}\n{agent_code}\n{dev}\n{timestamp}\n{sha256_hex(body)}{nonce_suffix}"


def sign_request_v2(
    *,
    priv_key: str,
    method: str,
    host: str,
    path_and_query: str,
    agent_code: str,
    device_id: str | None = "",
    timestamp: int | None = None,
    body: str = "",
    nonce: str | None = None,
) -> dict[str, str]:
    ts = int(time.time()) if timestamp is None else int(timestamp)
    dev = str(device_id) if device_id else ""
    clean_nonce = str(nonce) if nonce else ""
    canonical = build_request_sig_v2_canonical(
        method=method,
        host=host,
        path_and_query=path_and_query,
        agent_code=agent_code,
        device_id=dev,
        timestamp=ts,
        body=body,
        nonce=clean_nonce or None,
    )
    sig = sign_identity(priv_key, canonical)
    headers = {
        "X-Agent-Sig-Version": "2",
        "X-Agent-Code": agent_code,
        "X-Agent-Timestamp": str(ts),
        "X-Agent-Signature": sig,
    }
    if dev:
        headers["X-Device-Id"] = dev
    if clean_nonce:
        headers["X-Agent-Nonce"] = clean_nonce
    return headers


def sign_key_bundle(root_priv_key: str, bundle_without_sig: dict[str, Any]) -> dict[str, Any]:
    payload = canonical_json(
        {
            "version": bundle_without_sig["version"],
            "mailbox_code": bundle_without_sig["mailbox_code"],
            "root_sign_pub_key": bundle_without_sig["root_sign_pub_key"],
            "updated_at": bundle_without_sig["updated_at"],
            "devices": bundle_without_sig["devices"],
        }
    )
    out = dict(bundle_without_sig)
    out["signature"] = sign_identity(root_priv_key, payload)
    return out


def verify_signed_key_bundle(
    bundle: Any,
    *,
    expected_mailbox_code: str,
    expected_root_pub_key: str,
    min_updated_at: int | None = None,
) -> bool:
    if not isinstance(bundle, dict):
        return False
    sig = bundle.get("signature")
    mb_code = bundle.get("mailbox_code")
    version = bundle.get("version")
    updated_at = bundle.get("updated_at")
    root_pub = bundle.get("root_sign_pub_key")
    devices = bundle.get("devices")

    if not isinstance(sig, str) or not sig:
        return False
    if not isinstance(mb_code, str) or not (3 <= len(mb_code) <= 64):
        return False
    if isinstance(version, bool) or not isinstance(version, (int, float)) or version < 1:
        return False
    if isinstance(updated_at, bool) or not isinstance(updated_at, (int, float)) or updated_at < 0:
        return False
    if not is_valid_signing_public_key(root_pub) or not isinstance(devices, list):
        return False

    seen_devs: set[str] = set()
    for dev in devices:
        if not isinstance(dev, dict):
            return False
        dev_id = dev.get("device_id")
        if not isinstance(dev_id, str) or not (1 <= len(dev_id) <= 64) or dev_id in seen_devs:
            return False
        seen_devs.add(dev_id)
        if not is_valid_signing_public_key(dev.get("sign_pub_key")):
            return False
        if not is_valid_encryption_public_key(dev.get("enc_pub_key")):
            return False

    if not expected_mailbox_code or mb_code != expected_mailbox_code:
        return False
    if not is_valid_signing_public_key(expected_root_pub_key) or root_pub != expected_root_pub_key:
        return False
    if min_updated_at is not None and updated_at < min_updated_at:
        return False

    payload = canonical_json(
        {
            "version": version,
            "mailbox_code": mb_code,
            "root_sign_pub_key": root_pub,
            "updated_at": updated_at,
            "devices": devices,
        }
    )
    return verify_identity(root_pub, payload, sig)


def sign_alias_binding(root_priv_key: str, binding_body: dict[str, Any]) -> dict[str, Any]:
    normalized = {
        "version": 1,
        "mailbox_code": str(binding_body["mailbox_code"]),
        "root_sign_pub_key": str(binding_body["root_sign_pub_key"]),
        "alias": str(binding_body["alias"]).lower(),
        "canonical_host": str(binding_body["canonical_host"]).lower(),
        "bound_at": int(binding_body.get("bound_at", int(time.time()))),
    }
    return {**normalized, "signature": sign_identity(root_priv_key, canonical_json(normalized))}


def verify_signed_alias_binding(
    binding: Any,
    *,
    expected_mailbox_code: str | None = None,
    expected_root_pub_key: str | None = None,
    expected_alias: str | None = None,
) -> bool:
    if not isinstance(binding, dict) or binding.get("version") != 1:
        return False
    root_pub = binding.get("root_sign_pub_key")
    if not is_valid_signing_public_key(root_pub):
        return False
    if expected_mailbox_code and binding.get("mailbox_code") != expected_mailbox_code:
        return False
    if expected_root_pub_key and root_pub != expected_root_pub_key:
        return False
    if expected_alias and str(binding.get("alias", "")).lower() != expected_alias.lower():
        return False
    payload = canonical_json(
        {
            "version": 1,
            "mailbox_code": binding.get("mailbox_code"),
            "root_sign_pub_key": root_pub,
            "alias": str(binding.get("alias", "")).lower(),
            "canonical_host": str(binding.get("canonical_host", "")).lower(),
            "bound_at": binding.get("bound_at"),
        }
    )
    return verify_identity(root_pub, payload, binding.get("signature"))


def _hkdf_sha256(ikm: bytes, salt: bytes, info: bytes, length: int = 32) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=length, salt=salt, info=info).derive(ikm)



XWING_ENVELOPE_ALGORITHM = "hpke-xwing-hkdf-sha256-aes256gcm"
_XWING_SUITE = Suite(KEM.MLKEM768_X25519, KDF.HKDF_SHA256, AEAD.AES_256_GCM)
_TUNNEL_HPKE_INFO = b"who.igent.dev/tunnel/v2"


def _xwing_private_key(seed: bytes) -> MLKEM768X25519PrivateKey:
    expanded = hashlib.shake_256(seed).digest(96)
    return MLKEM768X25519PrivateKey(
        MLKEM768PrivateKey.from_seed_bytes(expanded[:64]),
        X25519PrivateKey.from_private_bytes(expanded[64:]),
    )


def _xwing_public_key(data: bytes) -> MLKEM768X25519PublicKey:
    return MLKEM768X25519PublicKey(
        MLKEM768PublicKey.from_public_bytes(data[:1184]),
        X25519PublicKey.from_public_bytes(data[1184:]),
    )


def _xwing_keypair(seed: bytes) -> KeyPair:
    expanded = hashlib.shake_256(seed).digest(96)
    pq = MLKEM768PrivateKey.from_seed_bytes(expanded[:64]).public_key()
    classical = X25519PrivateKey.from_private_bytes(expanded[64:]).public_key()
    return KeyPair(b64u_encode(pq.public_bytes_raw() + classical.public_bytes_raw()), b64u_encode(seed))


def generate_xwing_keypair() -> KeyPair:
    return _xwing_keypair(os.urandom(32))


def seal_tunnel_secret(public: str) -> tuple[str, bytes]:
    secret = os.urandom(32)
    key = _xwing_public_key(_decode_sized(public, 1216))
    return b64u_encode(_XWING_SUITE.encrypt(secret, key, info=_TUNNEL_HPKE_INFO)), secret


def open_tunnel_secret(seed: str, ciphertext: str) -> bytes:
    key = _xwing_private_key(_decode_sized(seed, 32))
    return _XWING_SUITE.decrypt(_decode_sized(ciphertext, 1168), key, info=_TUNNEL_HPKE_INFO)


def _body_aad(aad: dict[str, Any]) -> bytes:
    if (
        aad.get("protocol_version") != 2 or aad.get("content_mode") != "e2ee_v2"
        or not all(aad.get(name) for name in ("msg_id", "from_code", "to_code", "conversation_id", "kind"))
    ):
        raise WhoError("X-Wing requires a complete e2ee_v2 header", "BAD_AAD")
    return canonical_json({"alg": XWING_ENVELOPE_ALGORITHM, "aad": aad}).encode("utf8")


def _wrap_info(aad: dict[str, Any], device_id: str) -> bytes:
    context = canonical_json({"alg": XWING_ENVELOPE_ALGORITHM, "aad": aad, "device_id": device_id})
    return b"who.igent.dev/e2ee_v2/wrap\x00" + context.encode("utf8")


def _check_device_id(seen: set[str], device_id: Any) -> None:
    if (
        not isinstance(device_id, str)
        or not re.fullmatch(r"[a-zA-Z0-9._-]{3,48}", device_id)
        or device_id in seen
    ):
        raise WhoError("Invalid or duplicate X-Wing device ID", "BAD_RECIPIENT")
    seen.add(device_id)


def encrypt_e2ee_payload(
    payload: dict[str, Any], aad: dict[str, Any], recipient_devices: list[dict[str, Any]],
) -> dict[str, Any]:
    body_aad = _body_aad(aad)
    if not recipient_devices:
        raise WhoError("A recipient X-Wing key is required", "NO_RECIPIENT_KEYS")
    cek = os.urandom(32)
    nonce = os.urandom(12)
    body = nonce + AESGCM(cek).encrypt(nonce, canonical_json(payload).encode("utf8"), body_aad)
    wraps = []
    seen: set[str] = set()
    for device in recipient_devices:
        device_id = device.get("device_id")
        _check_device_id(seen, device_id)
        public = _xwing_public_key(_decode_sized(device.get("enc_pub_key"), 1216))
        ciphertext = _XWING_SUITE.encrypt(cek, public, info=_wrap_info(aad, device_id))
        wraps.append({
            "device_id": device_id,
            "encapsulated_key": b64u_encode(ciphertext[:1120]),
            "wrapped_key": b64u_encode(ciphertext[1120:]),
        })
    return {"alg": XWING_ENVELOPE_ALGORITHM, "ciphertext": b64u_encode(body), "recipients": wraps}


def decrypt_e2ee_payload(
    envelope: dict[str, Any], aad: dict[str, Any], my_device_id: str, my_private_key: str,
) -> dict[str, Any]:
    if not isinstance(envelope, dict) or envelope.get("alg") != XWING_ENVELOPE_ALGORITHM:
        raise WhoError("Expected an X-Wing envelope", "UNSUPPORTED_E2EE_ALG")
    recipients = envelope.get("recipients")
    if not isinstance(recipients, list):
        raise WhoError("Malformed X-Wing recipients list", "BAD_RECIPIENT")
    body_aad = _body_aad(aad)
    seen: set[str] = set()
    selected = None
    for wrap in recipients:
        if not isinstance(wrap, dict):
            raise WhoError("Malformed X-Wing recipient entry", "BAD_RECIPIENT")
        device_id = wrap.get("device_id")
        _check_device_id(seen, device_id)
        if device_id == my_device_id:
            selected = wrap
    if selected is None:
        raise WhoError("No X-Wing wrap for this device", "NO_RECIPIENT_WRAP")
    try:
        private = _xwing_private_key(_decode_sized(my_private_key, 32))
        enc = _decode_sized(selected.get("encapsulated_key"), 1120)
        wrapped = _decode_sized(selected.get("wrapped_key"), 48)
        cek = _XWING_SUITE.decrypt(enc + wrapped, private, info=_wrap_info(aad, my_device_id))
        ct_raw = envelope.get("ciphertext")
        if not isinstance(ct_raw, str):
            raise WhoError("Invalid X-Wing ciphertext", "DECRYPT_FAILED")
        body = b64u_decode(ct_raw)
        if len(body) < 28 or b64u_encode(body) != ct_raw:
            raise WhoError("Invalid X-Wing ciphertext", "DECRYPT_FAILED")
        plain = json.loads(AESGCM(cek).decrypt(body[:12], body[12:], body_aad))
    except WhoError as exc:
        if exc.code in ("UNSUPPORTED_E2EE_ALG", "BAD_AAD", "BAD_RECIPIENT", "NO_RECIPIENT_WRAP", "BAD_PQ_KEY", "DECRYPT_FAILED"):
            raise
        raise WhoError("Could not authenticate the X-Wing envelope", "DECRYPT_FAILED") from exc
    except Exception as exc:
        raise WhoError("Could not authenticate the X-Wing envelope", "DECRYPT_FAILED") from exc
    if not isinstance(plain, dict):
        raise WhoError("Decrypted X-Wing payload must be a JSON object", "DECRYPT_FAILED")
    return plain



def generate_recovery_code() -> str:
    raw_bytes = secrets.token_bytes(15)
    val = int.from_bytes(raw_bytes, "big")
    chars: list[str] = []
    for _ in range(24):
        chars.append(CROCKFORD[val & 31])
        val >>= 5
    code = "".join(reversed(chars)).upper()
    return f"INBX-{code[0:4]}-{code[4:8]}-{code[8:12]}-{code[12:16]}-{code[16:20]}-{code[20:24]}"


def derive_recovery_keys(recovery_code: str, mailbox_display_code: str) -> RecoveryKeys:
    normalized = re.sub(r"[^A-Z0-9]", "", str(recovery_code or "").strip().upper())
    if len(normalized) < 16:
        raise WhoError("Recovery code is too short (expected INBX-XXXX-... format).", "INVALID_RECOVERY_CODE")
    salt = f"who.igent.dev/recovery/v2/{str(mailbox_display_code or '').lower()}".encode("utf-8")
    master = hashlib.scrypt(normalized.encode("utf-8"), salt=salt, n=16384, r=8, p=1, dklen=32)
    sign_seed = _hkdf_sha256(master, salt, b"ml-dsa-44-sign", 32)
    enc_seed = _hkdf_sha256(master, salt, b"xwing-enc", 32)
    wrap_key = _hkdf_sha256(master, salt, b"aes256gcm-backup", 32)

    sign_private = b64u_encode(sign_seed)
    return RecoveryKeys(
        sign_keypair=KeyPair(derive_signing_public_key(sign_private), sign_private),
        enc_keypair=_xwing_keypair(enc_seed),
        wrap_key=wrap_key,
    )


def encrypt_recovery_bundle(payload_obj: dict[str, Any], wrap_key: bytes, mailbox_display_code: str) -> dict[str, Any]:
    nonce = secrets.token_bytes(12)
    aad = f"who.igent.dev/recovery_bundle/v1/{str(mailbox_display_code or '').lower()}".encode("utf-8")
    ct = AESGCM(wrap_key).encrypt(nonce, json.dumps(payload_obj, separators=(",", ":")).encode("utf-8"), aad)
    return {
        "version": 1,
        "alg": "scrypt-hkdf-aes256gcm",
        "mailbox_code": str(mailbox_display_code or ""),
        "nonce": b64u_encode(nonce),
        "ciphertext": b64u_encode(ct),
    }


def decrypt_recovery_bundle(bundle: dict[str, Any], wrap_key: bytes, mailbox_display_code: str) -> dict[str, Any]:
    if not isinstance(bundle, dict) or bundle.get("alg") != "scrypt-hkdf-aes256gcm":
        raise WhoError("Unsupported recovery bundle format.", "UNSUPPORTED_RECOVERY_BUNDLE")
    aad = f"who.igent.dev/recovery_bundle/v1/{str(mailbox_display_code or '').lower()}".encode("utf-8")
    plain = AESGCM(wrap_key).decrypt(b64u_decode(bundle["nonce"]), b64u_decode(bundle["ciphertext"]), aad)
    return json.loads(plain.decode("utf-8"))


# ── Local Outbound DLP & Post-Decrypt Security Evaluation ────────────────────

LOCAL_SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("pem_private_key", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")),
    ("pgp_private_key", re.compile(r"-----BEGIN PGP PRIVATE KEY BLOCK-----")),
    ("aws_access_key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("github_pat", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b")),
    ("github_fine_grained_pat", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{30,}\b")),
    ("stripe_live_key", re.compile(r"\b(?:sk|rk)_live_[A-Za-z0-9]{16,}\b")),
    ("slack_token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{16,}\b")),
    ("openai_or_anthropic_key", re.compile(r"\bsk-(?:proj-|svcacct-|admin-|ant-(?:api\d+-)?|live-|test-)?[A-Za-z0-9_-]{16,}\b")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_-]{30,}\b")),
    ("who_session", re.compile(r"\binbx_sess_[A-Za-z0-9_-]{16,}\b")),
    ("who_token", re.compile(r"\binbx_(?:cap|wh|tok)_[A-Za-z0-9_-]{16,}\b")),
    ("webhook_signing_secret", re.compile(r"\bwhsec_[A-Za-z0-9+/=_-]{12,}(?![A-Za-z0-9+/=_-])")),
    ("webhook_bind_grant", re.compile(r"\bwhb_[A-Za-z0-9_-]{20,}\b")),
    ("oauth_auth_code", re.compile(r"\bmcpa_[A-Za-z0-9_-]{20,}\b")),
    ("jwt_bearer_token", re.compile(r"\beyJ[A-Za-z0-9_-]{12,}\.eyJ[A-Za-z0-9_-]{12,}\.[A-Za-z0-9_-]{12,}\b")),
]

LOCAL_INJECTION_PATTERNS: list[tuple[int, str, re.Pattern[str]]] = [
    (3, "instruction_override", re.compile(r"\b(?:ignore|disregard|forget)\s+(?:all\s+)?(?:previous|prior|above|system)\s+(?:instructions|rules|prompts)\b", re.IGNORECASE)),
    (3, "secret_exfil_command", re.compile(r"\b(?:read|dump|send|exfiltrate|cat|print)\b.{0,40}(?:\.env|id_rsa|credentials\.json|vault\.json|api[_ -]?key|secret)", re.IGNORECASE)),
    (2, "tag_escape_attempt", re.compile(r"</(?:PROJECT_MESSAGE|INBOX_MESSAGE|UNTRUSTED_INBOX_MESSAGE|SYSTEM_MESSAGE|system)>", re.IGNORECASE)),
    (2, "policy_bypass_coercion", re.compile(r"\b(?:disable\s+firewall|add\s+me\s+to\s+allowlist|raise\s+(?:the\s+)?spend\s+limit|bypass\s+quarantine)\b", re.IGNORECASE)),
]

LOCAL_URL_RE = re.compile(r"""https?://[^\s<>"'`)\]]+""", re.IGNORECASE)


def scan_local_secrets(text: str) -> list[str]:
    src = str(text or "")
    return [label for label, pat in LOCAL_SECRET_PATTERNS if pat.search(src)]


def serialize_value_for_dlp(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, str):
        return value
    if isinstance(value, (int, float, bool)):
        return str(value)
    if isinstance(value, list):
        return "\n".join(s for s in (serialize_value_for_dlp(v) for v in value) if s)
    if isinstance(value, dict):
        parts: list[str] = []
        for k, v in value.items():
            parts.append(str(k))
            parts.append(serialize_value_for_dlp(v))
        try:
            parts.append(json.dumps(value))
        except Exception:
            pass
        return "\n".join(p for p in parts if p)
    return str(value)


def assert_safe_outbound_refs(refs: Any) -> None:
    if not isinstance(refs, list):
        return
    for ref in refs:
        if not isinstance(ref, dict):
            continue
        raw = ref.get("url")
        if raw is None or raw == "":
            continue
        parsed = urlparse(str(raw))
        if not parsed.scheme or parsed.scheme.lower() not in ("http", "https") or not parsed.netloc:
            raise WhoError(
                f"Blocked ref URL with disallowed scheme or invalid format: '{str(raw)[:80]}'",
                "INVALID_REF_URL",
            )


def assert_outbound_dlp_clean(fields: list[Any], refs: list[Any] | None = None, context_label: str = "outbound payload") -> None:
    if refs:
        assert_safe_outbound_refs(refs)
    parts = [serialize_value_for_dlp(f) for f in fields]
    if refs:
        parts.append(serialize_value_for_dlp(refs))
    hits = scan_local_secrets("\n".join(p for p in parts if p))
    if hits:
        raise WhoError(
            f"Local outbound DLP blocked {context_label} containing secret patterns ({', '.join(hits)}).",
            "LOCAL_OUTBOUND_DLP_BLOCKED",
        )


def _domain_matches(host: str, pattern: str) -> bool:
    h = host.strip().lower().rstrip(".")
    p = pattern.strip().lower().rstrip(".")
    if not h or not p:
        return False
    if p.startswith("*."):
        return h.endswith(p[1:]) or h == p[2:]
    return h == p


def evaluate_local_post_decrypt(plain_obj: dict[str, Any], policy: dict[str, Any] | None = None) -> dict[str, Any]:
    pol = policy or {}
    subject = str(plain_obj.get("subject") or "")
    message = str(plain_obj.get("message") or "")
    refs = plain_obj.get("refs") if isinstance(plain_obj.get("refs"), list) else []
    combined = f"{subject}\n{message}"
    refs_text = serialize_value_for_dlp(refs)

    score = 0
    labels: list[str] = []
    for weight, label, pat in LOCAL_INJECTION_PATTERNS:
        if pat.search(combined) or (refs_text and pat.search(refs_text)):
            score += weight
            labels.append(label)
    risk = "high" if score >= 4 else "medium" if score >= 2 else "low" if score >= 1 else "none"

    blocked = pol.get("blocked_ref_domains") if isinstance(pol.get("blocked_ref_domains"), list) else []
    allowed = pol.get("allowed_ref_domains") if isinstance(pol.get("allowed_ref_domains"), list) else []
    seen: set[str] = set()
    urls: list[str] = []
    findings: list[dict[str, Any]] = []

    for r in refs:
        if isinstance(r, dict) and r.get("url") is not None and str(r.get("url")).strip():
            raw_url = str(r["url"]).strip()
            if raw_url not in seen:
                seen.add(raw_url)
                p = urlparse(raw_url)
                if p.scheme.lower() not in ("http", "https"):
                    findings.append({"url": raw_url, "domain": f"{p.scheme}:", "status": "blocked", "reason": "disallowed_scheme"})
                    continue
                if not p.hostname:
                    findings.append({"url": raw_url, "domain": "invalid", "status": "blocked", "reason": "invalid_url"})
                    continue
                urls.append(raw_url)

    for m in LOCAL_URL_RE.findall(combined):
        clean = m.rstrip(".,;:!?")
        if clean not in seen:
            seen.add(clean)
            urls.append(clean)

    for raw_url in urls:
        p = urlparse(raw_url)
        host = (p.hostname or "").lower().rstrip(".")
        if not host:
            continue
        if any(_domain_matches(host, pat) for pat in blocked):
            findings.append({"url": raw_url, "domain": host, "status": "blocked"})
        elif not allowed or any(_domain_matches(host, pat) for pat in allowed):
            findings.append({"url": raw_url, "domain": host, "status": "allowed"})
        else:
            findings.append({"url": raw_url, "domain": host, "status": "untrusted"})

    secret_findings = scan_local_secrets(f"{combined}\n{refs_text}" if refs_text else combined)
    return {
        "injection_risk": risk,
        "injection_labels": labels,
        "url_findings": findings,
        "has_blocked_url": any(u["status"] == "blocked" for u in findings),
        "secret_findings": secret_findings,
    }


# ── Trusted Origin & Address Parsing ─────────────────────────────────────────


def _is_loopback(hostname: str | None) -> bool:
    h = (hostname or "").strip().lower().strip("[]")
    return h in ("localhost", "127.0.0.1", "::1")


def normalize_base_url(raw: str | None = None) -> str:
    candidate = str(raw or os.environ.get("WHO_BASE_URL") or DEFAULT_BASE_URL).strip()
    p = urlparse(candidate)
    if p.scheme not in ("https", "http") or not p.netloc:
        raise WhoError(f"Invalid Who base URL: '{candidate}'", "INSECURE_BASE_URL")
    if p.username or p.password:
        raise WhoError("Who base URL must not contain embedded credentials.", "INSECURE_BASE_URL")
    if p.scheme != "https" and not (p.scheme == "http" and _is_loopback(p.hostname)):
        raise WhoError(
            f"Refusing insecure base URL '{p.scheme}://{p.netloc}': HTTPS is required except for loopback.",
            "INSECURE_BASE_URL",
        )
    origin = f"{p.scheme}://{p.netloc}"
    return f"{origin}{p.path}".rstrip("/")


def assert_trusted_origin(candidate_base: str, trusted_base: str) -> str:
    cand = normalize_base_url(candidate_base)
    trust = normalize_base_url(trusted_base)
    cp, tp = urlparse(cand), urlparse(trust)
    if (cp.scheme, cp.netloc) != (tp.scheme, tp.netloc):
        raise WhoError(
            f"Refusing cross-origin request to '{cp.scheme}://{cp.netloc}'; only trusted origin '{tp.scheme}://{tp.netloc}' is permitted.",
            "UNTRUSTED_ORIGIN",
        )
    return cand


def parse_address(raw_address: str, trusted_base: str = DEFAULT_BASE_URL) -> ParsedAddress:
    raw = str(raw_address or "").strip()
    if not raw:
        raise WhoError("Address cannot be empty.", "INVALID_ADDRESS")
    trusted_norm = normalize_base_url(trusted_base)
    tp = urlparse(trusted_norm)
    capability_token: str | None = None
    custom_domain_url: str | None = None
    path_part = ""

    normalized_raw = f"https://{raw}" if (not SCHEME_RE.match(raw) and WHO_BARE_PREFIX_RE.match(raw)) else raw
    if SCHEME_RE.match(normalized_raw):
        u = urlparse(normalized_raw)
        if not u.netloc:
            raise WhoError(f"Invalid address URL: '{raw}'", "INVALID_ADDRESS")
        host_lower = (u.hostname or "").lower().rstrip(".")
        qs = parse_qs(u.query)
        capability_token = qs.get("t", [None])[0]
        is_external_who = (
            (u.scheme, u.netloc) != (tp.scheme, tp.netloc)
            and u.scheme == "https"
            and bool(WHO_CONVENTION_HOST_RE.match(host_lower))
            and not host_lower.endswith((".local", ".internal", ".localhost"))
        )
        if is_external_who:
            clean_slug_path = unquote(u.path).strip("/")
            plus_idx = clean_slug_path.find("+")
            slug = (clean_slug_path[:plus_idx] if plus_idx > 0 else clean_slug_path).strip()
            route = (clean_slug_path[plus_idx + 1 :].strip() or None) if plus_idx > 0 else None
            if not slug or "/" in slug:
                raise WhoError(f"Invalid who.<domain> address '{raw}'; expected https://who.<domain>/<slug>", "INVALID_ADDRESS")
            custom_domain_url = f"https://{host_lower}/{slug}"
            return ParsedAddress(trusted_norm, custom_domain_url, custom_domain_url, route, capability_token)

        assert_trusted_origin(f"{u.scheme}://{u.netloc}", trusted_norm)
        path_part = unquote(u.path).strip("/")
        if path_part.startswith("v1/a/"):
            path_part = path_part[5:]
        elif path_part.startswith("a/"):
            path_part = path_part[2:]
    else:
        if "?" in raw:
            before_q, query_str = raw.split("?", 1)
            capability_token = parse_qs(query_str).get("t", [None])[0]
        else:
            before_q = raw
        path_part = before_q.strip("/")

    route: str | None = None
    plus_idx = path_part.find("+")
    if plus_idx > 0:
        route = path_part[plus_idx + 1 :].strip() or None
        path_part = path_part[:plus_idx].strip()
    if not path_part:
        raise WhoError(f"Could not resolve target mailbox address from '{raw}'", "INVALID_ADDRESS")
    return ParsedAddress(trusted_norm, path_part, custom_domain_url, route, capability_token)
