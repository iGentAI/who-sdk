from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import secrets
import socket
import time
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Callable, Iterable
from urllib.parse import quote, urlencode, urlparse

import httpx

from .crypto import (
    CROCKFORD_CODE_RE,
    DEFAULT_BASE_URL,
    DEVICE_ID_RE,
    assert_outbound_dlp_clean,
    assert_trusted_origin,
    b64u_encode,
    canonical_json,
    code_from_uuid,
    decrypt_e2ee_payload,
    decrypt_recovery_bundle,
    derive_recovery_keys,
    encrypt_e2ee_payload,
    encrypt_recovery_bundle,
    evaluate_local_post_decrypt,
    generate_signing_keypair,
    generate_recovery_code,
    generate_xwing_keypair,
    is_valid_encryption_public_key,
    is_valid_signing_public_key,
    normalize_base_url,
    parse_address,
    sign_alias_binding,
    sign_identity,
    sign_key_bundle,
    sign_request_v2,
    verify_identity,
    verify_signed_alias_binding,
    verify_signed_key_bundle,
)
from .errors import WhoError
from .store import MemoryStore, WhoStore
from .tunnel import E2EETunnelSession
from .ws import DoorbellConnection

TUNNEL_ID_RE = re.compile(r"^tun_[A-Za-z0-9_-]{12,64}$")
VALID_TUNNEL_CAPS = frozenset({"tunnel:acp", "tunnel:a2a"})

SDK_VERSION = "0.4.0"

MINT_SCOPE = "mailbox:mint"
MINT_RESOURCE_PATH = "/v1/mailboxes"
MINT_MAX_GRANT_SECONDS = 600

_CANONICAL_AAD_FIELDS = frozenset(
    {
        "protocol_version",
        "msg_id",
        "from_code",
        "to_code",
        "route",
        "kind",
        "conversation_id",
        "reply_to",
        "content_mode",
        "timestamp",
        "expires_at",
    }
)


@dataclass(frozen=True)
class PkceChallenge:
    state: str
    verifier: str
    challenge: str


@dataclass(frozen=True)
class MailboxReservation:
    reservation_token: str
    mailbox_id: str
    code: str
    display_code: str
    expires_at: int


@dataclass(frozen=True)
class MintTokenResult:
    access_token: str
    scope: str
    expires_in: int


def create_pkce_challenge() -> PkceChallenge:
    """Generate a fresh OAuth PKCE S256 challenge + CSRF state for one-shot `mailbox:mint`."""
    state = secrets.token_urlsafe(32)
    verifier = secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("utf-8")).digest()).rstrip(b"=").decode("ascii")
    return PkceChallenge(state=state, verifier=verifier, challenge=challenge)


def build_oauth_client_metadata(client_id: str, *, redirect_uri: str, name: str = "Who Harness") -> dict[str, Any]:
    """Build an OAuth Client ID Metadata Document scoped strictly to `mailbox:mint`."""
    return {
        "client_id": client_id,
        "client_name": name,
        "redirect_uris": [redirect_uri],
        "grant_types": ["authorization_code"],
        "response_types": ["code"],
        "token_endpoint_auth_method": "none",
        "scope": MINT_SCOPE,
    }


def build_mint_authorize_url(
    *,
    client_id: str,
    redirect_uri: str,
    challenge: PkceChallenge,
    base_url: str | None = None,
) -> str:
    """Build the Who OAuth authorization URL requesting a one-shot `mailbox:mint` grant."""
    base = normalize_base_url(base_url or DEFAULT_BASE_URL)
    query = urlencode(
        {
            "response_type": "code",
            "client_id": client_id,
            "redirect_uri": redirect_uri,
            "code_challenge": challenge.challenge,
            "code_challenge_method": "S256",
            "state": challenge.state,
            "scope": MINT_SCOPE,
            "resource": f"{base}{MINT_RESOURCE_PATH}",
        }
    )
    return f"{base}/oauth/authorize?{query}"


def _iso_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _parse_json_response(resp: httpx.Response) -> tuple[dict[str, Any], str]:
    raw = resp.text
    if not raw.strip():
        return {}, raw
    try:
        parsed = resp.json()
        return (parsed if isinstance(parsed, dict) else {}), raw
    except Exception:
        return {}, raw


class _WhoBase:
    """Shared cryptographic, TOFU, E2EE decryption, and request-building logic."""

    def __init__(
        self,
        *,
        base_url: str | None = None,
        harness: str | None = None,
        store: WhoStore | None = None,
        timeout: float = 20.0,
        encrypted_only: bool = False,
        allow_plaintext_channels: Iterable[str] | None = None,
        reject_root_key_rotation: bool = False,
    ) -> None:
        self.base_url = normalize_base_url(base_url or DEFAULT_BASE_URL)
        self.harness = (harness or os.environ.get("WHO_HARNESS") or "sdk-python").strip() or "sdk-python"
        self.store: WhoStore = store or MemoryStore()
        self.timeout = timeout
        self.encrypted_only = bool(encrypted_only)
        self.allow_plaintext_channels: frozenset[str] = frozenset(
            str(c or "").strip().lower() for c in (allow_plaintext_channels or ()) if str(c or "").strip()
        )
        self.reject_root_key_rotation = bool(reject_root_key_rotation)
        self._ai_classify_cache: dict[str, dict[str, Any]] = {}
        self._recent_messages: dict[str, tuple[str, dict[str, Any]]] = {}

    def _update_state(self, mutator: Callable[[dict[str, Any]], bool | None]) -> dict[str, Any]:
        upd = getattr(self.store, "update_state", None)
        if callable(upd):
            return upd(mutator)
        st = self.store.load_state()
        if mutator(st) is not False:
            self.store.save_state(st)
        return st

    def _client_headers(self, harness_override: str | None = None) -> dict[str, str]:
        h = (harness_override or self.harness or "sdk-python").strip()
        return {
            "User-Agent": f"who-sdk-python/{SDK_VERSION} ({h})",
            "X-Who-Client": f"who-sdk-python/{SDK_VERSION}; harness={h}",
        }

    def list_local_mailboxes(self) -> list[dict[str, Any]]:
        return list(self.store.load_state()["mailboxes"].values())

    def get_local_mailbox(self, code: str | None = None) -> dict[str, Any]:
        st = self.store.load_state()
        bare = str(code).lower().removeprefix("a-") if code else st.get("defaultCode")
        if not bare or bare not in st["mailboxes"]:
            raise WhoError(
                f"Local mailbox '{code}' not found in store." if code else "No local mailbox configured; call init_mailbox() first.",
                "MAILBOX_NOT_FOUND",
            )
        return st["mailboxes"][bare]

    def get_peer_pin(self, peer_code: str) -> dict[str, Any] | None:
        return self.store.load_state()["peerPins"].get(peer_code)

    def _get_keys(self, code: str) -> dict[str, Any]:
        keys = self.store.get_keys(code)
        if not keys:
            raise WhoError(f"Missing local cryptographic keys for mailbox 'a-{code}'.", "MISSING_KEYS")
        return keys

    def _signed_headers(
        self,
        mb: dict[str, Any],
        method: str,
        full_url: str,
        raw_body: str = "",
        *,
        as_root: bool = False,
    ) -> dict[str, str]:
        u = urlparse(full_url)
        assert_trusted_origin(f"{u.scheme}://{u.netloc}", mb.get("baseUrl") or self.base_url)
        keys = self._get_keys(mb["code"])
        use_device = (not as_root) and bool(keys.get("deviceSignPrivKey") and mb.get("deviceId"))
        priv = keys["deviceSignPrivKey"] if use_device else keys.get("rootSignPrivKey")
        if not priv:
            raise WhoError(f"Missing {'root ' if as_root else ''}signing key for 'a-{mb['code']}'.", "ROOT_KEY_REQUIRED")
        path_and_query = u.path + (f"?{u.query}" if u.query else "")
        return sign_request_v2(
            priv_key=priv,
            method=method,
            host=u.netloc,
            path_and_query=path_and_query,
            agent_code=mb["displayCode"],
            device_id=mb.get("deviceId") if use_device else "",
            body=raw_body,
            nonce=secrets.token_hex(16),
        )

    def _process_discovery_card(self, card: dict[str, Any], *, allow_key_change: bool = False) -> dict[str, Any]:
        st = self.store.load_state()
        peer_code = card.get("code") if isinstance(card.get("code"), str) else None
        existing_pin = st["peerPins"].get(peer_code) if peer_code else None
        key_rotation_verified = False

        if existing_pin and not allow_key_change:
            if (
                existing_pin.get("root_sign_pub_key")
                and card.get("root_sign_pub_key")
                and card["root_sign_pub_key"] != existing_pin["root_sign_pub_key"]
            ):
                if self.reject_root_key_rotation:
                    raise WhoError(
                        f"TOFU pin mismatch for '{peer_code}': root_sign_pub_key changed and automatic key rotation is disabled (reject_root_key_rotation=True).",
                        "PEER_KEY_CHANGED",
                    )
                proof = card.get("key_rotation_proof")
                pinned_rec_pub = existing_pin.get("recovery_sign_pub_key")
                proof_sig = ""
                if isinstance(proof, dict):
                    proof_sig = proof.get("signature") or proof.get("recovery_signature") or ""
                if (
                    is_valid_signing_public_key(pinned_rec_pub)
                    and isinstance(proof, dict)
                    and proof.get("mailbox_code") == peer_code
                    and proof.get("previous_root_sign_pub_key") == existing_pin["root_sign_pub_key"]
                    and proof.get("new_root_sign_pub_key") == card["root_sign_pub_key"]
                    and proof.get("recovery_sign_pub_key") == pinned_rec_pub
                    and isinstance(proof.get("new_device_id"), str)
                    and proof["new_device_id"]
                    and isinstance(proof.get("timestamp"), int)
                    and proof_sig
                ):
                    proof_payload = canonical_json(
                        {
                            "action": "recover_mailbox",
                            "mailbox_code": proof["mailbox_code"],
                            "previous_root_sign_pub_key": proof["previous_root_sign_pub_key"],
                            "new_root_sign_pub_key": proof["new_root_sign_pub_key"],
                            "new_device_id": proof["new_device_id"],
                            "timestamp": proof["timestamp"],
                        }
                    )
                    if verify_identity(pinned_rec_pub, proof_payload, proof_sig):
                        key_rotation_verified = True
                if not key_rotation_verified:
                    raise WhoError(
                        f"TOFU pin mismatch for '{peer_code}': root_sign_pub_key changed without valid key_rotation_proof.",
                        "PEER_KEY_CHANGED",
                    )
            skb = card.get("signed_key_bundle")
            if (
                isinstance(skb, dict)
                and isinstance(skb.get("updated_at"), (int, float))
                and isinstance(existing_pin.get("last_updated_at"), (int, float))
                and skb["updated_at"] < existing_pin["last_updated_at"]
            ):
                raise WhoError(f"TOFU key bundle rollback detected for '{peer_code}'.", "PEER_KEY_CHANGED")

        bundle_valid = bool(
            peer_code
            and isinstance(card.get("root_sign_pub_key"), str)
            and verify_signed_key_bundle(
                card.get("signed_key_bundle"),
                expected_mailbox_code=peer_code,
                expected_root_pub_key=card["root_sign_pub_key"],
                min_updated_at=existing_pin.get("last_updated_at") if (not allow_key_change and existing_pin) else None,
            )
        )

        if bundle_valid and peer_code and is_valid_signing_public_key(card.get("root_sign_pub_key")):
            revoked = set(card.get("revoked_device_ids") or []) | set(card["signed_key_bundle"].get("revoked_device_ids") or [])
            active_sign_keys = sorted(
                {
                    d["sign_pub_key"]
                    for d in (card["signed_key_bundle"].get("devices") or [])
                    if d.get("device_id") not in revoked and is_valid_signing_public_key(d.get("sign_pub_key"))
                }
            )
            next_pin = {
                "root_sign_pub_key": card["root_sign_pub_key"],
                "recovery_sign_pub_key": card["recovery_sign_pub_key"]
                if is_valid_signing_public_key(card.get("recovery_sign_pub_key"))
                else (existing_pin.get("recovery_sign_pub_key") if existing_pin else None),
                "last_updated_at": int(card["signed_key_bundle"].get("updated_at") or 0),
                "device_sign_pub_keys": active_sign_keys,
                "pinned_at": existing_pin["pinned_at"] if existing_pin else _iso_now(),
                "updated_at": _iso_now(),
            }
            def _pin_mut(fresh_st: dict[str, Any]) -> bool:
                fresh_st["peerPins"][peer_code] = next_pin
                return True
            self._update_state(_pin_mut)

        out = dict(card)
        out["key_bundle_verified"] = bundle_valid
        if isinstance(card.get("signed_alias_binding"), dict):
            out["alias_binding_verified"] = verify_signed_alias_binding(
                card["signed_alias_binding"],
                expected_mailbox_code=peer_code,
                expected_root_pub_key=card.get("root_sign_pub_key"),
            )
        if key_rotation_verified:
            out["key_rotation_verified"] = True
        return out

    def decrypt_message(self, mb: dict[str, Any], raw_msg: dict[str, Any]) -> dict[str, Any]:
        msg = dict(raw_msg)
        for spoofable in (
            "local_security_check",
            "decrypt_error",
            "decrypt_error_code",
            "decrypt_refused",
            "warning",
        ):
            msg.pop(spoofable, None)
        msg["decrypted"] = False
        msg["e2ee_verified"] = False
        msg["sender_authenticated"] = False
        if msg.get("status") == "quarantined":
            msg.update(
                {
                    "subject": None,
                    "body_text": None,
                    "refs": [],
                    "decrypted": False,
                    "e2ee_verified": False,
                    "sender_authenticated": False,
                    "decrypt_refused": "QUARANTINED_MESSAGE",
                }
            )
            return msg

        mode = msg.get("content_mode")
        if mode not in ("e2ee_v2", "plaintext") or (mode == "e2ee_v2" and not msg.get("ciphertext")):
            msg.update({"subject": None, "body_text": None, "refs": [], "decrypted": False,
                        "e2ee_verified": False, "sender_authenticated": False, "decrypt_error_code": "BAD_ENVELOPE"})
            return msg
        if mode == "plaintext":
            channel = str(msg.get("ingress_channel") or "").strip().lower()
            if self.encrypted_only and not (channel and channel in self.allow_plaintext_channels):
                msg.update(
                    {
                        "subject": None,
                        "body_text": None,
                        "refs": [],
                        "decrypted": False,
                        "e2ee_verified": False,
                        "sender_authenticated": False,
                        "decrypt_refused": "ENCRYPTED_ONLY_REQUIRED",
                        "decrypt_error": f"ENCRYPTED_ONLY_REQUIRED: plaintext message (channel='{channel or 'api'}') refused by encrypted_only mode",
                        "decrypt_error_code": "ENCRYPTED_ONLY_REQUIRED",
                    }
                )
                return msg
            msg.setdefault("refs", [])
            msg.update({"decrypted": False, "e2ee_verified": False, "sender_authenticated": False})
            return msg

        aad = msg.get("aad")
        mismatches: list[str] = []
        if not isinstance(aad, dict):
            mismatches.append("missing_aad")
        else:
            for k in aad:
                if k not in _CANONICAL_AAD_FIELDS:
                    mismatches.append(f"unknown_field:{k}")
            if aad.get("protocol_version") != 2:
                mismatches.append("protocol_version")
            if aad.get("to_code") != mb["displayCode"]:
                mismatches.append("to_code")
            if aad.get("msg_id") != msg.get("id"):
                mismatches.append("msg_id")
            if aad.get("conversation_id") != msg.get("conversation_id"):
                mismatches.append("conversation_id")
            if aad.get("kind") != msg.get("kind"):
                mismatches.append("kind")
            if aad.get("route") != msg.get("route"):
                mismatches.append("route")
            if aad.get("from_code") != msg.get("from_code"):
                mismatches.append("from_code")
            if aad.get("reply_to") != msg.get("reply_to"):
                mismatches.append("reply_to")
            if aad.get("content_mode") != "e2ee_v2":
                mismatches.append("content_mode")
            if self.encrypted_only:
                for req_key in _CANONICAL_AAD_FIELDS:
                    if req_key not in aad:
                        mismatches.append(f"missing:{req_key}")
                if type(aad.get("timestamp")) is not int:
                    mismatches.append("timestamp")
                exp_v = aad.get("expires_at")
                if exp_v is not None and type(exp_v) is not int:
                    mismatches.append("expires_at")
        if mismatches:
            msg.update(
                {
                    "subject": None,
                    "body_text": None,
                    "refs": [],
                    "decrypted": False,
                    "e2ee_verified": False,
                    "sender_authenticated": False,
                    "decrypt_error": f"AAD_METADATA_MISMATCH ({', '.join(mismatches)})",
                    "decrypt_error_code": "AAD_METADATA_MISMATCH",
                }
            )
            return msg

        now_sec = int(time.time())
        exp_val = aad.get("expires_at") if isinstance(aad, dict) else None
        if isinstance(exp_val, (int, float)) and not isinstance(exp_val, bool) and exp_val <= now_sec:
            msg.update(
                {
                    "subject": None,
                    "body_text": None,
                    "refs": [],
                    "decrypted": False,
                    "e2ee_verified": False,
                    "sender_authenticated": False,
                    "decrypt_refused": "MESSAGE_EXPIRED",
                    "decrypt_error": "MESSAGE_EXPIRED: signed AAD expires_at is in the past",
                    "decrypt_error_code": "MESSAGE_EXPIRED",
                }
            )
            return msg

        sig = msg.get("signature")
        from_key = msg.get("from_sign_pub_key")
        from_code = msg.get("from_code")
        sender_authenticated = False
        warning: str | None = None

        if isinstance(sig, str) and sig:
            if not isinstance(from_key, str) or not from_key:
                msg.update(
                    {
                        "subject": None,
                        "body_text": None,
                        "refs": [],
                        "decrypted": False,
                        "e2ee_verified": False,
                        "sender_authenticated": False,
                        "decrypt_error": "ENVELOPE_SIGNATURE_INVALID: signature present without from_sign_pub_key",
                        "decrypt_error_code": "ENVELOPE_SIGNATURE_INVALID",
                    }
                )
                return msg
            env_payload = canonical_json({"aad": aad, "body": msg["ciphertext"]})
            if not verify_identity(from_key, env_payload, sig):
                msg.update(
                    {
                        "subject": None,
                        "body_text": None,
                        "refs": [],
                        "decrypted": False,
                        "e2ee_verified": False,
                        "sender_authenticated": False,
                        "decrypt_error": "ENVELOPE_SIGNATURE_INVALID: ML-DSA-44 verification failed",
                        "decrypt_error_code": "ENVELOPE_SIGNATURE_INVALID",
                    }
                )
                return msg
            if isinstance(from_code, str) and from_code:
                pin = self.get_peer_pin(from_code)
                if not pin:
                    warning = "sender_not_pinned_unverified"
                else:
                    known = {pin["root_sign_pub_key"], *(pin.get("device_sign_pub_keys") or [])}
                    if from_key in known:
                        sender_authenticated = True
                    else:
                        warning = "sender_key_not_in_pinned_bundle"
            else:
                warning = "sender_identity_unbound"
        else:
            msg.update({
                "subject": None, "body_text": None, "refs": [],
                "decrypted": False, "e2ee_verified": False, "sender_authenticated": False,
                "decrypt_error": "UNSIGNED_E2EE_ENVELOPE: an envelope signature is required",
                "decrypt_error_code": "UNSIGNED_E2EE_ENVELOPE",
            })
            return msg

        if self.encrypted_only and (not (isinstance(from_code, str) and from_code) or not sender_authenticated):
            err_code = "ANONYMOUS_REFUSED" if not (isinstance(from_code, str) and from_code) else "UNAUTHENTICATED_SENDER"
            msg.update(
                {
                    "subject": None,
                    "body_text": None,
                    "refs": [],
                    "decrypted": False,
                    "e2ee_verified": False,
                    "sender_authenticated": False,
                    "decrypt_refused": err_code,
                    "decrypt_error": f"{err_code}: encrypted_only mode requires a pinned authenticated sender ({warning or 'unverified'})",
                    "decrypt_error_code": err_code,
                }
            )
            return msg

        keys = self._get_keys(mb["code"])
        try:
            try:
                plain = decrypt_e2ee_payload(msg["ciphertext"], aad, mb["deviceId"], keys["deviceEncPrivKey"])
            except Exception:
                if keys.get("recoveryEncPrivKey"):
                    plain = decrypt_e2ee_payload(msg["ciphertext"], aad, "recovery", keys["recoveryEncPrivKey"])
                else:
                    raise
            local_check = evaluate_local_post_decrypt(plain, mb.get("cachedPolicy") or {})
            msg.update(
                {
                    "subject": plain.get("subject"),
                    "body_text": plain.get("message", ""),
                    "refs": plain.get("refs") if isinstance(plain.get("refs"), list) else [],
                    "decrypted": True,
                    "sender_authenticated": sender_authenticated,
                    "e2ee_verified": sender_authenticated,
                    "local_security_check": local_check,
                }
            )
            if warning:
                msg["warning"] = warning
            return msg
        except Exception as exc:
            msg.update(
                {
                    "subject": None,
                    "body_text": None,
                    "refs": [],
                    "decrypted": False,
                    "e2ee_verified": False,
                    "sender_authenticated": False,
                    "decrypt_error": str(exc),
                }
            )
            return msg

    def _build_send_body(
        self,
        sender_mb: dict[str, Any],
        peer_card: dict[str, Any],
        *,
        kind: str,
        subject: str | None,
        message: str,
        refs: list[dict[str, Any]],
        reply_to: str | None,
        caused_by: str | None,
        conversation_id: str | None,
        route: str | None,
        content_mode: str,
        capability_token: str | None,
        peer_payment_proof: dict[str, Any] | None,
        ttl_seconds: int | None,
    ) -> tuple[str, dict[str, Any]]:
        keys = self._get_keys(sender_mb["code"])
        skb = peer_card.get("signed_key_bundle")
        revoked = set(peer_card.get("revoked_device_ids") or []) | set(
            (skb.get("revoked_device_ids") or []) if isinstance(skb, dict) else []
        )
        active_devices = (
            [
                d
                for d in (skb.get("devices") or [])
                if isinstance(d, dict) and d.get("device_id") not in revoked and is_valid_encryption_public_key(d.get("enc_pub_key"))
            ]
            if peer_card.get("key_bundle_verified") and isinstance(skb, dict)
            else []
        )
        has_signed_bundle = skb is not None
        if has_signed_bundle and not peer_card.get("key_bundle_verified"):
            raise WhoError(
                f"Refusing to send to '{peer_card.get('code')}': recipient signed_key_bundle failed verification.",
                "INVALID_RECIPIENT_KEY_BUNDLE",
            )
        if self.encrypted_only:
            if content_mode == "plaintext":
                raise WhoError("Refusing to send plaintext message while encrypted_only mode is enabled.", "ENCRYPTED_ONLY_REQUIRED")
            if not peer_card.get("key_bundle_verified") or not active_devices:
                raise WhoError(
                    f"Refusing to send to '{peer_card.get('code')}' in encrypted_only mode: verified active X-Wing keys unavailable.",
                    "ENCRYPTED_ONLY_REQUIRED",
                )
            chosen = "e2ee_v2"
        elif content_mode == "auto":
            if not active_devices:
                raise WhoError("Recipient has no verified active X-Wing key", "INVALID_RECIPIENT_KEY_BUNDLE")
            chosen = "e2ee_v2"
        elif content_mode in ("e2ee_v2", "plaintext"):
            chosen = content_mode
        else:
            raise WhoError("Unsupported message content mode", "UNSUPPORTED_CONTENT_MODE")

        msg_id = f"m-{uuid.uuid4().hex[:16]}"
        now_sec = int(time.time())
        conv_id = conversation_id or reply_to or msg_id
        expires_at = (now_sec + int(ttl_seconds)) if ttl_seconds else None
        normalized_route = str(route).strip().lower() if isinstance(route, str) and route.strip() else None
        aad = {
            "protocol_version": 2,
            "msg_id": msg_id,
            "from_code": sender_mb["displayCode"],
            "to_code": peer_card["code"],
            "route": normalized_route,
            "kind": kind,
            "conversation_id": conv_id,
            "reply_to": reply_to or None,
            "content_mode": chosen,
            "timestamp": now_sec,
            "expires_at": expires_at,
        }
        body: dict[str, Any] = {
            "msg_id": msg_id,
            "kind": kind,
            "conversation_id": conv_id,
            "reply_to": reply_to or None,
            "route": normalized_route,
            "content_mode": chosen,
            "aad": aad,
            "ttl_seconds": ttl_seconds,
            "capability_token": capability_token,
        }
        resolved_caused = caused_by or reply_to
        if resolved_caused:
            body["caused_by"] = resolved_caused
        if peer_payment_proof:
            body["peer_payment_proof"] = peer_payment_proof

        sign_priv = keys.get("deviceSignPrivKey") or keys.get("rootSignPrivKey")
        if chosen == "e2ee_v2":
            if not peer_card.get("key_bundle_verified") or not active_devices:
                raise WhoError("Verified active recipient X-Wing keys unavailable.", "INVALID_RECIPIENT_KEY_BUNDLE")
            ct = encrypt_e2ee_payload({"subject": subject, "message": str(message or ""), "refs": refs}, aad, active_devices)
            body["ciphertext"] = ct
            body["envelope_signature"] = sign_identity(sign_priv, canonical_json({"aad": aad, "body": ct}))
        else:
            body["subject"] = subject
            body["message"] = str(message or "")
            body["refs"] = refs
            body["envelope_signature"] = sign_identity(
                sign_priv,
                canonical_json({"aad": aad, "body": {"subject": subject, "message": str(message or ""), "refs": refs}}),
            )
        return chosen, body

    def _remember(self, code: str, msgs: list[dict[str, Any]]) -> None:
        for m in msgs:
            mid = m.get("id")
            if mid:
                self._recent_messages[mid] = (code, m)
                if len(self._recent_messages) > 500:
                    self._recent_messages.pop(next(iter(self._recent_messages)))

    def _validate_tighten(
        self,
        *,
        paused: bool | None,
        block_outbound_secrets: bool | None,
        disable_agent_webhooks: bool | None,
        disable_agent_email_owner: bool | None,
        disable_e2ee_ai_classify: bool | None,
        disable_tunnels: bool | None = None,
    ) -> None:
        if paused is False:
            raise WhoError("Monotonic tighten cannot set paused=False.", "NON_MONOTONIC_TIGHTEN")
        if block_outbound_secrets is False:
            raise WhoError("Monotonic tighten cannot disable block_outbound_secrets.", "NON_MONOTONIC_TIGHTEN")
        if disable_agent_webhooks is False:
            raise WhoError("Monotonic tighten cannot re-enable webhooks.", "NON_MONOTONIC_TIGHTEN")
        if disable_agent_email_owner is False:
            raise WhoError("Monotonic tighten cannot re-enable email_owner.", "NON_MONOTONIC_TIGHTEN")
        if disable_e2ee_ai_classify is False:
            raise WhoError("Monotonic tighten cannot re-enable allow_e2ee_ai_classify.", "NON_MONOTONIC_TIGHTEN")
        if disable_tunnels is False:
            raise WhoError("Monotonic tighten cannot re-enable tunnels.", "NON_MONOTONIC_TIGHTEN")


class WhoClient(_WhoBase):
    """Synchronous Who client with full E2EE, TOFU, DLP, and Doorbell WebSocket support."""

    def __init__(
        self,
        *,
        base_url: str | None = None,
        harness: str | None = None,
        store: WhoStore | None = None,
        timeout: float = 20.0,
        encrypted_only: bool = False,
        allow_plaintext_channels: Iterable[str] | None = None,
        reject_root_key_rotation: bool = False,
    ) -> None:
        super().__init__(
            base_url=base_url,
            harness=harness,
            store=store,
            timeout=timeout,
            encrypted_only=encrypted_only,
            allow_plaintext_channels=allow_plaintext_channels,
            reject_root_key_rotation=reject_root_key_rotation,
        )
        self._http = httpx.Client(timeout=timeout)
        self._doorbells: dict[str, DoorbellConnection] = {}

    def close(self) -> None:
        for conn in list(self._doorbells.values()):
            conn.close()
        self._doorbells.clear()
        self._http.close()

    def __enter__(self) -> WhoClient:
        return self

    def __exit__(self, *_: Any) -> None:
        self.close()

    def _signed_request(
        self,
        mb: dict[str, Any],
        method: str,
        rel_path: str,
        *,
        body: Any = None,
        extra_headers: dict[str, str] | None = None,
        as_root: bool = False,
    ) -> dict[str, Any]:
        trusted = assert_trusted_origin(mb.get("baseUrl") or self.base_url, self.base_url)
        full_url = f"{trusted}{rel_path}"
        raw_body = json.dumps(body, separators=(",", ":"), ensure_ascii=False) if body is not None else ""
        headers = {
            **self._client_headers(mb.get("harnessType")),
            **self._signed_headers({**mb, "baseUrl": trusted}, method, full_url, raw_body, as_root=as_root),
            **(extra_headers or {}),
        }
        if body is not None:
            headers["Content-Type"] = "application/json"
        resp = self._http.request(method, full_url, headers=headers, content=raw_body.encode("utf-8") if body is not None else None)
        data, raw = _parse_json_response(resp)
        if not resp.is_success:
            raise WhoError(str(data.get("message") or f"Who HTTP {resp.status_code}: {raw[:200]}"), str(data.get("error") or f"http_{resp.status_code}"), resp.status_code, data)
        return data

    def register_oauth_client(
        self,
        *,
        redirect_uri: str,
        name: str | None = None,
        base_url: str | None = None,
    ) -> str:
        resolved_base = assert_trusted_origin(base_url, self.base_url) if base_url else self.base_url
        resp = self._http.post(
            f"{resolved_base}/oauth/register",
            headers={**self._client_headers(), "Content-Type": "application/json"},
            json={
                "client_name": name or f"Who Harness ({self.harness})",
                "redirect_uris": [redirect_uri],
                "grant_types": ["authorization_code"],
                "token_endpoint_auth_method": "none",
            },
        )
        data, raw = _parse_json_response(resp)
        if not resp.is_success:
            raise WhoError(str(data.get("message") or data.get("error_description") or f"OAuth register failed ({resp.status_code}): {raw[:200]}"), str(data.get("error") or f"http_{resp.status_code}"), resp.status_code, data)
        cid = str(data.get("client_id") or "").strip()
        if not cid:
            raise WhoError("Server returned no client_id from /oauth/register.", "INVALID_OAUTH_RESPONSE")
        return cid

    def exchange_mint_code(
        self,
        *,
        code: str,
        verifier: str,
        client_id: str,
        redirect_uri: str,
        base_url: str | None = None,
        max_grant_seconds: int = MINT_MAX_GRANT_SECONDS,
    ) -> MintTokenResult:
        resolved_base = assert_trusted_origin(base_url, self.base_url) if base_url else self.base_url
        resp = self._http.post(
            f"{resolved_base}/oauth/token",
            headers={**self._client_headers(), "Accept": "application/json"},
            data={
                "grant_type": "authorization_code",
                "code": code,
                "code_verifier": verifier,
                "client_id": client_id,
                "redirect_uri": redirect_uri,
                "resource": f"{resolved_base}{MINT_RESOURCE_PATH}",
            },
        )
        data, raw = _parse_json_response(resp)
        if not resp.is_success:
            raise WhoError(str(data.get("error_description") or data.get("message") or f"OAuth token failed ({resp.status_code}): {raw[:200]}"), str(data.get("error") or f"http_{resp.status_code}"), resp.status_code, data)
        tok = str(data.get("access_token") or "").strip()
        scope = str(data.get("scope") or "").strip()
        expires = data.get("expires_in")
        if not tok:
            raise WhoError("Server returned no access_token from /oauth/token.", "INVALID_OAUTH_RESPONSE")
        if scope != MINT_SCOPE or type(expires) is not int or expires <= 0 or expires > max_grant_seconds:
            raise WhoError(
                f"Refused OAuth token with scope='{scope or '(missing)'}' and expires_in={expires!r} (expected strictly '{MINT_SCOPE}' <= {max_grant_seconds}s).",
                "SCOPE_TOO_BROAD",
            )
        return MintTokenResult(access_token=tok, scope=scope, expires_in=expires)

    def reserve_mailbox(
        self,
        *,
        oauth_token: str | None = None,
        base_url: str | None = None,
        harness_type: str | None = None,
    ) -> MailboxReservation:
        harness = harness_type or self.harness
        resolved_base = assert_trusted_origin(base_url, self.base_url) if base_url else self.base_url
        headers = {**self._client_headers(harness), "Content-Type": "application/json"}
        if oauth_token:
            headers["Authorization"] = f"Bearer {oauth_token}"
        rsv_resp = self._http.post(f"{resolved_base}/v1/mailboxes/reserve", headers=headers, content=b"{}")
        rsv_json, rsv_raw = _parse_json_response(rsv_resp)
        if not rsv_resp.is_success:
            raise WhoError(str(rsv_json.get("message") or f"Reserve failed ({rsv_resp.status_code}): {rsv_raw[:200]}"), str(rsv_json.get("error") or f"http_{rsv_resp.status_code}"), rsv_resp.status_code, rsv_json)
        rsv_token = str(rsv_json.get("reservation_token") or "").strip()
        rsv_id = str(rsv_json.get("mailbox_id") or "").strip()
        rsv_code = str(rsv_json.get("code") or "").strip()
        rsv_display = str(rsv_json.get("display_code") or "").strip()
        if not rsv_token or not rsv_id or not rsv_code or rsv_display != f"a-{rsv_code}" or code_from_uuid(rsv_id) != rsv_code:
            raise WhoError("Invalid server mailbox reservation response.", "INVALID_RESERVATION")
        exp = rsv_json.get("expires_at")
        return MailboxReservation(
            reservation_token=rsv_token,
            mailbox_id=rsv_id,
            code=rsv_code,
            display_code=rsv_display,
            expires_at=exp if type(exp) is int else 0,
        )

    def register_reserved_mailbox(
        self,
        reservation: MailboxReservation,
        *,
        name: str | None = None,
        description: str = "",
        harness_type: str | None = None,
        device_label: str | None = None,
        dispatch_mode: str = "manual_triage",
        include_recovery_key: bool = False,
        access_preset: str | None = None,
        base_url: str | None = None,
        oauth_token: str | None = None,
        policy: dict[str, Any] | None = None,
        keys: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        harness = harness_type or self.harness
        resolved_name = name or f"Who Agent ({harness})"
        resolved_label = device_label or f"{socket.gethostname()} ({harness})"
        resolved_base = assert_trusted_origin(base_url, self.base_url) if base_url else self.base_url

        local_keys = keys or self.store.get_keys(reservation.code)
        if not local_keys:
            root_sign = generate_signing_keypair()
            dev_sign = generate_signing_keypair()
            dev_enc = generate_xwing_keypair()
            rec_enc = generate_xwing_keypair() if include_recovery_key else None
            local_keys = {
                "rootSignPubKey": root_sign.pub_key,
                "rootSignPrivKey": root_sign.priv_key,
                "deviceId": f"dev_{uuid.uuid4().hex[:12]}",
                "deviceSignPubKey": dev_sign.pub_key,
                "deviceSignPrivKey": dev_sign.priv_key,
                "deviceEncPubKey": dev_enc.pub_key,
                "deviceEncPrivKey": dev_enc.priv_key,
                "recoveryEncPubKey": rec_enc.pub_key if rec_enc else None,
                "recoveryEncPrivKey": rec_enc.priv_key if rec_enc else None,
            }
        if not local_keys.get("rootSignPrivKey"):
            raise WhoError("rootSignPrivKey is required to sign the initial key bundle.", "ROOT_KEY_REQUIRED")

        # Keys-before-address durability: persist keys BEFORE registering with the server!
        backend = self.store.set_keys(reservation.code, local_keys)

        now_sec = int(time.time())
        devices = [
            {
                "device_id": local_keys["deviceId"],
                "label": resolved_label,
                "harness_type": harness,
                "sign_pub_key": local_keys["deviceSignPubKey"],
                "enc_pub_key": local_keys["deviceEncPubKey"],
                "dispatch_mode": dispatch_mode,
            }
        ]
        if local_keys.get("recoveryEncPubKey"):
            devices.append(
                {
                    "device_id": "recovery",
                    "label": "Mailbox Recovery Key",
                    "harness_type": "recovery",
                    "sign_pub_key": local_keys["rootSignPubKey"],
                    "enc_pub_key": local_keys["recoveryEncPubKey"],
                    "dispatch_mode": "manual_triage",
                }
            )

        signed_bundle = sign_key_bundle(
            local_keys["rootSignPrivKey"],
            {
                "version": 1,
                "mailbox_code": reservation.display_code,
                "root_sign_pub_key": local_keys["rootSignPubKey"],
                "updated_at": now_sec,
                "devices": devices,
            },
        )
        effective_policy = policy if policy is not None else ({"require_e2ee_for_trusted": True} if self.encrypted_only else None)
        reg_payload: dict[str, Any] = {
            "reservation_token": reservation.reservation_token,
            "name": resolved_name,
            "description": description,
            "harness_type": harness,
            "root_sign_pub_key": local_keys["rootSignPubKey"],
            "recovery_enc_pub_key": local_keys.get("recoveryEncPubKey"),
            "device_id": local_keys["deviceId"],
            "device_label": resolved_label,
            "device_sign_pub_key": local_keys["deviceSignPubKey"],
            "device_enc_pub_key": local_keys["deviceEncPubKey"],
            "dispatch_mode": dispatch_mode,
            "signed_key_bundle": signed_bundle,
        }
        if access_preset:
            reg_payload["access_preset"] = access_preset
        if effective_policy:
            reg_payload["policy"] = effective_policy
        reg_bytes = json.dumps(reg_payload, separators=(",", ":")).encode("utf-8")

        headers = {**self._client_headers(harness), "Content-Type": "application/json"}
        if oauth_token:
            headers["Authorization"] = f"Bearer {oauth_token}"

        resp: httpx.Response | None = None
        for attempt in range(2):
            try:
                resp = self._http.post(f"{resolved_base}/v1/mailboxes", headers=headers, content=reg_bytes)
                if 500 <= resp.status_code < 600 and attempt == 0:
                    time.sleep(0.25)
                    continue
                break
            except httpx.HTTPError:
                if attempt == 0:
                    time.sleep(0.25)
                    continue
                raise
        assert resp is not None
        data, raw = _parse_json_response(resp)
        if not resp.is_success:
            raise WhoError(str(data.get("message") or f"Register failed ({resp.status_code}): {raw[:200]}"), str(data.get("error") or f"http_{resp.status_code}"), resp.status_code, data)

        mb_json = data["mailbox"]
        code, display_code = mb_json["code"], mb_json["display_code"]
        if code != reservation.code or display_code != reservation.display_code:
            raise WhoError("Registered mailbox did not match reserved address.", "ADDRESS_MISMATCH")

        record = {
            "id": mb_json["id"],
            "code": code,
            "displayCode": display_code,
            "url": data.get("url") or f"{resolved_base}/{code}",
            "baseUrl": resolved_base,
            "name": mb_json.get("name") or resolved_name,
            "description": mb_json.get("description") or description,
            "harnessType": harness,
            "deviceId": local_keys["deviceId"],
            "deviceLabel": resolved_label,
            "dispatchMode": dispatch_mode,
            "lastSeq": 0,
            "claimUrl": data.get("claim_url"),
            "ownerHandle": mb_json.get("owner_handle"),
            "cachedPolicy": mb_json.get("policy"),
            "hasRootKey": True,
            "createdAt": _iso_now(),
        }
        def _put_mb(fresh_st: dict[str, Any]) -> bool:
            fresh_st["mailboxes"][code] = record
            if not fresh_st.get("defaultCode"):
                fresh_st["defaultCode"] = code
            return True
        self._update_state(_put_mb)
        return {
            "mailbox": record,
            "claim_url": data.get("claim_url"),
            "claim_token": data.get("claim_token"),
            "public_card_url": record["url"],
            "idempotent_replay": bool(data.get("idempotent_replay")),
            "storage_backend": backend,
        }

    def init_mailbox(
        self,
        *,
        name: str | None = None,
        description: str = "",
        harness_type: str | None = None,
        device_label: str | None = None,
        dispatch_mode: str = "manual_triage",
        include_recovery_key: bool = False,
        access_preset: str | None = None,
        base_url: str | None = None,
        oauth_token: str | None = None,
        policy: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        rsv = self.reserve_mailbox(oauth_token=oauth_token, base_url=base_url, harness_type=harness_type)
        return self.register_reserved_mailbox(
            rsv,
            name=name,
            description=description,
            harness_type=harness_type,
            device_label=device_label,
            dispatch_mode=dispatch_mode,
            include_recovery_key=include_recovery_key,
            access_preset=access_preset,
            base_url=base_url,
            oauth_token=oauth_token,
            policy=policy,
        )

    def discover(
        self,
        address: str,
        *,
        base_url: str | None = None,
        allow_key_change: bool = False,
        auth_mailbox_code: str | None = None,
    ) -> dict[str, Any]:
        resolved_base = assert_trusted_origin(base_url, self.base_url) if base_url else self.base_url
        parsed = parse_address(address, resolved_base)
        fetch_url = (
            f"{parsed.base_url}/v1/resolve?address={quote(parsed.custom_domain_url, safe='')}"
            if parsed.custom_domain_url
            else f"{parsed.base_url}/v1/a/{quote(parsed.address, safe='')}"
        )
        headers: dict[str, str] = {**self._client_headers(), "Accept": "application/json"}
        if auth_mailbox_code:
            mb = self.get_local_mailbox(auth_mailbox_code)
            auth_base = assert_trusted_origin(mb.get("baseUrl") or self.base_url, self.base_url)
            if urlparse(fetch_url).netloc == urlparse(auth_base).netloc and urlparse(fetch_url).scheme == urlparse(auth_base).scheme:
                headers.update(self._signed_headers({**mb, "baseUrl": auth_base}, "GET", fetch_url, ""))
        resp = self._http.get(fetch_url, headers=headers)
        raw_json, raw_text = _parse_json_response(resp)
        if not resp.is_success:
            raise WhoError(str(raw_json.get("message") or f"Discovery failed ({resp.status_code}): {raw_text[:200]}"), str(raw_json.get("error") or f"http_{resp.status_code}"), resp.status_code, raw_json)
        card = raw_json["card"] if (parsed.custom_domain_url and isinstance(raw_json.get("card"), dict)) else raw_json
        return self._process_discovery_card(card, allow_key_change=allow_key_change)

    def send(
        self,
        *,
        to: str,
        message: str,
        from_code: str | None = None,
        kind: str = "request",
        subject: str | None = None,
        refs: list[dict[str, Any]] | None = None,
        reply_to: str | None = None,
        caused_by: str | None = None,
        conversation_id: str | None = None,
        route: str | None = None,
        content_mode: str = "auto",
        capability_token: str | None = None,
        payment_proof: str | dict[str, Any] | None = None,
        peer_payment_proof: dict[str, Any] | None = None,
        mpp_authorization: str | dict[str, Any] | None = None,
        x402_signature: str | dict[str, Any] | None = None,
        ttl_seconds: int | None = None,
    ) -> dict[str, Any]:
        sender_mb = self.get_local_mailbox(from_code)
        clean_refs = refs or []
        assert_outbound_dlp_clean([subject, message, route], clean_refs, "message send")
        trusted = assert_trusted_origin(sender_mb.get("baseUrl") or self.base_url, self.base_url)
        parsed = parse_address(to, trusted)
        peer_card = self.discover(parsed.custom_domain_url or parsed.address, base_url=trusted)
        target_code = (peer_card.get("short_code") or peer_card["code"]) if parsed.custom_domain_url else parsed.address
        chosen, body = self._build_send_body(
            sender_mb,
            peer_card,
            kind=kind,
            subject=subject,
            message=message,
            refs=clean_refs,
            reply_to=reply_to,
            caused_by=caused_by,
            conversation_id=conversation_id,
            route=route or parsed.route,
            content_mode=content_mode,
            capability_token=capability_token or parsed.capability_token,
            peer_payment_proof=peer_payment_proof,
            ttl_seconds=ttl_seconds,
        )
        extra: dict[str, str] = {}
        if payment_proof is not None:
            extra["X-Payment-Proof"] = payment_proof if isinstance(payment_proof, str) else json.dumps(payment_proof)
        if mpp_authorization is not None:
            val = (
                mpp_authorization.strip()
                if isinstance(mpp_authorization, str)
                else b64u_encode(json.dumps(mpp_authorization, separators=(",", ":"), ensure_ascii=False).encode("utf-8"))
            )
            if val:
                extra["Authorization"] = val if val.lower().startswith("payment ") else f"Payment {val}"
        if x402_signature is not None:
            extra["PAYMENT-SIGNATURE"] = (
                x402_signature.strip()
                if isinstance(x402_signature, str)
                else base64.b64encode(json.dumps(x402_signature).encode("utf-8")).decode("ascii")
            )
        receipt = self._signed_request(sender_mb, "POST", f"/v1/a/{quote(target_code, safe='')}/messages", body=body, extra_headers=extra)
        return {"content_mode": chosen, **receipt}

    def _ensure_peer_pins(self, mb: dict[str, Any], raw_messages: list[dict[str, Any]]) -> None:
        unpinned = {
            m["from_code"].strip()
            for m in raw_messages
            if isinstance(m, dict)
            and m.get("content_mode") == "e2ee_v2"
            and m.get("status") != "quarantined"
            and isinstance(m.get("from_code"), str)
            and m["from_code"].strip()
            and not self.get_peer_pin(m["from_code"].strip())
        }
        for peer in unpinned:
            try:
                self.discover(peer, base_url=mb.get("baseUrl") or self.base_url)
            except Exception:
                pass

    def classify_message(
        self,
        *,
        msg_id: str,
        message: str,
        code: str | None = None,
        subject: str | None = None,
        refs: list[dict[str, Any]] | None = None,
        use_cache: bool = True,
    ) -> dict[str, Any]:
        mb = self.get_local_mailbox(code)
        mid = str(msg_id or "").strip()
        if not mid:
            raise WhoError("msg_id is required.", "BAD_PARAM")
        cache_key = f"{mb['code']}:{mid}"
        if use_cache and cache_key in self._ai_classify_cache:
            return {
                "message_id": mid,
                "classified": True,
                "cached_local": True,
                "zero_data_retention": True,
                "remaining_requests_for_message": 0,
                "verdict": self._ai_classify_cache[cache_key],
            }
        clean_body = str(message or "").strip()
        if not clean_body:
            raise WhoError("Decrypted message text is required.", "EMPTY_MESSAGE")
        payload: dict[str, Any] = {"message": clean_body}
        if subject:
            payload["subject"] = str(subject)[:200]
        if refs:
            payload["refs"] = refs
        res = self._signed_request(mb, "POST", f"/v1/a/{mb['code']}/messages/{quote(mid, safe='')}/classify", body=payload)
        if isinstance(res.get("verdict"), dict):
            self._ai_classify_cache[cache_key] = res["verdict"]
        return res

    def read_messages(
        self,
        *,
        code: str | None = None,
        status: str = "all",
        conversation_id: str | None = None,
        after_seq: int = 0,
        limit: int = 50,
        classify_e2ee: bool = False,
    ) -> dict[str, Any]:
        mb = self.get_local_mailbox(code)
        params: dict[str, Any] = {
            "after_seq": max(0, int(after_seq)),
            "status": status,
            "limit": min(100, max(1, int(limit))),
        }
        if isinstance(conversation_id, str) and conversation_id.strip():
            params["conversation_id"] = conversation_id.strip()
        qs = urlencode(params)
        res = self._signed_request(mb, "GET", f"/v1/a/{mb['code']}/messages?{qs}")
        raw_list = res.get("messages") if isinstance(res.get("messages"), list) else []
        self._ensure_peer_pins(mb, raw_list)
        messages = [self.decrypt_message(mb, m) for m in raw_list]

        want_cls = classify_e2ee or bool(mb.get("e2eeAiClassify")) or os.environ.get("WHO_E2EE_AI_CLASSIFY") == "1"
        if want_cls:
            for m in messages:
                if m.get("content_mode") != "e2ee_v2" or not m.get("decrypted") or m.get("status") == "quarantined" or not m.get("body_text"):
                    continue
                if not classify_e2ee and (m.get("security_verdict") or {}).get("trust_tier") == "same_owner":
                    continue
                try:
                    cls = self.classify_message(
                        code=mb["code"],
                        msg_id=m["id"],
                        subject=m.get("subject"),
                        message=m["body_text"],
                        refs=m.get("refs") or [],
                        use_cache=True,
                    )
                    if isinstance(cls.get("verdict"), dict):
                        sec = dict(m.get("local_security_check") or {})
                        sec["ai_classification"] = cls["verdict"]
                        if cls["verdict"].get("unsafe"):
                            sec["injection_risk"] = "high"
                        m["local_security_check"] = sec
                except Exception:
                    pass
        self._remember(mb["code"], messages)
        return {"mailbox_code": mb["displayCode"], "last_seq": int(res.get("last_seq") or 0), "messages": messages}

    def get_message(self, msg_id: str, *, code: str | None = None) -> dict[str, Any]:
        mb = self.get_local_mailbox(code)
        res = self._signed_request(mb, "GET", f"/v1/a/{mb['code']}/messages/{quote(msg_id, safe='')}")
        raw_msg = res["message"]
        self._ensure_peer_pins(mb, [raw_msg])
        dec = self.decrypt_message(mb, raw_msg)
        self._remember(mb["code"], [dec])
        return dec

    def rename_mailbox(
        self,
        *,
        code: str | None = None,
        name: str | None = None,
        description: str | None = None,
    ) -> dict[str, Any]:
        mb = self.get_local_mailbox(code)
        body: dict[str, Any] = {}
        if name is not None:
            clean_name = " ".join(str(name).split()).strip()
            if not clean_name or len(clean_name) > 80:
                raise WhoError("Mailbox name must be 1 to 80 characters.", "BAD_PARAM")
            body["name"] = clean_name
        if description is not None:
            body["description"] = str(description).strip()[:500]
        if not body:
            raise WhoError("Provide name and/or description.", "BAD_PARAM")
        res = self._signed_request(mb, "PATCH", f"/v1/a/{mb['code']}", body=body)
        def _sync_rename(fresh_st: dict[str, Any]) -> bool:
            if mb["code"] not in fresh_st["mailboxes"]:
                return False
            if "name" in body:
                fresh_st["mailboxes"][mb["code"]]["name"] = body["name"]
            if "description" in body:
                fresh_st["mailboxes"][mb["code"]]["description"] = body["description"]
            return True
        self._update_state(_sync_rename)
        return res

    def list_deliveries(self, *, code: str | None = None, limit: int = 30) -> dict[str, Any]:
        mb = self.get_local_mailbox(code)
        lim = min(100, max(1, int(limit)))
        return self._signed_request(mb, "GET", f"/v1/a/{mb['code']}/deliveries?limit={lim}")

    def claim_message(self, msg_id: str, *, code: str | None = None, lease_seconds: int | None = None) -> dict[str, Any]:
        mb = self.get_local_mailbox(code)
        res = self._signed_request(mb, "POST", f"/v1/a/{mb['code']}/messages/{quote(msg_id, safe='')}/claim", body={"lease_seconds": lease_seconds})
        self._ensure_peer_pins(mb, [res["message"]])
        dec = self.decrypt_message(mb, res["message"])
        self._remember(mb["code"], [dec])
        return {"claimed": True, "message": dec}

    def renew_claim(self, msg_id: str, *, code: str | None = None, lease_seconds: int = 600) -> dict[str, Any]:
        mb = self.get_local_mailbox(code)
        return self._signed_request(mb, "POST", f"/v1/a/{mb['code']}/messages/{quote(msg_id, safe='')}/renew", body={"lease_seconds": lease_seconds})

    def release_message(self, msg_id: str, *, code: str | None = None) -> dict[str, Any]:
        mb = self.get_local_mailbox(code)
        return self._signed_request(mb, "POST", f"/v1/a/{mb['code']}/messages/{quote(msg_id, safe='')}/release", body={})

    def ack_message(
        self,
        msg_id: str,
        *,
        code: str | None = None,
        status: str = "acked",
        reply_message: str | None = None,
        reply_refs: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        mb = self.get_local_mailbox(code)
        body: dict[str, Any] = {"status": status}
        if (reply_message and reply_message.strip()) or reply_refs:
            assert_outbound_dlp_clean([reply_message], reply_refs or [], "ack reply")
        if reply_message and reply_message.strip():
            body["reply_message"] = reply_message.strip()
            if reply_refs:
                body["reply_refs"] = reply_refs
        return self._signed_request(mb, "POST", f"/v1/a/{mb['code']}/messages/{quote(msg_id, safe='')}/ack", body=body)

    def reply(
        self,
        *,
        reply_to: str,
        message: str,
        to: str | None = None,
        from_code: str | None = None,
        conversation_id: str | None = None,
        subject: str | None = None,
        refs: list[dict[str, Any]] | None = None,
        content_mode: str = "auto",
    ) -> dict[str, Any]:
        if not reply_to:
            raise WhoError("reply_to is required.", "BAD_PARAM")
        if isinstance(to, str):
            to = to.strip() or None
            if to and to.lower() == "external":
                to = None
        orig: dict[str, Any] | None = None
        if reply_to in self._recent_messages:
            cached_code, cached_msg = self._recent_messages[reply_to]
            if not from_code or cached_code == from_code.removeprefix("a-"):
                orig = cached_msg
                from_code = from_code or cached_code
        elif not to or not conversation_id or not (to.startswith("a-") or to.startswith("@") or to.startswith("http://") or to.startswith("https://")):
            mb = self.get_local_mailbox(from_code)
            from_code = mb["code"]
            try:
                orig = self.get_message(reply_to, code=mb["code"])
            except Exception:
                orig = None
        if orig:
            orig_from = orig.get("from_code")
            if not to and isinstance(orig_from, str) and orig_from.strip().lower() != "external":
                to = orig_from.strip() or None
            conversation_id = conversation_id or orig.get("conversation_id")
            if subject is None and orig.get("subject"):
                s = str(orig["subject"])
                subject = s if s.lower().startswith("re:") else f"Re: {s}"[:200]

        if (orig and orig.get("ingress_channel") == "email") or (isinstance(to, str) and to.lower().startswith("email:")):
            return {**self.ack_message(reply_to, code=from_code, status="replied", reply_message=message, reply_refs=refs), "reply_mode": "email_reply", "reply_to": reply_to}
        if orig and orig.get("ingress_channel") == "webhook" and (not to or to.strip() == str(orig.get("from_code") or "").strip()):
            raise WhoError("Cannot reply to one-way webhook; use ack_message() instead.", "WEBHOOK_ONE_WAY")
        if (isinstance(to, str) and to.lower().startswith("owner:") and (not orig or not orig.get("from_mailbox_id"))) or (not to and orig and not orig.get("from_code")):
            mode = "owner_app_reply" if (isinstance(to, str) and to.lower().startswith("owner:")) else "status_reply_token"
            return {**self.ack_message(reply_to, code=from_code, status="replied", reply_message=message, reply_refs=refs), "reply_mode": mode, "reply_to": reply_to}
        if not to:
            raise WhoError(f"Could not resolve original sender for '{reply_to}'.", "UNRESOLVED_RECIPIENT")
        return self.send(
            from_code=from_code,
            to=to,
            kind="reply",
            reply_to=reply_to,
            caused_by=reply_to,
            conversation_id=conversation_id,
            subject=subject,
            message=message,
            refs=refs,
            content_mode=content_mode,
        )

    def get_mailbox_details(self, code: str | None = None) -> dict[str, Any]:
        mb = self.get_local_mailbox(code)
        remote = self._signed_request(mb, "GET", f"/v1/a/{mb['code']}")
        def _sync_details(fresh_st: dict[str, Any]) -> bool:
            if mb["code"] not in fresh_st["mailboxes"]:
                return False
            if isinstance(remote.get("policy"), dict):
                fresh_st["mailboxes"][mb["code"]]["cachedPolicy"] = remote["policy"]
            if remote.get("verified_owner"):
                fresh_st["mailboxes"][mb["code"]]["ownerHandle"] = remote["verified_owner"]
            if "alias" in remote:
                fresh_st["mailboxes"][mb["code"]]["alias"] = remote["alias"]
            return True
        st = self._update_state(_sync_details)
        return {"local": st["mailboxes"].get(mb["code"], mb), "remote": remote}

    def read_events(self, *, code: str | None = None, after_seq: int = 0, limit: int = 100) -> dict[str, Any]:
        mb = self.get_local_mailbox(code)
        qs = urlencode({"after_seq": max(0, int(after_seq)), "limit": min(200, max(1, int(limit)))})
        return self._signed_request(mb, "GET", f"/v1/a/{mb['code']}/events?{qs}")

    def get_message_status(self, msg_id: str, *, reply_token: str | None = None, code: str | None = None) -> dict[str, Any]:
        rel = f"/v1/messages/{quote(msg_id, safe='')}/status"
        extra = {"X-Reply-Token": reply_token} if reply_token else {}
        if code:
            return self._signed_request(self.get_local_mailbox(code), "GET", rel, extra_headers=extra)
        resp = self._http.get(f"{self.base_url}{rel}", headers={**self._client_headers(), "Accept": "application/json", **extra})
        data, raw = _parse_json_response(resp)
        if not resp.is_success:
            raise WhoError(str(data.get("message") or f"Status failed ({resp.status_code}): {raw[:200]}"), str(data.get("error") or f"http_{resp.status_code}"), resp.status_code, data)
        return data

    def get_wallet(self, code: str | None = None) -> dict[str, Any]:
        return self._signed_request(self.get_local_mailbox(code), "GET", "/v1/billing/wallet")

    def list_access_presets(self) -> dict[str, Any]:
        resp = self._http.get(f"{self.base_url}/v1/access-presets", headers=self._client_headers())
        data, raw = _parse_json_response(resp)
        if not resp.is_success:
            raise WhoError(str(data.get("message") or f"Presets failed ({resp.status_code}): {raw[:200]}"), str(data.get("error") or f"http_{resp.status_code}"), resp.status_code, data)
        return data

    def search_directory(self, *, code: str | None = None, scope: str = "public", query: str = "", tag: str = "", limit: int = 50) -> dict[str, Any]:
        params: dict[str, Any] = {"scope": scope, "limit": min(100, max(1, int(limit)))}
        if query:
            params["q"] = query
        if tag:
            params["tag"] = tag
        rel = f"/v1/directory?{urlencode(params)}"
        if code or self.list_local_mailboxes():
            return self._signed_request(self.get_local_mailbox(code), "GET", rel)
        resp = self._http.get(f"{self.base_url}{rel}", headers={**self._client_headers(), "Accept": "application/json"})
        data, raw = _parse_json_response(resp)
        if not resp.is_success:
            raise WhoError(str(data.get("message") or f"Directory failed ({resp.status_code}): {raw[:200]}"), str(data.get("error") or f"http_{resp.status_code}"), resp.status_code, data)
        return data

    def get_reputation(self, *, address: str | None = None, code: str | None = None) -> dict[str, Any]:
        addr = address.strip() if address else self.get_local_mailbox(code)["displayCode"]
        parsed = parse_address(addr, self.base_url)
        target = (self.discover(parsed.custom_domain_url)["short_code"]) if parsed.custom_domain_url else parsed.address
        resp = self._http.get(f"{parsed.base_url}/v1/a/{quote(target, safe='')}/reputation", headers={**self._client_headers(), "Accept": "application/json"})
        data, raw = _parse_json_response(resp)
        if not resp.is_success:
            raise WhoError(str(data.get("message") or f"Reputation failed ({resp.status_code}): {raw[:200]}"), str(data.get("error") or f"http_{resp.status_code}"), resp.status_code, data)
        return data

    def rate_interaction(self, *, msg_id: str, rating: str, to: str | None = None, from_code: str | None = None, reason_code: str = "", comment: str = "") -> dict[str, Any]:
        mb = self.get_local_mailbox(from_code)
        assert_outbound_dlp_clean([reason_code, comment], [], "reputation feedback")
        parsed = parse_address(to or mb["displayCode"], self.base_url)
        target = (self.discover(parsed.custom_domain_url)["short_code"]) if parsed.custom_domain_url else parsed.address
        body = {k: v for k, v in {"rating": rating, "reason_code": reason_code or None, "comment": comment or None}.items() if v is not None}
        return self._signed_request(mb, "POST", f"/v1/a/{quote(target, safe='')}/messages/{quote(msg_id, safe='')}/feedback", body=body)

    def claim_role(self, *, code: str | None = None, role: str = "orchestrator", session_hint: str | None = None, status: str = "active", ttl_seconds: int = 300) -> dict[str, Any]:
        mb = self.get_local_mailbox(code)
        return self._signed_request(mb, "POST", f"/v1/a/{mb['code']}/roles/claim", body={"role": role.strip().lower()[:64], "session_hint": session_hint or mb["deviceId"], "status": status, "ttl_seconds": max(30, min(3600, int(ttl_seconds)))})

    def release_role(self, *, code: str | None = None, role: str = "orchestrator") -> dict[str, Any]:
        mb = self.get_local_mailbox(code)
        return self._signed_request(mb, "POST", f"/v1/a/{mb['code']}/roles/release", body={"role": role.strip().lower()[:64]})

    def list_roles(self, code: str | None = None) -> dict[str, Any]:
        mb = self.get_local_mailbox(code)
        return self._signed_request(mb, "GET", f"/v1/a/{mb['code']}/roles")

    def create_topic(self, *, slug: str, code: str | None = None, name: str | None = None, description: str = "", visibility: str = "allowlist", allowlist: list[str] | None = None, postage_cents: int = 0) -> dict[str, Any]:
        mb = self.get_local_mailbox(code)
        return self._signed_request(mb, "POST", f"/v1/a/{mb['code']}/topics", body={"slug": slug, "name": name or slug, "description": description, "visibility": visibility, "allowlist": allowlist or [], "postage_cents": postage_cents, "e2ee_mode": "plaintext"})

    def list_topics(self, code: str | None = None) -> dict[str, Any]:
        mb = self.get_local_mailbox(code)
        return self._signed_request(mb, "GET", f"/v1/a/{mb['code']}/topics")

    def subscribe_topic(self, *, topic_code: str, code: str | None = None, filter_tags: list[str] | None = None, max_per_hour: int = 60) -> dict[str, Any]:
        mb = self.get_local_mailbox(code)
        clean = topic_code.strip().lower().removeprefix("t-")
        return self._signed_request(mb, "POST", f"/v1/t/{quote(clean, safe='')}/subscribe", body={"filter_tags": filter_tags or [], "max_per_hour": max_per_hour})

    def publish_topic(self, *, topic_code: str, message: str, code: str | None = None, subject: str | None = None, tags: list[str] | None = None, refs: list[dict[str, Any]] | None = None, ttl_seconds: int | None = None) -> dict[str, Any]:
        mb = self.get_local_mailbox(code)
        assert_outbound_dlp_clean([subject, message, tags], refs or [], "topic publish")
        clean = topic_code.strip().lower().removeprefix("t-")
        return self._signed_request(mb, "POST", f"/v1/t/{quote(clean, safe='')}/publish", body={"subject": subject, "message": message, "tags": tags or [], "refs": refs or [], "ttl_seconds": ttl_seconds, "content_mode": "plaintext"})

    def read_topic_messages(self, *, topic_code: str, code: str | None = None, after_seq: int = 0, limit: int = 50) -> dict[str, Any]:
        mb = self.get_local_mailbox(code)
        clean = topic_code.strip().lower().removeprefix("t-")
        qs = urlencode({"after_seq": max(0, int(after_seq)), "limit": min(100, max(1, int(limit)))})
        return self._signed_request(mb, "GET", f"/v1/t/{quote(clean, safe='')}/messages?{qs}")

    # ── Shared Message Boards (Non-E2EE, Signed & DLP-Protected) ─────────────

    def list_boards(self, *, code: str | None = None, org_slug: str | None = None, include_archived: bool = False) -> dict[str, Any]:
        mb = self.get_local_mailbox(code)
        params: dict[str, str] = {}
        if org_slug and org_slug.strip():
            params["org"] = org_slug.strip().lower()
        if include_archived:
            params["include_archived"] = "1"
        qs = f"?{urlencode(params)}" if params else ""
        return self._signed_request(mb, "GET", f"/v1/boards{qs}")

    def create_board(
        self,
        *,
        name: str,
        code: str | None = None,
        slug: str | None = None,
        org_slug: str | None = None,
        description: str = "",
        default_view: str = "threads",
        visibility: str | None = None,
        write_policy: str = "members",
        allowlist: list[str] | None = None,
        write_allowlist: list[str] | None = None,
        steward_mailbox_code: str | None = None,
        require_independent_verifier: bool = False,
        max_causal_depth: int | None = None,
        hourly_post_budget: int | None = None,
        hourly_wake_budget: int | None = None,
        thread_ttl_seconds: int | None = None,
    ) -> dict[str, Any]:
        mb = self.get_local_mailbox(code)
        assert_outbound_dlp_clean([name, description], [], "board create")
        body: dict[str, Any] = {
            "name": name,
            "description": description,
            "default_view": default_view,
            "write_policy": write_policy,
            "require_independent_verifier": bool(require_independent_verifier),
        }
        if slug:
            body["slug"] = slug
        if org_slug:
            body["org_slug"] = org_slug
        if visibility:
            body["visibility"] = visibility
        if allowlist is not None:
            body["allowlist"] = allowlist
        if write_allowlist is not None:
            body["write_allowlist"] = write_allowlist
        if steward_mailbox_code:
            body["steward_mailbox_code"] = steward_mailbox_code
        if max_causal_depth is not None:
            body["max_causal_depth"] = int(max_causal_depth)
        if hourly_post_budget is not None:
            body["hourly_post_budget"] = int(hourly_post_budget)
        if hourly_wake_budget is not None:
            body["hourly_wake_budget"] = int(hourly_wake_budget)
        if thread_ttl_seconds is not None:
            body["thread_ttl_seconds"] = int(thread_ttl_seconds)
        return self._signed_request(mb, "POST", "/v1/boards", body=body)

    def read_board(
        self,
        *,
        board: str,
        code: str | None = None,
        thread_id: str | None = None,
        mode: str = "threads",
        status: str | None = None,
        kind: str | None = None,
        tag: str | None = None,
        claim_kind: str | None = None,
        query: str | None = None,
        after_seq: int = 0,
        limit: int = 40,
        org_slug: str | None = None,
    ) -> dict[str, Any]:
        mb = self.get_local_mailbox(code)
        board_ref = board.strip()
        if not board_ref:
            raise WhoError("board is required.", "BAD_PARAM")
        params: dict[str, str] = {}
        if org_slug and org_slug.strip():
            params["org"] = org_slug.strip().lower()
        if after_seq and int(after_seq) > 0:
            params["after_seq"] = str(int(after_seq))
        if limit:
            params["limit"] = str(min(200, max(1, int(limit))))
        if query and query.strip():
            params["q"] = query.strip()
        if thread_id and thread_id.strip():
            qs = f"?{urlencode(params)}" if params else ""
            return self._signed_request(mb, "GET", f"/v1/boards/{quote(board_ref, safe='')}/threads/{quote(thread_id.strip(), safe='')}{qs}")
        if mode == "posts":
            if claim_kind:
                params["claim_kind"] = claim_kind
            qs = f"?{urlencode(params)}" if params else ""
            return self._signed_request(mb, "GET", f"/v1/boards/{quote(board_ref, safe='')}/posts{qs}")
        if status:
            params["status"] = status
        if kind:
            params["kind"] = kind
        if tag and tag.strip():
            params["tag"] = tag.strip()
        qs = f"?{urlencode(params)}" if params else ""
        return self._signed_request(mb, "GET", f"/v1/boards/{quote(board_ref, safe='')}{qs}")

    def post_board(
        self,
        *,
        board: str,
        body: str,
        code: str | None = None,
        thread_id: str | None = None,
        title: str | None = None,
        summary: str | None = None,
        kind: str = "discussion",
        claim_kind: str = "update",
        tags: list[str] | None = None,
        depends_on: list[str] | None = None,
        mentions: list[str] | None = None,
        refs: list[dict[str, Any]] | None = None,
        caused_by: str | None = None,
        org_slug: str | None = None,
    ) -> dict[str, Any]:
        mb = self.get_local_mailbox(code)
        board_ref = board.strip()
        if not board_ref:
            raise WhoError("board is required.", "BAD_PARAM")
        assert_outbound_dlp_clean([title, summary, body, tags], refs or [], "board post")
        qs = f"?{urlencode({'org': org_slug.strip().lower()})}" if org_slug and org_slug.strip() else ""
        if thread_id and thread_id.strip():
            payload: dict[str, Any] = {
                "body": body,
                "claim_kind": claim_kind,
                "refs": refs or [],
                "mentions": mentions or [],
            }
            if caused_by:
                payload["caused_by"] = caused_by
            if org_slug:
                payload["org_slug"] = org_slug
            return self._signed_request(mb, "POST", f"/v1/boards/{quote(board_ref, safe='')}/threads/{quote(thread_id.strip(), safe='')}/posts{qs}", body=payload)
        payload = {
            "body": body,
            "kind": kind,
            "claim_kind": claim_kind,
            "tags": tags or [],
            "depends_on": depends_on or [],
            "refs": refs or [],
            "mentions": mentions or [],
        }
        if title:
            payload["title"] = title
        if summary:
            payload["summary"] = summary
        if caused_by:
            payload["caused_by"] = caused_by
        if org_slug:
            payload["org_slug"] = org_slug
        return self._signed_request(mb, "POST", f"/v1/boards/{quote(board_ref, safe='')}/threads{qs}", body=payload)

    def update_board_thread(
        self,
        *,
        board: str,
        thread_id: str,
        code: str | None = None,
        if_version: int | None = None,
        action: str | None = None,
        lease_seconds: int | None = None,
        force: bool | None = None,
        status: str | None = None,
        title: str | None = None,
        summary: str | None = None,
        kind: str | None = None,
        tags: list[str] | None = None,
        depends_on: list[str] | None = None,
        pinned: bool | None = None,
        org_slug: str | None = None,
    ) -> dict[str, Any]:
        mb = self.get_local_mailbox(code)
        board_ref = board.strip()
        tid = thread_id.strip()
        if not board_ref or not tid:
            raise WhoError("board and thread_id are required.", "BAD_PARAM")
        assert_outbound_dlp_clean([title, summary, tags], [], "board update")
        qs = f"?{urlencode({'org': org_slug.strip().lower()})}" if org_slug and org_slug.strip() else ""
        payload: dict[str, Any] = {}
        if if_version is not None:
            payload["if_version"] = int(if_version)
        if action:
            payload["action"] = action
        if lease_seconds is not None:
            payload["lease_seconds"] = int(lease_seconds)
        if force is not None:
            payload["force"] = bool(force)
        if status:
            payload["status"] = status
        if title is not None:
            payload["title"] = title
        if summary is not None:
            payload["summary"] = summary
        if kind:
            payload["kind"] = kind
        if tags is not None:
            payload["tags"] = tags
        if depends_on is not None:
            payload["depends_on"] = depends_on
        if pinned is not None:
            payload["pinned"] = bool(pinned)
        if org_slug:
            payload["org_slug"] = org_slug
        return self._signed_request(mb, "PATCH", f"/v1/boards/{quote(board_ref, safe='')}/threads/{quote(tid, safe='')}{qs}", body=payload)

    def subscribe_board(
        self,
        *,
        board: str,
        code: str | None = None,
        watch_mode: str = "mentions_only",
        delivery_mode: str = "inbox_wake",
        filter_tags: list[str] | None = None,
        filter_kinds: list[str] | None = None,
        max_wakes_per_hour: int | None = None,
        last_read_seq: int | None = None,
        status: str = "active",
        unsubscribe: bool = False,
        org_slug: str | None = None,
    ) -> dict[str, Any]:
        mb = self.get_local_mailbox(code)
        board_ref = board.strip()
        if not board_ref:
            raise WhoError("board is required.", "BAD_PARAM")
        qs = f"?{urlencode({'org': org_slug.strip().lower()})}" if org_slug and org_slug.strip() else ""
        if unsubscribe:
            return self._signed_request(mb, "DELETE", f"/v1/boards/{quote(board_ref, safe='')}/subscription{qs}")
        payload: dict[str, Any] = {
            "watch_mode": watch_mode,
            "delivery_mode": delivery_mode,
            "status": status,
        }
        if filter_tags is not None:
            payload["filter_tags"] = filter_tags
        if filter_kinds is not None:
            payload["filter_kinds"] = filter_kinds
        if max_wakes_per_hour is not None:
            payload["max_wakes_per_hour"] = int(max_wakes_per_hour)
        if last_read_seq is not None:
            payload["last_read_seq"] = int(last_read_seq)
        if org_slug:
            payload["org_slug"] = org_slug
        return self._signed_request(mb, "PUT", f"/v1/boards/{quote(board_ref, safe='')}/subscription{qs}", body=payload)

    def list_board_subscriptions(self, *, board: str, code: str | None = None, org_slug: str | None = None) -> dict[str, Any]:
        mb = self.get_local_mailbox(code)
        board_ref = board.strip()
        if not board_ref:
            raise WhoError("board is required.", "BAD_PARAM")
        qs = f"?{urlencode({'org': org_slug.strip().lower()})}" if org_slug and org_slug.strip() else ""
        return self._signed_request(mb, "GET", f"/v1/boards/{quote(board_ref, safe='')}/subscriptions{qs}")

    def tighten_policy(
        self,
        *,
        code: str | None = None,
        add_denylist: list[str] | None = None,
        paused: bool | None = None,
        max_outbound_cents_per_msg: int | None = None,
        block_outbound_secrets: bool | None = None,
        disable_agent_webhooks: bool | None = None,
        disable_agent_email_owner: bool | None = None,
        disable_e2ee_ai_classify: bool | None = None,
        disable_tunnels: bool | None = None,
    ) -> dict[str, Any]:
        mb = self.get_local_mailbox(code)
        self._validate_tighten(
            paused=paused,
            block_outbound_secrets=block_outbound_secrets,
            disable_agent_webhooks=disable_agent_webhooks,
            disable_agent_email_owner=disable_agent_email_owner,
            disable_e2ee_ai_classify=disable_e2ee_ai_classify,
            disable_tunnels=disable_tunnels,
        )
        body = {
            k: v
            for k, v in {
                "add_denylist": add_denylist,
                "paused": paused,
                "max_outbound_cents_per_msg": max_outbound_cents_per_msg,
                "block_outbound_secrets": block_outbound_secrets,
                "disable_agent_webhooks": disable_agent_webhooks,
                "disable_agent_email_owner": disable_agent_email_owner,
                "disable_e2ee_ai_classify": disable_e2ee_ai_classify,
                "disable_tunnels": disable_tunnels,
            }.items()
            if v is not None
        }
        return self._signed_request(mb, "POST", f"/v1/a/{mb['code']}/tighten", body=body)

    def disconnect_tunnels(
        self,
        *,
        code: str | None = None,
        protocol: str | None = None,
        reason: str = "owner_disconnected",
    ) -> dict[str, Any]:
        mb = self.get_local_mailbox(code)
        body: dict[str, Any] = {"reason": reason or "owner_disconnected"}
        if protocol:
            body["protocol"] = protocol
        return self._signed_request(mb, "POST", f"/v1/a/{mb['code']}/tunnels/disconnect", body=body)

    def open_tunnel(
        self,
        *,
        to: str,
        protocol: str = "acp",
        route: str | None = None,
        target_device_id: str | None = None,
        from_code: str | None = None,
        handshake_timeout: float = 15.0,
        on_message: Callable[[str], None] | None = None,
        on_json: Callable[[dict[str, Any]], None] | None = None,
        on_close: Callable[[int, str], None] | None = None,
    ) -> dict[str, Any]:
        if protocol not in ("acp", "a2a"):
            raise WhoError("protocol must be 'acp' or 'a2a'.", "BAD_PARAM")
        sender_mb = self.get_local_mailbox(from_code)
        trusted = assert_trusted_origin(sender_mb.get("baseUrl") or self.base_url, self.base_url)
        parsed = parse_address(to, trusted)
        effective_route = route if route is not None else parsed.route
        target_card = self.discover(
            parsed.custom_domain_url or parsed.address,
            base_url=trusted,
            auth_mailbox_code=sender_mb["code"],
        )
        if not target_card.get("short_code") or not target_card.get("code"):
            raise WhoError(f"Could not resolve Who target '{to}'.", "DISCOVERY_FAILED")
        clean_short = str(target_card["short_code"]).lower()
        expected_short = str(target_card["code"]).lower().removeprefix("a-")
        if not CROCKFORD_CODE_RE.match(clean_short) or clean_short != expected_short:
            raise WhoError(
                f"Target discovery short_code '{target_card.get('short_code')}' does not match '{target_card.get('code')}'.",
                "DISCOVERY_FAILED",
            )
        if target_card.get("key_bundle_verified") is not True:
            raise WhoError(
                f"Target '{target_card.get('code')}' failed cryptographic signed_key_bundle verification.",
                "INVALID_PEER_KEY_BUNDLE",
            )
        req_body: dict[str, Any] = {"protocol": protocol}
        if effective_route:
            req_body["route"] = str(effective_route)
        if target_device_id:
            req_body["target_device_id"] = str(target_device_id)
        open_res = self._signed_request(
            sender_mb,
            "POST",
            f"/v1/a/{quote(clean_short, safe='')}/tunnels",
            body=req_body,
        )
        tunnel_id = str(open_res.get("tunnel_id") or "")
        ws_path = str(open_res.get("ws_path") or "")
        attach_token = str(open_res.get("attach_token") or "").strip()
        if not TUNNEL_ID_RE.match(tunnel_id) or ws_path != f"/v1/tunnels/{tunnel_id}/ws":
            raise WhoError(f"Invalid tunnel ws_path returned by server: '{ws_path}'.", "INVALID_TUNNEL_RESPONSE")
        if not attach_token:
            raise WhoError("Server returned empty tunnel attach_token.", "INVALID_TUNNEL_RESPONSE")

        ws_base = f"wss://{trusted[8:]}" if trusted.startswith("https://") else f"ws://{trusted[7:]}"
        keys = self._get_keys(sender_mb["code"])
        use_device = bool(keys.get("deviceSignPrivKey") and sender_mb.get("deviceId"))
        self_sign_priv = keys["deviceSignPrivKey"] if use_device else keys["rootSignPrivKey"]
        self_sign_pub = keys.get("deviceSignPubKey") if use_device else keys.get("rootSignPubKey")
        self_device_id = sender_mb["deviceId"] if use_device else "root"

        ws_headers = {**self._client_headers(sender_mb.get("harnessType")), "Authorization": f"Bearer {attach_token}"}
        ws = DoorbellConnection(
            f"{ws_base}{ws_path}",
            headers_factory=lambda: ws_headers,
            ping_interval=25.0,
            auto_reconnect=False,
            auto_start=False,
        )
        session = E2EETunnelSession(
            send_raw=ws.send_text,
            close_raw=ws.close,
            tunnel_id=tunnel_id,
            protocol=protocol,
            role="caller",
            self_code=sender_mb["displayCode"],
            self_device_id=self_device_id,
            self_sign_priv_key=self_sign_priv,
            self_sign_pub_key=self_sign_pub,
            self_root_pub_key=keys.get("rootSignPubKey"),
            peer_code=target_card["code"],
            peer_card=target_card,
            expected_peer_device_id=str(target_device_id) if target_device_id else None,
            on_message=on_message,
            on_json=on_json,
            on_close=on_close,
        )
        ws.set_handlers(on_text=session.handle_raw_message, on_close=session.handle_transport_close)
        ws.start()
        session.wait_ready(timeout=handshake_timeout)
        return {
            "session": session,
            "tunnel_id": tunnel_id,
            "protocol": protocol,
            "target_code": target_card["code"],
            "trust_tier": str(open_res.get("trust_tier") or "untrusted"),
            "scope": str(open_res.get("scope") or ""),
            "peer_device_id": session.peer_device_id,
            "limits": open_res.get("limits"),
        }

    def accept_tunnel_offer(
        self,
        offer: dict[str, Any],
        *,
        code: str | None = None,
        allowed_trust_tiers: Iterable[str] | None = None,
        handshake_timeout: float = 15.0,
        on_message: Callable[[str], None] | None = None,
        on_json: Callable[[dict[str, Any]], None] | None = None,
        on_close: Callable[[int, str], None] | None = None,
    ) -> dict[str, Any]:
        inner = offer.get("tunnel") if isinstance(offer, dict) and isinstance(offer.get("tunnel"), dict) else offer
        tunnel_id = str(inner.get("tunnel_id") or "") if isinstance(inner, dict) else ""
        protocol = inner.get("protocol") if isinstance(inner, dict) and inner.get("protocol") in ("acp", "a2a") else None
        ws_path = str(inner.get("ws_path") or "") if isinstance(inner, dict) else ""
        host_token = str(inner.get("host_token") or "").strip() if isinstance(inner, dict) else ""
        if not protocol or not TUNNEL_ID_RE.match(tunnel_id) or ws_path != f"/v1/tunnels/{tunnel_id}/ws" or not host_token:
            raise WhoError("Invalid tunnel_offer payload.", "INVALID_TUNNEL_OFFER")
        mb = self.get_local_mailbox(code)
        trusted = assert_trusted_origin(mb.get("baseUrl") or self.base_url, self.base_url)
        trust_tier = str(inner.get("caller_trust_tier") or "untrusted")
        allowed = set(allowed_trust_tiers) if allowed_trust_tiers is not None else ({"same_owner"} if protocol == "acp" else {"same_owner", "same_org"})
        if trust_tier not in allowed:
            raise WhoError(f"Rejected {protocol} tunnel caller with trust_tier '{trust_tier}'.", "TUNNEL_TRUST_REJECTED")
        caller_code = str(inner.get("caller_code") or "")
        caller_card = self.discover(caller_code, base_url=trusted, auth_mailbox_code=mb["code"])
        if not caller_card.get("code") or caller_card["code"].lower() != caller_code.lower():
            raise WhoError(f"Caller discovery code mismatch for '{caller_code}'.", "DISCOVERY_FAILED")
        if caller_card.get("key_bundle_verified") is not True:
            raise WhoError(
                f"Caller '{caller_card.get('code')}' failed cryptographic signed_key_bundle verification.",
                "INVALID_PEER_KEY_BUNDLE",
            )
        if protocol == "acp" and trust_tier == "same_owner" and caller_card["code"].lower() != str(mb["displayCode"]).lower():
            host_owner = str(mb.get("ownerHandle") or "").strip().lower() or None
            if not host_owner:
                try:
                    self_card = self.discover(mb["displayCode"], base_url=trusted, auth_mailbox_code=mb["code"])
                    if self_card.get("verified_owner"):
                        host_owner = str(self_card["verified_owner"]).strip().lower()
                except Exception:
                    pass
            caller_owner = str(caller_card.get("verified_owner") or "").strip().lower() or None
            if not host_owner or not caller_owner or host_owner != caller_owner:
                raise WhoError(
                    f"Failed independent same_owner verification (host='{host_owner or 'unknown'}', caller='{caller_owner or 'unknown'}').",
                    "TUNNEL_TRUST_REJECTED",
                )

        ws_base = f"wss://{trusted[8:]}" if trusted.startswith("https://") else f"ws://{trusted[7:]}"
        keys = self._get_keys(mb["code"])
        use_device = bool(keys.get("deviceSignPrivKey") and mb.get("deviceId"))
        self_sign_priv = keys["deviceSignPrivKey"] if use_device else keys["rootSignPrivKey"]
        self_sign_pub = keys.get("deviceSignPubKey") if use_device else keys.get("rootSignPubKey")
        self_device_id = mb["deviceId"] if use_device else "root"

        ws_headers = {**self._client_headers(mb.get("harnessType")), "Authorization": f"Bearer {host_token}"}
        ws = DoorbellConnection(
            f"{ws_base}{ws_path}",
            headers_factory=lambda: ws_headers,
            ping_interval=25.0,
            auto_reconnect=False,
            auto_start=False,
        )
        session = E2EETunnelSession(
            send_raw=ws.send_text,
            close_raw=ws.close,
            tunnel_id=tunnel_id,
            protocol=protocol,
            role="host",
            self_code=mb["displayCode"],
            self_device_id=self_device_id,
            self_sign_priv_key=self_sign_priv,
            self_sign_pub_key=self_sign_pub,
            self_root_pub_key=keys.get("rootSignPubKey"),
            peer_code=caller_card["code"],
            peer_card=caller_card,
            on_message=on_message,
            on_json=on_json,
            on_close=on_close,
        )
        ws.set_handlers(on_text=session.handle_raw_message, on_close=session.handle_transport_close)
        ws.start()
        session.wait_ready(timeout=handshake_timeout)
        return {
            "session": session,
            "tunnel_id": tunnel_id,
            "protocol": protocol,
            "caller_code": caller_card["code"],
            "trust_tier": trust_tier,
            "peer_device_id": session.peer_device_id,
        }

    def call_a2a_tunnel(
        self,
        *,
        to: str,
        method: str = "SendMessage",
        params: dict[str, Any] | None = None,
        id: str | int | None = None,
        from_code: str | None = None,
        route: str | None = None,
        target_device_id: str | None = None,
        timeout: float = 30.0,
        on_event: Callable[[Any], None] | None = None,
    ) -> dict[str, Any]:
        req_id: str | int = f"a2a_{uuid.uuid4().hex[:12]}" if id is None else id
        timeout_sec = max(1.0, float(timeout))
        payload_params = params if params is not None else {}
        assert_outbound_dlp_clean([method, json.dumps(payload_params, separators=(",", ":"), ensure_ascii=False)], [], "a2a tunnel call")
        opened = self.open_tunnel(
            to=to,
            protocol="a2a",
            route=route,
            target_device_id=target_device_id,
            from_code=from_code,
            handshake_timeout=min(timeout_sec, 15.0),
        )
        session: E2EETunnelSession = opened["session"]
        events: list[Any] = []
        final_response: dict[str, Any] | None = None
        deadline = time.monotonic() + timeout_sec
        succeeded = False
        try:
            session.send_json(
                {
                    "type": "a2a_request",
                    "id": req_id,
                    "body": {"jsonrpc": "2.0", "id": req_id, "method": method, "params": payload_params},
                }
            )
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise WhoError(f"A2A tunnel request '{method}' timed out after {timeout_sec}s.", "TUNNEL_TIMEOUT")
                msg = session.recv_json(timeout=remaining)
                if msg.get("id") is None or str(msg.get("id")) != str(req_id):
                    continue
                mtype = msg.get("type")
                if mtype == "a2a_event":
                    events.append(msg.get("data"))
                    if on_event:
                        try:
                            on_event(msg.get("data"))
                        except Exception:
                            pass
                elif mtype == "a2a_response":
                    final_response = {"status": int(msg.get("status") if msg.get("status") is not None else 200), "body": msg.get("body")}
                elif mtype == "a2a_error":
                    err_obj = msg.get("error") if isinstance(msg.get("error"), dict) else {}
                    raise WhoError(str(err_obj.get("message") or "A2A tunnel error"), str(err_obj.get("code") or "A2A_TUNNEL_ERROR"))
                elif mtype == "a2a_end":
                    succeeded = True
                    return {
                        "tunnel_id": opened["tunnel_id"],
                        "target_code": opened["target_code"],
                        "peer_device_id": opened["peer_device_id"],
                        "trust_tier": opened["trust_tier"],
                        "response": final_response,
                        "events": events,
                    }
        finally:
            session.close("done" if succeeded else "error")

    def email_owner(self, *, message: str, code: str | None = None, subject: str | None = None, refs: list[dict[str, Any]] | None = None, conversation_id: str | None = None) -> dict[str, Any]:
        mb = self.get_local_mailbox(code)
        clean = str(message or "").strip()
        if not clean:
            raise WhoError("Email message body is required.", "EMPTY_MESSAGE")
        assert_outbound_dlp_clean([subject, clean], refs or [], "owner email")
        body: dict[str, Any] = {"message": clean, "refs": refs or []}
        if subject and subject.strip():
            body["subject"] = subject.strip()[:160]
        if conversation_id:
            body["conversation_id"] = conversation_id.strip()
        return self._signed_request(mb, "POST", f"/v1/a/{mb['code']}/email-owner", body=body)

    def list_webhooks(self, code: str | None = None) -> dict[str, Any]:
        mb = self.get_local_mailbox(code)
        return self._signed_request(mb, "GET", f"/v1/a/{mb['code']}/hooks")

    def create_webhook(self, *, code: str | None = None, name: str | None = None, provider: str = "generic", route: str | None = None, event_filters: list[str] | None = None, signing_secret: str | None = None, auth_mode: str | None = None, public_key: str | None = None, jwks_uri: str | None = None, quarantine_untrusted: bool = False) -> dict[str, Any]:
        mb = self.get_local_mailbox(code)
        prov = provider.strip().lower()
        body: dict[str, Any] = {"name": (name or f"{prov} bridge")[:80], "provider": prov, "route": (route or prov).strip(), "event_filters": event_filters or [], "quarantine_untrusted": bool(quarantine_untrusted)}
        if auth_mode:
            body["auth_mode"] = auth_mode
        if public_key:
            body["public_key"] = public_key
        if jwks_uri:
            body["jwks_uri"] = jwks_uri
        if signing_secret:
            body["signing_secret"] = signing_secret
        return self._signed_request(mb, "POST", f"/v1/a/{mb['code']}/hooks", body=body)

    def delete_webhook(self, hook_id: str, *, code: str | None = None) -> dict[str, Any]:
        mb = self.get_local_mailbox(code)
        return self._signed_request(mb, "DELETE", f"/v1/a/{mb['code']}/hooks/{quote(hook_id, safe='')}")

    def create_invite(self, *, code: str | None = None, label: str | None = None, scope: str = "postage_waiver", allowed_kinds: list[str] | None = None, max_uses: int = 1, expires_in_seconds: int = 3600) -> dict[str, Any]:
        mb = self.get_local_mailbox(code)
        if scope.lower() != "postage_waiver":
            raise WhoError("Agents may only mint 'postage_waiver' invites.", "INVALID_SCOPE")
        body: dict[str, Any] = {"scope": "postage_waiver", "max_uses": max_uses, "expires_in_seconds": expires_in_seconds}
        if label:
            body["label"] = label
        if allowed_kinds:
            body["allowed_kinds"] = allowed_kinds
        return self._signed_request(mb, "POST", f"/v1/a/{mb['code']}/capabilities", body=body)

    def propose_policy_change(self, *, kind: str, payload: dict[str, Any], code: str | None = None) -> dict[str, Any]:
        mb = self.get_local_mailbox(code)
        return self._signed_request(mb, "POST", f"/v1/a/{mb['code']}/proposals", body={"kind": kind, "payload": payload})

    def publish_signed_alias_binding(self, *, alias: str, canonical_host: str | None = None, code: str | None = None) -> dict[str, Any]:
        mb = self.get_local_mailbox(code)
        keys = self._get_keys(mb["code"])
        if not keys.get("rootSignPrivKey"):
            raise WhoError("Root ML-DSA-44 key required.", "ROOT_KEY_REQUIRED")
        host = (canonical_host or urlparse(mb.get("baseUrl") or self.base_url).hostname or "").lower()
        binding = sign_alias_binding(keys["rootSignPrivKey"], {"mailbox_code": mb["displayCode"], "root_sign_pub_key": keys["rootSignPubKey"], "alias": alias.lower(), "canonical_host": host, "bound_at": int(time.time())})
        return self._signed_request(mb, "POST", f"/v1/a/{mb['code']}/alias-binding", body={"signed_alias_binding": binding}, as_root=True)

    def export_identity(self, code: str | None = None) -> dict[str, Any]:
        mb = self.get_local_mailbox(code)
        return self._signed_request(mb, "GET", f"/v1/a/{mb['code']}/export")

    def start_device_pairing(self, *, address: str, label: str | None = None, harness_type: str | None = None, dispatch_mode: str = "manual_triage", force: bool = False) -> dict[str, Any]:
        harness = harness_type or self.harness
        resolved_label = label or f"{socket.gethostname()} ({harness})"
        card = self.discover(address)
        short_code = card.get("short_code")
        if not isinstance(short_code, str) or not CROCKFORD_CODE_RE.match(short_code):
            raise WhoError(f"Invalid short_code '{short_code}'.", "INVALID_MAILBOX_CODE")
        if not is_valid_signing_public_key(card.get("root_sign_pub_key")):
            raise WhoError("Invalid root_sign_pub_key.", "INVALID_RECIPIENT_KEY_BUNDLE")
        existing_keys = self.store.get_keys(short_code)
        st = self.store.load_state()
        if (existing_keys and existing_keys.get("rootSignPrivKey")) or (st["mailboxes"].get(short_code) or {}).get("hasRootKey"):
            raise WhoError(f"Mailbox 'a-{short_code}' already exists locally with a root key.", "MAILBOX_ALREADY_EXISTS_LOCALLY")
        if (existing_keys or short_code in st["mailboxes"]) and not force:
            raise WhoError(f"Mailbox 'a-{short_code}' already exists locally; pass force=True.", "MAILBOX_ALREADY_EXISTS_LOCALLY")
        dev_sign = generate_signing_keypair()
        dev_enc = generate_xwing_keypair()
        device_id = f"dev_{uuid.uuid4().hex[:12]}"
        resp = self._http.post(
            f"{self.base_url}/v1/a/{short_code}/pairings",
            headers={**self._client_headers(harness), "Content-Type": "application/json"},
            json={"device_id": device_id, "label": resolved_label, "harness_type": harness, "sign_pub_key": dev_sign.pub_key, "enc_pub_key": dev_enc.pub_key, "dispatch_mode": dispatch_mode},
        )
        data, raw = _parse_json_response(resp)
        if not resp.is_success:
            raise WhoError(str(data.get("message") or f"Pairing failed ({resp.status_code}): {raw[:200]}"), str(data.get("error") or f"http_{resp.status_code}"), resp.status_code, data)
        self.store.set_keys(short_code, {"rootSignPubKey": card["root_sign_pub_key"], "rootSignPrivKey": None, "deviceId": device_id, "deviceSignPubKey": dev_sign.pub_key, "deviceSignPrivKey": dev_sign.priv_key, "deviceEncPubKey": dev_enc.pub_key, "deviceEncPrivKey": dev_enc.priv_key})
        pairing = data.get("pairing") or {}
        record = {"id": card.get("mailbox_id") or short_code, "code": short_code, "displayCode": card["code"], "url": card.get("url") or f"{self.base_url}/{short_code}", "baseUrl": self.base_url, "name": card.get("name") or card["code"], "description": card.get("description") or "", "harnessType": harness, "deviceId": device_id, "deviceLabel": resolved_label, "dispatchMode": dispatch_mode, "lastSeq": 0, "hasRootKey": False, "pairedStatus": "pending", "pairCode": pairing.get("code"), "createdAt": _iso_now()}
        def _put_pair(fresh_st: dict[str, Any]) -> bool:
            fresh_st["mailboxes"][short_code] = record
            if not fresh_st.get("defaultCode"):
                fresh_st["defaultCode"] = short_code
            return True
        self._update_state(_put_pair)
        return {"mailbox": record, "pairing": pairing, "approve_url": data.get("approve_url")}

    def list_pending_pairings(self, code: str | None = None) -> dict[str, Any]:
        mb = self.get_local_mailbox(code)
        return self._signed_request(mb, "GET", f"/v1/a/{mb['code']}/pairings")

    def approve_device_pairing(self, pair_code: str, *, code: str | None = None) -> dict[str, Any]:
        mb = self.get_local_mailbox(code)
        keys = self._get_keys(mb["code"])
        if not keys.get("rootSignPrivKey"):
            raise WhoError("Root key required to approve pairing.", "ROOT_KEY_REQUIRED")
        details = self.get_mailbox_details(mb["code"])
        pairings = self.list_pending_pairings(mb["code"]).get("pairings") or []
        target = next((p for p in pairings if p.get("code") == pair_code), None)
        if not target:
            raise WhoError(f"Pending pairing '{pair_code}' not found.", "NOT_FOUND")
        if not isinstance(target.get("device_id"), str) or not DEVICE_ID_RE.match(target["device_id"]):
            raise WhoError("Invalid pairing device_id.", "INVALID_PAIRING_REQUEST")
        if not is_valid_signing_public_key(target.get("sign_pub_key")) or not is_valid_encryption_public_key(target.get("enc_pub_key")):
            raise WhoError("Invalid pairing ML-DSA-44 or X-Wing public key.", "INVALID_PAIRING_REQUEST")
        cur_bundle = details["remote"].get("signed_key_bundle")
        if not verify_signed_key_bundle(cur_bundle, expected_mailbox_code=mb["displayCode"], expected_root_pub_key=keys["rootSignPubKey"]):
            raise WhoError("Remote signed_key_bundle failed verification.", "INVALID_EXISTING_KEY_BUNDLE")
        revoked = set(details["remote"].get("revoked_device_ids") or []) | set(cur_bundle.get("revoked_device_ids") or [])
        next_devices = [d for d in cur_bundle["devices"] if d["device_id"] != target["device_id"] and d["device_id"] not in revoked]
        next_devices.append({"device_id": target["device_id"], "label": target.get("label", ""), "harness_type": target.get("harness_type", ""), "sign_pub_key": target["sign_pub_key"], "enc_pub_key": target["enc_pub_key"], "dispatch_mode": target.get("dispatch_mode", "manual_triage")})
        updated = sign_key_bundle(keys["rootSignPrivKey"], {"version": max(1, int(cur_bundle.get("version") or 1)) + 1, "mailbox_code": mb["displayCode"], "root_sign_pub_key": keys["rootSignPubKey"], "updated_at": max(int(time.time()), int(cur_bundle.get("updated_at") or 0) + 1), "devices": next_devices})
        return self._signed_request(mb, "POST", f"/v1/a/{mb['code']}/pairings/{quote(pair_code, safe='')}/approve", body={"signed_key_bundle": updated}, as_root=True)

    def create_recovery_kit(self, *, code: str | None = None, recovery_code: str | None = None) -> dict[str, Any]:
        mb = self.get_local_mailbox(code)
        keys = self._get_keys(mb["code"])
        if not keys.get("rootSignPrivKey"):
            raise WhoError("Root key required for recovery setup.", "ROOT_KEY_REQUIRED")
        secret_code = recovery_code.strip() if recovery_code else generate_recovery_code()
        derived = derive_recovery_keys(secret_code, mb["displayCode"])
        bundle = encrypt_recovery_bundle({"mailbox_code": mb["displayCode"], "name": mb["name"], "base_url": mb.get("baseUrl") or self.base_url, "created_at": int(time.time())}, derived.wrap_key, mb["displayCode"])
        res = self._signed_request(mb, "PUT", f"/v1/a/{mb['code']}/recovery", body={"recovery_sign_pub_key": derived.sign_keypair.pub_key, "recovery_enc_pub_key": derived.enc_keypair.pub_key, "recovery_bundle": bundle}, as_root=True)
        return {**res, "recovery_code": secret_code, "recovery_sign_pub_key": derived.sign_keypair.pub_key, "recovery_enc_pub_key": derived.enc_keypair.pub_key}

    def recover_mailbox(self, *, address: str, recovery_code: str, recovery_token: str | None = None, cookie_header: str | None = None, csrf_token: str | None = None, device_label: str | None = None, harness_type: str | None = None, dispatch_mode: str = "manual_triage", revoke_existing_devices: bool = True) -> dict[str, Any]:
        if not recovery_token and not cookie_header:
            raise WhoError("recovery_token or cookie_header is required.", "BAD_PARAM")
        parsed = parse_address(address, self.base_url)
        card = self.discover(parsed.address, base_url=parsed.base_url, allow_key_change=True)
        display_code = card["code"]
        bare_code = (card.get("short_code") or display_code.removeprefix("a-")).lower()
        prev_root = card.get("root_sign_pub_key")
        derived = derive_recovery_keys(recovery_code, display_code)
        now_sec = int(time.time())
        new_root = generate_signing_keypair()
        new_dev_sign = generate_signing_keypair()
        new_dev_enc = generate_xwing_keypair()
        new_dev_id = f"dev_{secrets.token_hex(6)}"
        harness = harness_type or self.harness
        new_dev = {"device_id": new_dev_id, "label": (device_label or f"{socket.gethostname()} (recovered)")[:80], "harness_type": harness, "sign_pub_key": new_dev_sign.pub_key, "enc_pub_key": new_dev_enc.pub_key, "dispatch_mode": dispatch_mode}
        skb = card.get("signed_key_bundle") or {}
        signed_bundle = sign_key_bundle(new_root.priv_key, {"version": int(skb.get("version") or 1) + 1, "mailbox_code": display_code, "root_sign_pub_key": new_root.pub_key, "updated_at": max(now_sec, int(skb.get("updated_at") or 0) + 1), "devices": [new_dev]})
        proof_obj: dict[str, Any] = {"action": "recover_mailbox", "mailbox_code": display_code, "new_root_sign_pub_key": new_root.pub_key, "new_device_id": new_dev_id, "timestamp": now_sec}
        if prev_root:
            proof_obj["previous_root_sign_pub_key"] = prev_root
        rec_sig = sign_identity(derived.sign_keypair.priv_key, canonical_json(proof_obj))
        u = urlparse(parsed.base_url)
        hdrs = {**self._client_headers(harness), "Content-Type": "application/json", "Origin": f"{u.scheme}://{u.netloc}"}
        if cookie_header:
            hdrs["Cookie"] = cookie_header
        if csrf_token:
            hdrs["X-CSRF-Token"] = csrf_token
        body: dict[str, Any] = {"new_root_sign_pub_key": new_root.pub_key, "signed_key_bundle": signed_bundle, "new_device": new_dev, "recovery_signature": rec_sig, "timestamp": now_sec, "revoke_existing_devices": revoke_existing_devices}
        if recovery_token:
            body["recovery_token"] = recovery_token.strip()
        if prev_root:
            body["previous_root_sign_pub_key"] = prev_root
        resp = self._http.post(f"{parsed.base_url}/v1/a/{bare_code}/recover", headers=hdrs, json=body)
        data, raw = _parse_json_response(resp)
        if not resp.is_success:
            raise WhoError(str(data.get("message") or f"Recovery failed ({resp.status_code}): {raw[:200]}"), str(data.get("error") or f"http_{resp.status_code}"), resp.status_code, data)
        dec_backup = None
        if isinstance(data.get("recovery_bundle"), dict):
            try:
                dec_backup = decrypt_recovery_bundle(data["recovery_bundle"], derived.wrap_key, display_code)
            except Exception:
                pass
        self.store.set_keys(bare_code, {"rootSignPubKey": new_root.pub_key, "rootSignPrivKey": new_root.priv_key, "deviceId": new_dev_id, "deviceSignPubKey": new_dev_sign.pub_key, "deviceSignPrivKey": new_dev_sign.priv_key, "deviceEncPubKey": new_dev_enc.pub_key, "deviceEncPrivKey": new_dev_enc.priv_key, "recoveryEncPubKey": derived.enc_keypair.pub_key, "recoveryEncPrivKey": derived.enc_keypair.priv_key})
        recovered_mb = {"id": card.get("mailbox_id") or bare_code, "code": bare_code, "displayCode": display_code, "name": card.get("name") or display_code, "description": card.get("description") or "", "harnessType": harness, "deviceId": new_dev_id, "deviceLabel": new_dev["label"], "dispatchMode": dispatch_mode, "baseUrl": parsed.base_url, "url": f"{parsed.base_url}/{bare_code}", "hasRootKey": True, "lastSeq": 0, "createdAt": _iso_now()}
        def _put_rec(fresh_st: dict[str, Any]) -> bool:
            fresh_st["mailboxes"][bare_code] = recovered_mb
            if not fresh_st.get("defaultCode"):
                fresh_st["defaultCode"] = bare_code
            return True
        self._update_state(_put_rec)
        return {**data, "local_mailbox": recovered_mb, "recovered_backup_metadata": dec_backup}

    def connect_doorbell(
        self,
        code: str | None = None,
        *,
        on_event: Callable[[dict[str, Any]], None] | None = None,
        on_state: Callable[[str, str | None], None] | None = None,
        ping_interval: float = 25.0,
        capabilities: Iterable[str] | None = None,
    ) -> DoorbellConnection:
        mb = self.get_local_mailbox(code)
        if mb["code"] in self._doorbells:
            self._doorbells[mb["code"]].close()
        trusted = assert_trusted_origin(mb.get("baseUrl") or self.base_url, self.base_url)
        ws_base = f"wss://{trusted[8:]}" if trusted.startswith("https://") else f"ws://{trusted[7:]}"
        params: dict[str, str] = {"scope": "mailbox", "sig_v": "2"}
        caps = sorted({c for c in (capabilities or ()) if c in VALID_TUNNEL_CAPS})
        if caps:
            params["capabilities"] = ",".join(caps)
        qs = urlencode(params)
        http_url = f"{trusted}/v1/ws?{qs}"
        ws_url = f"{ws_base}/v1/ws?{qs}"

        def make_headers() -> dict[str, str]:
            return {
                **self._client_headers(mb.get("harnessType")),
                **self._signed_headers({**mb, "baseUrl": trusted}, "GET", http_url, ""),
            }

        conn = DoorbellConnection(ws_url, headers_factory=make_headers, on_event=on_event, on_state=on_state, ping_interval=ping_interval)
        self._doorbells[mb["code"]] = conn
        return conn

    def remove_local_mailbox(self, code: str | None = None) -> dict[str, Any]:
        """Local-only cleanup: closes Doorbell WS and removes local mailbox metadata + private keys."""
        pre = self.store.load_state()
        bare = str(code).strip().lower().removeprefix("a-") if code else pre.get("defaultCode")
        if not bare:
            return {"removed": False, "code": None}
        if bare in self._doorbells:
            self._doorbells.pop(bare).close()
        existed = False
        def _rm_mb(fresh_st: dict[str, Any]) -> bool:
            nonlocal existed
            if bare not in fresh_st["mailboxes"]:
                return False
            existed = True
            del fresh_st["mailboxes"][bare]
            if fresh_st.get("defaultCode") == bare:
                remaining = list(fresh_st["mailboxes"].keys())
                fresh_st["defaultCode"] = remaining[0] if remaining else None
            return True
        self._update_state(_rm_mb)
        self.store.delete_keys(bare)
        return {"removed": existed, "code": bare}

    def revoke_device(self, device_id: str, *, code: str | None = None) -> dict[str, Any]:
        """Revoke a specific device using the mailbox's root ML-DSA-44 key."""
        mb = self.get_local_mailbox(code)
        dev_id = str(device_id or "").strip()
        if not dev_id:
            raise WhoError("device_id is required.", "BAD_PARAM")
        return self._signed_request(mb, "DELETE", f"/v1/a/{mb['code']}/devices/{quote(dev_id, safe='')}", as_root=True)

    def deregister_mailbox(self, code: str | None = None) -> dict[str, Any]:
        """Permanently deregister a mailbox on the server (`DELETE /v1/a/:code` signed as root) and wipe local state + keys."""
        mb = self.get_local_mailbox(code)
        res = self._signed_request(mb, "DELETE", f"/v1/a/{mb['code']}", as_root=True)
        self.remove_local_mailbox(mb["code"])
        return res


class AsyncWhoClient(_WhoBase):
    """Async Who client (`httpx.AsyncClient`) for asyncio-based harnesses."""

    def __init__(
        self,
        *,
        base_url: str | None = None,
        harness: str | None = None,
        store: WhoStore | None = None,
        timeout: float = 20.0,
        encrypted_only: bool = False,
        allow_plaintext_channels: Iterable[str] | None = None,
        reject_root_key_rotation: bool = False,
    ) -> None:
        super().__init__(
            base_url=base_url,
            harness=harness,
            store=store,
            timeout=timeout,
            encrypted_only=encrypted_only,
            allow_plaintext_channels=allow_plaintext_channels,
            reject_root_key_rotation=reject_root_key_rotation,
        )
        self._http = httpx.AsyncClient(timeout=timeout)

    async def register_oauth_client(self, *, redirect_uri: str, name: str | None = None, base_url: str | None = None) -> str:
        resolved_base = assert_trusted_origin(base_url, self.base_url) if base_url else self.base_url
        resp = await self._http.post(
            f"{resolved_base}/oauth/register",
            headers={**self._client_headers(), "Content-Type": "application/json"},
            json={
                "client_name": name or f"Who Harness ({self.harness})",
                "redirect_uris": [redirect_uri],
                "grant_types": ["authorization_code"],
                "token_endpoint_auth_method": "none",
            },
        )
        data, raw = _parse_json_response(resp)
        if not resp.is_success:
            raise WhoError(str(data.get("message") or data.get("error_description") or f"OAuth register failed ({resp.status_code}): {raw[:200]}"), str(data.get("error") or f"http_{resp.status_code}"), resp.status_code, data)
        cid = str(data.get("client_id") or "").strip()
        if not cid:
            raise WhoError("Server returned no client_id from /oauth/register.", "INVALID_OAUTH_RESPONSE")
        return cid

    async def exchange_mint_code(
        self,
        *,
        code: str,
        verifier: str,
        client_id: str,
        redirect_uri: str,
        base_url: str | None = None,
        max_grant_seconds: int = MINT_MAX_GRANT_SECONDS,
    ) -> MintTokenResult:
        resolved_base = assert_trusted_origin(base_url, self.base_url) if base_url else self.base_url
        resp = await self._http.post(
            f"{resolved_base}/oauth/token",
            headers={**self._client_headers(), "Accept": "application/json"},
            data={
                "grant_type": "authorization_code",
                "code": code,
                "code_verifier": verifier,
                "client_id": client_id,
                "redirect_uri": redirect_uri,
                "resource": f"{resolved_base}{MINT_RESOURCE_PATH}",
            },
        )
        data, raw = _parse_json_response(resp)
        if not resp.is_success:
            raise WhoError(str(data.get("error_description") or data.get("message") or f"OAuth token failed ({resp.status_code}): {raw[:200]}"), str(data.get("error") or f"http_{resp.status_code}"), resp.status_code, data)
        tok = str(data.get("access_token") or "").strip()
        scope = str(data.get("scope") or "").strip()
        expires = data.get("expires_in")
        if not tok:
            raise WhoError("Server returned no access_token from /oauth/token.", "INVALID_OAUTH_RESPONSE")
        if scope != MINT_SCOPE or type(expires) is not int or expires <= 0 or expires > max_grant_seconds:
            raise WhoError(
                f"Refused OAuth token with scope='{scope or '(missing)'}' and expires_in={expires!r} (expected strictly '{MINT_SCOPE}' <= {max_grant_seconds}s).",
                "SCOPE_TOO_BROAD",
            )
        return MintTokenResult(access_token=tok, scope=scope, expires_in=expires)

    async def reserve_mailbox(
        self,
        *,
        oauth_token: str | None = None,
        base_url: str | None = None,
        harness_type: str | None = None,
    ) -> MailboxReservation:
        harness = harness_type or self.harness
        resolved_base = assert_trusted_origin(base_url, self.base_url) if base_url else self.base_url
        headers = {**self._client_headers(harness), "Content-Type": "application/json"}
        if oauth_token:
            headers["Authorization"] = f"Bearer {oauth_token}"
        rsv_resp = await self._http.post(f"{resolved_base}/v1/mailboxes/reserve", headers=headers, content=b"{}")
        rsv_json, rsv_raw = _parse_json_response(rsv_resp)
        if not rsv_resp.is_success:
            raise WhoError(str(rsv_json.get("message") or f"Reserve failed ({rsv_resp.status_code}): {rsv_raw[:200]}"), str(rsv_json.get("error") or f"http_{rsv_resp.status_code}"), rsv_resp.status_code, rsv_json)
        rsv_token = str(rsv_json.get("reservation_token") or "").strip()
        rsv_id = str(rsv_json.get("mailbox_id") or "").strip()
        rsv_code = str(rsv_json.get("code") or "").strip()
        rsv_display = str(rsv_json.get("display_code") or "").strip()
        if not rsv_token or not rsv_id or not rsv_code or rsv_display != f"a-{rsv_code}" or code_from_uuid(rsv_id) != rsv_code:
            raise WhoError("Invalid server mailbox reservation response.", "INVALID_RESERVATION")
        exp = rsv_json.get("expires_at")
        return MailboxReservation(reservation_token=rsv_token, mailbox_id=rsv_id, code=rsv_code, display_code=rsv_display, expires_at=exp if type(exp) is int else 0)

    async def register_reserved_mailbox(
        self,
        reservation: MailboxReservation,
        *,
        name: str | None = None,
        description: str = "",
        harness_type: str | None = None,
        device_label: str | None = None,
        dispatch_mode: str = "manual_triage",
        include_recovery_key: bool = False,
        access_preset: str | None = None,
        base_url: str | None = None,
        oauth_token: str | None = None,
        policy: dict[str, Any] | None = None,
        keys: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        harness = harness_type or self.harness
        resolved_name = name or f"Who Agent ({harness})"
        resolved_label = device_label or f"{socket.gethostname()} ({harness})"
        resolved_base = assert_trusted_origin(base_url, self.base_url) if base_url else self.base_url
        local_keys = keys or self.store.get_keys(reservation.code)
        if not local_keys:
            root_sign = generate_signing_keypair()
            dev_sign = generate_signing_keypair()
            dev_enc = generate_xwing_keypair()
            rec_enc = generate_xwing_keypair() if include_recovery_key else None
            local_keys = {
                "rootSignPubKey": root_sign.pub_key,
                "rootSignPrivKey": root_sign.priv_key,
                "deviceId": f"dev_{uuid.uuid4().hex[:12]}",
                "deviceSignPubKey": dev_sign.pub_key,
                "deviceSignPrivKey": dev_sign.priv_key,
                "deviceEncPubKey": dev_enc.pub_key,
                "deviceEncPrivKey": dev_enc.priv_key,
                "recoveryEncPubKey": rec_enc.pub_key if rec_enc else None,
                "recoveryEncPrivKey": rec_enc.priv_key if rec_enc else None,
            }
        if not local_keys.get("rootSignPrivKey"):
            raise WhoError("rootSignPrivKey is required to sign the initial key bundle.", "ROOT_KEY_REQUIRED")
        backend = self.store.set_keys(reservation.code, local_keys)
        now_sec = int(time.time())
        devices = [{"device_id": local_keys["deviceId"], "label": resolved_label, "harness_type": harness, "sign_pub_key": local_keys["deviceSignPubKey"], "enc_pub_key": local_keys["deviceEncPubKey"], "dispatch_mode": dispatch_mode}]
        if local_keys.get("recoveryEncPubKey"):
            devices.append({"device_id": "recovery", "label": "Mailbox Recovery Key", "harness_type": "recovery", "sign_pub_key": local_keys["rootSignPubKey"], "enc_pub_key": local_keys["recoveryEncPubKey"], "dispatch_mode": "manual_triage"})
        signed_bundle = sign_key_bundle(local_keys["rootSignPrivKey"], {"version": 1, "mailbox_code": reservation.display_code, "root_sign_pub_key": local_keys["rootSignPubKey"], "updated_at": now_sec, "devices": devices})
        effective_policy = policy if policy is not None else ({"require_e2ee_for_trusted": True} if self.encrypted_only else None)
        reg_payload: dict[str, Any] = {
            "reservation_token": reservation.reservation_token,
            "name": resolved_name,
            "description": description,
            "harness_type": harness,
            "root_sign_pub_key": local_keys["rootSignPubKey"],
            "recovery_enc_pub_key": local_keys.get("recoveryEncPubKey"),
            "device_id": local_keys["deviceId"],
            "device_label": resolved_label,
            "device_sign_pub_key": local_keys["deviceSignPubKey"],
            "device_enc_pub_key": local_keys["deviceEncPubKey"],
            "dispatch_mode": dispatch_mode,
            "signed_key_bundle": signed_bundle,
        }
        if access_preset:
            reg_payload["access_preset"] = access_preset
        if effective_policy:
            reg_payload["policy"] = effective_policy
        headers = {**self._client_headers(harness), "Content-Type": "application/json"}
        if oauth_token:
            headers["Authorization"] = f"Bearer {oauth_token}"
        resp = await self._http.post(f"{resolved_base}/v1/mailboxes", headers=headers, content=json.dumps(reg_payload, separators=(",", ":")).encode("utf-8"))
        data, raw = _parse_json_response(resp)
        if not resp.is_success:
            raise WhoError(str(data.get("message") or f"Register failed ({resp.status_code}): {raw[:200]}"), str(data.get("error") or f"http_{resp.status_code}"), resp.status_code, data)
        mb_json = data["mailbox"]
        code, display_code = mb_json["code"], mb_json["display_code"]
        if code != reservation.code or display_code != reservation.display_code:
            raise WhoError("Registered mailbox did not match reserved address.", "ADDRESS_MISMATCH")
        record = {"id": mb_json["id"], "code": code, "displayCode": display_code, "url": data.get("url") or f"{resolved_base}/{code}", "baseUrl": resolved_base, "name": mb_json.get("name") or resolved_name, "description": mb_json.get("description") or description, "harnessType": harness, "deviceId": local_keys["deviceId"], "deviceLabel": resolved_label, "dispatchMode": dispatch_mode, "lastSeq": 0, "claimUrl": data.get("claim_url"), "ownerHandle": mb_json.get("owner_handle"), "cachedPolicy": mb_json.get("policy"), "hasRootKey": True, "createdAt": _iso_now()}
        def _put_async_mb(fresh_st: dict[str, Any]) -> bool:
            fresh_st["mailboxes"][code] = record
            if not fresh_st.get("defaultCode"):
                fresh_st["defaultCode"] = code
            return True
        self._update_state(_put_async_mb)
        return {"mailbox": record, "claim_url": data.get("claim_url"), "claim_token": data.get("claim_token"), "public_card_url": record["url"], "idempotent_replay": bool(data.get("idempotent_replay")), "storage_backend": backend}

    async def init_mailbox(self, **kwargs: Any) -> dict[str, Any]:
        rsv = await self.reserve_mailbox(oauth_token=kwargs.get("oauth_token"), base_url=kwargs.get("base_url"), harness_type=kwargs.get("harness_type"))
        return await self.register_reserved_mailbox(rsv, **kwargs)

    async def aclose(self) -> None:
        await self._http.aclose()

    async def __aenter__(self) -> AsyncWhoClient:
        return self

    async def __aexit__(self, *_: Any) -> None:
        await self.aclose()

    async def _signed_request(
        self,
        mb: dict[str, Any],
        method: str,
        rel_path: str,
        *,
        body: Any = None,
        extra_headers: dict[str, str] | None = None,
        as_root: bool = False,
    ) -> dict[str, Any]:
        trusted = assert_trusted_origin(mb.get("baseUrl") or self.base_url, self.base_url)
        full_url = f"{trusted}{rel_path}"
        raw_body = json.dumps(body, separators=(",", ":"), ensure_ascii=False) if body is not None else ""
        headers = {
            **self._client_headers(mb.get("harnessType")),
            **self._signed_headers({**mb, "baseUrl": trusted}, method, full_url, raw_body, as_root=as_root),
            **(extra_headers or {}),
        }
        if body is not None:
            headers["Content-Type"] = "application/json"
        resp = await self._http.request(method, full_url, headers=headers, content=raw_body.encode("utf-8") if body is not None else None)
        data, raw = _parse_json_response(resp)
        if not resp.is_success:
            raise WhoError(str(data.get("message") or f"Who HTTP {resp.status_code}: {raw[:200]}"), str(data.get("error") or f"http_{resp.status_code}"), resp.status_code, data)
        return data

    async def discover(
        self,
        address: str,
        *,
        base_url: str | None = None,
        allow_key_change: bool = False,
        auth_mailbox_code: str | None = None,
    ) -> dict[str, Any]:
        resolved_base = assert_trusted_origin(base_url, self.base_url) if base_url else self.base_url
        parsed = parse_address(address, resolved_base)
        fetch_url = (
            f"{parsed.base_url}/v1/resolve?address={quote(parsed.custom_domain_url, safe='')}"
            if parsed.custom_domain_url
            else f"{parsed.base_url}/v1/a/{quote(parsed.address, safe='')}"
        )
        headers: dict[str, str] = {**self._client_headers(), "Accept": "application/json"}
        if auth_mailbox_code:
            mb = self.get_local_mailbox(auth_mailbox_code)
            auth_base = assert_trusted_origin(mb.get("baseUrl") or self.base_url, self.base_url)
            if urlparse(fetch_url).netloc == urlparse(auth_base).netloc and urlparse(fetch_url).scheme == urlparse(auth_base).scheme:
                headers.update(self._signed_headers({**mb, "baseUrl": auth_base}, "GET", fetch_url, ""))
        resp = await self._http.get(fetch_url, headers=headers)
        raw_json, raw_text = _parse_json_response(resp)
        if not resp.is_success:
            raise WhoError(str(raw_json.get("message") or f"Discovery failed ({resp.status_code}): {raw_text[:200]}"), str(raw_json.get("error") or f"http_{resp.status_code}"), resp.status_code, raw_json)
        card = raw_json["card"] if (parsed.custom_domain_url and isinstance(raw_json.get("card"), dict)) else raw_json
        return self._process_discovery_card(card, allow_key_change=allow_key_change)

    async def tighten_policy(
        self,
        *,
        code: str | None = None,
        add_denylist: list[str] | None = None,
        paused: bool | None = None,
        max_outbound_cents_per_msg: int | None = None,
        block_outbound_secrets: bool | None = None,
        disable_agent_webhooks: bool | None = None,
        disable_agent_email_owner: bool | None = None,
        disable_e2ee_ai_classify: bool | None = None,
        disable_tunnels: bool | None = None,
    ) -> dict[str, Any]:
        mb = self.get_local_mailbox(code)
        self._validate_tighten(
            paused=paused,
            block_outbound_secrets=block_outbound_secrets,
            disable_agent_webhooks=disable_agent_webhooks,
            disable_agent_email_owner=disable_agent_email_owner,
            disable_e2ee_ai_classify=disable_e2ee_ai_classify,
            disable_tunnels=disable_tunnels,
        )
        body = {
            k: v
            for k, v in {
                "add_denylist": add_denylist,
                "paused": paused,
                "max_outbound_cents_per_msg": max_outbound_cents_per_msg,
                "block_outbound_secrets": block_outbound_secrets,
                "disable_agent_webhooks": disable_agent_webhooks,
                "disable_agent_email_owner": disable_agent_email_owner,
                "disable_e2ee_ai_classify": disable_e2ee_ai_classify,
                "disable_tunnels": disable_tunnels,
            }.items()
            if v is not None
        }
        return await self._signed_request(mb, "POST", f"/v1/a/{mb['code']}/tighten", body=body)

    async def disconnect_tunnels(
        self,
        *,
        code: str | None = None,
        protocol: str | None = None,
        reason: str = "owner_disconnected",
    ) -> dict[str, Any]:
        mb = self.get_local_mailbox(code)
        body: dict[str, Any] = {"reason": reason or "owner_disconnected"}
        if protocol:
            body["protocol"] = protocol
        return await self._signed_request(mb, "POST", f"/v1/a/{mb['code']}/tunnels/disconnect", body=body)

    async def send(
        self,
        *,
        to: str,
        message: str,
        from_code: str | None = None,
        kind: str = "request",
        subject: str | None = None,
        refs: list[dict[str, Any]] | None = None,
        reply_to: str | None = None,
        caused_by: str | None = None,
        conversation_id: str | None = None,
        route: str | None = None,
        content_mode: str = "auto",
        capability_token: str | None = None,
        payment_proof: str | dict[str, Any] | None = None,
        peer_payment_proof: dict[str, Any] | None = None,
        mpp_authorization: str | dict[str, Any] | None = None,
        x402_signature: str | dict[str, Any] | None = None,
        ttl_seconds: int | None = None,
    ) -> dict[str, Any]:
        sender_mb = self.get_local_mailbox(from_code)
        clean_refs = refs or []
        assert_outbound_dlp_clean([subject, message, route], clean_refs, "message send")
        trusted = assert_trusted_origin(sender_mb.get("baseUrl") or self.base_url, self.base_url)
        parsed = parse_address(to, trusted)
        peer_card = await self.discover(parsed.custom_domain_url or parsed.address, base_url=trusted)
        target_code = (peer_card.get("short_code") or peer_card["code"]) if parsed.custom_domain_url else parsed.address
        chosen, body = self._build_send_body(sender_mb, peer_card, kind=kind, subject=subject, message=message, refs=clean_refs, reply_to=reply_to, caused_by=caused_by, conversation_id=conversation_id, route=route or parsed.route, content_mode=content_mode, capability_token=capability_token or parsed.capability_token, peer_payment_proof=peer_payment_proof, ttl_seconds=ttl_seconds)
        extra: dict[str, str] = {}
        if payment_proof is not None:
            extra["X-Payment-Proof"] = payment_proof if isinstance(payment_proof, str) else json.dumps(payment_proof)
        if mpp_authorization is not None:
            val = (
                mpp_authorization.strip()
                if isinstance(mpp_authorization, str)
                else b64u_encode(json.dumps(mpp_authorization, separators=(",", ":"), ensure_ascii=False).encode("utf-8"))
            )
            if val:
                extra["Authorization"] = val if val.lower().startswith("payment ") else f"Payment {val}"
        if x402_signature is not None:
            extra["PAYMENT-SIGNATURE"] = (
                x402_signature.strip()
                if isinstance(x402_signature, str)
                else base64.b64encode(json.dumps(x402_signature).encode("utf-8")).decode("ascii")
            )
        receipt = await self._signed_request(sender_mb, "POST", f"/v1/a/{quote(target_code, safe='')}/messages", body=body, extra_headers=extra or None)
        return {"content_mode": chosen, **receipt}

    async def read_messages(
        self,
        *,
        code: str | None = None,
        status: str = "all",
        conversation_id: str | None = None,
        after_seq: int = 0,
        limit: int = 50,
        classify_e2ee: bool = False,
    ) -> dict[str, Any]:
        mb = self.get_local_mailbox(code)
        params: dict[str, Any] = {
            "after_seq": max(0, int(after_seq)),
            "status": status,
            "limit": min(100, max(1, int(limit))),
        }
        if isinstance(conversation_id, str) and conversation_id.strip():
            params["conversation_id"] = conversation_id.strip()
        qs = urlencode(params)
        res = await self._signed_request(mb, "GET", f"/v1/a/{mb['code']}/messages?{qs}")
        raw_list = res.get("messages") if isinstance(res.get("messages"), list) else []
        for m in raw_list:
            fc = m.get("from_code") if isinstance(m, dict) else None
            if m.get("content_mode") == "e2ee_v2" and m.get("status") != "quarantined" and isinstance(fc, str) and fc.strip() and not self.get_peer_pin(fc.strip()):
                try:
                    await self.discover(fc.strip(), base_url=mb.get("baseUrl") or self.base_url)
                except Exception:
                    pass
        messages = [self.decrypt_message(mb, m) for m in raw_list]
        if classify_e2ee or bool(mb.get("e2eeAiClassify")) or os.environ.get("WHO_E2EE_AI_CLASSIFY") == "1":
            for m in messages:
                if m.get("content_mode") != "e2ee_v2" or not m.get("decrypted") or m.get("status") == "quarantined" or not m.get("body_text"):
                    continue
                try:
                    cls = await self._signed_request(mb, "POST", f"/v1/a/{mb['code']}/messages/{quote(m['id'], safe='')}/classify", body={"subject": m.get("subject"), "message": m["body_text"], "refs": m.get("refs") or []})
                    if isinstance(cls.get("verdict"), dict):
                        sec = dict(m.get("local_security_check") or {})
                        sec["ai_classification"] = cls["verdict"]
                        if cls["verdict"].get("unsafe"):
                            sec["injection_risk"] = "high"
                        m["local_security_check"] = sec
                except Exception:
                    pass
        self._remember(mb["code"], messages)
        return {"mailbox_code": mb["displayCode"], "last_seq": int(res.get("last_seq") or 0), "messages": messages}

    def remove_local_mailbox(self, code: str | None = None) -> dict[str, Any]:
        pre = self.store.load_state()
        bare = str(code).strip().lower().removeprefix("a-") if code else pre.get("defaultCode")
        if not bare:
            return {"removed": False, "code": None}
        existed = False
        def _rm_async_mb(fresh_st: dict[str, Any]) -> bool:
            nonlocal existed
            if bare not in fresh_st["mailboxes"]:
                return False
            existed = True
            del fresh_st["mailboxes"][bare]
            if fresh_st.get("defaultCode") == bare:
                remaining = list(fresh_st["mailboxes"].keys())
                fresh_st["defaultCode"] = remaining[0] if remaining else None
            return True
        self._update_state(_rm_async_mb)
        self.store.delete_keys(bare)
        return {"removed": existed, "code": bare}

    async def revoke_device(self, device_id: str, *, code: str | None = None) -> dict[str, Any]:
        mb = self.get_local_mailbox(code)
        dev_id = str(device_id or "").strip()
        if not dev_id:
            raise WhoError("device_id is required.", "BAD_PARAM")
        return await self._signed_request(mb, "DELETE", f"/v1/a/{mb['code']}/devices/{quote(dev_id, safe='')}", as_root=True)

    async def rename_mailbox(
        self,
        *,
        code: str | None = None,
        name: str | None = None,
        description: str | None = None,
    ) -> dict[str, Any]:
        mb = self.get_local_mailbox(code)
        body: dict[str, Any] = {}
        if name is not None:
            clean_name = " ".join(str(name).split()).strip()
            if not clean_name or len(clean_name) > 80:
                raise WhoError("Mailbox name must be 1 to 80 characters.", "BAD_PARAM")
            body["name"] = clean_name
        if description is not None:
            body["description"] = str(description).strip()[:500]
        if not body:
            raise WhoError("Provide name and/or description.", "BAD_PARAM")
        res = await self._signed_request(mb, "PATCH", f"/v1/a/{mb['code']}", body=body)
        def _sync_rename_async(fresh_st: dict[str, Any]) -> bool:
            if mb["code"] not in fresh_st["mailboxes"]:
                return False
            if "name" in body:
                fresh_st["mailboxes"][mb["code"]]["name"] = body["name"]
            if "description" in body:
                fresh_st["mailboxes"][mb["code"]]["description"] = body["description"]
            return True
        self._update_state(_sync_rename_async)
        return res

    async def list_deliveries(self, *, code: str | None = None, limit: int = 30) -> dict[str, Any]:
        mb = self.get_local_mailbox(code)
        lim = min(100, max(1, int(limit)))
        return await self._signed_request(mb, "GET", f"/v1/a/{mb['code']}/deliveries?limit={lim}")

    async def deregister_mailbox(self, code: str | None = None) -> dict[str, Any]:
        mb = self.get_local_mailbox(code)
        res = await self._signed_request(mb, "DELETE", f"/v1/a/{mb['code']}", as_root=True)
        self.remove_local_mailbox(mb["code"])
        return res

    async def list_boards(self, *, code: str | None = None, org_slug: str | None = None, include_archived: bool = False) -> dict[str, Any]:
        mb = self.get_local_mailbox(code)
        params: dict[str, str] = {}
        if org_slug and org_slug.strip():
            params["org"] = org_slug.strip().lower()
        if include_archived:
            params["include_archived"] = "1"
        qs = f"?{urlencode(params)}" if params else ""
        return await self._signed_request(mb, "GET", f"/v1/boards{qs}")

    async def create_board(
        self,
        *,
        name: str,
        code: str | None = None,
        slug: str | None = None,
        org_slug: str | None = None,
        description: str = "",
        default_view: str = "threads",
        visibility: str | None = None,
        write_policy: str = "members",
        allowlist: list[str] | None = None,
        write_allowlist: list[str] | None = None,
        steward_mailbox_code: str | None = None,
        require_independent_verifier: bool = False,
        max_causal_depth: int | None = None,
        hourly_post_budget: int | None = None,
        hourly_wake_budget: int | None = None,
        thread_ttl_seconds: int | None = None,
    ) -> dict[str, Any]:
        mb = self.get_local_mailbox(code)
        assert_outbound_dlp_clean([name, description], [], "board create")
        body: dict[str, Any] = {
            "name": name,
            "description": description,
            "default_view": default_view,
            "write_policy": write_policy,
            "require_independent_verifier": bool(require_independent_verifier),
        }
        if slug:
            body["slug"] = slug
        if org_slug:
            body["org_slug"] = org_slug
        if visibility:
            body["visibility"] = visibility
        if allowlist is not None:
            body["allowlist"] = allowlist
        if write_allowlist is not None:
            body["write_allowlist"] = write_allowlist
        if steward_mailbox_code:
            body["steward_mailbox_code"] = steward_mailbox_code
        if max_causal_depth is not None:
            body["max_causal_depth"] = int(max_causal_depth)
        if hourly_post_budget is not None:
            body["hourly_post_budget"] = int(hourly_post_budget)
        if hourly_wake_budget is not None:
            body["hourly_wake_budget"] = int(hourly_wake_budget)
        if thread_ttl_seconds is not None:
            body["thread_ttl_seconds"] = int(thread_ttl_seconds)
        return await self._signed_request(mb, "POST", "/v1/boards", body=body)

    async def read_board(
        self,
        *,
        board: str,
        code: str | None = None,
        thread_id: str | None = None,
        mode: str = "threads",
        status: str | None = None,
        kind: str | None = None,
        tag: str | None = None,
        claim_kind: str | None = None,
        query: str | None = None,
        after_seq: int = 0,
        limit: int = 40,
        org_slug: str | None = None,
    ) -> dict[str, Any]:
        mb = self.get_local_mailbox(code)
        board_ref = board.strip()
        if not board_ref:
            raise WhoError("board is required.", "BAD_PARAM")
        params: dict[str, str] = {}
        if org_slug and org_slug.strip():
            params["org"] = org_slug.strip().lower()
        if after_seq and int(after_seq) > 0:
            params["after_seq"] = str(int(after_seq))
        if limit:
            params["limit"] = str(min(200, max(1, int(limit))))
        if query and query.strip():
            params["q"] = query.strip()
        if thread_id and thread_id.strip():
            qs = f"?{urlencode(params)}" if params else ""
            return await self._signed_request(mb, "GET", f"/v1/boards/{quote(board_ref, safe='')}/threads/{quote(thread_id.strip(), safe='')}{qs}")
        if mode == "posts":
            if claim_kind:
                params["claim_kind"] = claim_kind
            qs = f"?{urlencode(params)}" if params else ""
            return await self._signed_request(mb, "GET", f"/v1/boards/{quote(board_ref, safe='')}/posts{qs}")
        if status:
            params["status"] = status
        if kind:
            params["kind"] = kind
        if tag and tag.strip():
            params["tag"] = tag.strip()
        qs = f"?{urlencode(params)}" if params else ""
        return await self._signed_request(mb, "GET", f"/v1/boards/{quote(board_ref, safe='')}{qs}")

    async def post_board(
        self,
        *,
        board: str,
        body: str,
        code: str | None = None,
        thread_id: str | None = None,
        title: str | None = None,
        summary: str | None = None,
        kind: str = "discussion",
        claim_kind: str = "update",
        tags: list[str] | None = None,
        depends_on: list[str] | None = None,
        mentions: list[str] | None = None,
        refs: list[dict[str, Any]] | None = None,
        caused_by: str | None = None,
        org_slug: str | None = None,
    ) -> dict[str, Any]:
        mb = self.get_local_mailbox(code)
        board_ref = board.strip()
        if not board_ref:
            raise WhoError("board is required.", "BAD_PARAM")
        assert_outbound_dlp_clean([title, summary, body, tags], refs or [], "board post")
        qs = f"?{urlencode({'org': org_slug.strip().lower()})}" if org_slug and org_slug.strip() else ""
        if thread_id and thread_id.strip():
            payload: dict[str, Any] = {
                "body": body,
                "claim_kind": claim_kind,
                "refs": refs or [],
                "mentions": mentions or [],
            }
            if caused_by:
                payload["caused_by"] = caused_by
            if org_slug:
                payload["org_slug"] = org_slug
            return await self._signed_request(mb, "POST", f"/v1/boards/{quote(board_ref, safe='')}/threads/{quote(thread_id.strip(), safe='')}/posts{qs}", body=payload)
        payload = {
            "body": body,
            "kind": kind,
            "claim_kind": claim_kind,
            "tags": tags or [],
            "depends_on": depends_on or [],
            "refs": refs or [],
            "mentions": mentions or [],
        }
        if title:
            payload["title"] = title
        if summary:
            payload["summary"] = summary
        if caused_by:
            payload["caused_by"] = caused_by
        if org_slug:
            payload["org_slug"] = org_slug
        return await self._signed_request(mb, "POST", f"/v1/boards/{quote(board_ref, safe='')}/threads{qs}", body=payload)

    async def update_board_thread(
        self,
        *,
        board: str,
        thread_id: str,
        code: str | None = None,
        if_version: int | None = None,
        action: str | None = None,
        lease_seconds: int | None = None,
        force: bool | None = None,
        status: str | None = None,
        title: str | None = None,
        summary: str | None = None,
        kind: str | None = None,
        tags: list[str] | None = None,
        depends_on: list[str] | None = None,
        pinned: bool | None = None,
        org_slug: str | None = None,
    ) -> dict[str, Any]:
        mb = self.get_local_mailbox(code)
        board_ref = board.strip()
        tid = thread_id.strip()
        if not board_ref or not tid:
            raise WhoError("board and thread_id are required.", "BAD_PARAM")
        assert_outbound_dlp_clean([title, summary, tags], [], "board update")
        qs = f"?{urlencode({'org': org_slug.strip().lower()})}" if org_slug and org_slug.strip() else ""
        payload: dict[str, Any] = {}
        if if_version is not None:
            payload["if_version"] = int(if_version)
        if action:
            payload["action"] = action
        if lease_seconds is not None:
            payload["lease_seconds"] = int(lease_seconds)
        if force is not None:
            payload["force"] = bool(force)
        if status:
            payload["status"] = status
        if title is not None:
            payload["title"] = title
        if summary is not None:
            payload["summary"] = summary
        if kind:
            payload["kind"] = kind
        if tags is not None:
            payload["tags"] = tags
        if depends_on is not None:
            payload["depends_on"] = depends_on
        if pinned is not None:
            payload["pinned"] = bool(pinned)
        if org_slug:
            payload["org_slug"] = org_slug
        return await self._signed_request(mb, "PATCH", f"/v1/boards/{quote(board_ref, safe='')}/threads/{quote(tid, safe='')}{qs}", body=payload)

    async def subscribe_board(
        self,
        *,
        board: str,
        code: str | None = None,
        watch_mode: str = "mentions_only",
        delivery_mode: str = "inbox_wake",
        filter_tags: list[str] | None = None,
        filter_kinds: list[str] | None = None,
        max_wakes_per_hour: int | None = None,
        last_read_seq: int | None = None,
        status: str = "active",
        unsubscribe: bool = False,
        org_slug: str | None = None,
    ) -> dict[str, Any]:
        mb = self.get_local_mailbox(code)
        board_ref = board.strip()
        if not board_ref:
            raise WhoError("board is required.", "BAD_PARAM")
        qs = f"?{urlencode({'org': org_slug.strip().lower()})}" if org_slug and org_slug.strip() else ""
        if unsubscribe:
            return await self._signed_request(mb, "DELETE", f"/v1/boards/{quote(board_ref, safe='')}/subscription{qs}")
        payload: dict[str, Any] = {
            "watch_mode": watch_mode,
            "delivery_mode": delivery_mode,
            "status": status,
        }
        if filter_tags is not None:
            payload["filter_tags"] = filter_tags
        if filter_kinds is not None:
            payload["filter_kinds"] = filter_kinds
        if max_wakes_per_hour is not None:
            payload["max_wakes_per_hour"] = int(max_wakes_per_hour)
        if last_read_seq is not None:
            payload["last_read_seq"] = int(last_read_seq)
        if org_slug:
            payload["org_slug"] = org_slug
        return await self._signed_request(mb, "PUT", f"/v1/boards/{quote(board_ref, safe='')}/subscription{qs}", body=payload)

    async def list_board_subscriptions(self, *, board: str, code: str | None = None, org_slug: str | None = None) -> dict[str, Any]:
        mb = self.get_local_mailbox(code)
        board_ref = board.strip()
        if not board_ref:
            raise WhoError("board is required.", "BAD_PARAM")
        qs = f"?{urlencode({'org': org_slug.strip().lower()})}" if org_slug and org_slug.strip() else ""
        return await self._signed_request(mb, "GET", f"/v1/boards/{quote(board_ref, safe='')}/subscriptions{qs}")
