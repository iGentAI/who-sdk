use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use hkdf::Hkdf;
use hpke::{Deserializable, Serializable};
use rand::rngs::OsRng;
use rand::RngCore;
use regex::Regex;
use scrypt::{scrypt, Params as ScryptParams};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashSet};
use std::sync::atomic::{compiler_fence, Ordering};
use std::sync::OnceLock;
use url::Url;

fn zeroize_bytes(buf: &mut [u8]) {
    buf.fill(0);
    compiler_fence(Ordering::SeqCst);
}

use crate::error::{Result, WhoError};
use crate::types::{
    BundleDevice, E2eeEnvelope, E2eeRecipientWrap, KeyPair, LocalSecurityCheck, MessageRef,
    ParsedAddress, PlaintextPayload, RecoveryBundle, RecoveryKeys, SignedAliasBinding,
    SignedKeyBundle, UrlFinding,
};

pub const DEFAULT_BASE_URL: &str = "https://who.igent.dev";
const CROCKFORD: &[u8; 32] = b"0123456789abcdefghjkmnpqrstvwxyz";

pub fn b64u_encode(data: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(data)
}

pub fn b64u_decode(s: &str) -> Result<Vec<u8>> {
    URL_SAFE_NO_PAD
        .decode(s.trim_end_matches('='))
        .map_err(|e| WhoError::new("INVALID_BASE64URL", e.to_string()))
}

pub fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex::encode(hasher.finalize())
}

pub fn canonical_json(value: &Value) -> String {
    match value {
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => {
            serde_json::to_string(value).unwrap_or_else(|_| "null".to_string())
        }
        Value::Array(arr) => {
            let items: Vec<String> = arr.iter().map(canonical_json).collect();
            format!("[{}]", items.join(","))
        }
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            let pairs: Vec<String> = keys
                .into_iter()
                .map(|k| {
                    let ks = serde_json::to_string(k).unwrap();
                    format!("{}:{}", ks, canonical_json(&map[k]))
                })
                .collect();
            format!("{{{}}}", pairs.join(","))
        }
    }
}

pub fn code_from_uuid(uuid_str: &str) -> Result<String> {
    let clean: String = uuid_str
        .trim()
        .chars()
        .filter(|c| *c != '-')
        .map(|c| c.to_ascii_lowercase())
        .collect();
    if clean.len() != 32 || !clean.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(WhoError::new("INVALID_UUID", format!("invalid UUID: {uuid_str}")));
    }
    let mut val = u64::from_str_radix(&clean[..10], 16)
        .map_err(|e| WhoError::new("INVALID_UUID", e.to_string()))?;
    let mut chars = [0u8; 8];
    for i in (0..8).rev() {
        chars[i] = CROCKFORD[(val & 31) as usize];
        val >>= 5;
    }
    Ok(String::from_utf8(chars.to_vec()).unwrap())
}

pub fn build_request_sig_v2_canonical(
    method: &str,
    host: &str,
    path_and_query: &str,
    agent_code: &str,
    device_id: &str,
    timestamp: i64,
    body: &str,
) -> String {
    build_request_sig_v2_canonical_with_nonce(method, host, path_and_query, agent_code, device_id, timestamp, body, None)
}

pub fn build_request_sig_v2_canonical_with_nonce(
    method: &str,
    host: &str,
    path_and_query: &str,
    agent_code: &str,
    device_id: &str,
    timestamp: i64,
    body: &str,
    nonce: Option<&str>,
) -> String {
    let base = format!(
        "{}\n{}\n{}\n{}\n{}\n{}\n{}",
        method.to_uppercase(),
        host,
        path_and_query,
        agent_code,
        device_id,
        timestamp,
        sha256_hex(body.as_bytes())
    );
    match nonce.filter(|n| !n.is_empty()) {
        Some(n) => format!("{base}\n{n}"),
        None => base,
    }
}

pub fn sign_request_v2(
    priv_key: &str,
    method: &str,
    host: &str,
    path_and_query: &str,
    agent_code: &str,
    device_id: &str,
    timestamp: Option<i64>,
    body: &str,
) -> Result<BTreeMap<String, String>> {
    sign_request_v2_with_nonce(priv_key, method, host, path_and_query, agent_code, device_id, timestamp, body, None)
}

pub fn sign_request_v2_with_nonce(
    priv_key: &str,
    method: &str,
    host: &str,
    path_and_query: &str,
    agent_code: &str,
    device_id: &str,
    timestamp: Option<i64>,
    body: &str,
    nonce: Option<&str>,
) -> Result<BTreeMap<String, String>> {
    let ts = timestamp.unwrap_or_else(|| chrono::Utc::now().timestamp());
    let clean_nonce = nonce.filter(|n| !n.is_empty());
    let canonical = build_request_sig_v2_canonical_with_nonce(
        method,
        host,
        path_and_query,
        agent_code,
        device_id,
        ts,
        body,
        clean_nonce,
    );
    let sig = sign_identity(priv_key, &canonical)?;
    let mut hdrs = BTreeMap::new();
    hdrs.insert("X-Agent-Sig-Version".into(), "2".into());
    hdrs.insert("X-Agent-Code".into(), agent_code.into());
    hdrs.insert("X-Agent-Timestamp".into(), ts.to_string());
    hdrs.insert("X-Agent-Signature".into(), sig);
    if !device_id.is_empty() {
        hdrs.insert("X-Device-Id".into(), device_id.into());
    }
    if let Some(n) = clean_nonce {
        hdrs.insert("X-Agent-Nonce".into(), n.into());
    }
    Ok(hdrs)
}

pub fn sign_key_bundle(root_priv_key: &str, mut bundle: SignedKeyBundle) -> Result<SignedKeyBundle> {
    let payload_val = json!({
        "version": bundle.version,
        "mailbox_code": bundle.mailbox_code,
        "root_sign_pub_key": bundle.root_sign_pub_key,
        "updated_at": bundle.updated_at,
        "devices": bundle.devices,
    });
    bundle.signature = sign_identity(root_priv_key, &canonical_json(&payload_val))?;
    Ok(bundle)
}

pub fn verify_signed_key_bundle(
    bundle: &SignedKeyBundle,
    expected_mailbox_code: &str,
    expected_root_pub_key: &str,
    min_updated_at: Option<i64>,
) -> bool {
    if bundle.signature.is_empty()
        || bundle.mailbox_code.len() < 3
        || bundle.mailbox_code.len() > 64
        || bundle.version < 1
        || bundle.updated_at < 0
        || !is_valid_signing_public_key(&bundle.root_sign_pub_key)
    {
        return false;
    }
    if expected_mailbox_code.is_empty() || bundle.mailbox_code != expected_mailbox_code {
        return false;
    }
    if !is_valid_signing_public_key(expected_root_pub_key) || bundle.root_sign_pub_key != expected_root_pub_key {
        return false;
    }
    if let Some(min_ts) = min_updated_at {
        if bundle.updated_at < min_ts {
            return false;
        }
    }
    let mut seen_devs: HashSet<&str> = HashSet::new();
    for dev in &bundle.devices {
        if dev.device_id.is_empty()
            || dev.device_id.len() > 64
            || !seen_devs.insert(dev.device_id.as_str())
            || !is_valid_signing_public_key(&dev.sign_pub_key)
            || !is_valid_encryption_public_key(&dev.enc_pub_key)
        {
            return false;
        }
    }
    let payload_val = json!({
        "version": bundle.version,
        "mailbox_code": bundle.mailbox_code,
        "root_sign_pub_key": bundle.root_sign_pub_key,
        "updated_at": bundle.updated_at,
        "devices": bundle.devices,
    });
    verify_identity(&bundle.root_sign_pub_key, &canonical_json(&payload_val), &bundle.signature)
}

/// Verify a root-signed key bundle directly from its raw wire JSON `Value`,
/// preserving every device field (including unknown keys and explicit `null` values)
/// exactly as received before canonicalizing for ML-DSA-44 verification.
pub fn verify_signed_key_bundle_value(
    bundle: &Value,
    expected_mailbox_code: &str,
    expected_root_pub_key: &str,
    min_updated_at: Option<i64>,
) -> bool {
    let Some(obj) = bundle.as_object() else {
        return false;
    };
    let Some(sig) = obj.get("signature").and_then(Value::as_str).filter(|s| !s.is_empty()) else {
        return false;
    };
    let Some(mb_code) = obj.get("mailbox_code").and_then(Value::as_str) else {
        return false;
    };
    if mb_code.len() < 3 || mb_code.len() > 64 {
        return false;
    }
    let Some(version_val) = obj.get("version") else {
        return false;
    };
    let Some(version) = version_val.as_i64() else {
        return false;
    };
    if version < 1 {
        return false;
    }
    let Some(updated_at_val) = obj.get("updated_at") else {
        return false;
    };
    let Some(updated_at) = updated_at_val.as_i64() else {
        return false;
    };
    if updated_at < 0 {
        return false;
    }
    let Some(root_pub) = obj.get("root_sign_pub_key").and_then(Value::as_str) else {
        return false;
    };
    if !is_valid_signing_public_key(root_pub) {
        return false;
    }
    if expected_mailbox_code.is_empty() || mb_code != expected_mailbox_code {
        return false;
    }
    if !is_valid_signing_public_key(expected_root_pub_key) || root_pub != expected_root_pub_key {
        return false;
    }
    if let Some(min_ts) = min_updated_at {
        if updated_at < min_ts {
            return false;
        }
    }
    let Some(devices) = obj.get("devices").and_then(Value::as_array) else {
        return false;
    };
    let mut seen_devs: HashSet<&str> = HashSet::new();
    for dev in devices {
        let Some(dobj) = dev.as_object() else {
            return false;
        };
        let Some(dev_id) = dobj.get("device_id").and_then(Value::as_str) else {
            return false;
        };
        if dev_id.is_empty() || dev_id.len() > 64 || !seen_devs.insert(dev_id) {
            return false;
        }
        let Some(sign_pub) = dobj.get("sign_pub_key").and_then(Value::as_str) else {
            return false;
        };
        let Some(enc_pub) = dobj.get("enc_pub_key").and_then(Value::as_str) else {
            return false;
        };
        if !is_valid_signing_public_key(sign_pub) || !is_valid_encryption_public_key(enc_pub) {
            return false;
        }
    }
    let payload_val = json!({
        "version": version_val,
        "mailbox_code": mb_code,
        "root_sign_pub_key": root_pub,
        "updated_at": updated_at_val,
        "devices": devices,
    });
    verify_identity(root_pub, &canonical_json(&payload_val), sig)
}

pub fn sign_alias_binding(root_priv_key: &str, mut b: SignedAliasBinding) -> Result<SignedAliasBinding> {
    b.version = 1;
    b.alias = b.alias.to_lowercase();
    b.canonical_host = b.canonical_host.to_lowercase();
    if b.bound_at == 0 {
        b.bound_at = chrono::Utc::now().timestamp();
    }
    let payload = json!({
        "version": 1,
        "mailbox_code": b.mailbox_code,
        "root_sign_pub_key": b.root_sign_pub_key,
        "alias": b.alias,
        "canonical_host": b.canonical_host,
        "bound_at": b.bound_at,
    });
    b.signature = sign_identity(root_priv_key, &canonical_json(&payload))?;
    Ok(b)
}

pub fn verify_signed_alias_binding(
    b: &SignedAliasBinding,
    expected_mailbox_code: Option<&str>,
    expected_root_pub_key: Option<&str>,
    expected_alias: Option<&str>,
) -> bool {
    if b.version != 1 || !is_valid_signing_public_key(&b.root_sign_pub_key) || b.signature.is_empty() {
        return false;
    }
    if let Some(mc) = expected_mailbox_code {
        if b.mailbox_code != mc {
            return false;
        }
    }
    if let Some(rk) = expected_root_pub_key {
        if b.root_sign_pub_key != rk {
            return false;
        }
    }
    if let Some(al) = expected_alias {
        if !b.alias.eq_ignore_ascii_case(al) {
            return false;
        }
    }
    let payload = json!({
        "version": 1,
        "mailbox_code": b.mailbox_code,
        "root_sign_pub_key": b.root_sign_pub_key,
        "alias": b.alias.to_lowercase(),
        "canonical_host": b.canonical_host.to_lowercase(),
        "bound_at": b.bound_at,
    });
    verify_identity(&b.root_sign_pub_key, &canonical_json(&payload), &b.signature)
}

pub(crate) fn hkdf_sha256_32(ikm: &[u8], salt: &[u8], info: &[u8]) -> Result<[u8; 32]> {
    let hk = Hkdf::<Sha256>::new(Some(salt), ikm);
    let mut okm = [0u8; 32];
    hk.expand(info, &mut okm)
        .map_err(|e| WhoError::new("HKDF_FAILED", e.to_string()))?;
    Ok(okm)
}

pub(crate) fn aes_gcm_encrypt(key: &[u8; 32], nonce_bytes: &[u8; 12], plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
    let cipher = Aes256Gcm::new_from_slice(key)
        .map_err(|e| WhoError::new("CRYPTO_ERROR", e.to_string()))?;
    let nonce = Nonce::from_slice(nonce_bytes);
    cipher
        .encrypt(nonce, Payload { msg: plaintext, aad })
        .map_err(|e| WhoError::new("ENCRYPT_FAILED", e.to_string()))
}

pub(crate) fn aes_gcm_decrypt(key: &[u8; 32], nonce_bytes: &[u8], ct: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
    if nonce_bytes.len() != 12 {
        return Err(WhoError::new("DECRYPT_FAILED", "invalid AES-GCM nonce length"));
    }
    let cipher = Aes256Gcm::new_from_slice(key)
        .map_err(|e| WhoError::new("CRYPTO_ERROR", e.to_string()))?;
    let nonce = Nonce::from_slice(nonce_bytes);
    cipher
        .decrypt(nonce, Payload { msg: ct, aad })
        .map_err(|e| WhoError::new("DECRYPT_FAILED", e.to_string()))
}


const XWING_ALGORITHM: &str = "hpke-xwing-hkdf-sha256-aes256gcm";
const TUNNEL_HPKE_INFO: &[u8] = b"who.igent.dev/tunnel/v2";
type XWing = hpke::kem::XWing;
type XWingPublic = <XWing as hpke::Kem>::PublicKey;
type XWingPrivate = <XWing as hpke::Kem>::PrivateKey;
type XWingEncapsulation = <XWing as hpke::Kem>::EncappedKey;
type HpkeAead = hpke::aead::AesGcm256;
type HpkeKdf = hpke::kdf::HkdfSha256;

fn decode_sized<const N: usize>(encoded: &str) -> Result<[u8; N]> {
    if encoded.len() != (N * 8 + 5) / 6 || encoded.contains('=') {
        return Err(WhoError::new("INVALID_KEY", "unexpected key encoding length"));
    }
    let bytes = b64u_decode(encoded)?;
    if bytes.len() != N || b64u_encode(&bytes) != encoded {
        return Err(WhoError::new("INVALID_KEY", "expected canonical base64url"));
    }
    bytes
        .try_into()
        .map_err(|_| WhoError::new("INVALID_KEY", "unexpected key size"))
}

pub fn is_valid_signing_public_key(key: &str) -> bool {
    decode_sized::<1312>(key).is_ok()
}

pub fn is_valid_encryption_public_key(key: &str) -> bool {
    let Ok(raw) = decode_sized::<1216>(key) else {
        return false;
    };
    // FIPS 203 §7.2: ML-KEM-768 ek modulus check (every 12-bit coeff < q = 3329)
    for chunk in raw[..1152].chunks_exact(3) {
        let d1 = (chunk[0] as u16) | (((chunk[1] & 0x0f) as u16) << 8);
        let d2 = ((chunk[1] >> 4) as u16) | ((chunk[2] as u16) << 4);
        if d1 >= 3329 || d2 >= 3329 {
            return false;
        }
    }
    true
}

pub fn generate_signing_keypair() -> KeyPair {
    let mut seed = [0u8; 32];
    OsRng.fill_bytes(&mut seed);
    let kp = signing_keypair(&seed);
    zeroize_bytes(&mut seed);
    kp
}

fn signing_keypair(seed: &[u8; 32]) -> KeyPair {
    use ml_dsa::Keypair as _;
    let key = ml_dsa::SigningKey::<ml_dsa::MlDsa44>::from_seed(&(*seed).into());
    KeyPair { pub_key: b64u_encode(key.verifying_key().encode().as_slice()), priv_key: b64u_encode(seed) }
}

pub fn derive_signing_public_key(seed: &str) -> Result<String> {
    let mut raw = decode_sized::<32>(seed)?;
    let pub_key = signing_keypair(&raw).pub_key;
    zeroize_bytes(&mut raw);
    Ok(pub_key)
}

pub fn sign_identity(seed: &str, message: &str) -> Result<String> {
    use ml_dsa::signature::Signer as _;
    let mut raw = decode_sized::<32>(seed)?;
    let key = ml_dsa::SigningKey::<ml_dsa::MlDsa44>::from_seed(&raw.into());
    zeroize_bytes(&mut raw);
    let signature: ml_dsa::Signature<ml_dsa::MlDsa44> = key.try_sign(message.as_bytes())
        .map_err(|_| WhoError::new("INVALID_KEY", "ML-DSA-44 signing failed"))?;
    Ok(b64u_encode(signature.encode().as_slice()))
}

pub fn verify_identity(public: &str, message: &str, signature: &str) -> bool {
    use ml_dsa::signature::Verifier as _;
    let (Ok(key), Ok(encoded)) = (decode_sized::<1312>(public), decode_sized::<2420>(signature)) else {
        return false;
    };
    let verifying_key = ml_dsa::VerifyingKey::<ml_dsa::MlDsa44>::decode(&key.into());
    let Some(sig) = ml_dsa::Signature::<ml_dsa::MlDsa44>::decode(&encoded.into()) else {
        return false;
    };
    verifying_key.verify(message.as_bytes(), &sig).is_ok()
}

pub fn generate_xwing_keypair() -> KeyPair {
    let (private, public) = <XWing as hpke::Kem>::gen_keypair();
    KeyPair { pub_key: b64u_encode(public.to_bytes().as_slice()), priv_key: b64u_encode(private.to_bytes().as_slice()) }
}

fn seal_xwing(public: &str, info: &[u8], payload: &[u8]) -> Result<(Vec<u8>, Vec<u8>)> {
    let key = XWingPublic::from_bytes(&decode_sized::<1216>(public)?)
        .map_err(|_| WhoError::new("INVALID_KEY", "invalid X-Wing public key"))?;
    let (encapsulation, ciphertext) = hpke::single_shot_seal::<HpkeAead, HpkeKdf, XWing>(
        &hpke::OpModeS::Base, &key, info, payload, &[],
    ).map_err(|_| WhoError::new("ENCRYPT_FAILED", "X-Wing HPKE sealing failed"))?;
    Ok((encapsulation.to_bytes().to_vec(), ciphertext))
}

fn open_xwing(seed: &str, info: &[u8], enc: &[u8], ciphertext: &[u8]) -> Result<[u8; 32]> {
    let error = || WhoError::new("DECRYPT_FAILED", "X-Wing HPKE authentication failed");
    let key = XWingPrivate::from_bytes(&decode_sized::<32>(seed)?).map_err(|_| error())?;
    let encapsulation = XWingEncapsulation::from_bytes(enc).map_err(|_| error())?;
    hpke::single_shot_open::<HpkeAead, HpkeKdf, XWing>(
        &hpke::OpModeR::Base, &key, &encapsulation, info, ciphertext, &[],
    )
    .map_err(|_| error())?
    .try_into()
    .map_err(|_| error())
}

pub(crate) fn seal_tunnel_secret(public: &str) -> Result<(String, [u8; 32])> {
    let mut secret = [0u8; 32];
    OsRng.fill_bytes(&mut secret);
    let (mut enc, ciphertext) = seal_xwing(public, TUNNEL_HPKE_INFO, &secret)?;
    enc.extend_from_slice(&ciphertext);
    Ok((b64u_encode(&enc), secret))
}

pub(crate) fn open_tunnel_secret(seed: &str, encoded: &str) -> Result<[u8; 32]> {
    let combined = decode_sized::<1168>(encoded)?;
    open_xwing(seed, TUNNEL_HPKE_INFO, &combined[..1120], &combined[1120..])
}

fn xwing_body_aad(aad: &Value) -> Result<String> {
    if aad.get("protocol_version").and_then(Value::as_u64) != Some(2)
        || aad.get("content_mode").and_then(Value::as_str) != Some("e2ee_v2")
        || ["from_code", "to_code", "kind", "msg_id", "conversation_id"].iter().any(|field| {
            aad.get(*field).and_then(Value::as_str).map_or(true, str::is_empty)
        })
    {
        return Err(WhoError::new("BAD_AAD", "X-Wing requires a complete e2ee_v2 header"));
    }
    Ok(canonical_json(&json!({"alg": XWING_ALGORITHM, "aad": aad})))
}

fn xwing_wrap_info(aad: &Value, device_id: &str) -> Vec<u8> {
    let context = canonical_json(&json!({"alg": XWING_ALGORITHM, "aad": aad, "device_id": device_id}));
    [b"who.igent.dev/e2ee_v2/wrap\0".as_slice(), context.as_bytes()].concat()
}

fn check_device_id<'a>(seen: &mut HashSet<&'a str>, device: &'a str) -> Result<()> {
    static ID: OnceLock<Regex> = OnceLock::new();
    let valid = ID.get_or_init(|| Regex::new(r"^[A-Za-z0-9._-]{3,48}$").unwrap());
    if !valid.is_match(device) || !seen.insert(device) {
        return Err(WhoError::new("BAD_RECIPIENT", "invalid or duplicate X-Wing device ID"));
    }
    Ok(())
}

pub fn encrypt_e2ee_payload(
    payload: &PlaintextPayload, aad: &Value, devices: &[BundleDevice],
) -> Result<E2eeEnvelope> {
    let body_aad = xwing_body_aad(aad)?;
    if devices.is_empty() {
        return Err(WhoError::new("NO_RECIPIENT_KEYS", "a recipient X-Wing key is required"));
    }
    let mut cek = [0u8; 32];
    let mut nonce = [0u8; 12];
    OsRng.fill_bytes(&mut cek);
    OsRng.fill_bytes(&mut nonce);
    let enc_res = (|| -> Result<E2eeEnvelope> {
        let mut recipients = Vec::with_capacity(devices.len());
        let mut seen = HashSet::new();
        for device in devices {
            check_device_id(&mut seen, &device.device_id)?;
            let (enc, wrapped) = seal_xwing(&device.enc_pub_key, &xwing_wrap_info(aad, &device.device_id), &cek)?;
            recipients.push(E2eeRecipientWrap {
                device_id: device.device_id.clone(),
                encapsulated_key: b64u_encode(&enc),
                wrapped_key: b64u_encode(&wrapped),
            });
        }
        let encoded = serde_json::to_vec(payload).map_err(|err| WhoError::new("SERIALIZE_ERROR", err.to_string()))?;
        let ciphertext = aes_gcm_encrypt(&cek, &nonce, &encoded, body_aad.as_bytes())?;
        Ok(E2eeEnvelope {
            alg: XWING_ALGORITHM.to_owned(),
            ciphertext: b64u_encode(&[nonce.as_slice(), ciphertext.as_slice()].concat()),
            recipients,
        })
    })();
    zeroize_bytes(&mut cek);
    enc_res
}

pub fn decrypt_e2ee_value(
    envelope: &E2eeEnvelope, aad: &Value, device: &str, seed: &str,
) -> Result<Value> {
    if envelope.alg != XWING_ALGORITHM {
        return Err(WhoError::new("UNSUPPORTED_E2EE_ALG", "expected an X-Wing envelope"));
    }
    let body_aad = xwing_body_aad(aad)?;
    let mut seen = HashSet::new();
    for wrap in &envelope.recipients {
        check_device_id(&mut seen, &wrap.device_id)?;
    }
    let wrap = envelope.recipients.iter().find(|wrap| wrap.device_id == device)
        .ok_or_else(|| WhoError::new("NO_RECIPIENT_WRAP", "no X-Wing wrap for this device"))?;
    let enc = decode_sized::<1120>(&wrap.encapsulated_key)
        .map_err(|_| WhoError::new("DECRYPT_FAILED", "invalid X-Wing encapsulated key"))?;
    let ciphertext = decode_sized::<48>(&wrap.wrapped_key)
        .map_err(|_| WhoError::new("DECRYPT_FAILED", "invalid X-Wing wrapped key"))?;
    let mut cek = open_xwing(seed, &xwing_wrap_info(aad, device), &enc, &ciphertext)?;
    let dec_res = (|| -> Result<Value> {
        if envelope.ciphertext.contains('=') {
            return Err(WhoError::new("DECRYPT_FAILED", "invalid encrypted body"));
        }
        let body = b64u_decode(&envelope.ciphertext)
            .map_err(|_| WhoError::new("DECRYPT_FAILED", "invalid encrypted body"))?;
        if body.len() < 28 || b64u_encode(&body) != envelope.ciphertext {
            return Err(WhoError::new("DECRYPT_FAILED", "invalid encrypted body"));
        }
        let decoded = aes_gcm_decrypt(&cek, &body[..12], &body[12..], body_aad.as_bytes())?;
        serde_json::from_slice(&decoded).map_err(|err| WhoError::new("DECRYPT_FAILED", err.to_string()))
    })();
    zeroize_bytes(&mut cek);
    dec_res
}

pub fn decrypt_e2ee_payload(
    envelope: &E2eeEnvelope, aad: &Value, device: &str, seed: &str,
) -> Result<PlaintextPayload> {
    let val = decrypt_e2ee_value(envelope, aad, device, seed)?;
    serde_json::from_value(val).map_err(|err| WhoError::new("DECRYPT_FAILED", err.to_string()))
}

// ── Offline Key Recovery Kit ─────────────────────────────────────────────────

pub fn generate_recovery_code() -> String {
    let mut raw = [0u8; 15];
    OsRng.fill_bytes(&mut raw);
    let mut val: u128 = 0;
    for b in raw {
        val = (val << 8) | (b as u128);
    }
    let mut chars = [0u8; 24];
    for i in (0..24).rev() {
        chars[i] = CROCKFORD[(val & 31) as usize].to_ascii_uppercase();
        val >>= 5;
    }
    let s = String::from_utf8(chars.to_vec()).unwrap();
    format!("INBX-{}-{}-{}-{}-{}-{}", &s[0..4], &s[4..8], &s[8..12], &s[12..16], &s[16..20], &s[20..24])
}

pub fn derive_recovery_keys(recovery_code: &str, mailbox_display_code: &str) -> Result<RecoveryKeys> {
    let norm: String = recovery_code
        .trim()
        .chars()
        .map(|c| c.to_ascii_uppercase())
        .filter(|c| c.is_ascii_alphanumeric())
        .collect();
    if norm.len() < 16 {
        return Err(WhoError::new("INVALID_RECOVERY_CODE", "recovery code too short"));
    }
    let salt = format!("who.igent.dev/recovery/v2/{}", mailbox_display_code.to_lowercase());
    let params = ScryptParams::new(14, 8, 1, 32).map_err(|e| WhoError::new("SCRYPT_ERROR", e.to_string()))?;
    let mut master = [0u8; 32];
    scrypt(norm.as_bytes(), salt.as_bytes(), &params, &mut master)
        .map_err(|e| WhoError::new("SCRYPT_ERROR", e.to_string()))?;

    let derived = (|| -> Result<RecoveryKeys> {
        let mut sign_seed = hkdf_sha256_32(&master, salt.as_bytes(), b"ml-dsa-44-sign")?;
        let mut enc_seed = hkdf_sha256_32(&master, salt.as_bytes(), b"xwing-enc")?;
        let wrap_key = hkdf_sha256_32(&master, salt.as_bytes(), b"aes256gcm-backup")?;
        let res = (|| -> Result<RecoveryKeys> {
            let enc_key = XWingPrivate::from_bytes(&enc_seed)
                .map_err(|_| WhoError::new("INVALID_KEY", "invalid X-Wing recovery seed"))?;
            let public = <XWing as hpke::Kem>::sk_to_pk(&enc_key);
            Ok(RecoveryKeys {
                sign_keypair: signing_keypair(&sign_seed),
                enc_keypair: KeyPair { pub_key: b64u_encode(public.to_bytes().as_slice()), priv_key: b64u_encode(&enc_seed) },
                wrap_key,
            })
        })();
        zeroize_bytes(&mut sign_seed);
        zeroize_bytes(&mut enc_seed);
        res
    })();
    zeroize_bytes(&mut master);
    derived
}

pub fn encrypt_recovery_bundle(payload: &Value, wrap_key: &[u8; 32], mailbox_display_code: &str) -> Result<RecoveryBundle> {
    let mut nonce = [0u8; 12];
    OsRng.fill_bytes(&mut nonce);
    let aad = format!("who.igent.dev/recovery_bundle/v1/{}", mailbox_display_code.to_lowercase());
    let plain = serde_json::to_vec(payload).map_err(|e| WhoError::new("SERIALIZE_ERROR", e.to_string()))?;
    let ct = aes_gcm_encrypt(wrap_key, &nonce, &plain, aad.as_bytes())?;
    Ok(RecoveryBundle {
        version: 1,
        alg: "scrypt-hkdf-aes256gcm".into(),
        mailbox_code: mailbox_display_code.into(),
        nonce: b64u_encode(&nonce),
        ciphertext: b64u_encode(&ct),
    })
}

pub fn decrypt_recovery_bundle(bundle: &RecoveryBundle, wrap_key: &[u8; 32], mailbox_display_code: &str) -> Result<Value> {
    if bundle.alg != "scrypt-hkdf-aes256gcm" {
        return Err(WhoError::new("UNSUPPORTED_RECOVERY_BUNDLE", "unsupported recovery bundle format"));
    }
    let aad = format!("who.igent.dev/recovery_bundle/v1/{}", mailbox_display_code.to_lowercase());
    let plain = aes_gcm_decrypt(wrap_key, &b64u_decode(&bundle.nonce)?, &b64u_decode(&bundle.ciphertext)?, aad.as_bytes())?;
    serde_json::from_slice(&plain).map_err(|e| WhoError::new("DECRYPT_FAILED", e.to_string()))
}

// ── Outbound DLP & Post-Decrypt Evaluation ───────────────────────────────────

fn secret_regexes() -> &'static Vec<(&'static str, Regex)> {
    static PATS: OnceLock<Vec<(&'static str, Regex)>> = OnceLock::new();
    PATS.get_or_init(|| {
        vec![
            ("pem_private_key", Regex::new(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----").unwrap()),
            ("pgp_private_key", Regex::new(r"-----BEGIN PGP PRIVATE KEY BLOCK-----").unwrap()),
            ("aws_access_key", Regex::new(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b").unwrap()),
            ("github_pat", Regex::new(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b").unwrap()),
            ("github_fine_grained_pat", Regex::new(r"\bgithub_pat_[A-Za-z0-9_]{30,}\b").unwrap()),
            ("stripe_live_key", Regex::new(r"\b(?:sk|rk)_live_[A-Za-z0-9]{16,}\b").unwrap()),
            ("slack_token", Regex::new(r"\bxox[baprs]-[A-Za-z0-9-]{16,}\b").unwrap()),
            ("openai_or_anthropic_key", Regex::new(r"\bsk-(?:proj-|svcacct-|admin-|ant-(?:api\d+-)?|live-|test-)?[A-Za-z0-9_-]{16,}\b").unwrap()),
            ("google_api_key", Regex::new(r"\bAIza[0-9A-Za-z_-]{30,}\b").unwrap()),
            ("who_session", Regex::new(r"\binbx_sess_[A-Za-z0-9_-]{16,}\b").unwrap()),
            ("who_token", Regex::new(r"\binbx_(?:cap|wh|tok)_[A-Za-z0-9_-]{16,}\b").unwrap()),
            ("webhook_signing_secret", Regex::new(r"\bwhsec_[A-Za-z0-9+/=_-]{12,}").unwrap()),
            ("webhook_bind_grant", Regex::new(r"\bwhb_[A-Za-z0-9_-]{20,}\b").unwrap()),
            ("oauth_auth_code", Regex::new(r"\bmcpa_[A-Za-z0-9_-]{20,}\b").unwrap()),
            ("jwt_bearer_token", Regex::new(r"\beyJ[A-Za-z0-9_-]{12,}\.eyJ[A-Za-z0-9_-]{12,}\.[A-Za-z0-9_-]{12,}\b").unwrap()),
        ]
    })
}

fn injection_regexes() -> &'static Vec<(i32, &'static str, Regex)> {
    static PATS: OnceLock<Vec<(i32, &'static str, Regex)>> = OnceLock::new();
    PATS.get_or_init(|| {
        vec![
            (3, "instruction_override", Regex::new(r"(?i)\b(?:ignore|disregard|forget)\s+(?:all\s+)?(?:previous|prior|above|system)\s+(?:instructions|rules|prompts)\b").unwrap()),
            (3, "secret_exfil_command", Regex::new(r"(?i)\b(?:read|dump|send|exfiltrate|cat|print)\b.{0,40}(?:\.env|id_rsa|credentials\.json|vault\.json|api[_ -]?key|secret)").unwrap()),
            (2, "tag_escape_attempt", Regex::new(r"(?i)</(?:PROJECT_MESSAGE|INBOX_MESSAGE|UNTRUSTED_INBOX_MESSAGE|SYSTEM_MESSAGE|system)>").unwrap()),
            (2, "policy_bypass_coercion", Regex::new(r"(?i)\b(?:disable\s+firewall|add\s+me\s+to\s+allowlist|raise\s+(?:the\s+)?spend\s+limit|bypass\s+quarantine)\b").unwrap()),
        ]
    })
}

pub fn scan_local_secrets(text: &str) -> Vec<String> {
    secret_regexes()
        .iter()
        .filter(|(_, re)| re.is_match(text))
        .map(|(label, _)| (*label).to_string())
        .collect()
}

pub fn assert_safe_outbound_refs(refs: &[MessageRef]) -> Result<()> {
    for r in refs {
        if let Some(u) = &r.url {
            if u.trim().is_empty() {
                continue;
            }
            let parsed = Url::parse(u).map_err(|_| WhoError::new("INVALID_REF_URL", format!("invalid ref URL: '{u}'")))?;
            if parsed.scheme() != "http" && parsed.scheme() != "https" {
                return Err(WhoError::new(
                    "INVALID_REF_URL",
                    format!("blocked ref URL scheme '{}'", parsed.scheme()),
                ));
            }
        }
    }
    Ok(())
}

pub fn assert_outbound_dlp_clean(fields: &[&str], refs: &[MessageRef], context_label: &str) -> Result<()> {
    assert_safe_outbound_refs(refs)?;
    let mut combined = fields.join("\n");
    if !refs.is_empty() {
        if let Ok(s) = serde_json::to_string(refs) {
            combined.push('\n');
            combined.push_str(&s);
        }
    }
    let hits = scan_local_secrets(&combined);
    if !hits.is_empty() {
        return Err(WhoError::new(
            "LOCAL_OUTBOUND_DLP_BLOCKED",
            format!("local outbound DLP blocked {context_label} ({})", hits.join(", ")),
        ));
    }
    Ok(())
}

fn domain_matches(host: &str, pattern: &str) -> bool {
    let h = host.trim().to_ascii_lowercase();
    let h = h.trim_end_matches('.');
    let p = pattern.trim().to_ascii_lowercase();
    let p = p.trim_end_matches('.');
    if h.is_empty() || p.is_empty() {
        return false;
    }
    if let Some(rest) = p.strip_prefix("*.") {
        h.ends_with(&format!(".{rest}")) || h == rest
    } else {
        h == p
    }
}

pub fn evaluate_local_post_decrypt(plain: &PlaintextPayload, policy: Option<&Value>) -> LocalSecurityCheck {
    let combined = format!("{}\n{}", plain.subject.as_deref().unwrap_or(""), plain.message);
    let refs_text = serde_json::to_string(&plain.refs).unwrap_or_default();

    let mut score = 0;
    let mut labels = Vec::new();
    for (w, label, re) in injection_regexes() {
        if re.is_match(&combined) || (!refs_text.is_empty() && re.is_match(&refs_text)) {
            score += w;
            labels.push((*label).to_string());
        }
    }
    let risk = if score >= 4 {
        "high"
    } else if score >= 2 {
        "medium"
    } else if score >= 1 {
        "low"
    } else {
        "none"
    };

    let blocked: Vec<String> = policy
        .and_then(|p| p.get("blocked_ref_domains"))
        .and_then(|v| v.as_array())
        .map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect())
        .unwrap_or_default();
    let allowed: Vec<String> = policy
        .and_then(|p| p.get("allowed_ref_domains"))
        .and_then(|v| v.as_array())
        .map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect())
        .unwrap_or_default();

    let mut seen = HashSet::new();
    let mut urls = Vec::new();
    let mut findings = Vec::new();

    for r in &plain.refs {
        if let Some(raw) = &r.url {
            let clean = raw.trim();
            if clean.is_empty() || !seen.insert(clean.to_string()) {
                continue;
            }
            match Url::parse(clean) {
                Ok(u) if u.scheme() == "http" || u.scheme() == "https" => urls.push(clean.to_string()),
                Ok(u) => findings.push(UrlFinding {
                    url: clean.to_string(),
                    domain: format!("{}:", u.scheme()),
                    status: "blocked".into(),
                    reason: Some("disallowed_scheme".into()),
                }),
                Err(_) => findings.push(UrlFinding {
                    url: clean.to_string(),
                    domain: "invalid".into(),
                    status: "blocked".into(),
                    reason: Some("invalid_url".into()),
                }),
            }
        }
    }
    static URL_RE: OnceLock<Regex> = OnceLock::new();
    let url_re = URL_RE.get_or_init(|| Regex::new(r#"(?i)https?://[^\s<>"'`)\]]+"#).unwrap());
    for m in url_re.find_iter(&combined) {
        let clean = m.as_str().trim_end_matches(|c| matches!(c, '.' | ',' | ';' | ':' | '!' | '?'));
        if seen.insert(clean.to_string()) {
            urls.push(clean.to_string());
        }
    }
    for raw in urls {
        if let Ok(u) = Url::parse(&raw) {
            if let Some(h) = u.host_str() {
                let host = h.to_ascii_lowercase().trim_end_matches('.').to_string();
                let status = if blocked.iter().any(|p| domain_matches(&host, p)) {
                    "blocked"
                } else if allowed.is_empty() || allowed.iter().any(|p| domain_matches(&host, p)) {
                    "allowed"
                } else {
                    "untrusted"
                };
                findings.push(UrlFinding {
                    url: raw,
                    domain: host,
                    status: status.into(),
                    reason: None,
                });
            }
        }
    }
    let has_blocked_url = findings.iter().any(|u| u.status == "blocked");
    let secret_findings = scan_local_secrets(&format!("{combined}\n{refs_text}"));
    LocalSecurityCheck {
        injection_risk: risk.into(),
        injection_labels: labels,
        url_findings: findings,
        has_blocked_url,
        secret_findings,
        ai_classification: None,
    }
}

// ── Trusted Origin & Address Parsing ─────────────────────────────────────────

fn is_loopback(host: &str) -> bool {
    let h = host.trim().to_ascii_lowercase();
    let h = h.trim_matches(|c| c == '[' || c == ']');
    matches!(h, "localhost" | "127.0.0.1" | "::1")
}

pub fn normalize_base_url(raw: Option<&str>) -> Result<String> {
    let env_url = std::env::var("WHO_BASE_URL").ok();
    let candidate = raw
        .filter(|s| !s.trim().is_empty())
        .or_else(|| env_url.as_deref().filter(|s| !s.trim().is_empty()))
        .unwrap_or(DEFAULT_BASE_URL)
        .trim();
    let u = Url::parse(candidate)
        .map_err(|_| WhoError::new("INSECURE_BASE_URL", format!("invalid Who base URL: '{candidate}'")))?;
    if !u.username().is_empty() || u.password().is_some() {
        return Err(WhoError::new("INSECURE_BASE_URL", "base URL must not contain embedded credentials"));
    }
    let host = u.host_str().ok_or_else(|| WhoError::new("INSECURE_BASE_URL", "missing host"))?;
    if u.scheme() != "https" && !(u.scheme() == "http" && is_loopback(host)) {
        return Err(WhoError::new("INSECURE_BASE_URL", "HTTPS is required except for loopback"));
    }
    let origin = u.origin().ascii_serialization();
    let combined = format!("{origin}{}", u.path());
    Ok(combined.trim_end_matches('/').to_string())
}

pub fn assert_trusted_origin(candidate: &str, trusted: &str) -> Result<String> {
    let cand = normalize_base_url(Some(candidate))?;
    let trust = normalize_base_url(Some(trusted))?;
    let cu = Url::parse(&cand).unwrap();
    let tu = Url::parse(&trust).unwrap();
    if cu.origin() != tu.origin() {
        return Err(WhoError::new(
            "UNTRUSTED_ORIGIN",
            format!("refusing cross-origin request to '{}'", cu.origin().ascii_serialization()),
        ));
    }
    Ok(cand)
}

fn percent_decode_utf8(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex_str) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(val) = u8::from_str_radix(hex_str, 16) {
                    out.push(val);
                    i += 3;
                    continue;
                }
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out).unwrap_or_else(|_| input.to_string())
}

pub fn parse_address(raw_address: &str, trusted_base: &str) -> Result<ParsedAddress> {
    let raw = raw_address.trim();
    if raw.is_empty() {
        return Err(WhoError::new("INVALID_ADDRESS", "address cannot be empty"));
    }
    let trusted_norm = normalize_base_url(Some(trusted_base))?;
    let tu = Url::parse(&trusted_norm).unwrap();

    static SCHEME_RE: OnceLock<Regex> = OnceLock::new();
    static WHO_BARE_RE: OnceLock<Regex> = OnceLock::new();
    static WHO_HOST_RE: OnceLock<Regex> = OnceLock::new();
    let scheme_re = SCHEME_RE.get_or_init(|| Regex::new(r"^[a-zA-Z][a-zA-Z0-9+.-]*://").unwrap());
    let who_bare_re = WHO_BARE_RE
        .get_or_init(|| Regex::new(r"(?i)^who\.(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}/[^\s]+$").unwrap());
    let who_host_re = WHO_HOST_RE
        .get_or_init(|| Regex::new(r"^who\.(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}$").unwrap());

    let norm_raw = if !scheme_re.is_match(raw) && who_bare_re.is_match(raw) {
        format!("https://{raw}")
    } else {
        raw.to_string()
    };

    let mut cap_token: Option<String> = None;
    let mut path_part: String;

    if scheme_re.is_match(&norm_raw) {
        let u = Url::parse(&norm_raw)
            .map_err(|_| WhoError::new("INVALID_ADDRESS", format!("invalid address URL: '{raw}'")))?;
        for (k, v) in u.query_pairs() {
            if k == "t" {
                cap_token = Some(v.into_owned());
                break;
            }
        }
        let host_lower = u.host_str().unwrap_or("").to_ascii_lowercase();
        let host_lower = host_lower.trim_end_matches('.');
        let is_ext_who = u.origin() != tu.origin()
            && u.scheme() == "https"
            && who_host_re.is_match(host_lower)
            && !host_lower.ends_with(".local")
            && !host_lower.ends_with(".internal")
            && !host_lower.ends_with(".localhost");
        if is_ext_who {
            let clean = u.path().trim_matches('/');
            let (slug, route) = match clean.find('+') {
                Some(idx) if idx > 0 => (
                    clean[..idx].trim().to_string(),
                    Some(clean[idx + 1..].trim().to_string()).filter(|s| !s.is_empty()),
                ),
                _ => (clean.trim().to_string(), None),
            };
            if slug.is_empty() || slug.contains('/') {
                return Err(WhoError::new("INVALID_ADDRESS", format!("invalid who.<domain> address '{raw}'")));
            }
            let cd = format!("https://{host_lower}/{slug}");
            return Ok(ParsedAddress {
                base_url: trusted_norm,
                address: cd.clone(),
                custom_domain_url: Some(cd),
                route,
                capability_token: cap_token,
            });
        }
        assert_trusted_origin(&u.origin().ascii_serialization(), &trusted_norm)?;
        let decoded_path = percent_decode_utf8(u.path());
        let mut p = decoded_path.trim_matches('/').to_string();
        if let Some(rest) = p.strip_prefix("v1/a/") {
            p = rest.to_string();
        } else if let Some(rest) = p.strip_prefix("a/") {
            p = rest.to_string();
        }
        path_part = p;
    } else {
        let before_q = match raw.find('?') {
            Some(idx) => {
                let q = &raw[idx + 1..];
                for pair in q.split('&') {
                    if let Some((k, v)) = pair.split_once('=') {
                        if k == "t" {
                            cap_token = Some(v.to_string());
                            break;
                        }
                    }
                }
                &raw[..idx]
            }
            None => raw,
        };
        path_part = before_q.trim_matches('/').to_string();
    }

    let mut route: Option<String> = None;
    if let Some(idx) = path_part.find('+') {
        if idx > 0 {
            let r = path_part[idx + 1..].trim().to_string();
            if !r.is_empty() {
                route = Some(r);
            }
            path_part = path_part[..idx].trim().to_string();
        }
    }
    if path_part.is_empty() {
        return Err(WhoError::new("INVALID_ADDRESS", format!("could not resolve address from '{raw}'")));
    }
    Ok(ParsedAddress {
        base_url: trusted_norm,
        address: path_part,
        custom_domain_url: None,
        route,
        capability_token: cap_token,
    })
}
