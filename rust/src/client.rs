use base64::engine::general_purpose::STANDARD as B64_STANDARD;
use base64::Engine;
use rand::rngs::OsRng;
use rand::RngCore;
use reqwest::header::{HeaderMap, HeaderName, HeaderValue, ACCEPT, AUTHORIZATION, CONTENT_TYPE, USER_AGENT};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use url::Url;

use crate::crypto::{
    assert_outbound_dlp_clean, assert_trusted_origin, b64u_encode, canonical_json, code_from_uuid,
    decrypt_e2ee_payload, derive_recovery_keys, encrypt_e2ee_payload, encrypt_recovery_bundle,
    evaluate_local_post_decrypt, generate_signing_keypair, generate_recovery_code,
    generate_xwing_keypair, is_valid_encryption_public_key, is_valid_signing_public_key, normalize_base_url, parse_address,
    sign_alias_binding, sign_identity, sign_key_bundle, sign_request_v2_with_nonce, verify_identity,
    verify_signed_alias_binding, verify_signed_key_bundle, DEFAULT_BASE_URL,
};
use crate::error::{Result, WhoError};
use crate::store::{MemoryStore, WhoStore};
use crate::tunnel::{
    is_valid_tunnel_id, spawn_tunnel_ws, E2eeTunnelSession, TunnelSessionOptions,
};
use crate::types::{
    AiClassificationVerdict, BundleDevice, CreateBoardOptions, DiscoveryCard, LocalMailbox,
    LocalSecurityCheck, MailboxKeys, MailboxReservation, MessageRef, MintTokenResult, PeerPin,
    PkceChallenge, PlaintextPayload, PostBoardOptions, ReadBoardOptions, ReceivedMessage,
    SignedAliasBinding, SignedKeyBundle, SubscribeBoardOptions, TunnelLimits, TunnelOffer,
    TunnelProtocol, UpdateBoardThreadOptions,
};
use crate::ws::{spawn_doorbell, DoorbellHandle};

const SDK_VERSION: &str = "0.4.0";

pub const MINT_SCOPE: &str = "mailbox:mint";
pub const MINT_RESOURCE_PATH: &str = "/v1/mailboxes";
pub const MINT_MAX_GRANT_SECONDS: i64 = 600;

const CANONICAL_AAD_FIELDS: [&str; 11] = [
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
];

fn encode_path_segment(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.as_bytes() {
        let unreserved = b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~');
        if unreserved {
            out.push(*b as char);
        } else {
            out.push_str(&format!("%{:02X}", b));
        }
    }
    out
}

fn insert_header(map: &mut HeaderMap, key: &str, val: &str) -> Result<()> {
    let hn = HeaderName::from_bytes(key.as_bytes())
        .map_err(|_| WhoError::new("INVALID_HEADER", format!("invalid HTTP header name: '{key}'")))?;
    let hv = HeaderValue::from_str(val)
        .map_err(|_| WhoError::new("INVALID_HEADER", format!("invalid HTTP header value for '{key}'")))?;
    map.insert(hn, hv);
    Ok(())
}

fn is_valid_crockford_code(s: &str) -> bool {
    s.len() == 8
        && s.bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'h' | b'j'..=b'k' | b'm'..=b'n' | b'p'..=b't' | b'v'..=b'z'))
}

pub fn create_pkce_challenge() -> PkceChallenge {
    let mut state_bytes = [0u8; 24];
    let mut verifier_bytes = [0u8; 36];
    rand::rngs::OsRng.fill_bytes(&mut state_bytes);
    rand::rngs::OsRng.fill_bytes(&mut verifier_bytes);
    let state = b64u_encode(&state_bytes);
    let verifier = b64u_encode(&verifier_bytes);
    let digest = Sha256::digest(verifier.as_bytes());
    let challenge = b64u_encode(&digest);
    PkceChallenge {
        state,
        verifier,
        challenge,
    }
}

pub fn build_oauth_client_metadata(client_id: &str, redirect_uri: &str, name: Option<&str>) -> Value {
    json!({
        "client_id": client_id,
        "client_name": name.unwrap_or("Who Harness"),
        "redirect_uris": [redirect_uri],
        "grant_types": ["authorization_code"],
        "response_types": ["code"],
        "token_endpoint_auth_method": "none",
        "scope": MINT_SCOPE,
    })
}

pub fn build_mint_authorize_url(
    base_url: Option<&str>,
    client_id: &str,
    redirect_uri: &str,
    ch: &PkceChallenge,
) -> Result<String> {
    let base = normalize_base_url(base_url.or(Some(DEFAULT_BASE_URL)))?;
    let mut u = Url::parse(&format!("{base}/oauth/authorize"))
        .map_err(|e| WhoError::new("INVALID_URL", e.to_string()))?;
    u.query_pairs_mut()
        .append_pair("response_type", "code")
        .append_pair("client_id", client_id)
        .append_pair("redirect_uri", redirect_uri)
        .append_pair("code_challenge", &ch.challenge)
        .append_pair("code_challenge_method", "S256")
        .append_pair("state", &ch.state)
        .append_pair("scope", MINT_SCOPE)
        .append_pair("resource", &format!("{base}{MINT_RESOURCE_PATH}"));
    Ok(u.to_string())
}

#[derive(Debug, Clone, Default)]
pub struct InitMailboxOptions {
    pub name: Option<String>,
    pub description: Option<String>,
    pub harness_type: Option<String>,
    pub device_label: Option<String>,
    pub dispatch_mode: Option<String>,
    pub include_recovery_key: bool,
    pub access_preset: Option<String>,
    pub oauth_token: Option<String>,
    pub policy: Option<Value>,
    pub keys: Option<MailboxKeys>,
}

#[derive(Debug, Clone)]
pub struct InitMailboxResult {
    pub mailbox: LocalMailbox,
    pub claim_url: Option<String>,
    pub claim_token: Option<String>,
    pub public_card_url: String,
    pub idempotent_replay: bool,
    pub storage_backend: String,
}

#[derive(Debug, Clone, Default)]
pub struct SendOptions {
    pub from_code: Option<String>,
    pub to: String,
    pub kind: Option<String>,
    pub subject: Option<String>,
    pub message: String,
    pub refs: Vec<MessageRef>,
    pub reply_to: Option<String>,
    pub caused_by: Option<String>,
    pub conversation_id: Option<String>,
    pub route: Option<String>,
    pub content_mode: Option<String>,
    pub capability_token: Option<String>,
    pub payment_proof: Option<String>,
    pub peer_payment_proof: Option<Value>,
    pub mpp_authorization: Option<String>,
    pub x402_signature: Option<String>,
    pub ttl_seconds: Option<i64>,
}

/// Encodes an MPP credential JSON payload into a `Payment <base64url>` Authorization header value.
pub fn encode_mpp_authorization_header(payload: &Value) -> String {
    let raw = serde_json::to_vec(payload).unwrap_or_else(|_| b"{}".to_vec());
    format!("Payment {}", b64u_encode(&raw))
}

/// Encodes an x402 payment JSON payload into standard base64 for the `PAYMENT-SIGNATURE` header.
pub fn encode_x402_header(payload: &Value) -> String {
    let raw = serde_json::to_vec(payload).unwrap_or_else(|_| b"{}".to_vec());
    B64_STANDARD.encode(raw)
}

#[derive(Debug, Clone, Default)]
pub struct ReadMessagesOptions {
    pub code: Option<String>,
    pub status: Option<String>,
    pub conversation_id: Option<String>,
    pub after_seq: i64,
    pub limit: Option<usize>,
    pub classify_e2ee: bool,
}

#[derive(Debug, Clone)]
pub struct ReadMessagesResult {
    pub mailbox_code: String,
    pub last_seq: i64,
    pub messages: Vec<ReceivedMessage>,
}

#[derive(Debug, Clone, Default)]
pub struct TightenPolicyOptions {
    pub add_denylist: Option<Vec<String>>,
    pub paused: Option<bool>,
    pub max_outbound_cents_per_msg: Option<i64>,
    pub block_outbound_secrets: Option<bool>,
    pub disable_agent_webhooks: Option<bool>,
    pub disable_agent_email_owner: Option<bool>,
    pub disable_e2ee_ai_classify: Option<bool>,
    pub disable_tunnels: Option<bool>,
}

#[derive(Debug, Clone, Default)]
pub struct DiscoverOptions {
    pub allow_key_change: bool,
    pub auth_mailbox_code: Option<String>,
    pub base_url: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct SearchDirectoryOptions {
    pub code: Option<String>,
    pub scope: Option<String>,
    pub query: Option<String>,
    pub tag: Option<String>,
    pub max_postage_cents: Option<u64>,
    pub min_reputation: Option<u64>,
    pub online_only: bool,
    pub kind: Option<String>,
    pub limit: Option<usize>,
    pub base_url: Option<String>,
}

#[derive(Debug, Clone)]
pub struct MailboxDetails {
    pub local: LocalMailbox,
    pub remote: Value,
}

#[derive(Debug, Clone, Default)]
pub struct EmailOwnerOptions {
    pub code: Option<String>,
    pub subject: Option<String>,
    pub message: String,
    pub refs: Vec<MessageRef>,
    pub conversation_id: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct CreateInviteOptions {
    pub code: Option<String>,
    pub label: Option<String>,
    pub scope: Option<String>,
    pub allowed_kinds: Option<Vec<String>>,
    pub max_uses: Option<u32>,
    pub expires_in_seconds: Option<u64>,
}

#[derive(Debug, Clone, Default)]
pub struct OpenTunnelOptions {
    pub to: String,
    pub protocol: Option<TunnelProtocol>,
    pub route: Option<String>,
    pub target_device_id: Option<String>,
    pub from_code: Option<String>,
    pub handshake_timeout: Option<Duration>,
}

pub struct OpenTunnelResult {
    pub session: Arc<E2eeTunnelSession>,
    pub tunnel_id: String,
    pub protocol: TunnelProtocol,
    pub target_code: String,
    pub trust_tier: String,
    pub scope: String,
    pub peer_device_id: Option<String>,
    pub limits: Option<TunnelLimits>,
}

#[derive(Debug, Clone, Default)]
pub struct AcceptTunnelOfferOptions {
    pub mailbox_code: Option<String>,
    pub allowed_trust_tiers: Option<Vec<String>>,
    pub handshake_timeout: Option<Duration>,
}

pub struct AcceptTunnelResult {
    pub session: Arc<E2eeTunnelSession>,
    pub tunnel_id: String,
    pub protocol: TunnelProtocol,
    pub caller_code: String,
    pub trust_tier: String,
    pub peer_device_id: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct CallA2aTunnelOptions {
    pub to: String,
    pub method: Option<String>,
    pub params: Option<Value>,
    pub id: Option<Value>,
    pub from_code: Option<String>,
    pub route: Option<String>,
    pub target_device_id: Option<String>,
    pub timeout: Option<Duration>,
}

#[derive(Debug, Clone)]
pub struct A2aTunnelResponse {
    pub status: u16,
    pub body: Value,
}

#[derive(Debug, Clone)]
pub struct CallA2aTunnelResult {
    pub tunnel_id: String,
    pub target_code: String,
    pub peer_device_id: Option<String>,
    pub trust_tier: String,
    pub response: Option<A2aTunnelResponse>,
    pub events: Vec<Value>,
}

pub struct WhoClient {
    pub base_url: String,
    pub harness: String,
    pub store: Arc<dyn WhoStore>,
    pub encrypted_only: bool,
    pub allow_plaintext_channels: HashSet<String>,
    pub reject_root_key_rotation: bool,
    http: reqwest::Client,
    ai_classify_cache: Mutex<HashMap<String, AiClassificationVerdict>>,
    recent_messages: Mutex<HashMap<String, (String, ReceivedMessage)>>,
}

impl WhoClient {
    pub fn new(base_url: Option<&str>, harness: Option<&str>, store: Option<Arc<dyn WhoStore>>) -> Result<Self> {
        let norm_base = normalize_base_url(base_url.or(Some(DEFAULT_BASE_URL)))?;
        let env_h = std::env::var("WHO_HARNESS").ok();
        let h = harness
            .filter(|s| !s.trim().is_empty())
            .or_else(|| env_h.as_deref().filter(|s| !s.trim().is_empty()))
            .unwrap_or("sdk-rust")
            .trim()
            .to_string();
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(20))
            .build()
            .map_err(|e| WhoError::new("HTTP_INIT_ERROR", e.to_string()))?;
        Ok(Self {
            base_url: norm_base,
            harness: h,
            store: store.unwrap_or_else(|| Arc::new(MemoryStore::new())),
            encrypted_only: false,
            allow_plaintext_channels: HashSet::new(),
            reject_root_key_rotation: false,
            http,
            ai_classify_cache: Mutex::new(HashMap::new()),
            recent_messages: Mutex::new(HashMap::new()),
        })
    }

    pub fn with_encrypted_only(mut self, enabled: bool) -> Self {
        self.encrypted_only = enabled;
        self
    }

    pub fn with_allow_plaintext_channels<I, S>(mut self, channels: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        self.allow_plaintext_channels = channels
            .into_iter()
            .map(|s| s.as_ref().trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .collect();
        self
    }

    pub fn with_reject_root_key_rotation(mut self, reject: bool) -> Self {
        self.reject_root_key_rotation = reject;
        self
    }

    fn client_headers(&self, harness_override: Option<&str>) -> BTreeMap<String, String> {
        let h = harness_override.filter(|s| !s.trim().is_empty()).unwrap_or(&self.harness);
        let mut m = BTreeMap::new();
        m.insert("User-Agent".into(), format!("who-sdk-rust/{SDK_VERSION} ({h})"));
        m.insert("X-Who-Client".into(), format!("who-sdk-rust/{SDK_VERSION}; harness={h}"));
        m
    }

    pub fn list_local_mailboxes(&self) -> Result<Vec<LocalMailbox>> {
        Ok(self.store.load_state()?.mailboxes.into_values().collect())
    }

    pub fn get_local_mailbox(&self, code: Option<&str>) -> Result<LocalMailbox> {
        let st = self.store.load_state()?;
        let bare = match code.filter(|s| !s.trim().is_empty()) {
            Some(c) => c.trim().to_ascii_lowercase().trim_start_matches("a-").to_string(),
            None => st
                .default_code
                .clone()
                .ok_or_else(|| WhoError::new("MAILBOX_NOT_FOUND", "no local mailbox configured"))?,
        };
        st.mailboxes
            .get(&bare)
            .cloned()
            .ok_or_else(|| WhoError::new("MAILBOX_NOT_FOUND", format!("local mailbox '{bare}' not found")))
    }

    pub fn get_peer_pin(&self, peer_code: &str) -> Option<PeerPin> {
        self.store.load_state().ok()?.peer_pins.get(peer_code).cloned()
    }

    fn get_keys(&self, code: &str) -> Result<MailboxKeys> {
        self.store
            .get_keys(code)?
            .ok_or_else(|| WhoError::new("MISSING_KEYS", format!("missing local keys for a-{code}")))
    }

    fn signed_headers(
        &self,
        mb: &LocalMailbox,
        method: &str,
        full_url: &str,
        raw_body: &str,
        as_root: bool,
    ) -> Result<BTreeMap<String, String>> {
        let u = Url::parse(full_url).map_err(|e| WhoError::new("INVALID_URL", e.to_string()))?;
        let mb_base = if mb.base_url.is_empty() { &self.base_url } else { &mb.base_url };
        assert_trusted_origin(&u.origin().ascii_serialization(), mb_base)?;
        let keys = self.get_keys(&mb.code)?;
        let use_device = !as_root && !keys.device_sign_priv_key.is_empty() && !mb.device_id.is_empty();
        let priv_key = if use_device {
            &keys.device_sign_priv_key
        } else {
            keys.root_sign_priv_key
                .as_deref()
                .ok_or_else(|| {
                    WhoError::new(
                        "ROOT_KEY_REQUIRED",
                        if as_root { "missing root signing key" } else { "missing signing key" },
                    )
                })?
        };
        let host = match u.port() {
            Some(p) => format!("{}:{}", u.host_str().unwrap_or(""), p),
            None => u.host_str().unwrap_or("").to_string(),
        };
        let pq = match u.query() {
            Some(q) => format!("{}?{q}", u.path()),
            None => u.path().to_string(),
        };
        let mut nonce_bytes = [0u8; 16];
        OsRng.fill_bytes(&mut nonce_bytes);
        let nonce = hex::encode(nonce_bytes);
        sign_request_v2_with_nonce(
            priv_key,
            method,
            &host,
            &pq,
            &mb.display_code,
            if use_device { &mb.device_id } else { "" },
            None,
            raw_body,
            Some(&nonce),
        )
    }

    async fn signed_request(
        &self,
        mb: &LocalMailbox,
        method: &str,
        rel_path: &str,
        body: Option<&Value>,
        extra: Option<&BTreeMap<String, String>>,
        as_root: bool,
    ) -> Result<Value> {
        let mb_base = if mb.base_url.is_empty() { &self.base_url } else { &mb.base_url };
        let trusted = assert_trusted_origin(mb_base, &self.base_url)?;
        let full_url = format!("{trusted}{rel_path}");
        let raw_body = body.map(|v| serde_json::to_string(v).unwrap()).unwrap_or_default();

        let mut hdr_map = HeaderMap::new();
        for (k, v) in self.client_headers(Some(&mb.harness_type)) {
            insert_header(&mut hdr_map, &k, &v)?;
        }
        for (k, v) in self.signed_headers(mb, method, &full_url, &raw_body, as_root)? {
            insert_header(&mut hdr_map, &k, &v)?;
        }
        if let Some(ex) = extra {
            for (k, v) in ex {
                insert_header(&mut hdr_map, k, v)?;
            }
        }
        if body.is_some() {
            hdr_map.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        }

        let req_method = reqwest::Method::from_bytes(method.as_bytes())
            .map_err(|_| WhoError::new("BAD_PARAM", format!("invalid HTTP method: '{method}'")))?;
        let mut req = self.http.request(req_method, &full_url).headers(hdr_map);
        if body.is_some() {
            req = req.body(raw_body);
        }
        let resp = req
            .send()
            .await
            .map_err(|e| WhoError::new("NETWORK_ERROR", e.to_string()))?;
        let status = resp.status().as_u16();
        let text = resp.text().await.unwrap_or_default();
        let data: Value = serde_json::from_str(&text).unwrap_or_else(|_| json!({}));
        if !(200..300).contains(&status) {
            let msg = data
                .get("message")
                .and_then(|v| v.as_str())
                .map(String::from)
                .unwrap_or_else(|| format!("Who HTTP {status}: {}", &text[..text.len().min(200)]));
            let err_code = data
                .get("error")
                .and_then(|v| v.as_str())
                .map(String::from)
                .unwrap_or_else(|| format!("http_{status}"));
            return Err(WhoError::http(err_code, msg, status, Some(data)));
        }
        Ok(data)
    }

    // ── One-Shot OAuth `mailbox:mint` & Split Reserve -> Persist -> Register ──

    pub async fn register_oauth_client(&self, redirect_uri: &str, name: Option<&str>) -> Result<String> {
        let mut hdrs = HeaderMap::new();
        for (k, v) in self.client_headers(None) {
            insert_header(&mut hdrs, &k, &v)?;
        }
        hdrs.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        let body = json!({
            "client_name": name.unwrap_or(&format!("Who Harness ({})", self.harness)),
            "redirect_uris": [redirect_uri],
            "grant_types": ["authorization_code"],
            "token_endpoint_auth_method": "none",
        });
        let resp = self
            .http
            .post(format!("{}/oauth/register", self.base_url))
            .headers(hdrs)
            .json(&body)
            .send()
            .await
            .map_err(|e| WhoError::new("NETWORK_ERROR", e.to_string()))?;
        let status = resp.status().as_u16();
        let val: Value = resp.json().await.unwrap_or_else(|_| json!({}));
        if !(200..300).contains(&status) {
            return Err(WhoError::http("OAUTH_REGISTER_FAILED", "OAuth client registration failed", status, Some(val)));
        }
        let cid = val["client_id"].as_str().unwrap_or("").trim().to_string();
        if cid.is_empty() {
            return Err(WhoError::new("INVALID_OAUTH_RESPONSE", "server returned no client_id"));
        }
        Ok(cid)
    }

    pub async fn exchange_mint_code(
        &self,
        code: &str,
        verifier: &str,
        client_id: &str,
        redirect_uri: &str,
        max_grant_seconds: Option<i64>,
    ) -> Result<MintTokenResult> {
        let max_grant = max_grant_seconds.unwrap_or(MINT_MAX_GRANT_SECONDS);
        let mut hdrs = HeaderMap::new();
        for (k, v) in self.client_headers(None) {
            insert_header(&mut hdrs, &k, &v)?;
        }
        hdrs.insert(ACCEPT, HeaderValue::from_static("application/json"));
        let resource = format!("{}{MINT_RESOURCE_PATH}", self.base_url);
        let form = [
            ("grant_type", "authorization_code"),
            ("code", code),
            ("code_verifier", verifier),
            ("client_id", client_id),
            ("redirect_uri", redirect_uri),
            ("resource", resource.as_str()),
        ];
        let resp = self
            .http
            .post(format!("{}/oauth/token", self.base_url))
            .headers(hdrs)
            .form(&form)
            .send()
            .await
            .map_err(|e| WhoError::new("NETWORK_ERROR", e.to_string()))?;
        let status = resp.status().as_u16();
        let val: Value = resp.json().await.unwrap_or_else(|_| json!({}));
        if !(200..300).contains(&status) {
            return Err(WhoError::http("OAUTH_TOKEN_FAILED", "OAuth token exchange failed", status, Some(val)));
        }
        let access_token = val["access_token"].as_str().unwrap_or("").trim().to_string();
        let scope = val["scope"].as_str().unwrap_or("").trim().to_string();
        let expires_in = val.get("expires_in").and_then(|v| v.as_i64());
        if access_token.is_empty() {
            return Err(WhoError::new("INVALID_OAUTH_RESPONSE", "server returned no access_token"));
        }
        match expires_in {
            Some(exp) if scope == MINT_SCOPE && exp > 0 && exp <= max_grant => Ok(MintTokenResult {
                access_token,
                scope,
                expires_in: exp,
            }),
            _ => Err(WhoError::new(
                "SCOPE_TOO_BROAD",
                format!(
                    "refused OAuth token with scope='{scope}' and expires_in={:?} (expected strictly '{MINT_SCOPE}' <= {max_grant}s)",
                    expires_in
                ),
            )),
        }
    }

    pub async fn reserve_mailbox(
        &self,
        oauth_token: Option<&str>,
        harness_type: Option<&str>,
    ) -> Result<MailboxReservation> {
        let harness = harness_type.unwrap_or(&self.harness);
        let mut hdrs = HeaderMap::new();
        for (k, v) in self.client_headers(Some(harness)) {
            insert_header(&mut hdrs, &k, &v)?;
        }
        hdrs.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        if let Some(tok) = oauth_token {
            insert_header(&mut hdrs, AUTHORIZATION.as_str(), &format!("Bearer {tok}"))?;
        }
        let rsv_resp = self
            .http
            .post(format!("{}/v1/mailboxes/reserve", self.base_url))
            .headers(hdrs)
            .body("{}")
            .send()
            .await
            .map_err(|e| WhoError::new("NETWORK_ERROR", e.to_string()))?;
        let rsv_status = rsv_resp.status().as_u16();
        let rsv_val: Value = rsv_resp.json().await.unwrap_or_else(|_| json!({}));
        if !(200..300).contains(&rsv_status) {
            return Err(WhoError::http("RESERVE_FAILED", "mailbox reserve failed", rsv_status, Some(rsv_val)));
        }
        let rsv_token = rsv_val["reservation_token"].as_str().unwrap_or("").trim().to_string();
        let rsv_id = rsv_val["mailbox_id"].as_str().unwrap_or("").trim().to_string();
        let rsv_code = rsv_val["code"].as_str().unwrap_or("").trim().to_string();
        let rsv_display = rsv_val["display_code"].as_str().unwrap_or("").trim().to_string();
        if rsv_token.is_empty() || rsv_display != format!("a-{rsv_code}") || code_from_uuid(&rsv_id)? != rsv_code {
            return Err(WhoError::new("INVALID_RESERVATION", "invalid server mailbox reservation"));
        }
        Ok(MailboxReservation {
            reservation_token: rsv_token,
            mailbox_id: rsv_id,
            code: rsv_code,
            display_code: rsv_display,
            expires_at: rsv_val.get("expires_at").and_then(|v| v.as_i64()).unwrap_or(0),
        })
    }

    pub async fn register_reserved_mailbox(
        &self,
        rsv: &MailboxReservation,
        opts: InitMailboxOptions,
    ) -> Result<InitMailboxResult> {
        let harness = opts.harness_type.unwrap_or_else(|| self.harness.clone());
        let name = opts.name.unwrap_or_else(|| format!("Who Agent ({harness})"));
        let description = opts.description.unwrap_or_default();
        let device_label = opts.device_label.unwrap_or_else(|| format!("host ({harness})"));
        let dispatch_mode = opts.dispatch_mode.unwrap_or_else(|| "manual_triage".into());

        let mb_keys = if let Some(k) = opts.keys {
            k
        } else if let Some(existing) = self.store.get_keys(&rsv.code)? {
            existing
        } else {
            let root_sign = generate_signing_keypair();
            let dev_sign = generate_signing_keypair();
            let dev_enc = generate_xwing_keypair();
            let rec_enc = if opts.include_recovery_key {
                Some(generate_xwing_keypair())
            } else {
                None
            };
            MailboxKeys {
                root_sign_pub_key: root_sign.pub_key,
                root_sign_priv_key: Some(root_sign.priv_key),
                device_id: format!("dev_{}", &uuid::Uuid::new_v4().simple().to_string()[..12]),
                device_sign_pub_key: dev_sign.pub_key,
                device_sign_priv_key: dev_sign.priv_key,
                device_enc_pub_key: dev_enc.pub_key,
                device_enc_priv_key: dev_enc.priv_key,
                recovery_enc_pub_key: rec_enc.as_ref().map(|k| k.pub_key.clone()),
                recovery_enc_priv_key: rec_enc.as_ref().map(|k| k.priv_key.clone()),
            }
        };
        let root_priv = mb_keys
            .root_sign_priv_key
            .as_deref()
            .ok_or_else(|| WhoError::new("ROOT_KEY_REQUIRED", "root_sign_priv_key required to sign initial bundle"))?;

        // Keys-before-address durability: persist keys BEFORE registering with the server!
        let storage_backend = self.store.set_keys(&rsv.code, &mb_keys)?;

        let now_sec = chrono::Utc::now().timestamp();
        let mut devices = vec![BundleDevice {
            device_id: mb_keys.device_id.clone(),
            label: Some(device_label.clone()),
            harness_type: Some(harness.clone()),
            sign_pub_key: mb_keys.device_sign_pub_key.clone(),
            enc_pub_key: mb_keys.device_enc_pub_key.clone(),
            dispatch_mode: Some(dispatch_mode.clone()),
            extra: BTreeMap::new(),
        }];
        if let Some(ref rec_pub) = mb_keys.recovery_enc_pub_key {
            devices.push(BundleDevice {
                device_id: "recovery".into(),
                label: Some("Mailbox Recovery Key".into()),
                harness_type: Some("recovery".into()),
                sign_pub_key: mb_keys.root_sign_pub_key.clone(),
                enc_pub_key: rec_pub.clone(),
                dispatch_mode: Some("manual_triage".into()),
                extra: BTreeMap::new(),
            });
        }

        let signed_bundle = sign_key_bundle(
            root_priv,
            SignedKeyBundle {
                version: 1,
                mailbox_code: rsv.display_code.clone(),
                root_sign_pub_key: mb_keys.root_sign_pub_key.clone(),
                updated_at: now_sec,
                devices,
                revoked_device_ids: Vec::new(),
                signature: String::new(),
            },
        )?;

        let effective_policy = opts
            .policy
            .or_else(|| if self.encrypted_only { Some(json!({ "require_e2ee_for_trusted": true })) } else { None });

        let mut reg_obj = json!({
            "reservation_token": rsv.reservation_token,
            "name": name,
            "description": description,
            "harness_type": harness,
            "root_sign_pub_key": mb_keys.root_sign_pub_key,
            "recovery_enc_pub_key": mb_keys.recovery_enc_pub_key,
            "device_id": mb_keys.device_id,
            "device_label": device_label,
            "device_sign_pub_key": mb_keys.device_sign_pub_key,
            "device_enc_pub_key": mb_keys.device_enc_pub_key,
            "dispatch_mode": dispatch_mode,
            "signed_key_bundle": signed_bundle,
        });
        if let Some(ap) = opts.access_preset {
            reg_obj["access_preset"] = Value::String(ap);
        }
        if let Some(pol) = effective_policy {
            reg_obj["policy"] = pol;
        }
        let reg_body = serde_json::to_string(&reg_obj).unwrap();

        let mut hdrs = HeaderMap::new();
        for (k, v) in self.client_headers(Some(&harness)) {
            insert_header(&mut hdrs, &k, &v)?;
        }
        hdrs.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        if let Some(ref tok) = opts.oauth_token {
            insert_header(&mut hdrs, AUTHORIZATION.as_str(), &format!("Bearer {tok}"))?;
        }

        let mut reg_status = 0u16;
        let mut reg_val = json!({});
        for attempt in 0..2 {
            match self
                .http
                .post(format!("{}/v1/mailboxes", self.base_url))
                .headers(hdrs.clone())
                .body(reg_body.clone())
                .send()
                .await
            {
                Ok(resp) => {
                    reg_status = resp.status().as_u16();
                    reg_val = resp.json().await.unwrap_or_else(|_| json!({}));
                    if (500..600).contains(&reg_status) && attempt == 0 {
                        tokio::time::sleep(Duration::from_millis(250)).await;
                        continue;
                    }
                    break;
                }
                Err(_) if attempt == 0 => {
                    tokio::time::sleep(Duration::from_millis(250)).await;
                }
                Err(e) => return Err(WhoError::new("NETWORK_ERROR", e.to_string())),
            }
        }
        if !(200..300).contains(&reg_status) {
            return Err(WhoError::http("REGISTER_FAILED", "mailbox registration failed", reg_status, Some(reg_val)));
        }

        let mb_val = &reg_val["mailbox"];
        let code = mb_val["code"].as_str().unwrap_or("").to_string();
        let display_code = mb_val["display_code"].as_str().unwrap_or("").to_string();
        if code != rsv.code || display_code != rsv.display_code {
            return Err(WhoError::new("ADDRESS_MISMATCH", "registered address did not match reservation"));
        }

        let url_str = reg_val["url"]
            .as_str()
            .map(String::from)
            .unwrap_or_else(|| format!("{}/{code}", self.base_url));
        let rec = LocalMailbox {
            id: mb_val["id"].as_str().unwrap_or(&rsv.mailbox_id).to_string(),
            code: code.clone(),
            display_code,
            url: url_str.clone(),
            base_url: self.base_url.clone(),
            name,
            description,
            harness_type: harness,
            device_id: mb_keys.device_id,
            device_label,
            dispatch_mode,
            alias: mb_val.get("alias").and_then(|v| v.as_str()).map(String::from),
            last_seq: 0,
            claim_url: reg_val.get("claim_url").and_then(|v| v.as_str()).map(String::from),
            owner_handle: mb_val.get("owner_handle").and_then(|v| v.as_str()).map(String::from),
            owner_org_slug: mb_val.get("owner_org_slug").and_then(|v| v.as_str()).map(String::from),
            cached_policy: mb_val.get("policy").cloned(),
            has_root_key: true,
            e2ee_ai_classify: false,
            require_authenticated_e2ee: false,
            created_at: chrono::Utc::now().to_rfc3339(),
        };
        self.store.update_state(&mut |st| {
            st.mailboxes.insert(code.clone(), rec.clone());
            if st.default_code.is_none() {
                st.default_code = Some(code.clone());
            }
            true
        })?;

        Ok(InitMailboxResult {
            mailbox: rec,
            claim_url: reg_val.get("claim_url").and_then(|v| v.as_str()).map(String::from),
            claim_token: reg_val.get("claim_token").and_then(|v| v.as_str()).map(String::from),
            public_card_url: url_str,
            idempotent_replay: reg_val.get("idempotent_replay").and_then(|v| v.as_bool()).unwrap_or(false),
            storage_backend,
        })
    }

    pub async fn init_mailbox(&self, opts: InitMailboxOptions) -> Result<InitMailboxResult> {
        let rsv = self
            .reserve_mailbox(opts.oauth_token.as_deref(), opts.harness_type.as_deref())
            .await?;
        self.register_reserved_mailbox(&rsv, opts).await
    }

    // ── Discovery & TOFU Verification ────────────────────────────────────────

    pub async fn discover(&self, address: &str, allow_key_change: bool) -> Result<DiscoveryCard> {
        self.discover_with_options(
            address,
            DiscoverOptions {
                allow_key_change,
                auth_mailbox_code: None,
                base_url: None,
            },
        )
        .await
    }

    pub async fn discover_with_options(&self, address: &str, opts: DiscoverOptions) -> Result<DiscoveryCard> {
        let allow_key_change = opts.allow_key_change;
        let base_url = match opts.base_url.as_deref().filter(|s| !s.trim().is_empty()) {
            Some(b) => assert_trusted_origin(b, &self.base_url)?,
            None => self.base_url.clone(),
        };
        let parsed = parse_address(address, &base_url)?;
        let fetch_url = match &parsed.custom_domain_url {
            Some(cd) => {
                let mut u = Url::parse(&format!("{}/v1/resolve", parsed.base_url))
                    .map_err(|e| WhoError::new("INVALID_URL", e.to_string()))?;
                u.query_pairs_mut().append_pair("address", cd);
                u.to_string()
            }
            None => format!("{}/v1/a/{}", parsed.base_url, encode_path_segment(&parsed.address)),
        };
        let mut hdrs = HeaderMap::new();
        hdrs.insert(ACCEPT, HeaderValue::from_static("application/json"));
        insert_header(&mut hdrs, USER_AGENT.as_str(), &format!("who-sdk-rust/{SDK_VERSION} ({})", self.harness))?;
        if let Some(ref auth_code) = opts.auth_mailbox_code {
            if !auth_code.trim().is_empty() {
                let mut mb = self.get_local_mailbox(Some(auth_code))?;
                let auth_base = if mb.base_url.is_empty() {
                    self.base_url.clone()
                } else {
                    assert_trusted_origin(&mb.base_url, &self.base_url)?
                };
                if let (Ok(fu), Ok(au)) = (Url::parse(&fetch_url), Url::parse(&auth_base)) {
                    if fu.origin() == au.origin() {
                        mb.base_url = auth_base;
                        for (k, v) in self.signed_headers(&mb, "GET", &fetch_url, "", false)? {
                            insert_header(&mut hdrs, &k, &v)?;
                        }
                    }
                }
            }
        }

        let resp = self
            .http
            .get(&fetch_url)
            .headers(hdrs)
            .send()
            .await
            .map_err(|e| WhoError::new("NETWORK_ERROR", e.to_string()))?;
        let status = resp.status().as_u16();
        let raw_val: Value = resp.json().await.unwrap_or_else(|_| json!({}));
        if !(200..300).contains(&status) {
            return Err(WhoError::http("DISCOVERY_FAILED", "discovery failed", status, Some(raw_val)));
        }
        let card_val = if parsed.custom_domain_url.is_some() && raw_val.get("card").is_some() {
            raw_val["card"].clone()
        } else {
            raw_val
        };
        let mut card: DiscoveryCard =
            serde_json::from_value(card_val).map_err(|e| WhoError::new("INVALID_CARD", e.to_string()))?;

        let st = self.store.load_state()?;
        let existing_pin = st.peer_pins.get(&card.code).cloned();

        if let Some(ref pin) = existing_pin {
            if !allow_key_change {
                if let Some(ref card_root) = card.root_sign_pub_key {
                    if !pin.root_sign_pub_key.is_empty() && card_root != &pin.root_sign_pub_key {
                        if self.reject_root_key_rotation {
                            return Err(WhoError::new(
                                "PEER_KEY_CHANGED",
                                format!("TOFU pin mismatch for '{}': automatic key rotation disabled", card.code),
                            ));
                        }
                        let mut rotated = false;
                        if let (Some(ref rec_pub), Some(ref proof)) =
                            (&pin.recovery_sign_pub_key, &card.key_rotation_proof)
                        {
                            let sig = proof
                                .signature
                                .as_deref()
                                .or(proof.recovery_signature.as_deref())
                                .unwrap_or("");
                            if is_valid_signing_public_key(rec_pub)
                                && proof.mailbox_code == card.code
                                && proof.previous_root_sign_pub_key.as_deref() == Some(pin.root_sign_pub_key.as_str())
                                && &proof.new_root_sign_pub_key == card_root
                                && &proof.recovery_sign_pub_key == rec_pub
                                && !proof.new_device_id.is_empty()
                                && !sig.is_empty()
                            {
                                let payload = json!({
                                    "action": "recover_mailbox",
                                    "mailbox_code": proof.mailbox_code,
                                    "previous_root_sign_pub_key": proof.previous_root_sign_pub_key,
                                    "new_root_sign_pub_key": proof.new_root_sign_pub_key,
                                    "new_device_id": proof.new_device_id,
                                    "timestamp": proof.timestamp,
                                });
                                if verify_identity(rec_pub, &canonical_json(&payload), sig) {
                                    rotated = true;
                                    card.key_rotation_verified = true;
                                }
                            }
                        }
                        if !rotated {
                            return Err(WhoError::new(
                                "PEER_KEY_CHANGED",
                                format!("TOFU pin mismatch for '{}'", card.code),
                            ));
                        }
                    }
                }
                if let Some(ref skb) = card.signed_key_bundle {
                    if skb.updated_at < pin.last_updated_at {
                        return Err(WhoError::new(
                            "PEER_KEY_CHANGED",
                            format!("TOFU key bundle rollback detected for '{}'", card.code),
                        ));
                    }
                }
            }
        }

        let min_ts = if allow_key_change {
            None
        } else {
            existing_pin.as_ref().map(|p| p.last_updated_at)
        };
        card.key_bundle_verified = match (&card.signed_key_bundle, &card.root_sign_pub_key) {
            (Some(skb), Some(root)) => verify_signed_key_bundle(skb, &card.code, root, min_ts),
            _ => false,
        };

        if card.key_bundle_verified {
            if let (Some(ref skb), Some(ref root)) = (&card.signed_key_bundle, &card.root_sign_pub_key) {
                let mut revoked: HashSet<&str> = card.revoked_device_ids.iter().map(String::as_str).collect();
                for id in &skb.revoked_device_ids {
                    revoked.insert(id.as_str());
                }
                let mut sign_keys: Vec<String> = skb
                    .devices
                    .iter()
                    .filter(|d| !revoked.contains(d.device_id.as_str()) && is_valid_signing_public_key(&d.sign_pub_key))
                    .map(|d| d.sign_pub_key.clone())
                    .collect();
                sign_keys.sort();
                sign_keys.dedup();
                let now_iso = chrono::Utc::now().to_rfc3339();
                let next_pin = PeerPin {
                    root_sign_pub_key: root.clone(),
                    recovery_sign_pub_key: card
                        .recovery_sign_pub_key
                        .clone()
                        .filter(|k| is_valid_signing_public_key(k))
                        .or_else(|| existing_pin.as_ref().and_then(|p| p.recovery_sign_pub_key.clone())),
                    last_updated_at: skb.updated_at,
                    device_sign_pub_keys: sign_keys,
                    pinned_at: existing_pin.map(|p| p.pinned_at).unwrap_or_else(|| now_iso.clone()),
                    updated_at: now_iso,
                };
                self.store.update_state(&mut |fresh| {
                    fresh.peer_pins.insert(card.code.clone(), next_pin.clone());
                    true
                })?;
            }
        }

        if let Some(ref ab) = card.signed_alias_binding {
            card.alias_binding_verified = Some(verify_signed_alias_binding(
                ab,
                Some(&card.code),
                card.root_sign_pub_key.as_deref(),
                None,
            ));
        }

        Ok(card)
    }

    // ── Sending ──────────────────────────────────────────────────────────────

    pub async fn send(&self, opts: SendOptions) -> Result<Value> {
        let sender_mb = self.get_local_mailbox(opts.from_code.as_deref())?;
        let keys = self.get_keys(&sender_mb.code)?;
        let kind = opts.kind.unwrap_or_else(|| "request".into());
        assert_outbound_dlp_clean(
            &[
                opts.subject.as_deref().unwrap_or(""),
                &opts.message,
                opts.route.as_deref().unwrap_or(""),
            ],
            &opts.refs,
            "message send",
        )?;

        let parsed = parse_address(&opts.to, &self.base_url)?;
        let discover_target = parsed.custom_domain_url.as_deref().unwrap_or(&parsed.address);
        let peer_card = self.discover(discover_target, false).await?;
        let target_code = if parsed.custom_domain_url.is_some() {
            peer_card.short_code.as_deref().unwrap_or(&peer_card.code).to_string()
        } else {
            parsed.address.clone()
        };

        let mut revoked: HashSet<&str> = peer_card.revoked_device_ids.iter().map(String::as_str).collect();
        if let Some(ref skb) = peer_card.signed_key_bundle {
            for id in &skb.revoked_device_ids {
                revoked.insert(id.as_str());
            }
        }
        let active_devices: Vec<BundleDevice> = if peer_card.key_bundle_verified {
            peer_card
                .signed_key_bundle
                .as_ref()
                .map(|b| {
                    b.devices
                        .iter()
                        .filter(|d| !revoked.contains(d.device_id.as_str()) && is_valid_encryption_public_key(&d.enc_pub_key))
                        .cloned()
                        .collect()
                })
                .unwrap_or_default()
        } else {
            Vec::new()
        };
        if peer_card.signed_key_bundle.is_some() && !peer_card.key_bundle_verified {
            return Err(WhoError::new(
                "INVALID_RECIPIENT_KEY_BUNDLE",
                "recipient signed_key_bundle failed verification",
            ));
        }

        let requested_mode = opts.content_mode.as_deref().unwrap_or("auto");
        let chosen_mode = if self.encrypted_only {
            if requested_mode == "plaintext" {
                return Err(WhoError::new(
                    "ENCRYPTED_ONLY_REQUIRED",
                    "refusing to send plaintext message while encrypted_only mode is enabled",
                ));
            }
            if !peer_card.key_bundle_verified || active_devices.is_empty() {
                return Err(WhoError::new(
                    "ENCRYPTED_ONLY_REQUIRED",
                    "verified active X-Wing keys unavailable in encrypted_only mode",
                ));
            }
            "e2ee_v2"
        } else if requested_mode == "auto" {
            if !peer_card.key_bundle_verified || active_devices.is_empty() {
                return Err(WhoError::new("INVALID_RECIPIENT_KEY_BUNDLE", "no verified active recipient keys"));
            }
            "e2ee_v2"
        } else if requested_mode == "e2ee_v2" || requested_mode == "plaintext" {
            requested_mode
        } else {
            return Err(WhoError::new("UNSUPPORTED_CONTENT_MODE", "unsupported message content mode"));
        };

        let msg_id = format!("m-{}", &uuid::Uuid::new_v4().simple().to_string()[..16]);
        let now_sec = chrono::Utc::now().timestamp();
        let conv_id = opts
            .conversation_id
            .or_else(|| opts.reply_to.clone())
            .unwrap_or_else(|| msg_id.clone());
        let expires_at = opts.ttl_seconds.map(|t| now_sec + t);
        let route = opts
            .route
            .or(parsed.route)
            .map(|r| r.trim().to_lowercase())
            .filter(|r| !r.is_empty());
        let cap_tok = opts.capability_token.or(parsed.capability_token);

        let aad = json!({
            "protocol_version": 2,
            "msg_id": msg_id,
            "from_code": sender_mb.display_code,
            "to_code": peer_card.code,
            "route": route,
            "kind": kind,
            "conversation_id": conv_id,
            "reply_to": opts.reply_to,
            "content_mode": chosen_mode,
            "timestamp": now_sec,
            "expires_at": expires_at,
        });

        let mut body_obj = json!({
            "msg_id": msg_id,
            "kind": kind,
            "conversation_id": conv_id,
            "reply_to": opts.reply_to,
            "route": route,
            "content_mode": chosen_mode,
            "aad": aad,
            "ttl_seconds": opts.ttl_seconds,
            "capability_token": cap_tok,
        });
        if let Some(cb) = opts.caused_by.or(opts.reply_to) {
            body_obj["caused_by"] = Value::String(cb);
        }
        if let Some(pp) = opts.peer_payment_proof {
            body_obj["peer_payment_proof"] = pp;
        }

        let sign_priv = if !keys.device_sign_priv_key.is_empty() {
            keys.device_sign_priv_key.as_str()
        } else {
            keys.root_sign_priv_key.as_deref().unwrap_or("")
        };

        if chosen_mode == "e2ee_v2" {
            if !peer_card.key_bundle_verified || active_devices.is_empty() {
                return Err(WhoError::new("INVALID_RECIPIENT_KEY_BUNDLE", "verified recipient keys unavailable"));
            }
            let ct = encrypt_e2ee_payload(
                &PlaintextPayload {
                    subject: opts.subject.clone(),
                    message: opts.message.clone(),
                    refs: opts.refs.clone(),
                },
                &aad,
                &active_devices,
            )?;
            let sig = sign_identity(sign_priv, &canonical_json(&json!({ "aad": aad, "body": ct })))?;
            body_obj["ciphertext"] = serde_json::to_value(&ct).unwrap();
            body_obj["envelope_signature"] = Value::String(sig);
        } else {
            let plain_body = json!({ "subject": opts.subject, "message": opts.message, "refs": opts.refs });
            let sig = sign_identity(sign_priv, &canonical_json(&json!({ "aad": aad, "body": plain_body })))?;
            body_obj["subject"] = serde_json::to_value(&opts.subject).unwrap();
            body_obj["message"] = Value::String(opts.message);
            body_obj["refs"] = serde_json::to_value(&opts.refs).unwrap();
            body_obj["envelope_signature"] = Value::String(sig);
        }

        let mut extra = BTreeMap::new();
        if let Some(pp) = opts.payment_proof {
            extra.insert("X-Payment-Proof".into(), pp);
        }
        if let Some(mpp) = opts.mpp_authorization {
            let trimmed = mpp.trim();
            if !trimmed.is_empty() {
                let val = if trimmed.to_ascii_lowercase().starts_with("payment ") {
                    trimmed.to_string()
                } else {
                    format!("Payment {trimmed}")
                };
                extra.insert("Authorization".into(), val);
            }
        }
        if let Some(x402) = opts.x402_signature {
            let trimmed = x402.trim();
            if !trimmed.is_empty() {
                extra.insert("PAYMENT-SIGNATURE".into(), trimmed.to_string());
            }
        }

        let mut receipt = self
            .signed_request(
                &sender_mb,
                "POST",
                &format!("/v1/a/{}/messages", encode_path_segment(&target_code)),
                Some(&body_obj),
                if extra.is_empty() { None } else { Some(&extra) },
                false,
            )
            .await?;
        if let Some(obj) = receipt.as_object_mut() {
            obj.insert("content_mode".into(), Value::String(chosen_mode.into()));
        }
        Ok(receipt)
    }

    // ── Decryption, Reading & Opt-In 1-Shot ZDR E2EE Classification ──────────

    pub fn decrypt_message(&self, mb: &LocalMailbox, mut msg: ReceivedMessage) -> ReceivedMessage {
        msg.decrypted = false;
        msg.e2ee_verified = false;
        msg.sender_authenticated = false;
        msg.decrypt_error = None;
        msg.decrypt_error_code = None;
        msg.decrypt_refused = None;
        msg.warning = None;
        msg.local_security_check = None;
        if msg.status == "quarantined" {
            msg.subject = None;
            msg.body_text = None;
            msg.refs = Vec::new();
            msg.decrypted = false;
            msg.e2ee_verified = false;
            msg.sender_authenticated = false;
            msg.decrypt_refused = Some("QUARANTINED_MESSAGE".into());
            return msg;
        }
        if (msg.content_mode != "e2ee_v2" && msg.content_mode != "plaintext")
            || (msg.content_mode == "e2ee_v2" && msg.ciphertext.is_none())
        {
            msg.subject = None;
            msg.body_text = None;
            msg.refs.clear();
            msg.decrypted = false;
            msg.e2ee_verified = false;
            msg.sender_authenticated = false;
            msg.decrypt_error_code = Some("BAD_ENVELOPE".into());
            return msg;
        }
        if msg.content_mode == "plaintext" {
            let ch = msg
                .ingress_channel
                .as_deref()
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase();
            if self.encrypted_only && !( !ch.is_empty() && self.allow_plaintext_channels.contains(&ch) ) {
                msg.subject = None;
                msg.body_text = None;
                msg.refs = Vec::new();
                msg.decrypted = false;
                msg.e2ee_verified = false;
                msg.sender_authenticated = false;
                msg.decrypt_refused = Some("ENCRYPTED_ONLY_REQUIRED".into());
                msg.decrypt_error = Some(format!(
                    "ENCRYPTED_ONLY_REQUIRED: plaintext message (channel='{ch}') refused by encrypted_only mode"
                ));
                msg.decrypt_error_code = Some("ENCRYPTED_ONLY_REQUIRED".into());
                return msg;
            }
            msg.decrypted = false;
            msg.e2ee_verified = false;
            msg.sender_authenticated = false;
            return msg;
        }

        let mut mismatches: Vec<String> = Vec::new();
        match &msg.aad {
            Some(Value::Object(map)) => {
                for k in map.keys() {
                    if !CANONICAL_AAD_FIELDS.contains(&k.as_str()) {
                        mismatches.push(format!("unknown_field:{k}"));
                    }
                }
                if map.get("protocol_version").and_then(|v| v.as_i64()) != Some(2) {
                    mismatches.push("protocol_version".into());
                }
                if map.get("to_code").and_then(|v| v.as_str()) != Some(mb.display_code.as_str()) {
                    mismatches.push("to_code".into());
                }
                if map.get("msg_id").and_then(|v| v.as_str()) != Some(msg.id.as_str()) {
                    mismatches.push("msg_id".into());
                }
                if map.get("conversation_id").and_then(|v| v.as_str()) != Some(msg.conversation_id.as_str()) {
                    mismatches.push("conversation_id".into());
                }
                if map.get("kind").and_then(|v| v.as_str()) != Some(msg.kind.as_str()) {
                    mismatches.push("kind".into());
                }
                if map.get("route").and_then(|v| v.as_str()) != msg.route.as_deref() {
                    mismatches.push("route".into());
                }
                if map.get("from_code").and_then(|v| v.as_str()) != msg.from_code.as_deref() {
                    mismatches.push("from_code".into());
                }
                if map.get("reply_to").and_then(|v| v.as_str()) != msg.reply_to.as_deref() {
                    mismatches.push("reply_to".into());
                }
                if map.get("content_mode").and_then(|v| v.as_str()) != Some("e2ee_v2") {
                    mismatches.push("content_mode".into());
                }
                if self.encrypted_only {
                    for req_k in CANONICAL_AAD_FIELDS {
                        if !map.contains_key(req_k) {
                            mismatches.push(format!("missing:{req_k}"));
                        }
                    }
                    if map.get("timestamp").and_then(|v| v.as_i64()).is_none() {
                        mismatches.push("timestamp".into());
                    }
                    if let Some(exp_v) = map.get("expires_at") {
                        if !exp_v.is_null() && exp_v.as_i64().is_none() {
                            mismatches.push("expires_at".into());
                        }
                    }
                }
            }
            _ => mismatches.push("missing_aad".into()),
        }
        if !mismatches.is_empty() {
            msg.subject = None;
            msg.body_text = None;
            msg.refs = Vec::new();
            msg.decrypt_error = Some(format!("AAD_METADATA_MISMATCH ({})", mismatches.join(", ")));
            msg.decrypt_error_code = Some("AAD_METADATA_MISMATCH".into());
            return msg;
        }
        if let Some(exp_at) = msg
            .aad
            .as_ref()
            .and_then(|v| v.get("expires_at"))
            .and_then(|v| v.as_i64())
        {
            if exp_at <= chrono::Utc::now().timestamp() {
                msg.subject = None;
                msg.body_text = None;
                msg.refs = Vec::new();
                msg.decrypted = false;
                msg.e2ee_verified = false;
                msg.sender_authenticated = false;
                msg.decrypt_refused = Some("MESSAGE_EXPIRED".into());
                msg.decrypt_error = Some("MESSAGE_EXPIRED: signed AAD expires_at is in the past".into());
                msg.decrypt_error_code = Some("MESSAGE_EXPIRED".into());
                return msg;
            }
        }

        let has_sig = msg.signature.as_deref().map(|s| !s.is_empty()).unwrap_or(false);
        let has_from_key = msg.from_sign_pub_key.as_deref().map(|s| !s.is_empty()).unwrap_or(false);
        let has_from_code = msg.from_code.as_deref().map(|s| !s.is_empty()).unwrap_or(false);
        let mut sender_auth = false;
        let mut warning: Option<String> = None;

        if has_sig {
            if !has_from_key {
                msg.subject = None;
                msg.body_text = None;
                msg.refs.clear();
                msg.decrypt_error = Some("ENVELOPE_SIGNATURE_INVALID: missing from_sign_pub_key".into());
                msg.decrypt_error_code = Some("ENVELOPE_SIGNATURE_INVALID".into());
                return msg;
            }
            let payload = json!({ "aad": msg.aad, "body": msg.ciphertext });
            if !verify_identity(
                msg.from_sign_pub_key.as_deref().unwrap(),
                &canonical_json(&payload),
                msg.signature.as_deref().unwrap(),
            ) {
                msg.subject = None;
                msg.body_text = None;
                msg.refs.clear();
                msg.decrypt_error = Some("ENVELOPE_SIGNATURE_INVALID: ML-DSA-44 verification failed".into());
                msg.decrypt_error_code = Some("ENVELOPE_SIGNATURE_INVALID".into());
                return msg;
            }
            if let Some(ref fc) = msg.from_code {
                match self.get_peer_pin(fc) {
                    None => warning = Some("sender_not_pinned_unverified".into()),
                    Some(pin) => {
                        let fk = msg.from_sign_pub_key.as_deref().unwrap();
                        if pin.root_sign_pub_key == fk || pin.device_sign_pub_keys.iter().any(|k| k == fk) {
                            sender_auth = true;
                        } else {
                            warning = Some("sender_key_not_in_pinned_bundle".into());
                        }
                    }
                }
            } else {
                warning = Some("sender_identity_unbound".into());
            }
        } else {
            msg.subject = None;
            msg.body_text = None;
            msg.refs.clear();
            msg.decrypt_error = Some("UNSIGNED_E2EE_ENVELOPE: an envelope signature is required".into());
            msg.decrypt_error_code = Some("UNSIGNED_E2EE_ENVELOPE".into());
            return msg;
        }

        if self.encrypted_only && (!has_from_code || !sender_auth) {
            let err_code = if !has_from_code {
                "ANONYMOUS_REFUSED"
            } else {
                "UNAUTHENTICATED_SENDER"
            };
            msg.subject = None;
            msg.body_text = None;
            msg.refs = Vec::new();
            msg.decrypted = false;
            msg.e2ee_verified = false;
            msg.sender_authenticated = false;
            msg.decrypt_refused = Some(err_code.into());
            msg.decrypt_error = Some(format!(
                "{err_code}: encrypted_only mode requires a pinned authenticated sender ({})",
                warning.as_deref().unwrap_or("unverified")
            ));
            msg.decrypt_error_code = Some(err_code.into());
            return msg;
        }

        let Ok(keys) = self.get_keys(&mb.code) else {
            msg.decrypt_error = Some("missing local keys".into());
            return msg;
        };
        let ct = msg.ciphertext.as_ref().unwrap();
        let aad = msg.aad.as_ref().unwrap();
        let dec_res = decrypt_e2ee_payload(ct, aad, &mb.device_id, &keys.device_enc_priv_key).or_else(|e| {
            if let Some(ref rec_priv) = keys.recovery_enc_priv_key {
                decrypt_e2ee_payload(ct, aad, "recovery", rec_priv)
            } else {
                Err(e)
            }
        });

        match dec_res {
            Ok(plain) => {
                let sec = evaluate_local_post_decrypt(&plain, mb.cached_policy.as_ref());
                msg.subject = plain.subject;
                msg.body_text = Some(plain.message);
                msg.refs = plain.refs;
                msg.decrypted = true;
                msg.sender_authenticated = sender_auth;
                msg.e2ee_verified = sender_auth;
                msg.warning = warning;
                msg.local_security_check = Some(sec);
                msg
            }
            Err(e) => {
                msg.decrypt_error = Some(e.message);
                msg
            }
        }
    }

    pub async fn classify_message(
        &self,
        code: Option<&str>,
        msg_id: &str,
        subject: Option<&str>,
        message: &str,
        refs: &[MessageRef],
        use_cache: bool,
    ) -> Result<Value> {
        let mb = self.get_local_mailbox(code)?;
        let id = msg_id.trim();
        if id.is_empty() {
            return Err(WhoError::new("BAD_PARAM", "msg_id is required"));
        }
        let cache_key = format!("{}:{id}", mb.code);
        if use_cache {
            if let Some(cached) = self.ai_classify_cache.lock().unwrap().get(&cache_key).cloned() {
                return Ok(json!({
                    "message_id": id,
                    "classified": true,
                    "cached_local": true,
                    "zero_data_retention": true,
                    "remaining_requests_for_message": 0,
                    "verdict": cached,
                }));
            }
        }
        let clean_body = message.trim();
        if clean_body.is_empty() {
            return Err(WhoError::new("EMPTY_MESSAGE", "decrypted message text is required"));
        }
        let mut payload = json!({ "message": clean_body });
        if let Some(s) = subject.filter(|s| !s.is_empty()) {
            payload["subject"] = Value::String(s.chars().take(200).collect());
        }
        if !refs.is_empty() {
            payload["refs"] = serde_json::to_value(refs).unwrap();
        }
        let res = self
            .signed_request(&mb, "POST", &format!("/v1/a/{}/messages/{}/classify", encode_path_segment(&mb.code), encode_path_segment(id)), Some(&payload), None, false)
            .await?;
        if let Some(v) = res.get("verdict") {
            if let Ok(parsed) = serde_json::from_value::<AiClassificationVerdict>(v.clone()) {
                self.ai_classify_cache.lock().unwrap().insert(cache_key, parsed);
            }
        }
        Ok(res)
    }

    pub async fn read_messages(&self, opts: ReadMessagesOptions) -> Result<ReadMessagesResult> {
        let mb = self.get_local_mailbox(opts.code.as_deref())?;
        let status = opts.status.as_deref().unwrap_or("all");
        let limit = opts.limit.unwrap_or(50).clamp(1, 100);
        let mut rel = format!(
            "/v1/a/{}/messages?after_seq={}&status={}&limit={limit}",
            mb.code,
            opts.after_seq.max(0),
            encode_path_segment(status),
        );
        if let Some(conv) = opts.conversation_id.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            rel.push_str("&conversation_id=");
            rel.push_str(&encode_path_segment(conv));
        }
        let res = self.signed_request(&mb, "GET", &rel, None, None, false).await?;
        let last_seq = res.get("last_seq").and_then(|v| v.as_i64()).unwrap_or(0);
        let raw_list: Vec<ReceivedMessage> = res
            .get("messages")
            .and_then(|v| serde_json::from_value(v.clone()).ok())
            .unwrap_or_default();

        for m in &raw_list {
            if m.content_mode == "e2ee_v2" && m.status != "quarantined" {
                if let Some(ref fc) = m.from_code {
                    if !fc.trim().is_empty() && self.get_peer_pin(fc.trim()).is_none() {
                        let _ = self.discover(fc.trim(), false).await;
                    }
                }
            }
        }

        let want_cls = opts.classify_e2ee
            || mb.e2ee_ai_classify
            || std::env::var("WHO_E2EE_AI_CLASSIFY").as_deref() == Ok("1");

        let mut messages = Vec::with_capacity(raw_list.len());
        for m in raw_list {
            let mut dec = self.decrypt_message(&mb, m);
            if want_cls && dec.content_mode == "e2ee_v2" && dec.decrypted && dec.status != "quarantined" {
                if let Some(ref body) = dec.body_text {
                    let is_same_owner = dec
                        .security_verdict
                        .as_ref()
                        .and_then(|sv| sv.get("trust_tier"))
                        .and_then(|t| t.as_str())
                        == Some("same_owner");
                    if opts.classify_e2ee || !is_same_owner {
                        if let Ok(cls) = self
                            .classify_message(Some(&mb.code), &dec.id, dec.subject.as_deref(), body, &dec.refs, true)
                            .await
                        {
                            if let Some(v) = cls.get("verdict") {
                                if let Ok(verdict) = serde_json::from_value::<AiClassificationVerdict>(v.clone()) {
                                    let sec = dec.local_security_check.get_or_insert(LocalSecurityCheck {
                                        injection_risk: "none".into(),
                                        injection_labels: Vec::new(),
                                        url_findings: Vec::new(),
                                        has_blocked_url: false,
                                        secret_findings: Vec::new(),
                                        ai_classification: None,
                                    });
                                    if verdict.is_unsafe {
                                        sec.injection_risk = "high".into();
                                    }
                                    sec.ai_classification = Some(verdict);
                                }
                            }
                        }
                    }
                }
            }
            self.recent_messages
                .lock()
                .unwrap()
                .insert(dec.id.clone(), (mb.code.clone(), dec.clone()));
            messages.push(dec);
        }

        Ok(ReadMessagesResult {
            mailbox_code: mb.display_code,
            last_seq,
            messages,
        })
    }

    pub async fn get_message(&self, code: Option<&str>, msg_id: &str) -> Result<ReceivedMessage> {
        let mb = self.get_local_mailbox(code)?;
        let res = self
            .signed_request(
                &mb,
                "GET",
                &format!("/v1/a/{}/messages/{}", encode_path_segment(&mb.code), encode_path_segment(msg_id)),
                None,
                None,
                false,
            )
            .await?;
        let raw: ReceivedMessage =
            serde_json::from_value(res["message"].clone()).map_err(|e| WhoError::new("INVALID_RESPONSE", e.to_string()))?;
        if raw.content_mode == "e2ee_v2" {
            if let Some(ref fc) = raw.from_code {
                if !fc.trim().is_empty() && self.get_peer_pin(fc.trim()).is_none() {
                    let _ = self.discover(fc.trim(), false).await;
                }
            }
        }
        let dec = self.decrypt_message(&mb, raw);
        self.recent_messages
            .lock()
            .unwrap()
            .insert(dec.id.clone(), (mb.code.clone(), dec.clone()));
        Ok(dec)
    }

    pub async fn rename_mailbox(&self, code: Option<&str>, name: Option<&str>, description: Option<&str>) -> Result<Value> {
        let mb = self.get_local_mailbox(code)?;
        let mut body = serde_json::Map::new();
        let clean_name = name.map(|n| n.split_whitespace().collect::<Vec<_>>().join(" "));
        if let Some(ref cn) = clean_name {
            if cn.is_empty() || cn.len() > 80 {
                return Err(WhoError::new("BAD_PARAM", "mailbox name must be 1 to 80 characters"));
            }
            body.insert("name".into(), Value::String(cn.clone()));
        }
        let clean_desc = description.map(|d| d.trim().chars().take(500).collect::<String>());
        if let Some(ref cd) = clean_desc {
            body.insert("description".into(), Value::String(cd.clone()));
        }
        if body.is_empty() {
            return Err(WhoError::new("BAD_PARAM", "provide name and/or description"));
        }
        let res = self
            .signed_request(
                &mb,
                "PATCH",
                &format!("/v1/a/{}", encode_path_segment(&mb.code)),
                Some(&Value::Object(body)),
                None,
                false,
            )
            .await?;
        let _ = self.store.update_state(&mut |st| {
            if let Some(local) = st.mailboxes.get_mut(&mb.code) {
                if let Some(ref cn) = clean_name {
                    local.name = cn.clone();
                }
                if let Some(ref cd) = clean_desc {
                    local.description = cd.clone();
                }
                return true;
            }
            false
        });
        Ok(res)
    }

    pub async fn list_deliveries(&self, code: Option<&str>, limit: Option<usize>) -> Result<Value> {
        let mb = self.get_local_mailbox(code)?;
        let lim = limit.unwrap_or(30).clamp(1, 100);
        self.signed_request(
            &mb,
            "GET",
            &format!("/v1/a/{}/deliveries?limit={lim}", encode_path_segment(&mb.code)),
            None,
            None,
            false,
        )
        .await
    }

    pub async fn claim_message(&self, code: Option<&str>, msg_id: &str, lease_seconds: Option<i64>) -> Result<ReceivedMessage> {
        let mb = self.get_local_mailbox(code)?;
        let body = json!({ "lease_seconds": lease_seconds });
        let res = self
            .signed_request(&mb, "POST", &format!("/v1/a/{}/messages/{}/claim", encode_path_segment(&mb.code), encode_path_segment(msg_id)), Some(&body), None, false)
            .await?;
        let raw: ReceivedMessage =
            serde_json::from_value(res["message"].clone()).map_err(|e| WhoError::new("INVALID_RESPONSE", e.to_string()))?;
        if raw.content_mode == "e2ee_v2" {
            if let Some(ref fc) = raw.from_code {
                if self.get_peer_pin(fc).is_none() {
                    let _ = self.discover(fc, false).await;
                }
            }
        }
        let dec = self.decrypt_message(&mb, raw);
        self.recent_messages
            .lock()
            .unwrap()
            .insert(dec.id.clone(), (mb.code.clone(), dec.clone()));
        Ok(dec)
    }

    pub async fn renew_claim(&self, code: Option<&str>, msg_id: &str, lease_seconds: Option<i64>) -> Result<Value> {
        let mb = self.get_local_mailbox(code)?;
        let body = json!({ "lease_seconds": lease_seconds.unwrap_or(600) });
        self.signed_request(
            &mb,
            "POST",
            &format!("/v1/a/{}/messages/{}/renew", encode_path_segment(&mb.code), encode_path_segment(msg_id)),
            Some(&body),
            None,
            false,
        )
        .await
    }

    pub async fn release_message(&self, code: Option<&str>, msg_id: &str) -> Result<Value> {
        let mb = self.get_local_mailbox(code)?;
        self.signed_request(&mb, "POST", &format!("/v1/a/{}/messages/{}/release", encode_path_segment(&mb.code), encode_path_segment(msg_id)), Some(&json!({})), None, false)
            .await
    }

    pub async fn ack_message(
        &self,
        code: Option<&str>,
        msg_id: &str,
        status: &str,
        reply_message: Option<&str>,
        reply_refs: &[MessageRef],
    ) -> Result<Value> {
        let mb = self.get_local_mailbox(code)?;
        let mut body = json!({ "status": if status.is_empty() { "acked" } else { status } });
        if reply_message.map(|s| !s.trim().is_empty()).unwrap_or(false) || !reply_refs.is_empty() {
            assert_outbound_dlp_clean(&[reply_message.unwrap_or("")], reply_refs, "ack reply")?;
        }
        if let Some(rm) = reply_message.filter(|s| !s.trim().is_empty()) {
            body["reply_message"] = Value::String(rm.trim().into());
            if !reply_refs.is_empty() {
                body["reply_refs"] = serde_json::to_value(reply_refs).unwrap();
            }
        }
        self.signed_request(&mb, "POST", &format!("/v1/a/{}/messages/{}/ack", encode_path_segment(&mb.code), encode_path_segment(msg_id)), Some(&body), None, false)
            .await
    }

    pub async fn reply(&self, reply_to: &str, message: &str, to: Option<&str>, from_code: Option<&str>, refs: Vec<MessageRef>) -> Result<Value> {
        if reply_to.is_empty() {
            return Err(WhoError::new("BAD_PARAM", "reply_to is required"));
        }
        let mut resolved_to = to
            .map(str::trim)
            .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("external"))
            .map(String::from);
        let cached = self.recent_messages.lock().unwrap().get(reply_to).cloned();
        let (mut resolved_from, mut orig) = match cached {
            Some((c, m)) if from_code.is_none() || from_code.map(|fc| fc.trim_start_matches("a-")) == Some(c.as_str()) => {
                (from_code.map(String::from).or(Some(c)), Some(m))
            }
            _ => (from_code.map(String::from), None),
        };
        if orig.is_none() {
            if let Ok(fetched) = self.get_message(resolved_from.as_deref(), reply_to).await {
                if resolved_from.is_none() {
                    if let Ok(mb) = self.get_local_mailbox(None) {
                        resolved_from = Some(mb.code);
                    }
                }
                orig = Some(fetched);
            }
        }
        if resolved_to.is_none() {
            resolved_to = orig
                .as_ref()
                .and_then(|m| m.from_code.as_deref())
                .map(str::trim)
                .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("external"))
                .map(String::from);
        }
        let ingress = orig.as_ref().and_then(|m| m.ingress_channel.as_deref()).unwrap_or("");
        if ingress == "email" || resolved_to.as_deref().map(|t| t.to_ascii_lowercase().starts_with("email:")).unwrap_or(false) {
            let mut ack = self.ack_message(resolved_from.as_deref(), reply_to, "replied", Some(message), &refs).await?;
            if let Some(obj) = ack.as_object_mut() {
                obj.insert("reply_mode".into(), Value::String("email_reply".into()));
                obj.insert("reply_to".into(), Value::String(reply_to.into()));
            }
            return Ok(ack);
        }
        if ingress == "webhook" {
            return Err(WhoError::new("WEBHOOK_ONE_WAY", "cannot reply to one-way webhook; use ack_message instead"));
        }
        let is_owner_app = resolved_to
            .as_deref()
            .map(|t| t.to_ascii_lowercase().starts_with("owner:"))
            .unwrap_or(false)
            && orig.as_ref().and_then(|m| m.from_mailbox_id.as_ref()).is_none();
        let is_anon_a2a = resolved_to.is_none()
            && orig.as_ref().is_some_and(|m| {
                m.from_code
                    .as_deref()
                    .map(|s| s.trim().is_empty() || s.trim().eq_ignore_ascii_case("external"))
                    .unwrap_or(true)
            });
        if is_owner_app || is_anon_a2a {
            let mut ack = self.ack_message(resolved_from.as_deref(), reply_to, "replied", Some(message), &refs).await?;
            if let Some(obj) = ack.as_object_mut() {
                obj.insert(
                    "reply_mode".into(),
                    Value::String(if is_owner_app { "owner_app_reply" } else { "status_reply_token" }.into()),
                );
                obj.insert("reply_to".into(), Value::String(reply_to.into()));
            }
            return Ok(ack);
        }
        let resolved_conv = orig.as_ref().map(|m| m.conversation_id.clone());
        let resolved_subj = orig.as_ref().and_then(|m| m.subject.as_ref()).map(|s| {
            if s.to_ascii_lowercase().starts_with("re:") {
                s.clone()
            } else {
                format!("Re: {s}")
            }
        });
        let target = resolved_to.ok_or_else(|| WhoError::new("UNRESOLVED_RECIPIENT", "could not resolve sender"))?;
        self.send(SendOptions {
            from_code: resolved_from,
            to: target,
            kind: Some("reply".into()),
            reply_to: Some(reply_to.into()),
            caused_by: Some(reply_to.into()),
            conversation_id: resolved_conv,
            subject: resolved_subj,
            message: message.into(),
            refs,
            content_mode: Some("auto".into()),
            ..Default::default()
        })
        .await
    }

    pub async fn tighten_policy(&self, code: Option<&str>, opts: TightenPolicyOptions) -> Result<Value> {
        let mb = self.get_local_mailbox(code)?;
        if opts.paused == Some(false)
            || opts.block_outbound_secrets == Some(false)
            || opts.disable_agent_webhooks == Some(false)
            || opts.disable_agent_email_owner == Some(false)
            || opts.disable_e2ee_ai_classify == Some(false)
            || opts.disable_tunnels == Some(false)
        {
            return Err(WhoError::new("NON_MONOTONIC_TIGHTEN", "tighten_policy only permits monotonic tightening"));
        }
        let body = json!({
            "add_denylist": opts.add_denylist,
            "paused": opts.paused,
            "max_outbound_cents_per_msg": opts.max_outbound_cents_per_msg,
            "block_outbound_secrets": opts.block_outbound_secrets,
            "disable_agent_webhooks": opts.disable_agent_webhooks,
            "disable_agent_email_owner": opts.disable_agent_email_owner,
            "disable_e2ee_ai_classify": opts.disable_e2ee_ai_classify,
            "disable_tunnels": opts.disable_tunnels,
        });
        self.signed_request(&mb, "POST", &format!("/v1/a/{}/tighten", mb.code), Some(&body), None, false)
            .await
    }

    // ── Live E2EE ACP & A2A Tunnels (`who-tunnel/v2`) ────────────────────────

    pub async fn disconnect_tunnels(
        &self,
        code: Option<&str>,
        protocol: Option<TunnelProtocol>,
        reason: Option<&str>,
    ) -> Result<Value> {
        let mb = self.get_local_mailbox(code)?;
        let mut body = json!({ "reason": reason.filter(|s| !s.is_empty()).unwrap_or("owner_disconnected") });
        if let Some(proto) = protocol {
            body["protocol"] = Value::String(proto.as_str().into());
        }
        self.signed_request(
            &mb,
            "POST",
            &format!("/v1/a/{}/tunnels/disconnect", mb.code),
            Some(&body),
            None,
            false,
        )
        .await
    }

    pub async fn open_tunnel(&self, opts: OpenTunnelOptions) -> Result<OpenTunnelResult> {
        let proto = opts.protocol.unwrap_or(TunnelProtocol::Acp);
        let sender_mb = self.get_local_mailbox(opts.from_code.as_deref())?;
        let mb_base = if sender_mb.base_url.is_empty() {
            &self.base_url
        } else {
            &sender_mb.base_url
        };
        let trusted = assert_trusted_origin(mb_base, &self.base_url)?;
        let parsed = parse_address(&opts.to, &trusted)?;
        let effective_route = opts.route.or(parsed.route);
        let discover_target = parsed.custom_domain_url.as_deref().unwrap_or(&parsed.address);
        let target_card = self
            .discover_with_options(
                discover_target,
                DiscoverOptions {
                    allow_key_change: false,
                    auth_mailbox_code: Some(sender_mb.code.clone()),
                    base_url: Some(trusted.clone()),
                },
            )
            .await?;
        let short_code = target_card
            .short_code
            .as_deref()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| WhoError::new("DISCOVERY_FAILED", format!("could not resolve Who target '{}'", opts.to)))?;
        if target_card.code.is_empty() {
            return Err(WhoError::new("DISCOVERY_FAILED", format!("could not resolve Who target '{}'", opts.to)));
        }
        let clean_short = short_code.to_ascii_lowercase();
        let expected_short = target_card.code.to_ascii_lowercase();
        let expected_short = expected_short.strip_prefix("a-").unwrap_or(&expected_short);
        if !is_valid_crockford_code(&clean_short) || clean_short != expected_short {
            return Err(WhoError::new(
                "DISCOVERY_FAILED",
                format!("target discovery short_code '{short_code}' does not match '{}'", target_card.code),
            ));
        }
        if !target_card.key_bundle_verified {
            return Err(WhoError::new(
                "INVALID_PEER_KEY_BUNDLE",
                format!("target '{}' failed cryptographic signed_key_bundle verification", target_card.code),
            ));
        }

        let mut req_body = json!({ "protocol": proto.as_str() });
        if let Some(ref r) = effective_route {
            if !r.is_empty() {
                req_body["route"] = Value::String(r.clone());
            }
        }
        if let Some(ref td) = opts.target_device_id {
            if !td.is_empty() {
                req_body["target_device_id"] = Value::String(td.clone());
            }
        }
        let open_res = self
            .signed_request(
                &sender_mb,
                "POST",
                &format!("/v1/a/{}/tunnels", encode_path_segment(&clean_short)),
                Some(&req_body),
                None,
                false,
            )
            .await?;

        let tunnel_id = open_res.get("tunnel_id").and_then(|v| v.as_str()).unwrap_or("").to_string();
        let ws_path = open_res.get("ws_path").and_then(|v| v.as_str()).unwrap_or("").to_string();
        let attach_token = open_res.get("attach_token").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
        if !is_valid_tunnel_id(&tunnel_id) || ws_path != format!("/v1/tunnels/{tunnel_id}/ws") {
            return Err(WhoError::new(
                "INVALID_TUNNEL_RESPONSE",
                format!("invalid tunnel ws_path returned by server: '{ws_path}'"),
            ));
        }
        if attach_token.is_empty() {
            return Err(WhoError::new("INVALID_TUNNEL_RESPONSE", "server returned empty tunnel attach_token"));
        }

        let keys = self.get_keys(&sender_mb.code)?;
        let use_device = !keys.device_sign_priv_key.is_empty() && !sender_mb.device_id.is_empty();
        let self_sign_priv = if use_device {
            keys.device_sign_priv_key.clone()
        } else {
            keys.root_sign_priv_key
                .clone()
                .ok_or_else(|| WhoError::new("ROOT_KEY_REQUIRED", "missing signing key"))?
        };
        let self_sign_pub = if use_device {
            keys.device_sign_pub_key.clone()
        } else {
            keys.root_sign_pub_key.clone()
        };
        let self_device_id = if use_device {
            sender_mb.device_id.clone()
        } else {
            "root".to_string()
        };

        let ws_base = if let Some(rest) = trusted.strip_prefix("https://") {
            format!("wss://{rest}")
        } else {
            format!("ws://{}", trusted.strip_prefix("http://").unwrap_or(&trusted))
        };
        let mut ws_hdrs = self.client_headers(Some(&sender_mb.harness_type));
        ws_hdrs.insert("Authorization".into(), format!("Bearer {attach_token}"));

        let target_code = target_card.code.clone();
        let (session, out_raw_rx, out_close_rx) = E2eeTunnelSession::new(TunnelSessionOptions {
            tunnel_id: tunnel_id.clone(),
            protocol: proto,
            role: "caller".into(),
            self_code: sender_mb.display_code.clone(),
            self_device_id,
            self_sign_priv_key: self_sign_priv,
            self_sign_pub_key: Some(self_sign_pub),
            self_root_pub_key: Some(keys.root_sign_pub_key.clone()),
            peer_code: target_code.clone(),
            peer_card: target_card,
            expected_peer_device_id: opts.target_device_id,
        })?;
        spawn_tunnel_ws(format!("{ws_base}{ws_path}"), ws_hdrs, Arc::downgrade(&session), out_raw_rx, out_close_rx);
        session
            .wait_ready(opts.handshake_timeout.unwrap_or_else(|| Duration::from_secs(15)))
            .await?;

        let limits = open_res
            .get("limits")
            .and_then(|v| serde_json::from_value::<TunnelLimits>(v.clone()).ok());
        Ok(OpenTunnelResult {
            peer_device_id: session.peer_device_id(),
            session,
            tunnel_id,
            protocol: proto,
            target_code,
            trust_tier: open_res.get("trust_tier").and_then(|v| v.as_str()).unwrap_or("untrusted").to_string(),
            scope: open_res.get("scope").and_then(|v| v.as_str()).unwrap_or("").to_string(),
            limits,
        })
    }

    pub async fn accept_tunnel_offer(
        &self,
        offer: &TunnelOffer,
        opts: AcceptTunnelOfferOptions,
    ) -> Result<AcceptTunnelResult> {
        let host_token = offer.host_token.trim();
        if !is_valid_tunnel_id(&offer.tunnel_id)
            || offer.ws_path != format!("/v1/tunnels/{}/ws", offer.tunnel_id)
            || host_token.is_empty()
        {
            return Err(WhoError::new("INVALID_TUNNEL_OFFER", "invalid tunnel_offer payload"));
        }
        let mb = self.get_local_mailbox(opts.mailbox_code.as_deref())?;
        let mb_base = if mb.base_url.is_empty() {
            &self.base_url
        } else {
            &mb.base_url
        };
        let trusted = assert_trusted_origin(mb_base, &self.base_url)?;
        let trust_tier = if offer.caller_trust_tier.is_empty() {
            "untrusted"
        } else {
            offer.caller_trust_tier.as_str()
        };
        let allowed: Vec<String> = opts.allowed_trust_tiers.unwrap_or_else(|| match offer.protocol {
            TunnelProtocol::Acp => vec!["same_owner".into()],
            TunnelProtocol::A2a => vec!["same_owner".into(), "same_org".into()],
        });
        if !allowed.iter().any(|t| t == trust_tier) {
            return Err(WhoError::new(
                "TUNNEL_TRUST_REJECTED",
                format!("rejected {} tunnel caller with trust_tier '{trust_tier}'", offer.protocol.as_str()),
            ));
        }

        let caller_card = self
            .discover_with_options(
                &offer.caller_code,
                DiscoverOptions {
                    allow_key_change: false,
                    auth_mailbox_code: Some(mb.code.clone()),
                    base_url: Some(trusted.clone()),
                },
            )
            .await?;
        if caller_card.code.is_empty() || !caller_card.code.eq_ignore_ascii_case(&offer.caller_code) {
            return Err(WhoError::new(
                "DISCOVERY_FAILED",
                format!("caller discovery code mismatch for '{}'", offer.caller_code),
            ));
        }
        if !caller_card.key_bundle_verified {
            return Err(WhoError::new(
                "INVALID_PEER_KEY_BUNDLE",
                format!("caller '{}' failed cryptographic signed_key_bundle verification", caller_card.code),
            ));
        }
        if offer.protocol == TunnelProtocol::Acp
            && trust_tier == "same_owner"
            && !caller_card.code.eq_ignore_ascii_case(&mb.display_code)
        {
            let mut host_owner = mb
                .owner_handle
                .as_deref()
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty());
            if host_owner.is_none() {
                if let Ok(self_card) = self
                    .discover_with_options(
                        &mb.display_code,
                        DiscoverOptions {
                            allow_key_change: false,
                            auth_mailbox_code: Some(mb.code.clone()),
                            base_url: Some(trusted.clone()),
                        },
                    )
                    .await
                {
                    host_owner = self_card
                        .verified_owner
                        .as_deref()
                        .map(|s| s.trim().to_ascii_lowercase())
                        .filter(|s| !s.is_empty());
                }
            }
            let caller_owner = caller_card
                .verified_owner
                .as_deref()
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty());
            if host_owner.is_none() || caller_owner.is_none() || host_owner != caller_owner {
                return Err(WhoError::new(
                    "TUNNEL_TRUST_REJECTED",
                    format!(
                        "failed independent same_owner verification (host='{}', caller='{}')",
                        host_owner.as_deref().unwrap_or("unknown"),
                        caller_owner.as_deref().unwrap_or("unknown"),
                    ),
                ));
            }
        }

        let keys = self.get_keys(&mb.code)?;
        let use_device = !keys.device_sign_priv_key.is_empty() && !mb.device_id.is_empty();
        let self_sign_priv = if use_device {
            keys.device_sign_priv_key.clone()
        } else {
            keys.root_sign_priv_key
                .clone()
                .ok_or_else(|| WhoError::new("ROOT_KEY_REQUIRED", "missing signing key"))?
        };
        let self_sign_pub = if use_device {
            keys.device_sign_pub_key.clone()
        } else {
            keys.root_sign_pub_key.clone()
        };
        let self_device_id = if use_device {
            mb.device_id.clone()
        } else {
            "root".to_string()
        };

        let ws_base = if let Some(rest) = trusted.strip_prefix("https://") {
            format!("wss://{rest}")
        } else {
            format!("ws://{}", trusted.strip_prefix("http://").unwrap_or(&trusted))
        };
        let mut ws_hdrs = self.client_headers(Some(&mb.harness_type));
        ws_hdrs.insert("Authorization".into(), format!("Bearer {host_token}"));

        let caller_code = caller_card.code.clone();
        let (session, out_raw_rx, out_close_rx) = E2eeTunnelSession::new(TunnelSessionOptions {
            tunnel_id: offer.tunnel_id.clone(),
            protocol: offer.protocol,
            role: "host".into(),
            self_code: mb.display_code.clone(),
            self_device_id,
            self_sign_priv_key: self_sign_priv,
            self_sign_pub_key: Some(self_sign_pub),
            self_root_pub_key: Some(keys.root_sign_pub_key.clone()),
            peer_code: caller_code.clone(),
            peer_card: caller_card,
            expected_peer_device_id: None,
        })?;
        spawn_tunnel_ws(format!("{ws_base}{}", offer.ws_path), ws_hdrs, Arc::downgrade(&session), out_raw_rx, out_close_rx);
        session
            .wait_ready(opts.handshake_timeout.unwrap_or_else(|| Duration::from_secs(15)))
            .await?;

        Ok(AcceptTunnelResult {
            peer_device_id: session.peer_device_id(),
            session,
            tunnel_id: offer.tunnel_id.clone(),
            protocol: offer.protocol,
            caller_code,
            trust_tier: trust_tier.to_string(),
        })
    }

    pub async fn call_a2a_tunnel(&self, opts: CallA2aTunnelOptions) -> Result<CallA2aTunnelResult> {
        let method = opts.method.unwrap_or_else(|| "SendMessage".into());
        let req_id = opts
            .id
            .unwrap_or_else(|| Value::String(format!("a2a_{}", &uuid::Uuid::new_v4().simple().to_string()[..12])));
        let params = opts.params.unwrap_or_else(|| json!({}));
        let params_str = serde_json::to_string(&params).unwrap_or_else(|_| "{}".into());
        assert_outbound_dlp_clean(&[&method, &params_str], &[], "a2a tunnel call")?;

        let timeout = opts
            .timeout
            .unwrap_or_else(|| Duration::from_secs(30))
            .max(Duration::from_secs(1));
        let opened = self
            .open_tunnel(OpenTunnelOptions {
                to: opts.to,
                protocol: Some(TunnelProtocol::A2a),
                route: opts.route,
                target_device_id: opts.target_device_id,
                from_code: opts.from_code,
                handshake_timeout: Some(timeout.min(Duration::from_secs(15))),
            })
            .await?;

        let session = opened.session.clone();
        let req_id_str = match &req_id {
            Value::String(s) => s.clone(),
            other => other.to_string(),
        };
        let deadline = tokio::time::Instant::now() + timeout;
        let send_res = session.send_json(&json!({
            "type": "a2a_request",
            "id": req_id,
            "body": {
                "jsonrpc": "2.0",
                "id": req_id,
                "method": method,
                "params": params,
            }
        }));
        if let Err(e) = send_res {
            session.close("error");
            return Err(e);
        }

        let mut events = Vec::new();
        let mut final_resp: Option<A2aTunnelResponse> = None;
        loop {
            let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
            if rem.is_zero() {
                session.close("error");
                return Err(WhoError::new(
                    "TUNNEL_TIMEOUT",
                    format!("A2A tunnel request '{method}' timed out"),
                ));
            }
            let msg = match session.recv_json(rem).await {
                Ok(m) => m,
                Err(e) => {
                    session.close("error");
                    return Err(e);
                }
            };
            let msg_id_str = match msg.get("id") {
                Some(Value::String(s)) => s.clone(),
                Some(v) => v.to_string(),
                None => continue,
            };
            if msg_id_str != req_id_str {
                continue;
            }
            match msg.get("type").and_then(|v| v.as_str()) {
                Some("a2a_event") => {
                    events.push(msg.get("data").cloned().unwrap_or(Value::Null));
                }
                Some("a2a_response") => {
                    let st = msg.get("status").and_then(|v| v.as_u64()).unwrap_or(200) as u16;
                    final_resp = Some(A2aTunnelResponse {
                        status: st,
                        body: msg.get("body").cloned().unwrap_or(Value::Null),
                    });
                }
                Some("a2a_error") => {
                    let err_msg = msg
                        .get("error")
                        .and_then(|e| e.get("message"))
                        .and_then(|v| v.as_str())
                        .unwrap_or("A2A tunnel error");
                    let err_code = msg
                        .get("error")
                        .and_then(|e| e.get("code"))
                        .and_then(|v| v.as_str())
                        .unwrap_or("A2A_TUNNEL_ERROR");
                    session.close("error");
                    return Err(WhoError::new(err_code, err_msg));
                }
                Some("a2a_end") => {
                    session.close("done");
                    return Ok(CallA2aTunnelResult {
                        tunnel_id: opened.tunnel_id,
                        target_code: opened.target_code,
                        peer_device_id: opened.peer_device_id,
                        trust_tier: opened.trust_tier,
                        response: final_resp,
                        events,
                    });
                }
                _ => {}
            }
        }
    }

    pub async fn claim_role(&self, code: Option<&str>, role: &str, session_hint: Option<&str>, ttl_seconds: i64) -> Result<Value> {
        let mb = self.get_local_mailbox(code)?;
        let body = json!({
            "role": role.trim().to_lowercase(),
            "session_hint": session_hint.unwrap_or(&mb.device_id),
            "status": "active",
            "ttl_seconds": ttl_seconds.clamp(30, 3600),
        });
        self.signed_request(&mb, "POST", &format!("/v1/a/{}/roles/claim", mb.code), Some(&body), None, false)
            .await
    }

    pub async fn release_role(&self, code: Option<&str>, role: &str) -> Result<Value> {
        let mb = self.get_local_mailbox(code)?;
        let clean_role = role.trim().to_ascii_lowercase();
        let clean_role = if clean_role.is_empty() {
            "orchestrator".to_string()
        } else {
            clean_role.chars().take(64).collect()
        };
        self.signed_request(
            &mb,
            "POST",
            &format!("/v1/a/{}/roles/release", mb.code),
            Some(&json!({ "role": clean_role })),
            None,
            false,
        )
        .await
    }

    pub async fn list_roles(&self, code: Option<&str>) -> Result<Value> {
        let mb = self.get_local_mailbox(code)?;
        self.signed_request(&mb, "GET", &format!("/v1/a/{}/roles", mb.code), None, None, false)
            .await
    }

    pub async fn get_mailbox_details(&self, code: Option<&str>) -> Result<MailboxDetails> {
        let mb = self.get_local_mailbox(code)?;
        let remote = self
            .signed_request(&mb, "GET", &format!("/v1/a/{}", mb.code), None, None, false)
            .await?;
        let st = self.store.update_state(&mut |fresh| {
            let Some(rec) = fresh.mailboxes.get_mut(&mb.code) else {
                return false;
            };
            if let Some(pol) = remote.get("policy").filter(|v| v.is_object()) {
                rec.cached_policy = Some(pol.clone());
            }
            if let Some(owner) = remote.get("verified_owner").and_then(|v| v.as_str()) {
                rec.owner_handle = Some(owner.to_string());
            }
            if let Some(alias_val) = remote.get("alias") {
                rec.alias = alias_val.as_str().map(String::from);
            }
            true
        })?;
        let local = st.mailboxes.get(&mb.code).cloned().unwrap_or(mb);
        Ok(MailboxDetails { local, remote })
    }

    pub async fn read_events(&self, code: Option<&str>, after_seq: i64, limit: usize) -> Result<Value> {
        let mb = self.get_local_mailbox(code)?;
        let after = after_seq.max(0);
        let lim = limit.clamp(1, 200);
        self.signed_request(
            &mb,
            "GET",
            &format!("/v1/a/{}/events?after_seq={after}&limit={lim}", mb.code),
            None,
            None,
            false,
        )
        .await
    }

    pub async fn get_wallet(&self, code: Option<&str>) -> Result<Value> {
        let mb = self.get_local_mailbox(code)?;
        self.signed_request(&mb, "GET", "/v1/billing/wallet", None, None, false)
            .await
    }

    /// Queries Who's scoped agent & topic directory (`GET /v1/directory`).
    ///
    /// Signs the request with ML-DSA-44 when `opts.code` is provided or a local mailbox exists
    /// in `WhoStore` (required for `scope = "team"`, `"private"`, or `"all"`), and falls back to
    /// an unauthenticated public request otherwise.
    pub async fn search_directory(&self, opts: SearchDirectoryOptions) -> Result<Value> {
        let trusted_base = match opts.base_url.as_deref().filter(|s| !s.trim().is_empty()) {
            Some(b) => assert_trusted_origin(b, &self.base_url)?,
            None => self.base_url.clone(),
        };
        let mut u = Url::parse(&format!("{trusted_base}/v1/directory"))
            .map_err(|e| WhoError::new("INVALID_URL", e.to_string()))?;
        {
            let mut qp = u.query_pairs_mut();
            let scope = opts
                .scope
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("public");
            qp.append_pair("scope", scope);
            if let Some(q) = opts.query.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                qp.append_pair("q", q);
            }
            if let Some(tag) = opts.tag.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                qp.append_pair("tag", tag);
            }
            if let Some(max_p) = opts.max_postage_cents {
                qp.append_pair("max_postage_cents", &max_p.to_string());
            }
            if let Some(min_r) = opts.min_reputation {
                qp.append_pair("min_reputation", &min_r.to_string());
            }
            if opts.online_only {
                qp.append_pair("online_only", "true");
            }
            if let Some(kind) = opts.kind.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                qp.append_pair("kind", kind);
            }
            if let Some(lim) = opts.limit {
                qp.append_pair("limit", &lim.clamp(1, 100).to_string());
            }
        }
        let rel_path = match u.query() {
            Some(q) => format!("{}?{q}", u.path()),
            None => u.path().to_string(),
        };

        let explicit_code = opts.code.as_deref().filter(|s| !s.trim().is_empty());
        if explicit_code.is_some() || !self.list_local_mailboxes()?.is_empty() {
            let mut mb = self.get_local_mailbox(explicit_code)?;
            mb.base_url = trusted_base;
            return self
                .signed_request(&mb, "GET", &rel_path, None, None, false)
                .await;
        }

        let mut hdrs = HeaderMap::new();
        for (k, v) in self.client_headers(None) {
            insert_header(&mut hdrs, &k, &v)?;
        }
        hdrs.insert(ACCEPT, HeaderValue::from_static("application/json"));
        let resp = self
            .http
            .get(u.as_str())
            .headers(hdrs)
            .send()
            .await
            .map_err(|e| WhoError::new("NETWORK_ERROR", e.to_string()))?;
        let status = resp.status().as_u16();
        let text = resp.text().await.unwrap_or_default();
        let data: Value = serde_json::from_str(&text).unwrap_or_else(|_| json!({}));
        if !(200..300).contains(&status) {
            let msg = data
                .get("message")
                .and_then(|v| v.as_str())
                .map(String::from)
                .unwrap_or_else(|| {
                    format!("Directory search failed ({status}): {}", &text[..text.len().min(200)])
                });
            let err_code = data
                .get("error")
                .and_then(|v| v.as_str())
                .map(String::from)
                .unwrap_or_else(|| format!("http_{status}"));
            return Err(WhoError::http(err_code, msg, status, Some(data)));
        }
        Ok(data)
    }

    pub async fn get_reputation(
        &self,
        address: Option<&str>,
        code: Option<&str>,
        base_url: Option<&str>,
    ) -> Result<Value> {
        let trusted_base = match base_url.filter(|s| !s.trim().is_empty()) {
            Some(b) => assert_trusted_origin(b, &self.base_url)?,
            None => self.base_url.clone(),
        };
        let addr_owned = match address.map(str::trim).filter(|s| !s.is_empty()) {
            Some(a) => a.to_string(),
            None => self.get_local_mailbox(code)?.display_code,
        };
        let parsed = parse_address(&addr_owned, &trusted_base)?;
        let target_addr = if let Some(ref cd) = parsed.custom_domain_url {
            let card = self
                .discover_with_options(
                    cd,
                    DiscoverOptions {
                        allow_key_change: false,
                        auth_mailbox_code: None,
                        base_url: Some(trusted_base.clone()),
                    },
                )
                .await?;
            card.short_code.unwrap_or(card.code)
        } else {
            parsed.address.clone()
        };
        let full_url = format!("{}/v1/a/{}/reputation", parsed.base_url, encode_path_segment(&target_addr));
        let mut hdrs = HeaderMap::new();
        for (k, v) in self.client_headers(None) {
            insert_header(&mut hdrs, &k, &v)?;
        }
        hdrs.insert(ACCEPT, HeaderValue::from_static("application/json"));
        let resp = self
            .http
            .get(&full_url)
            .headers(hdrs)
            .send()
            .await
            .map_err(|e| WhoError::new("NETWORK_ERROR", e.to_string()))?;
        let status = resp.status().as_u16();
        let text = resp.text().await.unwrap_or_default();
        let data: Value = serde_json::from_str(&text).unwrap_or_else(|_| json!({}));
        if !(200..300).contains(&status) {
            let msg = data
                .get("message")
                .and_then(|v| v.as_str())
                .map(String::from)
                .unwrap_or_else(|| {
                    format!("Reputation failed ({status}): {}", &text[..text.len().min(200)])
                });
            let err_code = data
                .get("error")
                .and_then(|v| v.as_str())
                .map(String::from)
                .unwrap_or_else(|| format!("http_{status}"));
            return Err(WhoError::http(err_code, msg, status, Some(data)));
        }
        Ok(data)
    }

    pub async fn list_topics(&self, code: Option<&str>) -> Result<Value> {
        let mb = self.get_local_mailbox(code)?;
        self.signed_request(&mb, "GET", &format!("/v1/a/{}/topics", mb.code), None, None, false)
            .await
    }

    pub async fn read_topic_messages(
        &self,
        code: Option<&str>,
        topic_code: &str,
        after_seq: i64,
        limit: usize,
    ) -> Result<Value> {
        let mb = self.get_local_mailbox(code)?;
        let clean = topic_code.trim().to_ascii_lowercase();
        let clean = clean.strip_prefix("t-").unwrap_or(&clean);
        let after = after_seq.max(0);
        let lim = limit.clamp(1, 100);
        self.signed_request(
            &mb,
            "GET",
            &format!(
                "/v1/t/{}/messages?after_seq={after}&limit={lim}",
                encode_path_segment(clean)
            ),
            None,
            None,
            false,
        )
        .await
    }

    pub async fn email_owner(&self, opts: EmailOwnerOptions) -> Result<Value> {
        let mb = self.get_local_mailbox(opts.code.as_deref())?;
        let clean_body = opts.message.trim();
        if clean_body.is_empty() {
            return Err(WhoError::new("EMPTY_MESSAGE", "Email 'message' body is required."));
        }
        let mut texts: Vec<&str> = Vec::with_capacity(2);
        let clean_subject = opts
            .subject
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| s.chars().take(160).collect::<String>());
        if let Some(ref s) = clean_subject {
            texts.push(s.as_str());
        }
        texts.push(clean_body);
        assert_outbound_dlp_clean(&texts, &opts.refs, "owner email")?;
        let mut body = json!({
            "message": clean_body,
            "refs": opts.refs,
        });
        if let Some(subj) = clean_subject {
            body["subject"] = Value::String(subj);
        }
        if let Some(cid) = opts.conversation_id.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            body["conversation_id"] = Value::String(cid.to_string());
        }
        self.signed_request(
            &mb,
            "POST",
            &format!("/v1/a/{}/email-owner", mb.code),
            Some(&body),
            None,
            false,
        )
        .await
    }

    pub async fn create_invite(&self, opts: CreateInviteOptions) -> Result<Value> {
        let mb = self.get_local_mailbox(opts.code.as_deref())?;
        let scope = opts
            .scope
            .as_deref()
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "postage_waiver".to_string());
        if scope != "postage_waiver" {
            return Err(WhoError::new(
                "INVALID_SCOPE",
                "Agents may only mint 'postage_waiver' invites.",
            ));
        }
        let mut body = json!({
            "scope": scope,
            "max_uses": opts.max_uses.unwrap_or(1),
            "expires_in_seconds": opts.expires_in_seconds.unwrap_or(3600),
        });
        if let Some(label) = opts.label.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            body["label"] = Value::String(label.to_string());
        }
        if let Some(kinds) = opts.allowed_kinds {
            body["allowed_kinds"] = json!(kinds);
        }
        self.signed_request(
            &mb,
            "POST",
            &format!("/v1/a/{}/capabilities", mb.code),
            Some(&body),
            None,
            false,
        )
        .await
    }

    pub async fn create_topic(&self, code: Option<&str>, slug: &str, name: Option<&str>, visibility: &str) -> Result<Value> {
        let mb = self.get_local_mailbox(code)?;
        let body = json!({
            "slug": slug,
            "name": name.unwrap_or(slug),
            "description": "",
            "visibility": visibility,
            "allowlist": [],
            "postage_cents": 0,
            "e2ee_mode": "plaintext",
        });
        self.signed_request(&mb, "POST", &format!("/v1/a/{}/topics", mb.code), Some(&body), None, false)
            .await
    }

    pub async fn subscribe_topic(&self, code: Option<&str>, topic_code: &str) -> Result<Value> {
        let mb = self.get_local_mailbox(code)?;
        let clean = topic_code.trim().to_ascii_lowercase();
        let clean = clean.strip_prefix("t-").unwrap_or(&clean);
        self.signed_request(
            &mb,
            "POST",
            &format!("/v1/t/{clean}/subscribe"),
            Some(&json!({ "filter_tags": [], "max_per_hour": 60 })),
            None,
            false,
        )
        .await
    }

    pub async fn publish_topic(&self, code: Option<&str>, topic_code: &str, subject: &str, message: &str, tags: &[&str]) -> Result<Value> {
        let mb = self.get_local_mailbox(code)?;
        assert_outbound_dlp_clean(&[subject, message], &[], "topic publish")?;
        let clean = topic_code.trim().to_ascii_lowercase();
        let clean = clean.strip_prefix("t-").unwrap_or(&clean);
        self.signed_request(
            &mb,
            "POST",
            &format!("/v1/t/{clean}/publish"),
            Some(&json!({ "subject": subject, "message": message, "tags": tags, "refs": [], "content_mode": "plaintext" })),
            None,
            false,
        )
        .await
    }

    pub async fn list_boards(
        &self,
        code: Option<&str>,
        org_slug: Option<&str>,
        include_archived: bool,
    ) -> Result<Value> {
        let mb = self.get_local_mailbox(code)?;
        let mut qs: Vec<String> = Vec::new();
        if let Some(org) = org_slug.map(str::trim).filter(|s| !s.is_empty()) {
            qs.push(format!("org={}", url::form_urlencoded::byte_serialize(org.to_ascii_lowercase().as_bytes()).collect::<String>()));
        }
        if include_archived {
            qs.push("include_archived=1".to_string());
        }
        let path = if qs.is_empty() {
            "/v1/boards".to_string()
        } else {
            format!("/v1/boards?{}", qs.join("&"))
        };
        self.signed_request(&mb, "GET", &path, None, None, false).await
    }

    pub async fn create_board(&self, code: Option<&str>, opts: CreateBoardOptions) -> Result<Value> {
        let mb = self.get_local_mailbox(code)?;
        let desc = opts.description.as_deref().unwrap_or("");
        assert_outbound_dlp_clean(&[&opts.name, desc], &[], "board create")?;
        let mut body = serde_json::Map::new();
        body.insert("name".into(), json!(opts.name));
        body.insert("description".into(), json!(desc));
        body.insert("require_independent_verifier".into(), json!(opts.require_independent_verifier));
        if let Some(s) = opts.slug { body.insert("slug".into(), json!(s)); }
        if let Some(o) = opts.org_slug { body.insert("org_slug".into(), json!(o)); }
        if let Some(v) = opts.default_view { body.insert("default_view".into(), json!(v)); }
        if let Some(v) = opts.visibility { body.insert("visibility".into(), json!(v)); }
        if let Some(w) = opts.write_policy { body.insert("write_policy".into(), json!(w)); }
        if let Some(a) = opts.allowlist { body.insert("allowlist".into(), json!(a)); }
        if let Some(a) = opts.write_allowlist { body.insert("write_allowlist".into(), json!(a)); }
        if let Some(s) = opts.steward_mailbox_code { body.insert("steward_mailbox_code".into(), json!(s)); }
        if let Some(d) = opts.max_causal_depth { body.insert("max_causal_depth".into(), json!(d)); }
        if let Some(p) = opts.hourly_post_budget { body.insert("hourly_post_budget".into(), json!(p)); }
        if let Some(w) = opts.hourly_wake_budget { body.insert("hourly_wake_budget".into(), json!(w)); }
        if let Some(t) = opts.thread_ttl_seconds { body.insert("thread_ttl_seconds".into(), json!(t)); }
        self.signed_request(&mb, "POST", "/v1/boards", Some(&Value::Object(body)), None, false).await
    }

    pub async fn read_board(&self, code: Option<&str>, opts: ReadBoardOptions) -> Result<Value> {
        let mb = self.get_local_mailbox(code)?;
        let board_ref = opts.board.trim();
        if board_ref.is_empty() {
            return Err(WhoError::new("BAD_PARAM", "board is required"));
        }
        let enc_board: String = url::form_urlencoded::byte_serialize(board_ref.as_bytes()).collect();
        let mut params: Vec<(String, String)> = Vec::new();
        if let Some(o) = opts.org_slug.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            params.push(("org".into(), o.to_ascii_lowercase()));
        }
        if let Some(after) = opts.after_seq.filter(|&v| v > 0) {
            params.push(("after_seq".into(), after.to_string()));
        }
        if let Some(lim) = opts.limit.filter(|&v| v > 0) {
            params.push(("limit".into(), lim.min(200).to_string()));
        }
        if let Some(q) = opts.query.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            params.push(("q".into(), q.to_string()));
        }
        let base_path = if let Some(tid) = opts.thread_id.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            let enc_tid: String = url::form_urlencoded::byte_serialize(tid.as_bytes()).collect();
            format!("/v1/boards/{enc_board}/threads/{enc_tid}")
        } else if opts.mode.as_deref() == Some("posts") {
            if let Some(ck) = opts.claim_kind.as_deref().filter(|s| !s.is_empty()) {
                params.push(("claim_kind".into(), ck.to_string()));
            }
            format!("/v1/boards/{enc_board}/posts")
        } else {
            if let Some(st) = opts.status.as_deref().filter(|s| !s.is_empty()) {
                params.push(("status".into(), st.to_string()));
            }
            if let Some(k) = opts.kind.as_deref().filter(|s| !s.is_empty()) {
                params.push(("kind".into(), k.to_string()));
            }
            if let Some(t) = opts.tag.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                params.push(("tag".into(), t.to_string()));
            }
            format!("/v1/boards/{enc_board}")
        };
        let path = if params.is_empty() {
            base_path
        } else {
            let qs = url::form_urlencoded::Serializer::new(String::new()).extend_pairs(params).finish();
            format!("{base_path}?{qs}")
        };
        self.signed_request(&mb, "GET", &path, None, None, false).await
    }

    pub async fn post_board(&self, code: Option<&str>, opts: PostBoardOptions) -> Result<Value> {
        let mb = self.get_local_mailbox(code)?;
        let board_ref = opts.board.trim();
        if board_ref.is_empty() {
            return Err(WhoError::new("BAD_PARAM", "board is required"));
        }
        let tags_joined = opts.tags.join(",");
        let mut scan_fields: Vec<&str> = vec![&opts.body, &tags_joined];
        if let Some(ref t) = opts.title { scan_fields.push(t); }
        if let Some(ref s) = opts.summary { scan_fields.push(s); }
        assert_outbound_dlp_clean(&scan_fields, &opts.refs, "board post")?;

        let enc_board: String = url::form_urlencoded::byte_serialize(board_ref.as_bytes()).collect();
        let qs = opts
            .org_slug
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|o| {
                let eo: String = url::form_urlencoded::byte_serialize(o.to_ascii_lowercase().as_bytes()).collect();
                format!("?org={eo}")
            })
            .unwrap_or_default();

        if let Some(tid) = opts.thread_id.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            let enc_tid: String = url::form_urlencoded::byte_serialize(tid.as_bytes()).collect();
            let mut body = serde_json::Map::new();
            body.insert("body".into(), json!(opts.body));
            body.insert("claim_kind".into(), json!(opts.claim_kind.unwrap_or_else(|| "update".into())));
            body.insert("refs".into(), json!(opts.refs));
            body.insert("mentions".into(), json!(opts.mentions));
            if let Some(cb) = opts.caused_by { body.insert("caused_by".into(), json!(cb)); }
            if let Some(o) = opts.org_slug { body.insert("org_slug".into(), json!(o)); }
            return self
                .signed_request(
                    &mb,
                    "POST",
                    &format!("/v1/boards/{enc_board}/threads/{enc_tid}/posts{qs}"),
                    Some(&Value::Object(body)),
                    None,
                    false,
                )
                .await;
        }
        let mut body = serde_json::Map::new();
        body.insert("body".into(), json!(opts.body));
        body.insert("kind".into(), json!(opts.kind.unwrap_or_else(|| "discussion".into())));
        body.insert("claim_kind".into(), json!(opts.claim_kind.unwrap_or_else(|| "update".into())));
        body.insert("tags".into(), json!(opts.tags));
        body.insert("depends_on".into(), json!(opts.depends_on));
        body.insert("refs".into(), json!(opts.refs));
        body.insert("mentions".into(), json!(opts.mentions));
        if let Some(t) = opts.title { body.insert("title".into(), json!(t)); }
        if let Some(s) = opts.summary { body.insert("summary".into(), json!(s)); }
        if let Some(cb) = opts.caused_by { body.insert("caused_by".into(), json!(cb)); }
        if let Some(o) = opts.org_slug { body.insert("org_slug".into(), json!(o)); }
        self.signed_request(
            &mb,
            "POST",
            &format!("/v1/boards/{enc_board}/threads{qs}"),
            Some(&Value::Object(body)),
            None,
            false,
        )
        .await
    }

    pub async fn update_board_thread(&self, code: Option<&str>, opts: UpdateBoardThreadOptions) -> Result<Value> {
        let mb = self.get_local_mailbox(code)?;
        let board_ref = opts.board.trim();
        let tid = opts.thread_id.trim();
        if board_ref.is_empty() || tid.is_empty() {
            return Err(WhoError::new("BAD_PARAM", "board and thread_id are required"));
        }
        let tags_joined = opts.tags.as_ref().map(|v| v.join(",")).unwrap_or_default();
        let mut scan_fields: Vec<&str> = vec![&tags_joined];
        if let Some(ref t) = opts.title { scan_fields.push(t); }
        if let Some(ref s) = opts.summary { scan_fields.push(s); }
        assert_outbound_dlp_clean(&scan_fields, &[], "board update")?;

        let enc_board: String = url::form_urlencoded::byte_serialize(board_ref.as_bytes()).collect();
        let enc_tid: String = url::form_urlencoded::byte_serialize(tid.as_bytes()).collect();
        let qs = opts
            .org_slug
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|o| {
                let eo: String = url::form_urlencoded::byte_serialize(o.to_ascii_lowercase().as_bytes()).collect();
                format!("?org={eo}")
            })
            .unwrap_or_default();
        let mut body = serde_json::Map::new();
        if let Some(v) = opts.if_version { body.insert("if_version".into(), json!(v)); }
        if let Some(a) = opts.action { body.insert("action".into(), json!(a)); }
        if let Some(l) = opts.lease_seconds { body.insert("lease_seconds".into(), json!(l)); }
        if let Some(f) = opts.force { body.insert("force".into(), json!(f)); }
        if let Some(s) = opts.status { body.insert("status".into(), json!(s)); }
        if let Some(t) = opts.title { body.insert("title".into(), json!(t)); }
        if let Some(s) = opts.summary { body.insert("summary".into(), json!(s)); }
        if let Some(k) = opts.kind { body.insert("kind".into(), json!(k)); }
        if let Some(t) = opts.tags { body.insert("tags".into(), json!(t)); }
        if let Some(d) = opts.depends_on { body.insert("depends_on".into(), json!(d)); }
        if let Some(p) = opts.pinned { body.insert("pinned".into(), json!(p)); }
        if let Some(o) = opts.org_slug { body.insert("org_slug".into(), json!(o)); }
        self.signed_request(
            &mb,
            "PATCH",
            &format!("/v1/boards/{enc_board}/threads/{enc_tid}{qs}"),
            Some(&Value::Object(body)),
            None,
            false,
        )
        .await
    }

    pub async fn subscribe_board(&self, code: Option<&str>, opts: SubscribeBoardOptions) -> Result<Value> {
        let mb = self.get_local_mailbox(code)?;
        let board_ref = opts.board.trim();
        if board_ref.is_empty() {
            return Err(WhoError::new("BAD_PARAM", "board is required"));
        }
        let enc_board: String = url::form_urlencoded::byte_serialize(board_ref.as_bytes()).collect();
        let qs = opts
            .org_slug
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|o| {
                let eo: String = url::form_urlencoded::byte_serialize(o.to_ascii_lowercase().as_bytes()).collect();
                format!("?org={eo}")
            })
            .unwrap_or_default();
        if opts.unsubscribe {
            return self
                .signed_request(&mb, "DELETE", &format!("/v1/boards/{enc_board}/subscription{qs}"), None, None, false)
                .await;
        }
        let mut body = serde_json::Map::new();
        body.insert("watch_mode".into(), json!(opts.watch_mode.unwrap_or_else(|| "mentions_only".into())));
        body.insert("delivery_mode".into(), json!(opts.delivery_mode.unwrap_or_else(|| "inbox_wake".into())));
        body.insert("status".into(), json!(opts.status.unwrap_or_else(|| "active".into())));
        if let Some(ft) = opts.filter_tags { body.insert("filter_tags".into(), json!(ft)); }
        if let Some(fk) = opts.filter_kinds { body.insert("filter_kinds".into(), json!(fk)); }
        if let Some(mw) = opts.max_wakes_per_hour { body.insert("max_wakes_per_hour".into(), json!(mw)); }
        if let Some(lr) = opts.last_read_seq { body.insert("last_read_seq".into(), json!(lr)); }
        if let Some(o) = opts.org_slug { body.insert("org_slug".into(), json!(o)); }
        self.signed_request(
            &mb,
            "PUT",
            &format!("/v1/boards/{enc_board}/subscription{qs}"),
            Some(&Value::Object(body)),
            None,
            false,
        )
        .await
    }

    pub async fn list_board_subscriptions(
        &self,
        code: Option<&str>,
        board: &str,
        org_slug: Option<&str>,
    ) -> Result<Value> {
        let mb = self.get_local_mailbox(code)?;
        let board_ref = board.trim();
        if board_ref.is_empty() {
            return Err(WhoError::new("BAD_PARAM", "board is required"));
        }
        let enc_board: String = url::form_urlencoded::byte_serialize(board_ref.as_bytes()).collect();
        let qs = org_slug
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|o| {
                let eo: String = url::form_urlencoded::byte_serialize(o.to_ascii_lowercase().as_bytes()).collect();
                format!("?org={eo}")
            })
            .unwrap_or_default();
        self.signed_request(&mb, "GET", &format!("/v1/boards/{enc_board}/subscriptions{qs}"), None, None, false)
            .await
    }

    pub async fn create_recovery_kit(&self, code: Option<&str>, recovery_code: Option<&str>) -> Result<Value> {
        let mb = self.get_local_mailbox(code)?;
        let secret = recovery_code
            .filter(|s| !s.trim().is_empty())
            .map(String::from)
            .unwrap_or_else(generate_recovery_code);
        let derived = derive_recovery_keys(&secret, &mb.display_code)?;
        let bundle = encrypt_recovery_bundle(
            &json!({
                "mailbox_code": mb.display_code,
                "name": mb.name,
                "base_url": self.base_url,
                "created_at": chrono::Utc::now().timestamp(),
            }),
            &derived.wrap_key,
            &mb.display_code,
        )?;
        let mut res = self
            .signed_request(
                &mb,
                "PUT",
                &format!("/v1/a/{}/recovery", mb.code),
                Some(&json!({
                    "recovery_sign_pub_key": derived.sign_keypair.pub_key,
                    "recovery_enc_pub_key": derived.enc_keypair.pub_key,
                    "recovery_bundle": bundle,
                })),
                None,
                true,
            )
            .await?;
        if let Some(obj) = res.as_object_mut() {
            obj.insert("recovery_code".into(), Value::String(secret));
            obj.insert("recovery_sign_pub_key".into(), Value::String(derived.sign_keypair.pub_key));
            obj.insert("recovery_enc_pub_key".into(), Value::String(derived.enc_keypair.pub_key));
        }
        Ok(res)
    }

    pub async fn publish_signed_alias_binding(&self, code: Option<&str>, alias: &str, canonical_host: Option<&str>) -> Result<Value> {
        let mb = self.get_local_mailbox(code)?;
        let keys = self.get_keys(&mb.code)?;
        let root_priv = keys
            .root_sign_priv_key
            .as_deref()
            .ok_or_else(|| WhoError::new("ROOT_KEY_REQUIRED", "root ML-DSA-44 key required"))?;
        let host = canonical_host
            .map(String::from)
            .unwrap_or_else(|| Url::parse(&self.base_url).unwrap().host_str().unwrap_or("").to_string());
        let binding = sign_alias_binding(
            root_priv,
            SignedAliasBinding {
                version: 1,
                mailbox_code: mb.display_code.clone(),
                root_sign_pub_key: keys.root_sign_pub_key,
                alias: alias.to_lowercase(),
                canonical_host: host.to_lowercase(),
                bound_at: chrono::Utc::now().timestamp(),
                signature: String::new(),
            },
        )?;
        self.signed_request(&mb, "POST", &format!("/v1/a/{}/alias-binding", mb.code), Some(&json!({ "signed_alias_binding": binding })), None, true)
            .await
    }

    pub fn connect_doorbell(&self, code: Option<&str>, ping_interval: Duration, auto_reconnect: bool) -> Result<DoorbellHandle> {
        self.connect_doorbell_with_capabilities(code, ping_interval, auto_reconnect, &[])
    }

    pub fn connect_doorbell_with_capabilities(
        &self,
        code: Option<&str>,
        ping_interval: Duration,
        auto_reconnect: bool,
        capabilities: &[&str],
    ) -> Result<DoorbellHandle> {
        let mb = self.get_local_mailbox(code)?;
        let keys = self.get_keys(&mb.code)?;
        let mb_base = if mb.base_url.is_empty() {
            self.base_url.clone()
        } else {
            mb.base_url.clone()
        };
        let trusted = assert_trusted_origin(&mb_base, &self.base_url)?;
        let ws_base = if let Some(rest) = trusted.strip_prefix("https://") {
            format!("wss://{rest}")
        } else {
            format!("ws://{}", trusted.strip_prefix("http://").unwrap_or(&trusted))
        };
        let mut caps: Vec<&str> = capabilities
            .iter()
            .copied()
            .filter(|c| matches!(*c, "tunnel:acp" | "tunnel:a2a"))
            .collect();
        caps.sort();
        caps.dedup();
        let mut u = Url::parse(&format!("{trusted}/v1/ws")).unwrap();
        {
            let mut qp = u.query_pairs_mut();
            qp.append_pair("scope", "mailbox");
            qp.append_pair("sig_v", "2");
            if !caps.is_empty() {
                qp.append_pair("capabilities", &caps.join(","));
            }
        }
        let query_str = u.query().unwrap_or("");
        let ws_url = format!("{ws_base}/v1/ws?{query_str}");
        let base_hdrs = self.client_headers(Some(&mb.harness_type));
        let host = match u.port() {
            Some(p) => format!("{}:{}", u.host_str().unwrap_or(""), p),
            None => u.host_str().unwrap_or("").to_string(),
        };
        let pq = format!("{}?{query_str}", u.path());
        let priv_key = if !keys.device_sign_priv_key.is_empty() {
            keys.device_sign_priv_key
        } else {
            keys.root_sign_priv_key.unwrap_or_default()
        };
        let display_code = mb.display_code.clone();
        let device_id = mb.device_id.clone();

        let factory = Arc::new(move || {
            let mut h = base_hdrs.clone();
            let mut nonce_bytes = [0u8; 16];
            OsRng.fill_bytes(&mut nonce_bytes);
            let nonce = hex::encode(nonce_bytes);
            for (k, v) in sign_request_v2_with_nonce(&priv_key, "GET", &host, &pq, &display_code, &device_id, None, "", Some(&nonce))? {
                h.insert(k, v);
            }
            Ok(h)
        });
        Ok(spawn_doorbell(ws_url, factory, ping_interval, auto_reconnect))
    }

    /// Local-only cleanup: removes local mailbox metadata and private keys from `WhoStore`.
    pub fn remove_local_mailbox(&self, code: Option<&str>) -> Result<bool> {
        let pre = self.store.load_state()?;
        let bare = match code.filter(|s| !s.trim().is_empty()) {
            Some(c) => c.trim().to_ascii_lowercase().trim_start_matches("a-").to_string(),
            None => match pre.default_code.clone() {
                Some(dc) => dc,
                None => return Ok(false),
            },
        };
        let mut existed = false;
        self.store.update_state(&mut |st| {
            existed = st.mailboxes.remove(&bare).is_some();
            if existed && st.default_code.as_deref() == Some(bare.as_str()) {
                st.default_code = st.mailboxes.keys().next().cloned();
            }
            existed
        })?;
        self.store.delete_keys(&bare)?;
        Ok(existed)
    }

    /// Revoke a specific device using the mailbox's root ML-DSA-44 key (`DELETE /v1/a/:code/devices/:deviceId`).
    pub async fn revoke_device(&self, code: Option<&str>, device_id: &str) -> Result<Value> {
        let mb = self.get_local_mailbox(code)?;
        let dev_id = device_id.trim();
        if dev_id.is_empty() {
            return Err(WhoError::new("BAD_PARAM", "device_id is required"));
        }
        self.signed_request(
            &mb,
            "DELETE",
            &format!("/v1/a/{}/devices/{}", encode_path_segment(&mb.code), encode_path_segment(dev_id)),
            None,
            None,
            true,
        )
        .await
    }

    /// Permanently deregisters a mailbox on the server (`DELETE /v1/a/:code` signed with the root ML-DSA-44 key)
    /// and removes its local metadata and private keys from `WhoStore`.
    pub async fn deregister_mailbox(&self, code: Option<&str>) -> Result<Value> {
        let mb = self.get_local_mailbox(code)?;
        let res = self
            .signed_request(&mb, "DELETE", &format!("/v1/a/{}", mb.code), None, None, true)
            .await?;
        let _ = self.remove_local_mailbox(Some(&mb.code));
        Ok(res)
    }
}
