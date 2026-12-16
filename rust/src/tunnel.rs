use base64::engine::general_purpose::STANDARD as B64_STD;
use base64::Engine;
use futures_util::{SinkExt, StreamExt};
use rand::RngCore;
use regex::Regex;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::sync::atomic::{compiler_fence, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, watch, Notify};
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::header::{HeaderName, HeaderValue};
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;
use tokio_tungstenite::tungstenite::protocol::{CloseFrame, WebSocketConfig};
use tokio_tungstenite::tungstenite::Message;
use url::Url;

use crate::crypto::{
    aes_gcm_decrypt, aes_gcm_encrypt, b64u_decode, b64u_encode, canonical_json,
    derive_signing_public_key, generate_xwing_keypair, hkdf_sha256_32, is_valid_signing_public_key,
    open_tunnel_secret, seal_tunnel_secret, sign_identity, verify_identity, verify_signed_key_bundle,
};
use crate::error::{Result, WhoError};
use crate::types::{DiscoveryCard, KeyPair, TunnelProtocol};

pub const TUNNEL_PROTOCOL_VERSION: u64 = 2;
pub const MAX_TUNNEL_PLAINTEXT_BYTES: usize = 256 * 1024;
pub const MAX_TUNNEL_MESSAGE_BYTES: usize = 4 * 1024 * 1024;
pub const CHUNK_RAW_BYTES: usize = 180 * 1024;
pub const MAX_CHUNKS_PER_MESSAGE: usize = 32;
pub const MAX_INFLIGHT_CHUNK_BUFFERS: usize = 4;
pub const CHUNK_BUFFER_TTL_SECS: u64 = 60;
pub const MAX_GCM_SEQ: u64 = 0xFFFF_FFFF;
const MAX_TUNNEL_QUEUE_ITEMS: usize = 512;

pub(crate) fn is_valid_tunnel_id(id: &str) -> bool {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^tun_[A-Za-z0-9_-]{12,64}$").unwrap())
        .is_match(id)
}

pub fn truncate_utf8_reason(reason: &str, max_bytes: usize) -> String {
    if reason.len() <= max_bytes {
        return reason.to_string();
    }
    let mut end = max_bytes;
    while end > 0 && !reason.is_char_boundary(end) {
        end -= 1;
    }
    reason[..end].to_string()
}

#[derive(Debug, Clone)]
pub struct TunnelHandshakeParams<'a> {
    pub tunnel_id: &'a str,
    pub protocol: TunnelProtocol,
    pub role: &'a str,
    pub self_code: &'a str,
    pub peer_code: &'a str,
    pub device_id: &'a str,
    pub self_root_pub: &'a str,
    pub peer_root_pub: &'a str,
    pub self_sign_pub: &'a str,
    pub eph_pub: &'a str,
    pub recipient_eph_pub: &'a str,
}

pub fn build_tunnel_handshake_transcript(p: &TunnelHandshakeParams<'_>) -> String {
    let dev_id = if p.device_id.is_empty() {
        "root"
    } else {
        p.device_id
    };
    canonical_json(&json!({
        "v": TUNNEL_PROTOCOL_VERSION,
        "kind": "who-tunnel/v2/handshake",
        "tunnel_id": p.tunnel_id,
        "protocol": p.protocol.as_str(),
        "role": p.role,
        "self_code": p.self_code.to_ascii_lowercase(),
        "peer_code": p.peer_code.to_ascii_lowercase(),
        "device_id": dev_id,
        "self_root_pub": p.self_root_pub,
        "peer_root_pub": p.peer_root_pub,
        "self_sign_pub": p.self_sign_pub,
        "eph_pub": p.eph_pub,
        "recipient_ephemeral": p.recipient_eph_pub,
    }))
}

pub fn lookup_peer_tunnel_verify_key(
    peer_card: &DiscoveryCard,
    device_id: &str,
    expected_peer_code: Option<&str>,
) -> Option<String> {
    let card_code = peer_card.code.trim();
    if card_code.is_empty() {
        return None;
    }
    if let Some(exp) = expected_peer_code {
        if !card_code.eq_ignore_ascii_case(exp) {
            return None;
        }
    }
    let root_pub = peer_card.root_sign_pub_key.as_deref()?;
    if !is_valid_signing_public_key(root_pub) {
        return None;
    }
    let bundle = peer_card.signed_key_bundle.as_ref()?;
    if !verify_signed_key_bundle(bundle, card_code, root_pub, None) {
        return None;
    }
    let mut revoked: HashSet<&str> = peer_card
        .revoked_device_ids
        .iter()
        .map(String::as_str)
        .collect();
    for id in &bundle.revoked_device_ids {
        revoked.insert(id.as_str());
    }
    if !device_id.is_empty() && revoked.contains(device_id) {
        return None;
    }
    if device_id.is_empty() || device_id == "root" {
        return Some(root_pub.to_string());
    }
    for dev in &bundle.devices {
        if dev.device_id == device_id && is_valid_signing_public_key(&dev.sign_pub_key) {
            return Some(dev.sign_pub_key.clone());
        }
    }
    None
}

#[derive(Debug, Clone)]
pub struct TunnelKeyDeriveParams<'a> {
    pub shared_secret: &'a [u8; 32],
    pub tunnel_id: &'a str,
    pub protocol: TunnelProtocol,
    pub caller_code: &'a str,
    pub host_code: &'a str,
    pub caller_root_pub: &'a str,
    pub host_root_pub: &'a str,
    pub caller_device_id: &'a str,
    pub host_device_id: &'a str,
    pub caller_sign_pub: &'a str,
    pub host_sign_pub: &'a str,
    pub caller_eph_pub: &'a str,
    pub host_eph_pub: &'a str,
}

pub fn derive_tunnel_directional_keys(
    p: &TunnelKeyDeriveParams<'_>,
) -> Result<([u8; 32], [u8; 32], [u8; 32])> {
    let caller_dev = if p.caller_device_id.is_empty() {
        "root"
    } else {
        p.caller_device_id
    };
    let host_dev = if p.host_device_id.is_empty() {
        "root"
    } else {
        p.host_device_id
    };
    let salt_payload = canonical_json(&json!({
        "v": TUNNEL_PROTOCOL_VERSION,
        "tunnel_id": p.tunnel_id,
        "protocol": p.protocol.as_str(),
        "caller_code": p.caller_code.to_ascii_lowercase(),
        "host_code": p.host_code.to_ascii_lowercase(),
        "caller_root_pub": p.caller_root_pub,
        "host_root_pub": p.host_root_pub,
        "caller_device_id": caller_dev,
        "host_device_id": host_dev,
        "caller_sign_pub": p.caller_sign_pub,
        "host_sign_pub": p.host_sign_pub,
        "caller_eph_pub": p.caller_eph_pub,
        "host_eph_pub": p.host_eph_pub,
    }));
    let digest = Sha256::digest(salt_payload.as_bytes());
    let mut salt = [0u8; 32];
    salt.copy_from_slice(&digest);
    let c2h_key = hkdf_sha256_32(p.shared_secret, &salt, b"who-tunnel/v2/c2h")?;
    let h2c_key = hkdf_sha256_32(p.shared_secret, &salt, b"who-tunnel/v2/h2c")?;
    Ok((salt, c2h_key, h2c_key))
}

pub fn make_tunnel_nonce(direction: &str, seq: u64) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    if direction == "c2h" {
        nonce[..4].copy_from_slice(b"c2h\0");
    } else {
        nonce[..4].copy_from_slice(b"h2c\0");
    }
    nonce[4..].copy_from_slice(&seq.to_be_bytes());
    nonce
}

pub fn make_tunnel_aad(tunnel_id: &str, direction: &str, seq: u64) -> Vec<u8> {
    format!("who-tunnel/v2|{tunnel_id}|{direction}|{seq}").into_bytes()
}

pub fn encrypt_tunnel_frame(
    key: &[u8; 32],
    tunnel_id: &str,
    direction: &str,
    seq: u64,
    plain: &[u8],
) -> Result<(String, String)> {
    let nonce = make_tunnel_nonce(direction, seq);
    let aad = make_tunnel_aad(tunnel_id, direction, seq);
    let sealed = aes_gcm_encrypt(key, &nonce, plain, &aad)?;
    if sealed.len() < 16 {
        return Err(WhoError::new("TUNNEL_ENCRYPT_FAILED", "invalid GCM output length"));
    }
    let split = sealed.len() - 16;
    Ok((b64u_encode(&sealed[..split]), b64u_encode(&sealed[split..])))
}

pub fn decrypt_tunnel_frame(
    key: &[u8; 32],
    tunnel_id: &str,
    direction: &str,
    seq: u64,
    ct_b64u: &str,
    tag_b64u: &str,
) -> Result<Vec<u8>> {
    let ct = b64u_decode(ct_b64u)?;
    let tag = b64u_decode(tag_b64u)?;
    if tag.len() != 16 {
        return Err(WhoError::new("TUNNEL_DECRYPT_FAILED", "invalid GCM auth tag length"));
    }
    let nonce = make_tunnel_nonce(direction, seq);
    let aad = make_tunnel_aad(tunnel_id, direction, seq);
    let mut combined = Vec::with_capacity(ct.len() + 16);
    combined.extend_from_slice(&ct);
    combined.extend_from_slice(&tag);
    aes_gcm_decrypt(key, &nonce, &combined, &aad)
        .map_err(|e| WhoError::new("TUNNEL_DECRYPT_FAILED", format!("GCM authentication failed: {}", e.message)))
}

pub fn is_loopback_url(raw_url: &str) -> bool {
    let Ok(u) = Url::parse(raw_url) else {
        return false;
    };
    if u.scheme() != "http" && u.scheme() != "https" {
        return false;
    }
    if !u.username().is_empty() || u.password().is_some() {
        return false;
    }
    let Some(host) = u.host_str() else {
        return false;
    };
    let norm = host.trim_matches(|c| c == '[' || c == ']').to_ascii_lowercase();
    matches!(norm.as_str(), "localhost" | "127.0.0.1" | "::1")
}

#[derive(Debug, Clone, PartialEq)]
pub enum AcpFilterResult {
    Forward(Value),
    RejectToHost(Value),
    Drop,
}

pub fn filter_acp_message(msg: &Value, direction: &str, strip_client_fs_terminal: bool) -> AcpFilterResult {
    if !strip_client_fs_terminal {
        return AcpFilterResult::Forward(msg.clone());
    }
    let Some(obj) = msg.as_object() else {
        return AcpFilterResult::Drop;
    };
    let method_raw = obj.get("method").and_then(|v| v.as_str()).unwrap_or("");
    let method = method_raw.trim().to_ascii_lowercase();
    if direction == "caller_to_host" && method == "initialize" {
        let mut cloned = msg.clone();
        if let Some(params) = cloned.get_mut("params").and_then(|v| v.as_object_mut()) {
            for key in ["clientCapabilities", "client_capabilities"] {
                if let Some(caps) = params.get_mut(key).and_then(|v| v.as_object_mut()) {
                    caps.remove("fs");
                    caps.remove("terminal");
                }
            }
        }
        return AcpFilterResult::Forward(cloned);
    }
    if direction == "host_to_caller" && (method.starts_with("fs/") || method.starts_with("terminal/")) {
        if let Some(id_val) = obj.get("id") {
            if !id_val.is_null() {
                return AcpFilterResult::RejectToHost(json!({
                    "jsonrpc": "2.0",
                    "id": id_val,
                    "error": {
                        "code": -32601,
                        "message": format!("ACP client capability '{}' is disabled by Who tunnel policy.", method_raw.trim()),
                    }
                }));
            }
        }
        return AcpFilterResult::Drop;
    }
    AcpFilterResult::Forward(msg.clone())
}

#[derive(Debug, Clone)]
pub struct TunnelSessionOptions {
    pub tunnel_id: String,
    pub protocol: TunnelProtocol,
    pub role: String,
    pub self_code: String,
    pub self_device_id: String,
    pub self_sign_priv_key: String,
    pub self_sign_pub_key: Option<String>,
    pub self_root_pub_key: Option<String>,
    pub peer_code: String,
    pub peer_card: DiscoveryCard,
    pub expected_peer_device_id: Option<String>,
}

struct ChunkAssembly {
    total: usize,
    parts: Vec<Option<Vec<u8>>>,
    received: usize,
    bytes: usize,
    created_at: Instant,
}

struct TunnelInner {
    eph: Option<KeyPair>,
    handshake_sent: bool,
    ready: bool,
    closed: bool,
    ready_err: Option<WhoError>,
    send_key: Option<[u8; 32]>,
    recv_key: Option<[u8; 32]>,
    send_seq: u64,
    recv_seq: u64,
    peer_device_id: Option<String>,
    chunk_buffers: HashMap<String, ChunkAssembly>,
    chunk_order: VecDeque<String>,
    in_text_queue: VecDeque<String>,
    in_json_queue: VecDeque<Value>,
}

/// Mutually authenticated, forward-secret E2EE tunnel session (`who-tunnel/v2`).
pub struct E2eeTunnelSession {
    pub tunnel_id: String,
    pub protocol: TunnelProtocol,
    pub role: String,
    pub self_code: String,
    pub self_device_id: String,
    self_sign_priv_key: String,
    self_sign_pub_key: String,
    self_root_pub_key: String,
    pub peer_code: String,
    peer_card: DiscoveryCard,
    expected_peer_device_id: Option<String>,
    send_dir: &'static str,
    recv_dir: &'static str,

    inner: Mutex<TunnelInner>,
    out_raw_tx: mpsc::UnboundedSender<String>,
    out_close_tx: mpsc::UnboundedSender<(u16, String)>,
    in_text_notify: Notify,
    in_json_notify: Notify,
    ready_tx: watch::Sender<bool>,
    ready_rx: watch::Receiver<bool>,
    close_tx: watch::Sender<bool>,
    close_rx: watch::Receiver<bool>,
}

impl Drop for E2eeTunnelSession {
    fn drop(&mut self) {
        if let Ok(mut g) = self.inner.lock() {
            if let Some(ref mut k) = g.send_key {
                k.fill(0);
            }
            if let Some(ref mut k) = g.recv_key {
                k.fill(0);
            }
            compiler_fence(Ordering::SeqCst);
            g.send_key = None;
            g.recv_key = None;
            g.closed = true;
        }
        let _ = self.out_close_tx.send((1000, "dropped".to_string()));
    }
}

impl E2eeTunnelSession {
    pub fn new(
        opts: TunnelSessionOptions,
    ) -> Result<(
        Arc<Self>,
        mpsc::UnboundedReceiver<String>,
        mpsc::UnboundedReceiver<(u16, String)>,
    )> {
        if opts.role != "caller" && opts.role != "host" {
            return Err(WhoError::new("BAD_PARAM", format!("invalid tunnel role: {}", opts.role)));
        }
        let dev_id = if opts.self_device_id.is_empty() {
            "root".to_string()
        } else {
            opts.self_device_id
        };
        let self_sign_pub = match opts.self_sign_pub_key.filter(|s| !s.is_empty()) {
            Some(s) => s,
            None => derive_signing_public_key(&opts.self_sign_priv_key)?,
        };
        let self_root_pub = opts
            .self_root_pub_key
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| if dev_id == "root" { self_sign_pub.clone() } else { String::new() });

        let (send_dir, recv_dir) = if opts.role == "caller" {
            ("c2h", "h2c")
        } else {
            ("h2c", "c2h")
        };

        let (out_raw_tx, out_raw_rx) = mpsc::unbounded_channel();
        let (out_close_tx, out_close_rx) = mpsc::unbounded_channel();
        let (ready_tx, ready_rx) = watch::channel(false);
        let (close_tx, close_rx) = watch::channel(false);

        let eph = (opts.role == "host").then(generate_xwing_keypair);
        let session = Arc::new(Self {
            tunnel_id: opts.tunnel_id,
            protocol: opts.protocol,
            role: opts.role,
            self_code: opts.self_code.to_ascii_lowercase(),
            self_device_id: dev_id,
            self_sign_priv_key: opts.self_sign_priv_key,
            self_sign_pub_key: self_sign_pub,
            self_root_pub_key: self_root_pub,
            peer_code: opts.peer_code.to_ascii_lowercase(),
            peer_card: opts.peer_card,
            expected_peer_device_id: opts.expected_peer_device_id.filter(|s| !s.is_empty()),
            send_dir,
            recv_dir,
            inner: Mutex::new(TunnelInner {
                eph,
                handshake_sent: false,
                ready: false,
                closed: false,
                ready_err: None,
                send_key: None,
                recv_key: None,
                send_seq: 0,
                recv_seq: 0,
                peer_device_id: None,
                chunk_buffers: HashMap::new(),
                chunk_order: VecDeque::new(),
                in_text_queue: VecDeque::new(),
                in_json_queue: VecDeque::new(),
            }),
            out_raw_tx,
            out_close_tx,
            in_text_notify: Notify::new(),
            in_json_notify: Notify::new(),
            ready_tx,
            ready_rx,
            close_tx,
            close_rx,
        });
        Ok((session, out_raw_rx, out_close_rx))
    }

    pub fn is_ready(&self) -> bool {
        self.inner.lock().unwrap().ready
    }

    pub fn is_closed(&self) -> bool {
        self.inner.lock().unwrap().closed
    }

    pub fn peer_device_id(&self) -> Option<String> {
        self.inner.lock().unwrap().peer_device_id.clone()
    }

    pub async fn wait_ready(&self, timeout: Duration) -> Result<()> {
        let mut rx = self.ready_rx.clone();
        if !*rx.borrow() {
            let waited = tokio::time::timeout(timeout, async {
                loop {
                    if *rx.borrow() {
                        break;
                    }
                    if rx.changed().await.is_err() {
                        break;
                    }
                }
            })
            .await;
            if waited.is_err() {
                let err = WhoError::new(
                    "TUNNEL_HANDSHAKE_TIMEOUT",
                    format!("tunnel '{}' E2EE handshake timed out", self.tunnel_id),
                );
                self.fail_handshake(err.clone());
                return Err(err);
            }
        }
        let g = self.inner.lock().unwrap();
        if let Some(ref e) = g.ready_err {
            return Err(e.clone());
        }
        if g.ready {
            Ok(())
        } else {
            Err(WhoError::new("TUNNEL_CLOSED", "tunnel closed before handshake completed"))
        }
    }

    pub async fn recv_text(&self, timeout: Duration) -> Result<String> {
        let mut close_rx = self.close_rx.clone();
        let fut = async {
            loop {
                let notified = self.in_text_notify.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                {
                    let mut g = self.inner.lock().unwrap();
                    if let Some(s) = g.in_text_queue.pop_front() {
                        return Ok(s);
                    }
                    if g.closed {
                        return Err(g
                            .ready_err
                            .clone()
                            .unwrap_or_else(|| WhoError::new("TUNNEL_CLOSED", "tunnel closed before message arrived")));
                    }
                }
                tokio::select! {
                    biased;
                    _ = notified => {}
                    _ = close_rx.changed() => {}
                }
            }
        };
        match tokio::time::timeout(timeout, fut).await {
            Ok(res) => res,
            Err(_) => Err(WhoError::new("TUNNEL_TIMEOUT", "tunnel receive timed out")),
        }
    }

    pub async fn recv_json(&self, timeout: Duration) -> Result<Value> {
        let mut close_rx = self.close_rx.clone();
        let fut = async {
            loop {
                let notified = self.in_json_notify.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                {
                    let mut g = self.inner.lock().unwrap();
                    if let Some(v) = g.in_json_queue.pop_front() {
                        return Ok(v);
                    }
                    if g.closed {
                        return Err(g
                            .ready_err
                            .clone()
                            .unwrap_or_else(|| WhoError::new("TUNNEL_CLOSED", "tunnel closed before JSON frame arrived")));
                    }
                }
                tokio::select! {
                    biased;
                    _ = notified => {}
                    _ = close_rx.changed() => {}
                }
            }
        };
        match tokio::time::timeout(timeout, fut).await {
            Ok(res) => res,
            Err(_) => Err(WhoError::new("TUNNEL_TIMEOUT", "tunnel JSON receive timed out")),
        }
    }

    fn send_handshake_if_needed(&self) {
        let eph_pub = {
            let mut g = self.inner.lock().unwrap();
            if self.role != "host" || g.handshake_sent || g.closed {
                return;
            }
            let Some(pub_k) = g.eph.as_ref().map(|e| e.pub_key.clone()) else {
                return;
            };
            g.handshake_sent = true;
            pub_k
        };
        if let Err(err) = self.send_signed_handshake(&eph_pub, "") {
            self.fail_handshake(err);
        }
    }

    fn send_signed_handshake(&self, eph_pub: &str, recipient_eph_pub: &str) -> Result<()> {
        let Some(peer_root) = self.peer_card.root_sign_pub_key.as_deref().filter(|key| is_valid_signing_public_key(key)) else {
            return Err(WhoError::new("INVALID_PEER_KEY_BUNDLE", "invalid peer root signing key"));
        };
        let transcript = build_tunnel_handshake_transcript(&TunnelHandshakeParams {
            tunnel_id: &self.tunnel_id,
            protocol: self.protocol,
            role: &self.role,
            self_code: &self.self_code,
            peer_code: &self.peer_code,
            device_id: &self.self_device_id,
            self_root_pub: &self.self_root_pub_key,
            peer_root_pub: peer_root,
            self_sign_pub: &self.self_sign_pub_key,
            eph_pub,
            recipient_eph_pub,
        });
        let sig = sign_identity(&self.self_sign_priv_key, &transcript)?;
        let wire = json!({
            "type": "tunnel_handshake",
            "v": TUNNEL_PROTOCOL_VERSION,
            "tunnel_id": self.tunnel_id,
            "protocol": self.protocol.as_str(),
            "role": self.role,
            "self_code": self.self_code,
            "peer_code": self.peer_code,
            "device_id": self.self_device_id,
            "eph_pub": eph_pub,
            "sig": sig,
        });
        self.out_raw_tx.send(wire.to_string())
            .map_err(|_| WhoError::new("TUNNEL_CLOSED", "tunnel transport unavailable"))
    }

    pub fn handle_raw_message(&self, raw: &str) {
        if raw == "pong" || self.is_closed() {
            return;
        }
        let Ok(msg) = serde_json::from_str::<Value>(raw) else {
            return;
        };
        let Some(mtype) = msg.get("type").and_then(|v| v.as_str()) else {
            return;
        };
        match mtype {
            "tunnel_attached" => {
                if msg.get("peer_connected").and_then(|v| v.as_bool()) == Some(true) {
                    self.send_handshake_if_needed();
                }
            }
            "tunnel_ready" => {
                self.send_handshake_if_needed();
            }
            "tunnel_close" => {
                let reason = msg.get("reason").and_then(|v| v.as_str()).unwrap_or("peer_closed");
                self.handle_transport_close(1000, reason);
            }
            "tunnel_handshake" => self.handle_peer_handshake(&msg),
            "tunnel_frame" => self.handle_encrypted_frame(&msg),
            _ => {}
        }
    }

    fn handle_peer_handshake(&self, msg: &Value) {
        if self.is_ready() {
            return;
        }
        self.send_handshake_if_needed();
        let host_ephemeral = {
            let g = self.inner.lock().unwrap();
            if g.closed || g.ready {
                return;
            }
            g.eph.clone()
        };

        let expected_peer_role = if self.role == "caller" { "host" } else { "caller" };
        let peer_eph_pub = msg.get("eph_pub").and_then(|v| v.as_str()).unwrap_or("");
        let sig = msg.get("sig").and_then(|v| v.as_str()).unwrap_or("");
        let valid_params = msg.get("v").and_then(|v| v.as_u64()) == Some(TUNNEL_PROTOCOL_VERSION)
            && msg.get("tunnel_id").and_then(|v| v.as_str()) == Some(self.tunnel_id.as_str())
            && msg.get("protocol").and_then(|v| v.as_str()) == Some(self.protocol.as_str())
            && msg.get("role").and_then(|v| v.as_str()) == Some(expected_peer_role)
            && msg.get("self_code").and_then(|v| v.as_str()).map(|s| s.eq_ignore_ascii_case(&self.peer_code)) == Some(true)
            && msg.get("peer_code").and_then(|v| v.as_str()).map(|s| s.eq_ignore_ascii_case(&self.self_code)) == Some(true)
            && !peer_eph_pub.is_empty()
            && !sig.is_empty();
        if !valid_params {
            self.fail_handshake(WhoError::new(
                "TUNNEL_HANDSHAKE_FAILED",
                "peer tunnel handshake parameters failed validation",
            ));
            return;
        }

        let peer_device_id = msg
            .get("device_id")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .unwrap_or("root");
        if let Some(ref exp_dev) = self.expected_peer_device_id {
            if peer_device_id != exp_dev {
                self.fail_handshake(WhoError::new(
                    "PEER_DEVICE_MISMATCH",
                    format!("peer attached with device '{peer_device_id}', expected pinned target device '{exp_dev}'"),
                ));
                return;
            }
        }

        let Some(verify_pub) = lookup_peer_tunnel_verify_key(&self.peer_card, peer_device_id, Some(&self.peer_code)) else {
            self.fail_handshake(WhoError::new(
                "INVALID_PEER_KEY_BUNDLE",
                format!("peer device '{peer_device_id}' is missing, unverified, or revoked for '{}'", self.peer_code),
            ));
            return;
        };
        let Some(peer_root_pub) = self.peer_card.root_sign_pub_key.as_deref() else {
            self.fail_handshake(WhoError::new("INVALID_PEER_KEY_BUNDLE", "missing peer root_sign_pub_key"));
            return;
        };

        let transcript = build_tunnel_handshake_transcript(&TunnelHandshakeParams {
            tunnel_id: &self.tunnel_id,
            protocol: self.protocol,
            role: expected_peer_role,
            self_code: &self.peer_code,
            peer_code: &self.self_code,
            device_id: peer_device_id,
            self_root_pub: peer_root_pub,
            peer_root_pub: &self.self_root_pub_key,
            self_sign_pub: &verify_pub,
            eph_pub: peer_eph_pub,
            recipient_eph_pub: host_ephemeral.as_ref().map(|key| key.pub_key.as_str()).unwrap_or(""),
        });
        if !verify_identity(&verify_pub, &transcript, sig) {
            self.fail_handshake(WhoError::new(
                "TUNNEL_SIGNATURE_INVALID",
                format!("peer ML-DSA-44 tunnel handshake signature invalid for '{}'", self.peer_code),
            ));
            return;
        }

        let exchange = if self.role == "caller" {
            seal_tunnel_secret(peer_eph_pub)
        } else if let Some(key) = host_ephemeral {
            open_tunnel_secret(&key.priv_key, peer_eph_pub).map(|secret| (key.pub_key, secret))
        } else {
            Err(WhoError::new("TUNNEL_HANDSHAKE_FAILED", "host ephemeral key unavailable"))
        };
        let (eph_pub, mut shared) = match exchange {
            Ok(result) => result,
            Err(e) => {
                self.fail_handshake(e);
                return;
            }
        };
        let params = if self.role == "caller" {
            TunnelKeyDeriveParams {
                shared_secret: &shared,
                tunnel_id: &self.tunnel_id,
                protocol: self.protocol,
                caller_code: &self.self_code,
                host_code: &self.peer_code,
                caller_root_pub: &self.self_root_pub_key,
                host_root_pub: peer_root_pub,
                caller_device_id: &self.self_device_id,
                host_device_id: peer_device_id,
                caller_sign_pub: &self.self_sign_pub_key,
                host_sign_pub: &verify_pub,
                caller_eph_pub: &eph_pub,
                host_eph_pub: peer_eph_pub,
            }
        } else {
            TunnelKeyDeriveParams {
                shared_secret: &shared,
                tunnel_id: &self.tunnel_id,
                protocol: self.protocol,
                caller_code: &self.peer_code,
                host_code: &self.self_code,
                caller_root_pub: peer_root_pub,
                host_root_pub: &self.self_root_pub_key,
                caller_device_id: peer_device_id,
                host_device_id: &self.self_device_id,
                caller_sign_pub: &verify_pub,
                host_sign_pub: &self.self_sign_pub_key,
                caller_eph_pub: peer_eph_pub,
                host_eph_pub: &eph_pub,
            }
        };
        let derive_res = derive_tunnel_directional_keys(&params);
        shared.fill(0);
        std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
        let (_salt, c2h_key, h2c_key) = match derive_res {
            Ok(k) => k,
            Err(e) => {
                self.fail_handshake(e);
                return;
            }
        };
        {
            let mut g = self.inner.lock().unwrap();
            if g.closed || g.ready {
                return;
            }
            g.eph = None;
            if self.role == "caller" {
                if let Err(err) = self.send_signed_handshake(&eph_pub, peer_eph_pub) {
                    drop(g);
                    self.fail_handshake(err);
                    return;
                }
                g.send_key = Some(c2h_key);
                g.recv_key = Some(h2c_key);
            } else {
                g.send_key = Some(h2c_key);
                g.recv_key = Some(c2h_key);
            }
            g.peer_device_id = Some(peer_device_id.to_string());
            g.ready = true;
        }
        let _ = self.ready_tx.send(true);
    }

    fn handle_encrypted_frame(&self, msg: &Value) {
        let (recv_key, recv_seq) = {
            let g = self.inner.lock().unwrap();
            if !g.ready || g.recv_key.is_none() {
                drop(g);
                self.fail_runtime(WhoError::new(
                    "TUNNEL_NOT_READY",
                    "received encrypted tunnel frame before E2EE handshake completed",
                ));
                return;
            }
            if g.recv_seq >= MAX_GCM_SEQ {
                drop(g);
                self.fail_runtime(WhoError::new(
                    "TUNNEL_REKEY_REQUIRED",
                    "tunnel AES-GCM receive sequence limit reached; open a new tunnel session to rekey",
                ));
                return;
            }
            let dir = msg.get("dir").and_then(|v| v.as_str()).unwrap_or("");
            let seq = msg.get("seq").and_then(|v| v.as_u64());
            if dir != self.recv_dir || seq != Some(g.recv_seq) {
                let expected = g.recv_seq;
                drop(g);
                self.fail_runtime(WhoError::new(
                    "TUNNEL_SEQ_MISMATCH",
                    format!("tunnel frame sequence/direction mismatch (got dir={dir} seq={seq:?}, expected {}/{expected})", self.recv_dir),
                ));
                return;
            }
            (g.recv_key.unwrap(), g.recv_seq)
        };

        let (Some(ct), Some(tag)) = (
            msg.get("ct").and_then(|v| v.as_str()),
            msg.get("tag").and_then(|v| v.as_str()),
        ) else {
            self.fail_runtime(WhoError::new("TUNNEL_DECRYPT_FAILED", "malformed encrypted tunnel frame"));
            return;
        };

        let plain_bytes = match decrypt_tunnel_frame(&recv_key, &self.tunnel_id, self.recv_dir, recv_seq, ct, tag) {
            Ok(b) => b,
            Err(e) => {
                self.fail_runtime(e);
                return;
            }
        };
        let mut plain = match String::from_utf8(plain_bytes) {
            Ok(s) => s,
            Err(_) => {
                self.fail_runtime(WhoError::new("TUNNEL_DECRYPT_FAILED", "decrypted tunnel frame is not valid UTF-8"));
                return;
            }
        };
        {
            let mut g = self.inner.lock().unwrap();
            g.recv_seq += 1;
        }

        if plain.starts_with("{\"__who_chunk\":1,") {
            let Ok(env) = serde_json::from_str::<Value>(&plain) else {
                self.fail_runtime(WhoError::new("TUNNEL_CHUNK_INVALID", "malformed chunked tunnel frame"));
                return;
            };
            let cid = env.get("cid").and_then(|v| v.as_str()).unwrap_or("");
            let idx = env.get("i").and_then(|v| v.as_u64()).and_then(|n| usize::try_from(n).ok());
            let total = env.get("n").and_then(|v| v.as_u64()).and_then(|n| usize::try_from(n).ok());
            let b64 = env.get("b64").and_then(|v| v.as_str());
            let (Some(idx), Some(total), Some(b64)) = (idx, total, b64) else {
                self.fail_runtime(WhoError::new("TUNNEL_CHUNK_INVALID", "invalid chunked tunnel envelope"));
                return;
            };
            if cid.is_empty() || cid.len() > 64 || total < 2 || total > MAX_CHUNKS_PER_MESSAGE || idx >= total {
                self.fail_runtime(WhoError::new("TUNNEL_CHUNK_INVALID", "invalid chunked tunnel bounds"));
                return;
            }
            let Ok(chunk_buf) = B64_STD.decode(b64.as_bytes()) else {
                self.fail_runtime(WhoError::new("TUNNEL_CHUNK_INVALID", "invalid base64 in chunked tunnel frame"));
                return;
            };

            let assembled_opt = {
                let mut g = self.inner.lock().unwrap();
                let now = Instant::now();
                let ttl = Duration::from_secs(CHUNK_BUFFER_TTL_SECS);
                let inner = &mut *g;
                inner.chunk_order.retain(|k| {
                    if let Some(st) = inner.chunk_buffers.get(k) {
                        if now.duration_since(st.created_at) > ttl {
                            inner.chunk_buffers.remove(k);
                            return false;
                        }
                        true
                    } else {
                        false
                    }
                });

                if !g.chunk_buffers.contains_key(cid) {
                    if g.chunk_buffers.len() >= MAX_INFLIGHT_CHUNK_BUFFERS {
                        if let Some(oldest) = g.chunk_order.pop_front() {
                            g.chunk_buffers.remove(&oldest);
                        }
                    }
                    g.chunk_buffers.insert(
                        cid.to_string(),
                        ChunkAssembly {
                            total,
                            parts: vec![None; total],
                            received: 0,
                            bytes: 0,
                            created_at: now,
                        },
                    );
                    g.chunk_order.push_back(cid.to_string());
                }

                let st = g.chunk_buffers.get_mut(cid).unwrap();
                if st.total != total || st.parts[idx].is_some() {
                    drop(g);
                    self.fail_runtime(WhoError::new("TUNNEL_CHUNK_INVALID", "conflicting or duplicate chunked tunnel frame"));
                    return;
                }
                st.bytes += chunk_buf.len();
                if st.bytes > MAX_TUNNEL_MESSAGE_BYTES {
                    g.chunk_buffers.remove(cid);
                    drop(g);
                    self.fail_runtime(WhoError::new(
                        "TUNNEL_MESSAGE_TOO_LARGE",
                        format!("reassembled tunnel message exceeds {MAX_TUNNEL_MESSAGE_BYTES} byte limit"),
                    ));
                    return;
                }
                st.parts[idx] = Some(chunk_buf);
                st.received += 1;
                if st.received == st.total {
                    let completed = g.chunk_buffers.remove(cid).unwrap();
                    let mut full = Vec::with_capacity(completed.bytes);
                    for part in completed.parts.into_iter().flatten() {
                        full.extend_from_slice(&part);
                    }
                    Some(full)
                } else {
                    None
                }
            };

            match assembled_opt {
                Some(full) => match String::from_utf8(full) {
                    Ok(s) => plain = s,
                    Err(_) => {
                        self.fail_runtime(WhoError::new("TUNNEL_CHUNK_INVALID", "invalid UTF-8 in reassembled tunnel message"));
                        return;
                    }
                },
                None => return,
            }
        }

        {
            let mut g = self.inner.lock().unwrap();
            if g.in_text_queue.len() >= MAX_TUNNEL_QUEUE_ITEMS {
                g.in_text_queue.pop_front();
            }
            g.in_text_queue.push_back(plain.clone());
        }
        self.in_text_notify.notify_one();
        let mut pushed_json = false;
        for line in plain.split('\n') {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Ok(val) = serde_json::from_str::<Value>(trimmed) {
                if val.is_object() {
                    let mut g = self.inner.lock().unwrap();
                    if g.in_json_queue.len() >= MAX_TUNNEL_QUEUE_ITEMS {
                        g.in_json_queue.pop_front();
                    }
                    g.in_json_queue.push_back(val);
                    pushed_json = true;
                }
            }
        }
        if pushed_json {
            self.in_json_notify.notify_waiters();
        }
    }

    fn send_encrypted_buf(&self, plain_buf: &[u8]) -> Result<()> {
        let mut g = self.inner.lock().unwrap();
        if !g.ready || g.send_key.is_none() {
            return Err(WhoError::new("TUNNEL_NOT_READY", "tunnel E2EE handshake is not complete"));
        }
        if g.closed {
            return Err(WhoError::new("TUNNEL_CLOSED", "tunnel is closed"));
        }
        if g.send_seq >= MAX_GCM_SEQ {
            let err = WhoError::new(
                "TUNNEL_REKEY_REQUIRED",
                "tunnel AES-GCM sequence limit reached; open a new tunnel session to rekey",
            );
            drop(g);
            self.fail_runtime(err.clone());
            return Err(err);
        }
        let seq = g.send_seq;
        let key = g.send_key.unwrap();
        let (ct, tag) = encrypt_tunnel_frame(&key, &self.tunnel_id, self.send_dir, seq, plain_buf)?;
        let wire = serde_json::to_string(&json!({
            "type": "tunnel_frame",
            "dir": self.send_dir,
            "seq": seq,
            "ct": ct,
            "tag": tag,
        }))
        .unwrap();
        g.send_seq += 1;
        // Send on non-blocking unbounded channel while holding `inner` so concurrent callers
        // never enqueue frames out of monotonic `seq` order.
        self.out_raw_tx
            .send(wire)
            .map_err(|_| WhoError::new("TUNNEL_CLOSED", "tunnel transport closed"))
    }

    pub fn send_text(&self, text: &str) -> Result<()> {
        let plain_buf = text.as_bytes();
        if plain_buf.len() > MAX_TUNNEL_MESSAGE_BYTES {
            return Err(WhoError::new(
                "TUNNEL_MESSAGE_TOO_LARGE",
                format!("tunnel message exceeds {MAX_TUNNEL_MESSAGE_BYTES} byte limit"),
            ));
        }
        if plain_buf.len() <= MAX_TUNNEL_PLAINTEXT_BYTES {
            return self.send_encrypted_buf(plain_buf);
        }
        let mut cid_bytes = [0u8; 6];
        rand::rngs::OsRng.fill_bytes(&mut cid_bytes);
        let cid = hex::encode(cid_bytes);
        let total = plain_buf.len().div_ceil(CHUNK_RAW_BYTES);
        for (idx, chunk) in plain_buf.chunks(CHUNK_RAW_BYTES).enumerate() {
            let env = format!(
                "{{\"__who_chunk\":1,\"cid\":\"{cid}\",\"i\":{idx},\"n\":{total},\"b64\":\"{}\"}}",
                B64_STD.encode(chunk)
            );
            self.send_encrypted_buf(env.as_bytes())?;
        }
        Ok(())
    }

    pub fn send_json(&self, obj: &Value) -> Result<()> {
        let s = serde_json::to_string(obj).map_err(|e| WhoError::new("SERIALIZE_ERROR", e.to_string()))?;
        self.send_text(&s)
    }

    pub fn close(&self, reason: &str) {
        let reason = if reason.is_empty() { "closed" } else { reason };
        if self.is_closed() {
            return;
        }
        let _ = self.out_raw_tx.send(
            serde_json::to_string(&json!({ "type": "tunnel_close", "reason": reason })).unwrap(),
        );
        self.handle_transport_close(1000, reason);
    }

    fn fail_handshake(&self, err: WhoError) {
        {
            let mut g = self.inner.lock().unwrap();
            if g.ready_err.is_none() {
                g.ready_err = Some(err);
            }
        }
        let _ = self.ready_tx.send(true);
        self.handle_transport_close(4002, "handshake_failed");
    }

    fn fail_runtime(&self, err: WhoError) {
        {
            let mut g = self.inner.lock().unwrap();
            if g.ready_err.is_none() {
                g.ready_err = Some(err);
            }
        }
        self.handle_transport_close(4002, "e2ee_verification_failed");
    }

    pub fn handle_transport_close(&self, code: u16, reason: &str) {
        {
            let mut g = self.inner.lock().unwrap();
            if g.closed {
                return;
            }
            g.closed = true;
            if !g.ready && g.ready_err.is_none() {
                g.ready_err = Some(WhoError::new(
                    "TUNNEL_CLOSED",
                    format!("tunnel closed before handshake completed ({reason})"),
                ));
            }
            g.eph = None;
            g.chunk_buffers.clear();
            g.chunk_order.clear();
            if let Some(ref mut k) = g.send_key {
                k.fill(0);
            }
            if let Some(ref mut k) = g.recv_key {
                k.fill(0);
            }
            compiler_fence(Ordering::SeqCst);
            g.send_key = None;
            g.recv_key = None;
        }
        let _ = self.ready_tx.send(true);
        let _ = self.close_tx.send(true);
        self.in_text_notify.notify_waiters();
        self.in_json_notify.notify_waiters();
        let _ = self.out_close_tx.send((code, truncate_utf8_reason(reason, 123)));
    }
}

pub(crate) fn spawn_tunnel_ws(
    ws_url: String,
    headers: BTreeMap<String, String>,
    session: Weak<E2eeTunnelSession>,
    mut out_raw_rx: mpsc::UnboundedReceiver<String>,
    mut out_close_rx: mpsc::UnboundedReceiver<(u16, String)>,
) {
    tokio::spawn(async move {
        let Ok(mut req) = ws_url.into_client_request() else {
            if let Some(s) = session.upgrade() {
                s.handle_transport_close(1006, "invalid_ws_url");
            }
            return;
        };
        for (k, v) in headers {
            if let (Ok(hn), Ok(hv)) = (
                HeaderName::from_bytes(k.as_bytes()),
                HeaderValue::from_str(&v),
            ) {
                req.headers_mut().insert(hn, hv);
            }
        }
        let mut cfg = WebSocketConfig::default();
        cfg.max_message_size = Some(1024 * 1024);
        cfg.max_frame_size = Some(1024 * 1024);

        let connect_res = tokio::select! {
            biased;
            _ = out_close_rx.recv() => {
                return;
            }
            res = tokio::time::timeout(
                Duration::from_secs(15),
                tokio_tungstenite::connect_async_with_config(req, Some(cfg), false),
            ) => res,
        };
        let Ok(Ok((ws_stream, _))) = connect_res else {
            if let Some(s) = session.upgrade() {
                s.handle_transport_close(1006, "connect_failed");
            }
            return;
        };
        let (mut sink, mut stream) = ws_stream.split();
        let mut ping_tick = tokio::time::interval(Duration::from_secs(25));
        ping_tick.tick().await;

        loop {
            tokio::select! {
                Some((code, reason)) = out_close_rx.recv() => {
                    while let Ok(txt) = out_raw_rx.try_recv() {
                        let _ = sink.send(Message::Text(txt)).await;
                    }
                    let cf = CloseFrame {
                        code: CloseCode::from(code),
                        reason: truncate_utf8_reason(&reason, 123).into(),
                    };
                    let _ = sink.send(Message::Close(Some(cf))).await;
                    break;
                }
                Some(txt) = out_raw_rx.recv() => {
                    if sink.send(Message::Text(txt)).await.is_err() {
                        if let Some(s) = session.upgrade() {
                            s.handle_transport_close(1006, "send_failed");
                        }
                        break;
                    }
                }
                _ = ping_tick.tick() => {
                    if sink.send(Message::Text("ping".into())).await.is_err() {
                        if let Some(s) = session.upgrade() {
                            s.handle_transport_close(1006, "ping_failed");
                        }
                        break;
                    }
                }
                item = stream.next() => {
                    match item {
                        Some(Ok(Message::Text(txt))) => {
                            let Some(s) = session.upgrade() else {
                                break;
                            };
                            s.handle_raw_message(&txt);
                        }
                        Some(Ok(Message::Ping(p))) => {
                            let _ = sink.send(Message::Pong(p)).await;
                        }
                        Some(Ok(Message::Close(frame))) => {
                            let (code, reason) = match frame {
                                Some(cf) => (u16::from(cf.code), cf.reason.to_string()),
                                None => (1000, "closed".to_string()),
                            };
                            if let Some(s) = session.upgrade() {
                                s.handle_transport_close(code, &reason);
                            }
                            break;
                        }
                        Some(Err(_)) | None => {
                            if let Some(s) = session.upgrade() {
                                s.handle_transport_close(1006, "eof");
                            }
                            break;
                        }
                        _ => {}
                    }
                }
            }
        }
    });
}
