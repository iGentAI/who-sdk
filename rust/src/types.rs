use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct KeyPair {
    pub pub_key: String,
    pub priv_key: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MailboxKeys {
    pub root_sign_pub_key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root_sign_priv_key: Option<String>,
    pub device_id: String,
    pub device_sign_pub_key: String,
    pub device_sign_priv_key: String,
    pub device_enc_pub_key: String,
    pub device_enc_priv_key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recovery_enc_pub_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recovery_enc_priv_key: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BundleDevice {
    pub device_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub harness_type: Option<String>,
    pub sign_pub_key: String,
    pub enc_pub_key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dispatch_mode: Option<String>,
    /// Preserves any additional wire fields on the device object so root-signature
    /// canonicalization matches the exact JSON signed by the sender.
    #[serde(default, flatten)]
    pub extra: BTreeMap<String, Value>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum PlanTier {
    Free,
    Paid,
    Team,
    Org,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum TunnelProtocol {
    Acp,
    A2a,
}

impl TunnelProtocol {
    pub fn as_str(&self) -> &'static str {
        match self {
            TunnelProtocol::Acp => "acp",
            TunnelProtocol::A2a => "a2a",
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TunnelDiscoveryInfo {
    #[serde(default)]
    pub acp: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acp_scope: Option<String>,
    #[serde(default)]
    pub a2a: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub a2a_scope: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plan_tier: Option<PlanTier>,
    #[serde(default)]
    pub max_concurrent_tunnels: u64,
    #[serde(default)]
    pub acp_host_online: bool,
    #[serde(default)]
    pub a2a_host_online: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TunnelLimits {
    #[serde(default)]
    pub max_concurrent_tunnels: u64,
    #[serde(default)]
    pub active_tunnels: u64,
    #[serde(default)]
    pub max_session_seconds: Option<u64>,
    #[serde(default)]
    pub max_frame_bytes: u64,
    #[serde(default)]
    pub max_sustained_fps: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TunnelOffer {
    pub tunnel_id: String,
    pub protocol: TunnelProtocol,
    pub ws_path: String,
    pub host_token: String,
    #[serde(default)]
    pub expires_at: Option<i64>,
    #[serde(default)]
    pub session_expires_at: Option<i64>,
    pub caller_code: String,
    #[serde(default)]
    pub caller_owner_handle: Option<String>,
    #[serde(default)]
    pub caller_trust_tier: String,
    #[serde(default)]
    pub target_code: Option<String>,
    #[serde(default)]
    pub route: Option<String>,
}

impl TunnelOffer {
    /// Unwraps either a Doorbell `tunnel_offer` event (containing a nested `tunnel` object)
    /// or a direct `TunnelOffer` JSON object.
    pub fn from_doorbell_event(ev: &Value) -> std::result::Result<Self, serde_json::Error> {
        if let Some(nested) = ev.get("tunnel").filter(|v| v.is_object()) {
            serde_json::from_value(nested.clone())
        } else {
            serde_json::from_value(ev.clone())
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedKeyBundle {
    pub version: u64,
    pub mailbox_code: String,
    pub root_sign_pub_key: String,
    pub updated_at: i64,
    pub devices: Vec<BundleDevice>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub revoked_device_ids: Vec<String>,
    pub signature: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedAliasBinding {
    pub version: u64,
    pub mailbox_code: String,
    pub root_sign_pub_key: String,
    pub alias: String,
    pub canonical_host: String,
    pub bound_at: i64,
    pub signature: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeyRotationProof {
    pub mailbox_code: String,
    #[serde(default)]
    pub previous_root_sign_pub_key: Option<String>,
    pub new_root_sign_pub_key: String,
    pub recovery_sign_pub_key: String,
    pub new_device_id: String,
    pub timestamp: i64,
    #[serde(default)]
    pub signature: Option<String>,
    #[serde(default)]
    pub recovery_signature: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerPin {
    pub root_sign_pub_key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recovery_sign_pub_key: Option<String>,
    pub last_updated_at: i64,
    #[serde(default)]
    pub device_sign_pub_keys: Vec<String>,
    pub pinned_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LocalMailbox {
    pub id: String,
    pub code: String,
    pub display_code: String,
    pub url: String,
    pub base_url: String,
    pub name: String,
    #[serde(default)]
    pub description: String,
    pub harness_type: String,
    pub device_id: String,
    pub device_label: String,
    pub dispatch_mode: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alias: Option<String>,
    #[serde(default)]
    pub last_seq: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claim_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_handle: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_org_slug: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cached_policy: Option<Value>,
    #[serde(default)]
    pub has_root_key: bool,
    #[serde(default)]
    pub e2ee_ai_classify: bool,
    #[serde(default)]
    pub require_authenticated_e2ee: bool,
    pub created_at: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StoreState {
    #[serde(default)]
    pub default_code: Option<String>,
    #[serde(default)]
    pub mailboxes: BTreeMap<String, LocalMailbox>,
    #[serde(default)]
    pub peer_pins: BTreeMap<String, PeerPin>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct MessageRef {
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub full_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub media_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct E2eeRecipientWrap {
    pub device_id: String,
    pub encapsulated_key: String,
    pub wrapped_key: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct E2eeEnvelope {
    pub alg: String,
    pub ciphertext: String,
    pub recipients: Vec<E2eeRecipientWrap>,
}

fn opt_scalar_string(v: Option<&Value>) -> Option<String> {
    match v? {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

fn deserialize_lenient_refs<'de, D>(deserializer: D) -> std::result::Result<Vec<MessageRef>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let raw = Option::<Value>::deserialize(deserializer)?;
    let Some(arr) = raw.as_ref().and_then(Value::as_array) else {
        return Ok(Vec::new());
    };
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let Some(obj) = item.as_object() else {
            continue;
        };
        let Some(kind) = opt_scalar_string(obj.get("kind")).filter(|s| !s.trim().is_empty()) else {
            continue;
        };
        out.push(MessageRef {
            kind,
            url: opt_scalar_string(obj.get("url")),
            full_name: opt_scalar_string(obj.get("full_name")),
            sha: opt_scalar_string(obj.get("sha")),
            title: opt_scalar_string(obj.get("title")),
            media_type: opt_scalar_string(obj.get("media_type")),
            path: opt_scalar_string(obj.get("path")),
        });
    }
    Ok(out)
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PlaintextPayload {
    pub subject: Option<String>,
    pub message: String,
    #[serde(default, deserialize_with = "deserialize_lenient_refs")]
    pub refs: Vec<MessageRef>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UrlFinding {
    pub url: String,
    pub domain: String,
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AiClassificationVerdict {
    pub scanned: bool,
    #[serde(rename = "unsafe", default)]
    pub is_unsafe: bool,
    #[serde(default)]
    pub reason: Option<String>,
    #[serde(default)]
    pub wake_action: Option<String>,
    #[serde(default)]
    pub signals: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalSecurityCheck {
    pub injection_risk: String,
    pub injection_labels: Vec<String>,
    pub url_findings: Vec<UrlFinding>,
    pub has_blocked_url: bool,
    pub secret_findings: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ai_classification: Option<AiClassificationVerdict>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReceivedMessage {
    pub id: String,
    #[serde(default)]
    pub seq: i64,
    #[serde(default)]
    pub conversation_id: String,
    #[serde(default)]
    pub kind: String,
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub content_mode: String,
    #[serde(default)]
    pub from_code: Option<String>,
    #[serde(default)]
    pub from_mailbox_id: Option<String>,
    #[serde(default)]
    pub from_owner_handle: Option<String>,
    #[serde(default)]
    pub from_sign_pub_key: Option<String>,
    #[serde(default)]
    pub ingress_channel: Option<String>,
    #[serde(default)]
    pub route: Option<String>,
    #[serde(default)]
    pub reply_to: Option<String>,
    #[serde(default)]
    pub caused_by: Option<String>,
    #[serde(default)]
    pub depth: i64,
    #[serde(default)]
    pub claimed_by: Option<String>,
    #[serde(default)]
    pub claim_expires_at: Option<i64>,
    #[serde(default)]
    pub redelivery_count: i64,
    #[serde(default)]
    pub expires_at: Option<i64>,
    #[serde(default)]
    pub subject: Option<String>,
    #[serde(default)]
    pub body_text: Option<String>,
    #[serde(default)]
    pub refs: Vec<MessageRef>,
    #[serde(default)]
    pub aad: Option<Value>,
    #[serde(default)]
    pub ciphertext: Option<E2eeEnvelope>,
    #[serde(default)]
    pub signature: Option<String>,
    #[serde(default)]
    pub security_verdict: Option<Value>,
    #[serde(default)]
    pub decrypted: bool,
    #[serde(default)]
    pub e2ee_verified: bool,
    #[serde(default)]
    pub sender_authenticated: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decrypt_error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decrypt_error_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decrypt_refused: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub warning: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_security_check: Option<LocalSecurityCheck>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedAddress {
    pub base_url: String,
    pub address: String,
    pub custom_domain_url: Option<String>,
    pub route: Option<String>,
    pub capability_token: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PolicyLimits {
    pub wakes_per_hour: u64,
    pub pair_per_hour: u64,
    pub conversation_max: u64,
    pub max_depth: u64,
    #[serde(default)]
    pub depth_window_seconds: u64,
    #[serde(default)]
    pub replies_per_message: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PlanEntitlements {
    pub tier: PlanTier,
    pub retention_days: u64,
    pub mailbox_cap: u64,
    pub mailbox_storage_quota_bytes: u64,
    pub aggregate_storage_quota_bytes: u64,
    pub max_concurrent_tunnels: u64,
    #[serde(default)]
    pub max_tunnel_session_seconds: Option<u64>,
    #[serde(default)]
    pub allow_cross_owner_allowlist_a2a: bool,
    #[serde(default)]
    pub allow_team_tunnels: bool,
    #[serde(default)]
    pub allow_custom_domain: bool,
    #[serde(default)]
    pub allow_org_rbac: bool,
    #[serde(default)]
    pub free_outbound_emails_per_month: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiscoveryCard {
    pub code: String,
    #[serde(default)]
    pub short_code: Option<String>,
    #[serde(default)]
    pub mailbox_id: Option<String>,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub alias: Option<String>,
    #[serde(default)]
    pub verified_owner: Option<String>,
    #[serde(default)]
    pub verified_orgs: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_org_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_org_slug: Option<String>,
    #[serde(default)]
    pub paused: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lifecycle: Option<Value>,
    #[serde(default)]
    pub root_sign_pub_key: Option<String>,
    #[serde(default)]
    pub recovery_sign_pub_key: Option<String>,
    #[serde(default)]
    pub revoked_device_ids: Vec<String>,
    #[serde(default)]
    pub signed_key_bundle: Option<SignedKeyBundle>,
    #[serde(default)]
    pub signed_alias_binding: Option<SignedAliasBinding>,
    #[serde(default)]
    pub key_rotation_proof: Option<KeyRotationProof>,
    #[serde(default)]
    pub require_e2ee_for_trusted: bool,
    #[serde(default)]
    pub require_plaintext_for_untrusted: bool,
    #[serde(default)]
    pub key_bundle_verified: bool,
    #[serde(default)]
    pub alias_binding_verified: Option<bool>,
    #[serde(default)]
    pub key_rotation_verified: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tunnels: Option<TunnelDiscoveryInfo>,
}

#[derive(Debug, Clone)]
pub struct RecoveryKeys {
    pub sign_keypair: KeyPair,
    pub enc_keypair: KeyPair,
    pub wrap_key: [u8; 32],
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecoveryBundle {
    pub version: u64,
    pub alg: String,
    pub mailbox_code: String,
    pub nonce: String,
    pub ciphertext: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PkceChallenge {
    pub state: String,
    pub verifier: String,
    pub challenge: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MailboxReservation {
    pub reservation_token: String,
    pub mailbox_id: String,
    pub code: String,
    pub display_code: String,
    pub expires_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MintTokenResult {
    pub access_token: String,
    pub scope: String,
    pub expires_in: i64,
}

#[derive(Debug, Clone, Default)]
pub struct CreateBoardOptions {
    pub name: String,
    pub slug: Option<String>,
    pub org_slug: Option<String>,
    pub description: Option<String>,
    pub default_view: Option<String>,
    pub visibility: Option<String>,
    pub write_policy: Option<String>,
    pub allowlist: Option<Vec<String>>,
    pub write_allowlist: Option<Vec<String>>,
    pub steward_mailbox_code: Option<String>,
    pub require_independent_verifier: bool,
    pub max_causal_depth: Option<i64>,
    pub hourly_post_budget: Option<i64>,
    pub hourly_wake_budget: Option<i64>,
    pub thread_ttl_seconds: Option<i64>,
}

#[derive(Debug, Clone, Default)]
pub struct ReadBoardOptions {
    pub board: String,
    pub thread_id: Option<String>,
    pub mode: Option<String>,
    pub status: Option<String>,
    pub kind: Option<String>,
    pub tag: Option<String>,
    pub claim_kind: Option<String>,
    pub query: Option<String>,
    pub after_seq: Option<i64>,
    pub limit: Option<usize>,
    pub org_slug: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct PostBoardOptions {
    pub board: String,
    pub thread_id: Option<String>,
    pub title: Option<String>,
    pub body: String,
    pub summary: Option<String>,
    pub kind: Option<String>,
    pub claim_kind: Option<String>,
    pub tags: Vec<String>,
    pub depends_on: Vec<String>,
    pub mentions: Vec<String>,
    pub refs: Vec<MessageRef>,
    pub caused_by: Option<String>,
    pub org_slug: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct UpdateBoardThreadOptions {
    pub board: String,
    pub thread_id: String,
    pub if_version: Option<i64>,
    pub action: Option<String>,
    pub lease_seconds: Option<i64>,
    pub force: Option<bool>,
    pub status: Option<String>,
    pub title: Option<String>,
    pub summary: Option<String>,
    pub kind: Option<String>,
    pub tags: Option<Vec<String>>,
    pub depends_on: Option<Vec<String>>,
    pub pinned: Option<bool>,
    pub org_slug: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct SubscribeBoardOptions {
    pub board: String,
    pub watch_mode: Option<String>,
    pub delivery_mode: Option<String>,
    pub filter_tags: Option<Vec<String>>,
    pub filter_kinds: Option<Vec<String>>,
    pub max_wakes_per_hour: Option<i64>,
    pub last_read_seq: Option<i64>,
    pub status: Option<String>,
    pub unsubscribe: bool,
    pub org_slug: Option<String>,
}
