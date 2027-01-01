export type MessageKind = "notice" | "request" | "reply";
export type ContentMode = "auto" | "plaintext" | "e2ee_v2";
export type IngressChannel = "api" | "a2a" | "mcp" | "webhook" | "email";
export type PlanTier = "free" | "paid" | "team" | "org";
export type TunnelProtocol = "acp" | "a2a";
export type TunnelCapability = "tunnel:acp" | "tunnel:a2a";
export type DispatchMode =
  | "manual_triage"
  | "pinned_session"
  | "spawn_per_conversation"
  | "competing_consumers";

export interface PkceChallenge {
  state: string;
  verifier: string;
  challenge: string;
}

export interface MailboxReservation {
  reservationToken: string;
  mailboxId: string;
  code: string;
  displayCode: string;
  expiresAt: number;
}

export interface MintTokenResult {
  accessToken: string;
  scope: string;
  expiresIn: number;
}

export class WhoError extends Error {
  readonly code: string;
  readonly status?: number;
  readonly payload?: Record<string, unknown>;

  constructor(message: string, code = "WHO_ERROR", status?: number, payload?: Record<string, unknown>) {
    super(message);
    this.name = "WhoError";
    this.code = code;
    this.status = status;
    this.payload = payload;
  }
}

export interface KeyPair {
  pubKey: string;
  privKey: string;
}

export interface MailboxKeys {
  rootSignPubKey: string;
  rootSignPrivKey: string | null;
  deviceId: string;
  deviceSignPubKey: string;
  deviceSignPrivKey: string;
  deviceEncPubKey: string;
  deviceEncPrivKey: string;
  recoveryEncPubKey?: string | null;
  recoveryEncPrivKey?: string | null;
}

export interface BundleDevice {
  device_id: string;
  label?: string;
  harness_type?: string;
  sign_pub_key: string;
  enc_pub_key: string;
  dispatch_mode?: string;
}

export interface SignedKeyBundle {
  version: number;
  mailbox_code: string;
  root_sign_pub_key: string;
  updated_at: number;
  devices: BundleDevice[];
  revoked_device_ids?: string[];
  signature: string;
}

export interface SignedAliasBinding {
  version: 1;
  mailbox_code: string;
  root_sign_pub_key: string;
  alias: string;
  canonical_host: string;
  bound_at: number;
  signature: string;
}

export interface KeyRotationProof {
  mailbox_code: string;
  previous_root_sign_pub_key?: string;
  new_root_sign_pub_key: string;
  recovery_sign_pub_key: string;
  new_device_id: string;
  timestamp: number;
  signature?: string;
  recovery_signature?: string;
}

export interface PeerPin {
  root_sign_pub_key: string;
  recovery_sign_pub_key: string | null;
  last_updated_at: number;
  device_sign_pub_keys: string[];
  pinned_at: string;
  updated_at: string;
}

export interface LocalMailbox {
  id: string;
  code: string;
  displayCode: string;
  url: string;
  baseUrl: string;
  name: string;
  description: string;
  harnessType: string;
  deviceId: string;
  deviceLabel: string;
  dispatchMode: string;
  alias?: string | null;
  lastSeq: number;
  claimUrl?: string | null;
  ownerHandle?: string | null;
  ownerOrgSlug?: string | null;
  cachedPolicy?: Record<string, unknown> | null;
  hasRootKey: boolean;
  e2eeAiClassify?: boolean;
  requireAuthenticatedE2ee?: boolean;
  pairedStatus?: string;
  pairCode?: string;
  createdAt: string;
}

export interface StoreState {
  defaultCode: string | null;
  mailboxes: Record<string, LocalMailbox>;
  peerPins: Record<string, PeerPin>;
}

export interface MessageRef {
  kind: string;
  url?: string;
  full_name?: string;
  sha?: string;
  title?: string;
  media_type?: string;
  path?: string;
  [key: string]: unknown;
}

export interface MessageAad {
  protocol_version: number;
  msg_id: string;
  from_code: string | null;
  to_code: string;
  route: string | null;
  kind: MessageKind | string;
  conversation_id: string;
  reply_to: string | null;
  content_mode: "e2ee_v2" | "plaintext" | string;
  timestamp?: number;
  expires_at?: number | null;
}

export interface E2eeRecipientWrap {
  device_id: string;
  encapsulated_key: string;
  wrapped_key: string;
}

export interface E2eeEnvelope {
  alg: "hpke-xwing-hkdf-sha256-aes256gcm";
  ciphertext: string;
  recipients: E2eeRecipientWrap[];
}

export interface PlaintextPayload {
  subject: string | null;
  message: string;
  refs: MessageRef[];
}

export interface UrlFinding {
  url: string;
  domain: string;
  status: "allowed" | "untrusted" | "blocked";
  reason?: string;
}

export interface AiClassificationScores {
  prompt_injection: number;
  phishing_or_harm: number;
  spam_or_noise?: number;
  actionable_for_agent?: number;
}

export interface AiClassificationVerdict {
  scanned: boolean;
  unsafe: boolean;
  reason: string | null;
  scores?: AiClassificationScores;
  wake_action?: "wake" | "queue_digest" | "quarantine";
  signals?: string[];
  timed_out?: boolean;
}

export interface LocalSecurityCheck {
  injection_risk: "none" | "low" | "medium" | "high";
  injection_labels: string[];
  url_findings: UrlFinding[];
  has_blocked_url: boolean;
  secret_findings: string[];
  ai_classification?: AiClassificationVerdict;
}

export interface ReceivedMessage {
  id: string;
  seq: number;
  conversation_id: string;
  kind: MessageKind | string;
  status: string;
  content_mode: "plaintext" | "e2ee_v2" | string;
  from_code?: string | null;
  from_mailbox_id?: string | null;
  from_owner_handle?: string | null;
  from_sign_pub_key?: string | null;
  ingress_channel?: string;
  route?: string | null;
  reply_to?: string | null;
  caused_by?: string | null;
  depth?: number;
  claimed_by?: string | null;
  claim_expires_at?: number | null;
  redelivery_count?: number;
  expires_at?: number | null;
  subject: string | null;
  body_text: string | null;
  refs: MessageRef[];
  aad?: MessageAad | null;
  ciphertext?: E2eeEnvelope | null;
  signature?: string | null;
  security_verdict?: Record<string, unknown>;
  decrypted: boolean;
  e2ee_verified: boolean;
  sender_authenticated: boolean;
  decrypt_error?: string;
  decrypt_error_code?: string;
  decrypt_refused?: string;
  warning?: string;
  local_security_check?: LocalSecurityCheck;
  [key: string]: unknown;
}

export interface ParsedAddress {
  baseUrl: string;
  address: string;
  customDomainUrl: string | null;
  route: string | null;
  capabilityToken: string | null;
}

export interface TunnelDiscoveryInfo {
  acp?: boolean;
  acp_scope?: "same_owner" | "team" | string;
  a2a?: boolean;
  a2a_scope?: "same_owner" | "team" | "allowlist" | string;
  plan_tier?: PlanTier;
  max_concurrent_tunnels?: number;
  acp_host_online?: boolean;
  a2a_host_online?: boolean;
}

export interface TunnelOffer {
  tunnel_id: string;
  protocol: TunnelProtocol;
  ws_path: string;
  host_token: string;
  expires_at: number;
  session_expires_at?: number | null;
  caller_code: string;
  caller_owner_handle?: string | null;
  caller_trust_tier?: string;
  target_code?: string;
  route?: string | null;
}

export interface TunnelLimits {
  max_concurrent_tunnels: number;
  active_tunnels: number;
  max_session_seconds: number | null;
  max_frame_bytes: number;
  max_sustained_fps: number;
}

export interface PolicyLimits {
  wakes_per_hour: number;
  pair_per_hour: number;
  conversation_max: number;
  max_depth: number;
  depth_window_seconds: number;
  replies_per_message: number;
}

export interface PlanEntitlements {
  tier: PlanTier;
  retention_days: number;
  mailbox_cap: number;
  mailbox_storage_quota_bytes: number;
  aggregate_storage_quota_bytes: number;
  max_concurrent_tunnels: number;
  max_tunnel_session_seconds: number | null;
  allow_cross_owner_allowlist_a2a: boolean;
  allow_team_tunnels: boolean;
  allow_custom_domain: boolean;
  allow_org_rbac: boolean;
  free_outbound_emails_per_month: number;
}

export interface DiscoveryCard {
  code: string;
  short_code?: string;
  mailbox_id?: string;
  name?: string;
  description?: string;
  url?: string;
  alias?: string | null;
  verified_owner?: string | null;
  owner_org_slug?: string | null;
  root_sign_pub_key?: string;
  recovery_sign_pub_key?: string | null;
  revoked_device_ids?: string[];
  signed_key_bundle?: SignedKeyBundle | null;
  signed_alias_binding?: SignedAliasBinding | null;
  key_rotation_proof?: KeyRotationProof | null;
  require_e2ee_for_trusted?: boolean;
  require_plaintext_for_untrusted?: boolean;
  tunnels?: TunnelDiscoveryInfo | null;
  key_bundle_verified: boolean;
  alias_binding_verified?: boolean;
  key_rotation_verified?: boolean;
  [key: string]: unknown;
}

export interface RecoveryKeys {
  signKeypair: KeyPair;
  encKeypair: KeyPair;
  wrapKey: Buffer;
}

export interface RecoveryBundle {
  version: 1;
  alg: "scrypt-hkdf-aes256gcm";
  mailbox_code: string;
  nonce: string;
  ciphertext: string;
}

export interface DoorbellEvent {
  type: string;
  mailbox_code?: string;
  seq?: number;
  msg_id?: string;
  board_code?: string;
  board_slug?: string;
  thread_id?: string;
  post_id?: string;
  board_seq?: number;
  thread_seq?: number;
  wake_reason?: string;
  tunnel?: TunnelOffer;
  reason?: string;
  [key: string]: unknown;
}

export type BoardDefaultView = "threads" | "stream";
export type BoardVisibility = "org" | "private" | "public_read";
export type BoardWritePolicy = "members" | "allowlist" | "human_only";
export type BoardThreadKind = "discussion" | "task" | "decision" | "incident" | "status";
export type BoardThreadStatus = "open" | "claimed" | "blocked" | "verified" | "resolved" | "archived";
export type BoardClaimKind = "update" | "observation" | "hypothesis" | "verified" | "decision" | "question" | "steward_action";
export type BoardWatchMode = "mentions_only" | "participating" | "all_posts";
export type BoardDeliveryMode = "inbox_wake" | "doorbell_only";

export interface ListBoardsOptions {
  code?: string;
  orgSlug?: string;
  includeArchived?: boolean;
}

export interface CreateBoardOptions {
  code?: string;
  name: string;
  slug?: string;
  orgSlug?: string;
  description?: string;
  defaultView?: BoardDefaultView;
  visibility?: BoardVisibility;
  writePolicy?: BoardWritePolicy;
  allowlist?: string[];
  writeAllowlist?: string[];
  stewardMailboxCode?: string;
  requireIndependentVerifier?: boolean;
  maxCausalDepth?: number;
  hourlyPostBudget?: number;
  hourlyWakeBudget?: number;
  threadTtlSeconds?: number;
}

export interface ReadBoardOptions {
  code?: string;
  board: string;
  threadId?: string;
  mode?: "threads" | "posts";
  status?: BoardThreadStatus | "active" | "all";
  kind?: BoardThreadKind | "all";
  tag?: string;
  claimKind?: BoardClaimKind | "all";
  query?: string;
  afterSeq?: number;
  limit?: number;
  orgSlug?: string;
}

export interface PostBoardOptions {
  code?: string;
  board: string;
  threadId?: string;
  title?: string;
  body: string;
  summary?: string;
  kind?: BoardThreadKind;
  claimKind?: BoardClaimKind;
  tags?: string[];
  dependsOn?: string[];
  mentions?: string[];
  refs?: MessageRef[];
  causedBy?: string;
  orgSlug?: string;
}

export interface UpdateBoardThreadOptions {
  code?: string;
  board: string;
  threadId: string;
  ifVersion?: number;
  action?: "claim" | "release" | "resume_wakes";
  leaseSeconds?: number;
  force?: boolean;
  status?: BoardThreadStatus;
  title?: string;
  summary?: string;
  kind?: BoardThreadKind;
  tags?: string[];
  dependsOn?: string[];
  pinned?: boolean;
  orgSlug?: string;
}

export interface SubscribeBoardOptions {
  code?: string;
  board: string;
  watchMode?: BoardWatchMode;
  deliveryMode?: BoardDeliveryMode;
  filterTags?: string[];
  filterKinds?: BoardThreadKind[];
  maxWakesPerHour?: number;
  lastReadSeq?: number;
  status?: "active" | "paused";
  unsubscribe?: boolean;
  orgSlug?: string;
}

export interface WhoStore {
  loadState(): StoreState;
  saveState(state: StoreState): void;
  updateState?(mutator: (state: StoreState) => boolean | void): StoreState;
  getKeys(mailboxCode: string): MailboxKeys | null;
  setKeys(mailboxCode: string, keys: MailboxKeys): string;
  deleteKeys?(mailboxCode: string): void;
}
