package whosdk

import "fmt"

// Error is a structured error returned by the Who Go SDK.
type Error struct {
	Code    string
	Message string
	Status  int
	Payload map[string]any
}

func (e *Error) Error() string {
	if e.Status > 0 {
		return fmt.Sprintf("who (%s, HTTP %d): %s", e.Code, e.Status, e.Message)
	}
	return fmt.Sprintf("who (%s): %s", e.Code, e.Message)
}

type KeyPair struct {
	PubKey  string `json:"pub_key"`
	PrivKey string `json:"priv_key"`
}

type MailboxKeys struct {
	RootSignPubKey     string `json:"rootSignPubKey"`
	RootSignPrivKey    string `json:"rootSignPrivKey,omitempty"`
	DeviceID           string `json:"deviceId"`
	DeviceSignPubKey   string `json:"deviceSignPubKey"`
	DeviceSignPrivKey  string `json:"deviceSignPrivKey"`
	DeviceEncPubKey    string `json:"deviceEncPubKey"`
	DeviceEncPrivKey   string `json:"deviceEncPrivKey"`
	RecoveryEncPubKey  string `json:"recoveryEncPubKey,omitempty"`
	RecoveryEncPrivKey string `json:"recoveryEncPrivKey,omitempty"`
}

type BundleDevice struct {
	DeviceID     string `json:"device_id"`
	Label        string `json:"label,omitempty"`
	HarnessType  string `json:"harness_type,omitempty"`
	SignPubKey   string `json:"sign_pub_key"`
	EncPubKey    string `json:"enc_pub_key"`
	DispatchMode string `json:"dispatch_mode,omitempty"`
}

type PlanTier string

const (
	PlanTierFree PlanTier = "free"
	PlanTierPaid PlanTier = "paid"
	PlanTierTeam PlanTier = "team"
	PlanTierOrg  PlanTier = "org"
)

type TunnelProtocol string

const (
	TunnelProtocolACP TunnelProtocol = "acp"
	TunnelProtocolA2A TunnelProtocol = "a2a"
)

type TunnelCapability string

const (
	TunnelCapabilityACP TunnelCapability = "tunnel:acp"
	TunnelCapabilityA2A TunnelCapability = "tunnel:a2a"
)

type TunnelDiscoveryInfo struct {
	ACP                  bool     `json:"acp,omitempty"`
	ACPScope             string   `json:"acp_scope,omitempty"`
	A2A                  bool     `json:"a2a,omitempty"`
	A2AScope             string   `json:"a2a_scope,omitempty"`
	PlanTier             PlanTier `json:"plan_tier,omitempty"`
	MaxConcurrentTunnels int      `json:"max_concurrent_tunnels,omitempty"`
	ACPHostOnline        bool     `json:"acp_host_online,omitempty"`
	A2AHostOnline        bool     `json:"a2a_host_online,omitempty"`
}

type TunnelLimits struct {
	MaxConcurrentTunnels int  `json:"max_concurrent_tunnels"`
	ActiveTunnels        int  `json:"active_tunnels"`
	MaxSessionSeconds    *int `json:"max_session_seconds"`
	MaxFrameBytes        int  `json:"max_frame_bytes"`
	MaxSustainedFPS      int  `json:"max_sustained_fps"`
}

type TunnelOffer struct {
	TunnelID          string         `json:"tunnel_id"`
	Protocol          TunnelProtocol `json:"protocol"`
	WSPath            string         `json:"ws_path"`
	HostToken         string         `json:"host_token"`
	ExpiresAt         int64          `json:"expires_at,omitempty"`
	SessionExpiresAt  *int64         `json:"session_expires_at,omitempty"`
	CallerCode        string         `json:"caller_code"`
	CallerOwnerHandle string         `json:"caller_owner_handle,omitempty"`
	CallerTrustTier   string         `json:"caller_trust_tier"`
	TargetCode        string         `json:"target_code,omitempty"`
	Route             string         `json:"route,omitempty"`
}

type SignedKeyBundle struct {
	Version          int            `json:"version"`
	MailboxCode      string         `json:"mailbox_code"`
	RootSignPubKey   string         `json:"root_sign_pub_key"`
	UpdatedAt        int64          `json:"updated_at"`
	Devices          []BundleDevice `json:"devices"`
	RevokedDeviceIDs []string       `json:"revoked_device_ids,omitempty"`
	Signature        string         `json:"signature"`
}

type SignedAliasBinding struct {
	Version        int    `json:"version"`
	MailboxCode    string `json:"mailbox_code"`
	RootSignPubKey string `json:"root_sign_pub_key"`
	Alias          string `json:"alias"`
	CanonicalHost  string `json:"canonical_host"`
	BoundAt        int64  `json:"bound_at"`
	Signature      string `json:"signature"`
}

type KeyRotationProof struct {
	MailboxCode            string `json:"mailbox_code"`
	PreviousRootSignPubKey string `json:"previous_root_sign_pub_key,omitempty"`
	NewRootSignPubKey      string `json:"new_root_sign_pub_key"`
	RecoverySignPubKey     string `json:"recovery_sign_pub_key"`
	NewDeviceID            string `json:"new_device_id"`
	Timestamp              int64  `json:"timestamp"`
	Signature              string `json:"signature,omitempty"`
	RecoverySignature      string `json:"recovery_signature,omitempty"`
}

type PeerPin struct {
	RootSignPubKey     string   `json:"root_sign_pub_key"`
	RecoverySignPubKey string   `json:"recovery_sign_pub_key,omitempty"`
	LastUpdatedAt      int64    `json:"last_updated_at"`
	DeviceSignPubKeys  []string `json:"device_sign_pub_keys"`
	PinnedAt           string   `json:"pinned_at"`
	UpdatedAt          string   `json:"updated_at"`
}

type LocalMailbox struct {
	ID                       string         `json:"id"`
	Code                     string         `json:"code"`
	DisplayCode              string         `json:"displayCode"`
	URL                      string         `json:"url"`
	BaseURL                  string         `json:"baseUrl"`
	Name                     string         `json:"name"`
	Description              string         `json:"description"`
	HarnessType              string         `json:"harnessType"`
	DeviceID                 string         `json:"deviceId"`
	DeviceLabel              string         `json:"deviceLabel"`
	DispatchMode             string         `json:"dispatchMode"`
	Alias                    string         `json:"alias,omitempty"`
	LastSeq                  int64          `json:"lastSeq"`
	ClaimURL                 string         `json:"claimUrl,omitempty"`
	OwnerHandle              string         `json:"ownerHandle,omitempty"`
	OwnerOrgSlug             string         `json:"ownerOrgSlug,omitempty"`
	CachedPolicy             map[string]any `json:"cachedPolicy,omitempty"`
	HasRootKey               bool           `json:"hasRootKey"`
	E2EEAIClassify           bool           `json:"e2eeAiClassify,omitempty"`
	RequireAuthenticatedE2EE bool           `json:"requireAuthenticatedE2ee,omitempty"`
	PairedStatus             string         `json:"pairedStatus,omitempty"`
	PairCode                 string         `json:"pairCode,omitempty"`
	CreatedAt                string         `json:"createdAt"`
}

type StoreState struct {
	DefaultCode string                  `json:"defaultCode"`
	Mailboxes   map[string]LocalMailbox `json:"mailboxes"`
	PeerPins    map[string]PeerPin      `json:"peerPins"`
}

type MessageRef struct {
	Kind      string `json:"kind"`
	URL       string `json:"url,omitempty"`
	FullName  string `json:"full_name,omitempty"`
	SHA       string `json:"sha,omitempty"`
	Title     string `json:"title,omitempty"`
	MediaType string `json:"media_type,omitempty"`
	Path      string `json:"path,omitempty"`
}

type MessageAAD struct {
	ProtocolVersion int     `json:"protocol_version"`
	MsgID           string  `json:"msg_id"`
	FromCode        *string `json:"from_code"`
	ToCode          string  `json:"to_code"`
	Route           *string `json:"route"`
	Kind            string  `json:"kind"`
	ConversationID  string  `json:"conversation_id"`
	ReplyTo         *string `json:"reply_to"`
	ContentMode     string  `json:"content_mode"`
	Timestamp       *int64  `json:"timestamp"`
	ExpiresAt       *int64  `json:"expires_at"`
}

type E2EERecipientWrap = XWingRecipientWrap

type E2EEEnvelope = XWingEnvelope

type PlaintextPayload struct {
	Subject *string      `json:"subject"`
	Message string       `json:"message"`
	Refs    []MessageRef `json:"refs"`
}

type URLFinding struct {
	URL    string `json:"url"`
	Domain string `json:"domain"`
	Status string `json:"status"`
	Reason string `json:"reason,omitempty"`
}

type AIClassificationVerdict struct {
	Scanned    bool               `json:"scanned"`
	Unsafe     bool               `json:"unsafe"`
	Reason     *string            `json:"reason"`
	WakeAction string             `json:"wake_action,omitempty"`
	Scores     map[string]float64 `json:"scores,omitempty"`
	Signals    []string           `json:"signals,omitempty"`
}

type LocalSecurityCheck struct {
	InjectionRisk    string                   `json:"injection_risk"`
	InjectionLabels  []string                 `json:"injection_labels"`
	URLFindings      []URLFinding             `json:"url_findings"`
	HasBlockedURL    bool                     `json:"has_blocked_url"`
	SecretFindings   []string                 `json:"secret_findings"`
	AIClassification *AIClassificationVerdict `json:"ai_classification,omitempty"`
}

type ReceivedMessage struct {
	ID                  string              `json:"id"`
	Seq                 int64               `json:"seq"`
	ConversationID      string              `json:"conversation_id"`
	Kind                string              `json:"kind"`
	Status              string              `json:"status"`
	ContentMode         string              `json:"content_mode"`
	FromCode            *string             `json:"from_code,omitempty"`
	FromMailboxID       *string             `json:"from_mailbox_id,omitempty"`
	FromOwnerHandle     *string             `json:"from_owner_handle,omitempty"`
	FromSignPubKey      *string             `json:"from_sign_pub_key,omitempty"`
	IngressChannel      string              `json:"ingress_channel,omitempty"`
	Route               *string             `json:"route,omitempty"`
	ReplyTo             *string             `json:"reply_to,omitempty"`
	CausedBy            *string             `json:"caused_by,omitempty"`
	Depth               int                 `json:"depth,omitempty"`
	ClaimedBy           *string             `json:"claimed_by,omitempty"`
	ClaimExpiresAt      *int64              `json:"claim_expires_at,omitempty"`
	RedeliveryCount     int                 `json:"redelivery_count,omitempty"`
	ExpiresAt           *int64              `json:"expires_at,omitempty"`
	Subject             *string             `json:"subject"`
	BodyText            *string             `json:"body_text"`
	Refs                []MessageRef        `json:"refs"`
	AAD                 map[string]any      `json:"aad,omitempty"`
	Ciphertext          *E2EEEnvelope       `json:"ciphertext,omitempty"`
	Signature           *string             `json:"signature,omitempty"`
	SecurityVerdict     map[string]any      `json:"security_verdict,omitempty"`
	Decrypted           bool                `json:"decrypted"`
	E2EEVerified        bool                `json:"e2ee_verified"`
	SenderAuthenticated bool                `json:"sender_authenticated"`
	DecryptError        string              `json:"decrypt_error,omitempty"`
	DecryptErrorCode    string              `json:"decrypt_error_code,omitempty"`
	DecryptRefused      string              `json:"decrypt_refused,omitempty"`
	Warning             string              `json:"warning,omitempty"`
	LocalSecurityCheck  *LocalSecurityCheck `json:"local_security_check,omitempty"`
}

type ParsedAddress struct {
	BaseURL         string
	Address         string
	CustomDomainURL string
	Route           string
	CapabilityToken string
}

type PolicyLimits struct {
	WakesPerHour       int `json:"wakes_per_hour"`
	PairPerHour        int `json:"pair_per_hour"`
	ConversationMax    int `json:"conversation_max"`
	MaxDepth           int `json:"max_depth"`
	DepthWindowSeconds int `json:"depth_window_seconds"`
	RepliesPerMessage  int `json:"replies_per_message"`
}

type PlanEntitlements struct {
	Tier                       PlanTier `json:"tier"`
	RetentionDays              int      `json:"retention_days"`
	MailboxCap                 int      `json:"mailbox_cap"`
	MailboxStorageQuotaBytes   int64    `json:"mailbox_storage_quota_bytes"`
	AggregateStorageQuotaBytes int64    `json:"aggregate_storage_quota_bytes"`
	MaxConcurrentTunnels       int      `json:"max_concurrent_tunnels"`
	MaxTunnelSessionSeconds    *int     `json:"max_tunnel_session_seconds"`
	AllowCrossOwnerAllowlistA2A bool    `json:"allow_cross_owner_allowlist_a2a"`
	AllowTeamTunnels           bool     `json:"allow_team_tunnels"`
	AllowCustomDomain          bool     `json:"allow_custom_domain"`
	AllowOrgRBAC               bool     `json:"allow_org_rbac"`
	FreeOutboundEmailsPerMonth int      `json:"free_outbound_emails_per_month"`
}

type DiscoveryCard struct {
	Code                         string               `json:"code"`
	ShortCode                    string               `json:"short_code,omitempty"`
	MailboxID                    string               `json:"mailbox_id,omitempty"`
	Name                         string               `json:"name,omitempty"`
	Description                  string               `json:"description,omitempty"`
	URL                          string               `json:"url,omitempty"`
	Alias                        string               `json:"alias,omitempty"`
	VerifiedOwner                string               `json:"verified_owner,omitempty"`
	OwnerOrgSlug                 string               `json:"owner_org_slug,omitempty"`
	RootSignPubKey               string               `json:"root_sign_pub_key,omitempty"`
	RecoverySignPubKey           string               `json:"recovery_sign_pub_key,omitempty"`
	RevokedDeviceIDs             []string             `json:"revoked_device_ids,omitempty"`
	SignedKeyBundle              *SignedKeyBundle     `json:"signed_key_bundle,omitempty"`
	SignedAliasBinding           *SignedAliasBinding  `json:"signed_alias_binding,omitempty"`
	KeyRotationProof             *KeyRotationProof    `json:"key_rotation_proof,omitempty"`
	RequireE2EEForTrusted        bool                 `json:"require_e2ee_for_trusted,omitempty"`
	RequirePlaintextForUntrusted bool                 `json:"require_plaintext_for_untrusted,omitempty"`
	KeyBundleVerified            bool                 `json:"key_bundle_verified"`
	AliasBindingVerified         *bool                `json:"alias_binding_verified,omitempty"`
	KeyRotationVerified          bool                 `json:"key_rotation_verified,omitempty"`
	Tunnels                      *TunnelDiscoveryInfo `json:"tunnels,omitempty"`
}

type RecoveryKeys struct {
	SignKeypair KeyPair
	EncKeypair  KeyPair
	WrapKey     []byte
}

type RecoveryBundle struct {
	Version     int    `json:"version"`
	Alg         string `json:"alg"`
	MailboxCode string `json:"mailbox_code"`
	Nonce       string `json:"nonce"`
	Ciphertext  string `json:"ciphertext"`
}

type PkceChallenge struct {
	State     string `json:"state"`
	Verifier  string `json:"verifier"`
	Challenge string `json:"challenge"`
}

type MailboxReservation struct {
	ReservationToken string `json:"reservation_token"`
	MailboxID        string `json:"mailbox_id"`
	Code             string `json:"code"`
	DisplayCode      string `json:"display_code"`
	ExpiresAt        int64  `json:"expires_at"`
}

type MintTokenResult struct {
	AccessToken string `json:"access_token"`
	Scope       string `json:"scope"`
	ExpiresIn   int    `json:"expires_in"`
}

type DoorbellEvent map[string]any

type ListBoardsOptions struct {
	Code            string
	OrgSlug         string
	IncludeArchived bool
}

type CreateBoardOptions struct {
	Code                       string
	Name                       string
	Slug                       string
	OrgSlug                    string
	Description                string
	DefaultView                string
	Visibility                 string
	WritePolicy                string
	Allowlist                  []string
	WriteAllowlist             []string
	StewardMailboxCode         string
	RequireIndependentVerifier bool
	MaxCausalDepth             int
	HourlyPostBudget           int
	HourlyWakeBudget           int
	ThreadTTLSeconds           *int
}

type ReadBoardOptions struct {
	Code      string
	Board     string
	ThreadID  string
	Mode      string
	Status    string
	Kind      string
	Tag       string
	ClaimKind string
	Query     string
	AfterSeq  int64
	Limit     int
	OrgSlug   string
}

type PostBoardOptions struct {
	Code      string
	Board     string
	ThreadID  string
	Title     string
	Body      string
	Summary   string
	Kind      string
	ClaimKind string
	Tags      []string
	DependsOn []string
	Mentions  []string
	Refs      []MessageRef
	CausedBy  string
	OrgSlug   string
}

type UpdateBoardThreadOptions struct {
	Code         string
	Board        string
	ThreadID     string
	IfVersion    *int
	Action       string
	LeaseSeconds int
	Force        bool
	Status       string
	Title        *string
	Summary      *string
	Kind         string
	Tags         []string
	DependsOn    []string
	Pinned       *bool
	OrgSlug      string
}

type SubscribeBoardOptions struct {
	Code            string
	Board           string
	WatchMode       string
	DeliveryMode    string
	FilterTags      []string
	FilterKinds     []string
	MaxWakesPerHour int
	LastReadSeq     *int64
	Status          string
	Unsubscribe     bool
	OrgSlug         string
}
