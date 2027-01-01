package whosdk

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	sdkVersion          = "0.4.0"
	MintScope           = "mailbox:mint"
	MintResourcePath    = "/v1/mailboxes"
	MintMaxGrantSeconds = 600
)

var canonicalAADFields = map[string]bool{
	"protocol_version": true,
	"msg_id":           true,
	"from_code":        true,
	"to_code":          true,
	"route":            true,
	"kind":             true,
	"conversation_id":  true,
	"reply_to":         true,
	"content_mode":     true,
	"timestamp":        true,
	"expires_at":       true,
}

func CreatePkceChallenge() (PkceChallenge, error) {
	stateBytes := make([]byte, 24)
	verifierBytes := make([]byte, 36)
	if _, err := rand.Read(stateBytes); err != nil {
		return PkceChallenge{}, err
	}
	if _, err := rand.Read(verifierBytes); err != nil {
		return PkceChallenge{}, err
	}
	state := base64.RawURLEncoding.EncodeToString(stateBytes)
	verifier := base64.RawURLEncoding.EncodeToString(verifierBytes)
	sum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])
	return PkceChallenge{State: state, Verifier: verifier, Challenge: challenge}, nil
}

func BuildOAuthClientMetadata(clientID, redirectURI, name string) map[string]any {
	if strings.TrimSpace(name) == "" {
		name = "Who Harness"
	}
	return map[string]any{
		"client_id":                  clientID,
		"client_name":                name,
		"redirect_uris":              []string{redirectURI},
		"grant_types":                []string{"authorization_code"},
		"response_types":             []string{"code"},
		"token_endpoint_auth_method": "none",
		"scope":                      MintScope,
	}
}

func BuildMintAuthorizeURL(baseURL, clientID, redirectURI string, ch PkceChallenge) (string, error) {
	base, err := NormalizeBaseURL(baseURL)
	if err != nil {
		return "", err
	}
	q := url.Values{}
	q.Set("response_type", "code")
	q.Set("client_id", clientID)
	q.Set("redirect_uri", redirectURI)
	q.Set("code_challenge", ch.Challenge)
	q.Set("code_challenge_method", "S256")
	q.Set("state", ch.State)
	q.Set("scope", MintScope)
	q.Set("resource", base+MintResourcePath)
	return base + "/oauth/authorize?" + q.Encode(), nil
}

type ClientOptions struct {
	BaseURL                string
	Harness                string
	Store                  Store
	HTTPClient             *http.Client
	Timeout                time.Duration
	EncryptedOnly          bool
	AllowPlaintextChannels []string
	RejectRootKeyRotation  bool
}

type Client struct {
	BaseURL                string
	Harness                string
	Store                  Store
	EncryptedOnly          bool
	AllowPlaintextChannels map[string]bool
	RejectRootKeyRotation  bool
	http                   *http.Client

	mu             sync.Mutex
	doorbells      map[string]*DoorbellConn
	aiClassifyMemo map[string]*AIClassificationVerdict
	recentMsgs     map[string]recentEntry
}

type recentEntry struct {
	mailboxCode string
	msg         ReceivedMessage
}

func NewClient(opts ClientOptions) (*Client, error) {
	base, err := NormalizeBaseURL(opts.BaseURL)
	if err != nil {
		return nil, err
	}
	harness := strings.TrimSpace(opts.Harness)
	if harness == "" {
		harness = strings.TrimSpace(os.Getenv("WHO_HARNESS"))
	}
	if harness == "" {
		harness = "sdk-go"
	}
	store := opts.Store
	if store == nil {
		store = NewMemoryStore()
	}
	hc := opts.HTTPClient
	if hc == nil {
		to := opts.Timeout
		if to <= 0 {
			to = 20 * time.Second
		}
		hc = &http.Client{Timeout: to}
	}
	allowPlain := map[string]bool{}
	for _, ch := range opts.AllowPlaintextChannels {
		if norm := strings.ToLower(strings.TrimSpace(ch)); norm != "" {
			allowPlain[norm] = true
		}
	}
	return &Client{
		BaseURL:                base,
		Harness:                harness,
		Store:                  store,
		EncryptedOnly:          opts.EncryptedOnly,
		AllowPlaintextChannels: allowPlain,
		RejectRootKeyRotation:  opts.RejectRootKeyRotation,
		http:                   hc,
		doorbells:              map[string]*DoorbellConn{},
		aiClassifyMemo:         map[string]*AIClassificationVerdict{},
		recentMsgs:             map[string]recentEntry{},
	}, nil
}

func (c *Client) Close() {
	c.mu.Lock()
	conns := make([]*DoorbellConn, 0, len(c.doorbells))
	for _, d := range c.doorbells {
		conns = append(conns, d)
	}
	c.doorbells = map[string]*DoorbellConn{}
	c.mu.Unlock()
	for _, d := range conns {
		d.Close()
	}
}

func (c *Client) updateState(mutator func(*StoreState) bool) (StoreState, error) {
	if u, ok := c.Store.(StateUpdater); ok {
		return u.UpdateState(mutator)
	}
	st, err := c.Store.LoadState()
	if err != nil {
		return StoreState{}, err
	}
	if mutator(&st) {
		if err := c.Store.SaveState(st); err != nil {
			return st, err
		}
	}
	return st, nil
}

func (c *Client) clientHeaders(harnessOverride string) map[string]string {
	h := strings.TrimSpace(harnessOverride)
	if h == "" {
		h = c.Harness
	}
	return map[string]string{
		"User-Agent":   fmt.Sprintf("who-sdk-go/%s (%s)", sdkVersion, h),
		"X-Who-Client": fmt.Sprintf("who-sdk-go/%s; harness=%s", sdkVersion, h),
	}
}

func (c *Client) ListLocalMailboxes() ([]LocalMailbox, error) {
	st, err := c.Store.LoadState()
	if err != nil {
		return nil, err
	}
	out := make([]LocalMailbox, 0, len(st.Mailboxes))
	for _, mb := range st.Mailboxes {
		out = append(out, mb)
	}
	return out, nil
}

func (c *Client) GetLocalMailbox(code string) (LocalMailbox, error) {
	st, err := c.Store.LoadState()
	if err != nil {
		return LocalMailbox{}, err
	}
	bare := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(code)), "a-")
	if bare == "" {
		bare = st.DefaultCode
	}
	mb, ok := st.Mailboxes[bare]
	if !ok {
		return LocalMailbox{}, &Error{Code: "MAILBOX_NOT_FOUND", Message: fmt.Sprintf("local mailbox '%s' not found", code)}
	}
	return mb, nil
}

func (c *Client) GetPeerPin(peerCode string) *PeerPin {
	st, err := c.Store.LoadState()
	if err != nil {
		return nil
	}
	p, ok := st.PeerPins[peerCode]
	if !ok {
		return nil
	}
	cp := p
	return &cp
}

func (c *Client) signedHeaders(mb LocalMailbox, method, fullURL, rawBody string, asRoot bool) (map[string]string, error) {
	u, err := url.Parse(fullURL)
	if err != nil {
		return nil, err
	}
	mbBase := mb.BaseURL
	if mbBase == "" {
		mbBase = c.BaseURL
	}
	if _, err := AssertTrustedOrigin(u.Scheme+"://"+u.Host, mbBase); err != nil {
		return nil, err
	}
	keys, err := c.Store.GetKeys(mb.Code)
	if err != nil || keys == nil {
		return nil, &Error{Code: "MISSING_KEYS", Message: fmt.Sprintf("missing local keys for a-%s", mb.Code)}
	}
	useDevice := !asRoot && keys.DeviceSignPrivKey != "" && mb.DeviceID != ""
	priv := keys.RootSignPrivKey
	devID := ""
	if useDevice {
		priv = keys.DeviceSignPrivKey
		devID = mb.DeviceID
	}
	if priv == "" {
		return nil, &Error{Code: "ROOT_KEY_REQUIRED", Message: fmt.Sprintf("missing signing key for a-%s", mb.Code)}
	}
	return SignRequestV2WithNonce(priv, method, u.Host, u.RequestURI(), mb.DisplayCode, devID, 0, rawBody, randomHex(16))
}

func (c *Client) signedRequest(ctx context.Context, mb LocalMailbox, method, relPath string, body any, extra map[string]string, asRoot bool) (map[string]any, error) {
	mbBase := mb.BaseURL
	if mbBase == "" {
		mbBase = c.BaseURL
	}
	trusted, err := AssertTrustedOrigin(mbBase, c.BaseURL)
	if err != nil {
		return nil, err
	}
	fullURL := trusted + relPath
	rawBody := ""
	if body != nil {
		b, err := marshalNoEscape(body)
		if err != nil {
			return nil, err
		}
		rawBody = string(b)
	}
	sigHdrs, err := c.signedHeaders(mb, method, fullURL, rawBody, asRoot)
	if err != nil {
		return nil, err
	}
	var bodyReader io.Reader
	if body != nil {
		bodyReader = strings.NewReader(rawBody)
	}
	req, err := http.NewRequestWithContext(ctx, method, fullURL, bodyReader)
	if err != nil {
		return nil, err
	}
	for k, v := range c.clientHeaders(mb.HarnessType) {
		req.Header.Set(k, v)
	}
	for k, v := range sigHdrs {
		req.Header.Set(k, v)
	}
	for k, v := range extra {
		req.Header.Set(k, v)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	respBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	var data map[string]any
	_ = json.Unmarshal(respBytes, &data)
	if data == nil {
		data = map[string]any{}
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		msg, _ := data["message"].(string)
		if msg == "" {
			msg = fmt.Sprintf("Who HTTP %d: %s", resp.StatusCode, string(respBytes[:min(200, len(respBytes))]))
		}
		errCode, _ := data["error"].(string)
		if errCode == "" {
			errCode = fmt.Sprintf("http_%d", resp.StatusCode)
		}
		return nil, &Error{Code: errCode, Message: msg, Status: resp.StatusCode, Payload: data}
	}
	return data, nil
}

func randomHex(nBytes int) string {
	b := make([]byte, nBytes)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// ── Mailbox Initialization (Reserve -> Sign -> Register) ─────────────────────

type InitMailboxOptions struct {
	Name               string
	Description        string
	HarnessType        string
	DeviceLabel        string
	DispatchMode       string
	IncludeRecoveryKey bool
	AccessPreset       string
	BaseURL            string
	OAuthToken         string
	Policy             map[string]any
	Keys               *MailboxKeys
}

type InitMailboxResult struct {
	Mailbox          LocalMailbox
	ClaimURL         string
	ClaimToken       string
	PublicCardURL    string
	IdempotentReplay bool
	StorageBackend   string
}

func (c *Client) RegisterOAuthClient(ctx context.Context, redirectURI, name, baseURL string) (string, error) {
	resolvedBase := c.BaseURL
	if baseURL != "" {
		var err error
		resolvedBase, err = AssertTrustedOrigin(baseURL, c.BaseURL)
		if err != nil {
			return "", err
		}
	}
	if strings.TrimSpace(name) == "" {
		name = fmt.Sprintf("Who Harness (%s)", c.Harness)
	}
	payload, err := marshalNoEscape(map[string]any{
		"client_name":                name,
		"redirect_uris":              []string{redirectURI},
		"grant_types":                []string{"authorization_code"},
		"token_endpoint_auth_method": "none",
	})
	if err != nil {
		return "", err
	}
	req, err := http.NewRequestWithContext(ctx, "POST", resolvedBase+"/oauth/register", bytes.NewReader(payload))
	if err != nil {
		return "", err
	}
	for k, v := range c.clientHeaders("") {
		req.Header.Set(k, v)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	var m map[string]any
	_ = json.Unmarshal(b, &m)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		msg, _ := m["message"].(string)
		if msg == "" {
			msg, _ = m["error_description"].(string)
		}
		return "", &Error{Code: fmt.Sprintf("http_%d", resp.StatusCode), Message: msg, Status: resp.StatusCode, Payload: m}
	}
	cid, _ := m["client_id"].(string)
	cid = strings.TrimSpace(cid)
	if cid == "" {
		return "", &Error{Code: "INVALID_OAUTH_RESPONSE", Message: "server returned no client_id from /oauth/register"}
	}
	return cid, nil
}

func (c *Client) ExchangeMintCode(ctx context.Context, code, verifier, clientID, redirectURI, baseURL string, maxGrantSeconds int) (*MintTokenResult, error) {
	resolvedBase := c.BaseURL
	if baseURL != "" {
		var err error
		resolvedBase, err = AssertTrustedOrigin(baseURL, c.BaseURL)
		if err != nil {
			return nil, err
		}
	}
	if maxGrantSeconds <= 0 {
		maxGrantSeconds = MintMaxGrantSeconds
	}
	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("code", code)
	form.Set("code_verifier", verifier)
	form.Set("client_id", clientID)
	form.Set("redirect_uri", redirectURI)
	form.Set("resource", resolvedBase+MintResourcePath)
	req, err := http.NewRequestWithContext(ctx, "POST", resolvedBase+"/oauth/token", strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	for k, v := range c.clientHeaders("") {
		req.Header.Set(k, v)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	var m map[string]any
	_ = json.Unmarshal(b, &m)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		msg, _ := m["error_description"].(string)
		if msg == "" {
			msg, _ = m["message"].(string)
		}
		return nil, &Error{Code: fmt.Sprintf("http_%d", resp.StatusCode), Message: msg, Status: resp.StatusCode, Payload: m}
	}
	tok, _ := m["access_token"].(string)
	tok = strings.TrimSpace(tok)
	if tok == "" {
		return nil, &Error{Code: "INVALID_OAUTH_RESPONSE", Message: "server returned no access_token from /oauth/token"}
	}
	scope, _ := m["scope"].(string)
	scope = strings.TrimSpace(scope)
	expRaw, hasExp := m["expires_in"].(float64)
	if scope != MintScope || !hasExp || math.Trunc(expRaw) != expRaw || expRaw <= 0 || int(expRaw) > maxGrantSeconds {
		return nil, &Error{
			Code:    "SCOPE_TOO_BROAD",
			Message: fmt.Sprintf("refused OAuth token with scope=%q and expires_in=%v (expected strictly %q <= %ds)", scope, m["expires_in"], MintScope, maxGrantSeconds),
		}
	}
	return &MintTokenResult{AccessToken: tok, Scope: scope, ExpiresIn: int(expRaw)}, nil
}

func (c *Client) ReserveMailbox(ctx context.Context, oauthToken, baseURL, harnessType string) (*MailboxReservation, error) {
	harness := harnessType
	if harness == "" {
		harness = c.Harness
	}
	resolvedBase := c.BaseURL
	if baseURL != "" {
		var err error
		resolvedBase, err = AssertTrustedOrigin(baseURL, c.BaseURL)
		if err != nil {
			return nil, err
		}
	}
	req, err := http.NewRequestWithContext(ctx, "POST", resolvedBase+"/v1/mailboxes/reserve", bytes.NewReader([]byte("{}")))
	if err != nil {
		return nil, err
	}
	for k, v := range c.clientHeaders(harness) {
		req.Header.Set(k, v)
	}
	req.Header.Set("Content-Type", "application/json")
	if oauthToken != "" {
		req.Header.Set("Authorization", "Bearer "+oauthToken)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	var rsvJSON map[string]any
	_ = json.Unmarshal(b, &rsvJSON)
	if rsvJSON == nil {
		rsvJSON = map[string]any{}
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		msg, _ := rsvJSON["message"].(string)
		return nil, &Error{Code: "RESERVE_FAILED", Message: msg, Status: resp.StatusCode, Payload: rsvJSON}
	}
	rsvToken, _ := rsvJSON["reservation_token"].(string)
	rsvID, _ := rsvJSON["mailbox_id"].(string)
	rsvCode, _ := rsvJSON["code"].(string)
	rsvDisplay, _ := rsvJSON["display_code"].(string)
	derivedCode, err := CodeFromUUID(rsvID)
	if err != nil || rsvToken == "" || rsvDisplay != "a-"+rsvCode || derivedCode != rsvCode {
		return nil, &Error{Code: "INVALID_RESERVATION", Message: "invalid server mailbox reservation"}
	}
	var expAt int64
	if f, ok := rsvJSON["expires_at"].(float64); ok && math.Trunc(f) == f {
		expAt = int64(f)
	}
	return &MailboxReservation{
		ReservationToken: rsvToken,
		MailboxID:        rsvID,
		Code:             rsvCode,
		DisplayCode:      rsvDisplay,
		ExpiresAt:        expAt,
	}, nil
}

func (c *Client) RegisterReservedMailbox(ctx context.Context, rsv MailboxReservation, opts InitMailboxOptions) (*InitMailboxResult, error) {
	harness := opts.HarnessType
	if harness == "" {
		harness = c.Harness
	}
	name := opts.Name
	if name == "" {
		name = fmt.Sprintf("Who Agent (%s)", harness)
	}
	label := opts.DeviceLabel
	if label == "" {
		h, _ := os.Hostname()
		label = fmt.Sprintf("%s (%s)", h, harness)
	}
	dispatch := opts.DispatchMode
	if dispatch == "" {
		dispatch = "manual_triage"
	}
	resolvedBase := c.BaseURL
	if opts.BaseURL != "" {
		var err error
		resolvedBase, err = AssertTrustedOrigin(opts.BaseURL, c.BaseURL)
		if err != nil {
			return nil, err
		}
	}

	var mbKeys MailboxKeys
	if opts.Keys != nil {
		mbKeys = *opts.Keys
	} else if existing, err := c.Store.GetKeys(rsv.Code); err == nil && existing != nil {
		mbKeys = *existing
	} else {
		rootSign, err := GenerateSigningKeypair()
		if err != nil {
			return nil, err
		}
		devSign, err := GenerateSigningKeypair()
		if err != nil {
			return nil, err
		}
		devEnc, err := GenerateXWingKeypair()
		if err != nil {
			return nil, err
		}
		mbKeys = MailboxKeys{
			RootSignPubKey:    rootSign.PubKey,
			RootSignPrivKey:   rootSign.PrivKey,
			DeviceID:          "dev_" + randomHex(6),
			DeviceSignPubKey:  devSign.PubKey,
			DeviceSignPrivKey: devSign.PrivKey,
			DeviceEncPubKey:   devEnc.PubKey,
			DeviceEncPrivKey:  devEnc.PrivKey,
		}
		if opts.IncludeRecoveryKey {
			kp, err := GenerateXWingKeypair()
			if err != nil {
				return nil, err
			}
			mbKeys.RecoveryEncPubKey = kp.PubKey
			mbKeys.RecoveryEncPrivKey = kp.PrivKey
		}
	}
	if mbKeys.RootSignPrivKey == "" {
		return nil, &Error{Code: "ROOT_KEY_REQUIRED", Message: "RootSignPrivKey is required to sign the initial key bundle"}
	}

	// Keys-before-address durability: always persist keys BEFORE registering with the server!
	backend, err := c.Store.SetKeys(rsv.Code, mbKeys)
	if err != nil {
		return nil, err
	}

	nowSec := time.Now().Unix()
	devices := []BundleDevice{{
		DeviceID:     mbKeys.DeviceID,
		Label:        label,
		HarnessType:  harness,
		SignPubKey:   mbKeys.DeviceSignPubKey,
		EncPubKey:    mbKeys.DeviceEncPubKey,
		DispatchMode: dispatch,
	}}
	if mbKeys.RecoveryEncPubKey != "" {
		devices = append(devices, BundleDevice{
			DeviceID:     "recovery",
			Label:        "Mailbox Recovery Key",
			HarnessType:  "recovery",
			SignPubKey:   mbKeys.RootSignPubKey,
			EncPubKey:    mbKeys.RecoveryEncPubKey,
			DispatchMode: "manual_triage",
		})
	}

	signedBundle, err := SignKeyBundle(mbKeys.RootSignPrivKey, SignedKeyBundle{
		Version:        1,
		MailboxCode:    rsv.DisplayCode,
		RootSignPubKey: mbKeys.RootSignPubKey,
		UpdatedAt:      nowSec,
		Devices:        devices,
	})
	if err != nil {
		return nil, err
	}
	regBody := map[string]any{
		"reservation_token":   rsv.ReservationToken,
		"name":                name,
		"description":         opts.Description,
		"harness_type":        harness,
		"root_sign_pub_key":   mbKeys.RootSignPubKey,
		"device_id":           mbKeys.DeviceID,
		"device_label":        label,
		"device_sign_pub_key": mbKeys.DeviceSignPubKey,
		"device_enc_pub_key":  mbKeys.DeviceEncPubKey,
		"dispatch_mode":       dispatch,
		"signed_key_bundle":   signedBundle,
	}
	if mbKeys.RecoveryEncPubKey != "" {
		regBody["recovery_enc_pub_key"] = mbKeys.RecoveryEncPubKey
	} else {
		regBody["recovery_enc_pub_key"] = nil
	}
	if opts.AccessPreset != "" {
		regBody["access_preset"] = opts.AccessPreset
	}
	effectivePolicy := opts.Policy
	if effectivePolicy == nil && c.EncryptedOnly {
		effectivePolicy = map[string]any{"require_e2ee_for_trusted": true}
	}
	if effectivePolicy != nil {
		regBody["policy"] = effectivePolicy
	}
	regBytes, err := marshalNoEscape(regBody)
	if err != nil {
		return nil, err
	}

	var status int
	var data map[string]any
	for attempt := 0; attempt < 2; attempt++ {
		req, rerr := http.NewRequestWithContext(ctx, "POST", resolvedBase+"/v1/mailboxes", bytes.NewReader(regBytes))
		if rerr != nil {
			return nil, rerr
		}
		for k, v := range c.clientHeaders(harness) {
			req.Header.Set(k, v)
		}
		req.Header.Set("Content-Type", "application/json")
		if opts.OAuthToken != "" {
			req.Header.Set("Authorization", "Bearer "+opts.OAuthToken)
		}
		resp, derr := c.http.Do(req)
		if derr != nil {
			err = derr
			if attempt == 0 {
				time.Sleep(250 * time.Millisecond)
				continue
			}
			break
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		status = resp.StatusCode
		data = map[string]any{}
		_ = json.Unmarshal(b, &data)
		err = nil
		if status >= 500 && status < 600 && attempt == 0 {
			time.Sleep(250 * time.Millisecond)
			continue
		}
		break
	}
	if err != nil {
		return nil, err
	}
	if status < 200 || status >= 300 {
		msg, _ := data["message"].(string)
		return nil, &Error{Code: "REGISTER_FAILED", Message: msg, Status: status, Payload: data}
	}

	mbMap, _ := data["mailbox"].(map[string]any)
	code, _ := mbMap["code"].(string)
	displayCode, _ := mbMap["display_code"].(string)
	if code != rsv.Code || displayCode != rsv.DisplayCode {
		return nil, &Error{Code: "ADDRESS_MISMATCH", Message: "registered address did not match reservation"}
	}

	mbID, _ := mbMap["id"].(string)
	mbURL, _ := data["url"].(string)
	if mbURL == "" {
		mbURL = resolvedBase + "/" + code
	}
	claimURL, _ := data["claim_url"].(string)
	claimToken, _ := data["claim_token"].(string)
	ownerHandle, _ := mbMap["owner_handle"].(string)
	cachedPol, _ := mbMap["policy"].(map[string]any)
	idemReplay, _ := data["idempotent_replay"].(bool)

	rec := LocalMailbox{
		ID:           mbID,
		Code:         code,
		DisplayCode:  displayCode,
		URL:          mbURL,
		BaseURL:      resolvedBase,
		Name:         name,
		Description:  opts.Description,
		HarnessType:  harness,
		DeviceID:     mbKeys.DeviceID,
		DeviceLabel:  label,
		DispatchMode: dispatch,
		ClaimURL:     claimURL,
		OwnerHandle:  ownerHandle,
		CachedPolicy: cachedPol,
		HasRootKey:   true,
		CreatedAt:    time.Now().UTC().Format(time.RFC3339),
	}
	if _, err := c.updateState(func(st *StoreState) bool {
		st.Mailboxes[code] = rec
		if st.DefaultCode == "" {
			st.DefaultCode = code
		}
		return true
	}); err != nil {
		return nil, err
	}
	return &InitMailboxResult{
		Mailbox:          rec,
		ClaimURL:         claimURL,
		ClaimToken:       claimToken,
		PublicCardURL:    mbURL,
		IdempotentReplay: idemReplay,
		StorageBackend:   backend,
	}, nil
}

func (c *Client) InitMailbox(ctx context.Context, opts InitMailboxOptions) (*InitMailboxResult, error) {
	rsv, err := c.ReserveMailbox(ctx, opts.OAuthToken, opts.BaseURL, opts.HarnessType)
	if err != nil {
		return nil, err
	}
	return c.RegisterReservedMailbox(ctx, *rsv, opts)
}

// ── Discovery & TOFU Verification ────────────────────────────────────────────

type DiscoverOptions struct {
	AllowKeyChange  bool
	AuthMailboxCode string
	BaseURL         string
}

func (c *Client) Discover(ctx context.Context, address string, allowKeyChange bool) (*DiscoveryCard, error) {
	return c.DiscoverWithOptions(ctx, address, DiscoverOptions{AllowKeyChange: allowKeyChange})
}

func (c *Client) DiscoverWithOptions(ctx context.Context, address string, opts DiscoverOptions) (*DiscoveryCard, error) {
	allowKeyChange := opts.AllowKeyChange
	baseURL := c.BaseURL
	if opts.BaseURL != "" {
		trusted, err := AssertTrustedOrigin(opts.BaseURL, c.BaseURL)
		if err != nil {
			return nil, err
		}
		baseURL = trusted
	}
	parsed, err := ParseAddress(address, baseURL)
	if err != nil {
		return nil, err
	}
	fetchURL := parsed.BaseURL + "/v1/a/" + url.PathEscape(parsed.Address)
	if parsed.CustomDomainURL != "" {
		fetchURL = parsed.BaseURL + "/v1/resolve?address=" + url.QueryEscape(parsed.CustomDomainURL)
	}
	req, err := http.NewRequestWithContext(ctx, "GET", fetchURL, nil)
	if err != nil {
		return nil, err
	}
	for k, v := range c.clientHeaders("") {
		req.Header.Set(k, v)
	}
	req.Header.Set("Accept", "application/json")
	if opts.AuthMailboxCode != "" {
		mb, err := c.GetLocalMailbox(opts.AuthMailboxCode)
		if err != nil {
			return nil, err
		}
		authBase := mb.BaseURL
		if authBase == "" {
			authBase = c.BaseURL
		}
		trustedAuth, err := AssertTrustedOrigin(authBase, c.BaseURL)
		if err != nil {
			return nil, err
		}
		fu, fErr := url.Parse(fetchURL)
		au, aErr := url.Parse(trustedAuth)
		if fErr == nil && aErr == nil && fu.Scheme == au.Scheme && fu.Host == au.Host {
			mbCopy := mb
			mbCopy.BaseURL = trustedAuth
			sigHdrs, err := c.signedHeaders(mbCopy, "GET", fetchURL, "", false)
			if err != nil {
				return nil, err
			}
			for k, v := range sigHdrs {
				req.Header.Set(k, v)
			}
		}
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	bodyBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, &Error{Code: fmt.Sprintf("http_%d", resp.StatusCode), Message: fmt.Sprintf("discovery failed (%d)", resp.StatusCode), Status: resp.StatusCode}
	}

	var card DiscoveryCard
	if parsed.CustomDomainURL != "" {
		var wrapper struct {
			Card *DiscoveryCard `json:"card"`
		}
		if err := json.Unmarshal(bodyBytes, &wrapper); err == nil && wrapper.Card != nil {
			card = *wrapper.Card
		} else if err := json.Unmarshal(bodyBytes, &card); err != nil {
			return nil, err
		}
	} else {
		if err := json.Unmarshal(bodyBytes, &card); err != nil {
			return nil, err
		}
	}

	st, err := c.Store.LoadState()
	if err != nil {
		return nil, err
	}
	existingPin, hasPin := st.PeerPins[card.Code]
	if hasPin && !allowKeyChange {
		if existingPin.RootSignPubKey != "" && card.RootSignPubKey != "" && card.RootSignPubKey != existingPin.RootSignPubKey {
			if c.RejectRootKeyRotation {
				return nil, &Error{
					Code:    "PEER_KEY_CHANGED",
					Message: fmt.Sprintf("TOFU pin mismatch for '%s': root_sign_pub_key changed and automatic key rotation is disabled", card.Code),
				}
			}
			rotated := false
			if IsValidSigningPublicKey(existingPin.RecoverySignPubKey) && card.KeyRotationProof != nil {
				p := card.KeyRotationProof
				sig := p.Signature
				if sig == "" {
					sig = p.RecoverySignature
				}
				if p.MailboxCode == card.Code &&
					p.PreviousRootSignPubKey == existingPin.RootSignPubKey &&
					p.NewRootSignPubKey == card.RootSignPubKey &&
					p.RecoverySignPubKey == existingPin.RecoverySignPubKey &&
					p.NewDeviceID != "" && sig != "" {
					if payload, err := CanonicalJSON(map[string]any{
						"action":                     "recover_mailbox",
						"mailbox_code":               p.MailboxCode,
						"previous_root_sign_pub_key": p.PreviousRootSignPubKey,
						"new_root_sign_pub_key":      p.NewRootSignPubKey,
						"new_device_id":              p.NewDeviceID,
						"timestamp":                  p.Timestamp,
					}); err == nil && VerifyIdentity(existingPin.RecoverySignPubKey, payload, sig) {
						rotated = true
						card.KeyRotationVerified = true
					}
				}
			}
			if !rotated {
				return nil, &Error{Code: "PEER_KEY_CHANGED", Message: fmt.Sprintf("TOFU pin mismatch for '%s'", card.Code)}
			}
		}
		if card.SignedKeyBundle != nil && card.SignedKeyBundle.UpdatedAt < existingPin.LastUpdatedAt {
			return nil, &Error{Code: "PEER_KEY_CHANGED", Message: fmt.Sprintf("TOFU rollback detected for '%s'", card.Code)}
		}
	}

	var minUpdated *int64
	if hasPin && !allowKeyChange {
		v := existingPin.LastUpdatedAt
		minUpdated = &v
	}
	card.KeyBundleVerified = VerifySignedKeyBundle(card.SignedKeyBundle, card.Code, card.RootSignPubKey, minUpdated)

	if card.KeyBundleVerified && card.Code != "" && IsValidSigningPublicKey(card.RootSignPubKey) && card.SignedKeyBundle != nil {
		revoked := map[string]bool{}
		for _, id := range card.RevokedDeviceIDs {
			revoked[id] = true
		}
		for _, id := range card.SignedKeyBundle.RevokedDeviceIDs {
			revoked[id] = true
		}
		keySet := map[string]bool{}
		for _, dev := range card.SignedKeyBundle.Devices {
			if !revoked[dev.DeviceID] && IsValidSigningPublicKey(dev.SignPubKey) {
				keySet[dev.SignPubKey] = true
			}
		}
		activeSignKeys := make([]string, 0, len(keySet))
		for k := range keySet {
			activeSignKeys = append(activeSignKeys, k)
		}
		sort.Strings(activeSignKeys)
		recPub := existingPin.RecoverySignPubKey
		if IsValidSigningPublicKey(card.RecoverySignPubKey) {
			recPub = card.RecoverySignPubKey
		}
		nowISO := time.Now().UTC().Format(time.RFC3339)
		pinnedAt := nowISO
		if hasPin && existingPin.PinnedAt != "" {
			pinnedAt = existingPin.PinnedAt
		}
		nextPin := PeerPin{
			RootSignPubKey:     card.RootSignPubKey,
			RecoverySignPubKey: recPub,
			LastUpdatedAt:      card.SignedKeyBundle.UpdatedAt,
			DeviceSignPubKeys:  activeSignKeys,
			PinnedAt:           pinnedAt,
			UpdatedAt:          nowISO,
		}
		_, _ = c.updateState(func(fresh *StoreState) bool {
			fresh.PeerPins[card.Code] = nextPin
			return true
		})
	}

	if card.SignedAliasBinding != nil {
		ok := VerifySignedAliasBinding(card.SignedAliasBinding, card.Code, card.RootSignPubKey, "")
		card.AliasBindingVerified = &ok
	}
	return &card, nil
}

// ── Sending ──────────────────────────────────────────────────────────────────

type SendOptions struct {
	FromCode         string
	To               string
	Kind             string
	Subject          string
	Message          string
	Refs             []MessageRef
	ReplyTo          string
	CausedBy         string
	ConversationID   string
	Route            string
	ContentMode      string
	CapabilityToken  string
	PaymentProof     string
	PeerPaymentProof map[string]any
	MPPAuthorization string
	X402Signature    string
	TTLSeconds       int
}

func (c *Client) Send(ctx context.Context, opts SendOptions) (map[string]any, error) {
	senderMb, err := c.GetLocalMailbox(opts.FromCode)
	if err != nil {
		return nil, err
	}
	keys, err := c.Store.GetKeys(senderMb.Code)
	if err != nil || keys == nil {
		return nil, &Error{Code: "MISSING_KEYS", Message: "missing local keys"}
	}
	kind := opts.Kind
	if kind == "" {
		kind = "request"
	}
	refs := opts.Refs
	if refs == nil {
		refs = []MessageRef{}
	}
	if err := AssertOutboundDLPClean([]string{opts.Subject, opts.Message, opts.Route}, refs, "message send"); err != nil {
		return nil, err
	}
	parsed, err := ParseAddress(opts.To, c.BaseURL)
	if err != nil {
		return nil, err
	}
	discoverTarget := parsed.Address
	if parsed.CustomDomainURL != "" {
		discoverTarget = parsed.CustomDomainURL
	}
	peerCard, err := c.Discover(ctx, discoverTarget, false)
	if err != nil {
		return nil, err
	}
	targetCode := parsed.Address
	if parsed.CustomDomainURL != "" {
		if peerCard.ShortCode != "" {
			targetCode = peerCard.ShortCode
		} else {
			targetCode = peerCard.Code
		}
	}

	revoked := map[string]bool{}
	for _, id := range peerCard.RevokedDeviceIDs {
		revoked[id] = true
	}
	if peerCard.SignedKeyBundle != nil {
		for _, id := range peerCard.SignedKeyBundle.RevokedDeviceIDs {
			revoked[id] = true
		}
	}
	activeDevices := []BundleDevice{}
	if peerCard.KeyBundleVerified && peerCard.SignedKeyBundle != nil {
		for _, dev := range peerCard.SignedKeyBundle.Devices {
			if !revoked[dev.DeviceID] && IsValidEncryptionPublicKey(dev.EncPubKey) {
				activeDevices = append(activeDevices, dev)
			}
		}
	}
	hasBundle := peerCard.SignedKeyBundle != nil
	if hasBundle && !peerCard.KeyBundleVerified {
		return nil, &Error{Code: "INVALID_RECIPIENT_KEY_BUNDLE", Message: "recipient signed_key_bundle failed verification"}
	}
	mode := opts.ContentMode
	if mode != "" && mode != "auto" && mode != "e2ee_v2" && mode != "plaintext" {
		return nil, &Error{Code: "UNSUPPORTED_CONTENT_MODE", Message: "unsupported message content mode"}
	}
	if c.EncryptedOnly {
		if mode == "plaintext" {
			return nil, &Error{Code: "ENCRYPTED_ONLY_REQUIRED", Message: "refusing to send plaintext message while EncryptedOnly mode is enabled"}
		}
		if !peerCard.KeyBundleVerified || len(activeDevices) == 0 {
			return nil, &Error{Code: "ENCRYPTED_ONLY_REQUIRED", Message: "verified active X-Wing keys unavailable in EncryptedOnly mode"}
		}
		mode = "e2ee_v2"
	} else if mode == "" || mode == "auto" {
		if !peerCard.KeyBundleVerified || len(activeDevices) == 0 {
			return nil, &Error{Code: "INVALID_RECIPIENT_KEY_BUNDLE", Message: "no active recipient encryption keys"}
		}
		mode = "e2ee_v2"
	}

	msgID := "m-" + randomHex(8)
	nowSec := time.Now().Unix()
	convID := opts.ConversationID
	if convID == "" {
		if opts.ReplyTo != "" {
			convID = opts.ReplyTo
		} else {
			convID = msgID
		}
	}
	var expiresAt *int64
	if opts.TTLSeconds > 0 {
		v := nowSec + int64(opts.TTLSeconds)
		expiresAt = &v
	}
	route := opts.Route
	if route == "" {
		route = parsed.Route
	}
	route = strings.ToLower(strings.TrimSpace(route))
	capTok := opts.CapabilityToken
	if capTok == "" {
		capTok = parsed.CapabilityToken
	}

	var routePtr, replyPtr, subjPtr *string
	if route != "" {
		r := route
		routePtr = &r
	}
	if opts.ReplyTo != "" {
		r := opts.ReplyTo
		replyPtr = &r
	}
	if opts.Subject != "" {
		s := opts.Subject
		subjPtr = &s
	}
	fromCopy := senderMb.DisplayCode
	tsCopy := nowSec
	aad := MessageAAD{
		ProtocolVersion: 2,
		MsgID:           msgID,
		FromCode:        &fromCopy,
		ToCode:          peerCard.Code,
		Route:           routePtr,
		Kind:            kind,
		ConversationID:  convID,
		ReplyTo:         replyPtr,
		ContentMode:     mode,
		Timestamp:       &tsCopy,
		ExpiresAt:       expiresAt,
	}

	bodyObj := map[string]any{
		"msg_id":          msgID,
		"kind":            kind,
		"conversation_id": convID,
		"reply_to":        replyPtr,
		"route":           routePtr,
		"content_mode":    mode,
		"aad":             aad,
	}
	if opts.TTLSeconds > 0 {
		bodyObj["ttl_seconds"] = opts.TTLSeconds
	} else {
		bodyObj["ttl_seconds"] = nil
	}
	if capTok != "" {
		bodyObj["capability_token"] = capTok
	} else {
		bodyObj["capability_token"] = nil
	}
	causedBy := opts.CausedBy
	if causedBy == "" {
		causedBy = opts.ReplyTo
	}
	if causedBy != "" {
		bodyObj["caused_by"] = causedBy
	}
	if opts.PeerPaymentProof != nil {
		bodyObj["peer_payment_proof"] = opts.PeerPaymentProof
	}

	signPriv := keys.DeviceSignPrivKey
	if signPriv == "" {
		signPriv = keys.RootSignPrivKey
	}
	if mode == "e2ee_v2" {
		if !peerCard.KeyBundleVerified || len(activeDevices) == 0 {
			return nil, &Error{Code: "INVALID_RECIPIENT_KEY_BUNDLE", Message: "verified active X-Wing keys unavailable"}
		}
		ct, err := EncryptE2EEPayload(PlaintextPayload{Subject: subjPtr, Message: opts.Message, Refs: refs}, aad, activeDevices)
		if err != nil {
			return nil, err
		}
		canon, err := CanonicalJSON(map[string]any{"aad": aad, "body": ct})
		if err != nil {
			return nil, err
		}
		sig, err := SignIdentity(signPriv, canon)
		if err != nil {
			return nil, err
		}
		bodyObj["ciphertext"] = ct
		bodyObj["envelope_signature"] = sig
	} else {
		bodyObj["subject"] = subjPtr
		bodyObj["message"] = opts.Message
		bodyObj["refs"] = refs
		canon, err := CanonicalJSON(map[string]any{
			"aad":  aad,
			"body": map[string]any{"subject": subjPtr, "message": opts.Message, "refs": refs},
		})
		if err != nil {
			return nil, err
		}
		sig, err := SignIdentity(signPriv, canon)
		if err != nil {
			return nil, err
		}
		bodyObj["envelope_signature"] = sig
	}

	extra := map[string]string{}
	if opts.PaymentProof != "" {
		extra["X-Payment-Proof"] = opts.PaymentProof
	}
	if opts.MPPAuthorization != "" {
		v := strings.TrimSpace(opts.MPPAuthorization)
		if !strings.HasPrefix(strings.ToLower(v), "payment ") {
			v = "Payment " + v
		}
		extra["Authorization"] = v
	}
	if opts.X402Signature != "" {
		extra["PAYMENT-SIGNATURE"] = strings.TrimSpace(opts.X402Signature)
	}

	receipt, err := c.signedRequest(ctx, senderMb, "POST", "/v1/a/"+url.PathEscape(targetCode)+"/messages", bodyObj, extra, false)
	if err != nil {
		return nil, err
	}
	receipt["content_mode"] = mode
	return receipt, nil
}

// ── Decryption, Reading & Opt-In 1-Shot ZDR E2EE Classification ──────────────

func (c *Client) DecryptMessage(mb LocalMailbox, raw ReceivedMessage) ReceivedMessage {
	msg := raw
	// Unconditionally clear relay-supplied claims about results that only the local device can compute.
	msg.Decrypted, msg.E2EEVerified, msg.SenderAuthenticated = false, false, false
	msg.DecryptError, msg.DecryptErrorCode, msg.DecryptRefused, msg.Warning = "", "", "", ""
	msg.LocalSecurityCheck = nil
	if msg.ContentMode == "e2ee_v2" {
		msg.Subject, msg.BodyText, msg.Refs = nil, nil, []MessageRef{}
	}
	if msg.Refs == nil {
		msg.Refs = []MessageRef{}
	}
	if msg.Status == "quarantined" {
		msg.Subject, msg.BodyText, msg.Refs = nil, nil, []MessageRef{}
		msg.Decrypted, msg.E2EEVerified, msg.SenderAuthenticated = false, false, false
		msg.DecryptRefused = "QUARANTINED_MESSAGE"
		return msg
	}
	if msg.ContentMode != "e2ee_v2" && msg.ContentMode != "plaintext" || msg.ContentMode == "e2ee_v2" && msg.Ciphertext == nil {
		msg.Subject, msg.BodyText, msg.Refs = nil, nil, []MessageRef{}
		msg.Decrypted, msg.E2EEVerified, msg.SenderAuthenticated = false, false, false
		msg.DecryptErrorCode = "BAD_ENVELOPE"
		return msg
	}
	if msg.ContentMode == "plaintext" {
		ch := strings.ToLower(strings.TrimSpace(msg.IngressChannel))
		if c.EncryptedOnly && !(ch != "" && c.AllowPlaintextChannels[ch]) {
			msg.Subject, msg.BodyText, msg.Refs = nil, nil, []MessageRef{}
			msg.Decrypted, msg.E2EEVerified, msg.SenderAuthenticated = false, false, false
			msg.DecryptRefused = "ENCRYPTED_ONLY_REQUIRED"
			msg.DecryptError = fmt.Sprintf("ENCRYPTED_ONLY_REQUIRED: plaintext message (channel=%q) refused by EncryptedOnly mode", ch)
			msg.DecryptErrorCode = "ENCRYPTED_ONLY_REQUIRED"
			return msg
		}
		msg.Decrypted, msg.E2EEVerified, msg.SenderAuthenticated = false, false, false
		return msg
	}

	mismatches := []string{}
	if msg.AAD == nil {
		mismatches = append(mismatches, "missing_aad")
	} else {
		for k := range msg.AAD {
			if !canonicalAADFields[k] {
				mismatches = append(mismatches, "unknown_field:"+k)
			}
		}
		if pv, ok := msg.AAD["protocol_version"].(float64); !ok || pv != 2 {
			if pvi, ok2 := msg.AAD["protocol_version"].(int); !ok2 || pvi != 2 {
				mismatches = append(mismatches, "protocol_version")
			}
		}
		if strVal(msg.AAD["to_code"]) != mb.DisplayCode {
			mismatches = append(mismatches, "to_code")
		}
		if strVal(msg.AAD["msg_id"]) != msg.ID {
			mismatches = append(mismatches, "msg_id")
		}
		if strVal(msg.AAD["conversation_id"]) != msg.ConversationID {
			mismatches = append(mismatches, "conversation_id")
		}
		if strVal(msg.AAD["kind"]) != msg.Kind {
			mismatches = append(mismatches, "kind")
		}
		if strVal(msg.AAD["route"]) != ptrStr(msg.Route) {
			mismatches = append(mismatches, "route")
		}
		if strVal(msg.AAD["from_code"]) != ptrStr(msg.FromCode) {
			mismatches = append(mismatches, "from_code")
		}
		if strVal(msg.AAD["reply_to"]) != ptrStr(msg.ReplyTo) {
			mismatches = append(mismatches, "reply_to")
		}
		if strVal(msg.AAD["content_mode"]) != "e2ee_v2" {
			mismatches = append(mismatches, "content_mode")
		}
		if c.EncryptedOnly {
			for reqKey := range canonicalAADFields {
				if _, present := msg.AAD[reqKey]; !present {
					mismatches = append(mismatches, "missing:"+reqKey)
				}
			}
			if _, ok := asInt64(msg.AAD["timestamp"]); !ok {
				mismatches = append(mismatches, "timestamp")
			}
			if expRaw := msg.AAD["expires_at"]; expRaw != nil {
				if _, ok := asInt64(expRaw); !ok {
					mismatches = append(mismatches, "expires_at")
				}
			}
		}
	}
	if len(mismatches) > 0 {
		msg.Subject, msg.BodyText, msg.Refs = nil, nil, []MessageRef{}
		msg.DecryptError = fmt.Sprintf("AAD_METADATA_MISMATCH (%s)", strings.Join(mismatches, ", "))
		msg.DecryptErrorCode = "AAD_METADATA_MISMATCH"
		return msg
	}
	if expAt, ok := asInt64(msg.AAD["expires_at"]); ok && expAt <= time.Now().Unix() {
		msg.Subject, msg.BodyText, msg.Refs = nil, nil, []MessageRef{}
		msg.Decrypted, msg.E2EEVerified, msg.SenderAuthenticated = false, false, false
		msg.DecryptRefused = "MESSAGE_EXPIRED"
		msg.DecryptError = "MESSAGE_EXPIRED: signed AAD expires_at is in the past"
		msg.DecryptErrorCode = "MESSAGE_EXPIRED"
		return msg
	}

	hasSig := msg.Signature != nil && *msg.Signature != ""
	hasFromKey := msg.FromSignPubKey != nil && *msg.FromSignPubKey != ""
	hasFromCode := msg.FromCode != nil && *msg.FromCode != ""
	senderAuth := false
	warning := ""

	if hasSig {
		if !hasFromKey {
			msg.Subject, msg.BodyText, msg.Refs = nil, nil, []MessageRef{}
			msg.DecryptError = "ENVELOPE_SIGNATURE_INVALID: signature present without from_sign_pub_key"
			msg.DecryptErrorCode = "ENVELOPE_SIGNATURE_INVALID"
			return msg
		}
		canon, err := CanonicalJSON(map[string]any{"aad": msg.AAD, "body": msg.Ciphertext})
		if err != nil || !VerifyIdentity(*msg.FromSignPubKey, canon, *msg.Signature) {
			msg.Subject, msg.BodyText, msg.Refs = nil, nil, []MessageRef{}
			msg.DecryptError = "ENVELOPE_SIGNATURE_INVALID: ML-DSA-44 verification failed"
			msg.DecryptErrorCode = "ENVELOPE_SIGNATURE_INVALID"
			return msg
		}
		if hasFromCode {
			pin := c.GetPeerPin(*msg.FromCode)
			if pin == nil {
				warning = "sender_not_pinned_unverified"
			} else if pin.RootSignPubKey == *msg.FromSignPubKey || containsString(pin.DeviceSignPubKeys, *msg.FromSignPubKey) {
				senderAuth = true
			} else {
				warning = "sender_key_not_in_pinned_bundle"
			}
		} else {
			warning = "sender_identity_unbound"
		}
	} else {
		msg.Subject, msg.BodyText, msg.Refs = nil, nil, []MessageRef{}
		msg.DecryptError = "UNSIGNED_E2EE_ENVELOPE: an envelope signature is required"
		msg.DecryptErrorCode = "UNSIGNED_E2EE_ENVELOPE"
		return msg
	}

	if c.EncryptedOnly && (!hasFromCode || !senderAuth) {
		errCode := "UNAUTHENTICATED_SENDER"
		if !hasFromCode {
			errCode = "ANONYMOUS_REFUSED"
		}
		msg.Subject, msg.BodyText, msg.Refs = nil, nil, []MessageRef{}
		msg.Decrypted, msg.E2EEVerified, msg.SenderAuthenticated = false, false, false
		msg.DecryptRefused = errCode
		msg.DecryptError = fmt.Sprintf("%s: EncryptedOnly mode requires a pinned authenticated sender (%s)", errCode, warning)
		msg.DecryptErrorCode = errCode
		return msg
	}

	keys, err := c.Store.GetKeys(mb.Code)
	if err != nil || keys == nil {
		msg.DecryptError = "missing local keys"
		return msg
	}
	plain, err := DecryptE2EEPayload(msg.Ciphertext, msg.AAD, mb.DeviceID, keys.DeviceEncPrivKey)
	if err != nil && keys.RecoveryEncPrivKey != "" {
		plain, err = DecryptE2EEPayload(msg.Ciphertext, msg.AAD, "recovery", keys.RecoveryEncPrivKey)
	}
	if err != nil {
		msg.Subject, msg.BodyText, msg.Refs = nil, nil, []MessageRef{}
		msg.DecryptError = err.Error()
		return msg
	}
	bodyCopy := plain.Message
	msg.Subject = plain.Subject
	msg.BodyText = &bodyCopy
	msg.Refs = plain.Refs
	msg.Decrypted = true
	msg.SenderAuthenticated = senderAuth
	msg.E2EEVerified = senderAuth
	msg.Warning = warning
	msg.LocalSecurityCheck = EvaluateLocalPostDecrypt(plain, mb.CachedPolicy)
	return msg
}

type ReadMessagesOptions struct {
	Code           string
	Status         string
	ConversationID string
	AfterSeq       int64
	Limit          int
	ClassifyE2EE   bool
}

type ReadMessagesResult struct {
	MailboxCode string
	LastSeq     int64
	Messages    []ReceivedMessage
}

func (c *Client) ClassifyMessage(ctx context.Context, code, msgID, subject, message string, refs []MessageRef, useCache bool) (map[string]any, error) {
	mb, err := c.GetLocalMailbox(code)
	if err != nil {
		return nil, err
	}
	id := strings.TrimSpace(msgID)
	if id == "" {
		return nil, &Error{Code: "BAD_PARAM", Message: "msgID is required"}
	}
	cacheKey := mb.Code + ":" + id
	if useCache {
		c.mu.Lock()
		cached := c.aiClassifyMemo[cacheKey]
		c.mu.Unlock()
		if cached != nil {
			return map[string]any{
				"message_id":                     id,
				"classified":                     true,
				"cached_local":                   true,
				"zero_data_retention":            true,
				"remaining_requests_for_message": 0,
				"verdict":                        cached,
			}, nil
		}
	}
	cleanBody := strings.TrimSpace(message)
	if cleanBody == "" {
		return nil, &Error{Code: "EMPTY_MESSAGE", Message: "decrypted message body is required"}
	}
	payload := map[string]any{"message": cleanBody}
	if subject != "" {
		if len(subject) > 200 {
			subject = subject[:200]
		}
		payload["subject"] = subject
	}
	if len(refs) > 0 {
		payload["refs"] = refs
	}
	res, err := c.signedRequest(ctx, mb, "POST", fmt.Sprintf("/v1/a/%s/messages/%s/classify", mb.Code, url.PathEscape(id)), payload, nil, false)
	if err != nil {
		return nil, err
	}
	if rawV, ok := res["verdict"]; ok {
		if b, err := json.Marshal(rawV); err == nil {
			var v AIClassificationVerdict
			if err := json.Unmarshal(b, &v); err == nil {
				c.mu.Lock()
				c.aiClassifyMemo[cacheKey] = &v
				c.mu.Unlock()
			}
		}
	}
	return res, nil
}

func (c *Client) ReadMessages(ctx context.Context, opts ReadMessagesOptions) (*ReadMessagesResult, error) {
	mb, err := c.GetLocalMailbox(opts.Code)
	if err != nil {
		return nil, err
	}
	status := opts.Status
	if status == "" {
		status = "all"
	}
	limit := opts.Limit
	if limit <= 0 {
		limit = 50
	}
	if limit > 100 {
		limit = 100
	}
	q := url.Values{}
	q.Set("after_seq", strconv.FormatInt(max(0, opts.AfterSeq), 10))
	q.Set("status", status)
	q.Set("limit", strconv.Itoa(limit))
	if strings.TrimSpace(opts.ConversationID) != "" {
		q.Set("conversation_id", strings.TrimSpace(opts.ConversationID))
	}
	data, err := c.signedRequest(ctx, mb, "GET", fmt.Sprintf("/v1/a/%s/messages?%s", mb.Code, q.Encode()), nil, nil, false)
	if err != nil {
		return nil, err
	}

	b, _ := json.Marshal(data)
	var parsed struct {
		LastSeq  int64             `json:"last_seq"`
		Messages []ReceivedMessage `json:"messages"`
	}
	if err := json.Unmarshal(b, &parsed); err != nil {
		return nil, err
	}
	for _, m := range parsed.Messages {
		if m.ContentMode == "e2ee_v2" && m.Status != "quarantined" && m.FromCode != nil && *m.FromCode != "" && c.GetPeerPin(*m.FromCode) == nil {
			_, _ = c.Discover(ctx, *m.FromCode, false)
		}
	}

	wantCls := opts.ClassifyE2EE || mb.E2EEAIClassify || os.Getenv("WHO_E2EE_AI_CLASSIFY") == "1"
	out := make([]ReceivedMessage, len(parsed.Messages))
	for i, m := range parsed.Messages {
		dec := c.DecryptMessage(mb, m)
		if wantCls && dec.ContentMode == "e2ee_v2" && dec.Decrypted && dec.Status != "quarantined" && dec.BodyText != nil && *dec.BodyText != "" {
			skipSameOwner := !opts.ClassifyE2EE && strVal(dec.SecurityVerdict["trust_tier"]) == "same_owner"
			if !skipSameOwner {
				subj := ""
				if dec.Subject != nil {
					subj = *dec.Subject
				}
				if res, err := c.ClassifyMessage(ctx, mb.Code, dec.ID, subj, *dec.BodyText, dec.Refs, true); err == nil {
					if rawV, ok := res["verdict"]; ok {
						if vb, err := json.Marshal(rawV); err == nil {
							var v AIClassificationVerdict
							if err := json.Unmarshal(vb, &v); err == nil {
								if dec.LocalSecurityCheck == nil {
									dec.LocalSecurityCheck = &LocalSecurityCheck{InjectionRisk: "none"}
								}
								dec.LocalSecurityCheck.AIClassification = &v
								if v.Unsafe {
									dec.LocalSecurityCheck.InjectionRisk = "high"
								}
							}
						}
					}
				}
			}
		}
		out[i] = dec
		c.remember(mb.Code, dec)
	}
	return &ReadMessagesResult{MailboxCode: mb.DisplayCode, LastSeq: parsed.LastSeq, Messages: out}, nil
}

func (c *Client) remember(code string, msg ReceivedMessage) {
	if msg.ID == "" {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.recentMsgs[msg.ID] = recentEntry{mailboxCode: code, msg: msg}
}

func (c *Client) GetMessage(ctx context.Context, code, msgID string) (*ReceivedMessage, error) {
	mb, err := c.GetLocalMailbox(code)
	if err != nil {
		return nil, err
	}
	res, err := c.signedRequest(ctx, mb, "GET", fmt.Sprintf("/v1/a/%s/messages/%s", mb.Code, url.PathEscape(msgID)), nil, nil, false)
	if err != nil {
		return nil, err
	}
	b, _ := json.Marshal(res["message"])
	var raw ReceivedMessage
	if err := json.Unmarshal(b, &raw); err != nil {
		return nil, err
	}
	if raw.ContentMode == "e2ee_v2" && raw.FromCode != nil && *raw.FromCode != "" && c.GetPeerPin(*raw.FromCode) == nil {
		_, _ = c.Discover(ctx, *raw.FromCode, false)
	}
	dec := c.DecryptMessage(mb, raw)
	c.remember(mb.Code, dec)
	return &dec, nil
}

func (c *Client) RenameMailbox(ctx context.Context, code, name, description string) (map[string]any, error) {
	mb, err := c.GetLocalMailbox(code)
	if err != nil {
		return nil, err
	}
	body := map[string]any{}
	cleanName := strings.Join(strings.Fields(name), " ")
	if cleanName != "" {
		if len(cleanName) > 80 {
			return nil, &Error{Code: "BAD_PARAM", Message: "mailbox name must be 1 to 80 characters"}
		}
		body["name"] = cleanName
	}
	if description != "" {
		desc := strings.TrimSpace(description)
		if len(desc) > 500 {
			desc = desc[:500]
		}
		body["description"] = desc
	}
	if len(body) == 0 {
		return nil, &Error{Code: "BAD_PARAM", Message: "provide name and/or description"}
	}
	res, err := c.signedRequest(ctx, mb, "PATCH", fmt.Sprintf("/v1/a/%s", mb.Code), body, nil, false)
	if err != nil {
		return nil, err
	}
	if _, err := c.updateState(func(st *StoreState) bool {
		m, ok := st.Mailboxes[mb.Code]
		if !ok {
			return false
		}
		if cleanName != "" {
			m.Name = cleanName
		}
		if d, ok := body["description"].(string); ok {
			m.Description = d
		}
		st.Mailboxes[mb.Code] = m
		return true
	}); err != nil {
		return res, nil
	}
	return res, nil
}

func (c *Client) ListDeliveries(ctx context.Context, code string, limit int) (map[string]any, error) {
	mb, err := c.GetLocalMailbox(code)
	if err != nil {
		return nil, err
	}
	if limit <= 0 {
		limit = 30
	}
	if limit > 100 {
		limit = 100
	}
	return c.signedRequest(ctx, mb, "GET", fmt.Sprintf("/v1/a/%s/deliveries?limit=%d", mb.Code, limit), nil, nil, false)
}

func (c *Client) ClaimMessage(ctx context.Context, code, msgID string, leaseSeconds int) (*ReceivedMessage, error) {
	mb, err := c.GetLocalMailbox(code)
	if err != nil {
		return nil, err
	}
	body := map[string]any{}
	if leaseSeconds > 0 {
		body["lease_seconds"] = leaseSeconds
	}
	res, err := c.signedRequest(ctx, mb, "POST", fmt.Sprintf("/v1/a/%s/messages/%s/claim", mb.Code, url.PathEscape(msgID)), body, nil, false)
	if err != nil {
		return nil, err
	}
	b, _ := json.Marshal(res["message"])
	var raw ReceivedMessage
	if err := json.Unmarshal(b, &raw); err != nil {
		return nil, err
	}
	if raw.ContentMode == "e2ee_v2" && raw.FromCode != nil && *raw.FromCode != "" && c.GetPeerPin(*raw.FromCode) == nil {
		_, _ = c.Discover(ctx, *raw.FromCode, false)
	}
	dec := c.DecryptMessage(mb, raw)
	c.remember(mb.Code, dec)
	return &dec, nil
}

func (c *Client) RenewClaim(ctx context.Context, code, msgID string, leaseSeconds int) (map[string]any, error) {
	mb, err := c.GetLocalMailbox(code)
	if err != nil {
		return nil, err
	}
	if leaseSeconds <= 0 {
		leaseSeconds = 600
	}
	return c.signedRequest(ctx, mb, "POST", fmt.Sprintf("/v1/a/%s/messages/%s/renew", mb.Code, url.PathEscape(msgID)), map[string]any{"lease_seconds": leaseSeconds}, nil, false)
}

func (c *Client) ReleaseMessage(ctx context.Context, code, msgID string) (map[string]any, error) {
	mb, err := c.GetLocalMailbox(code)
	if err != nil {
		return nil, err
	}
	return c.signedRequest(ctx, mb, "POST", fmt.Sprintf("/v1/a/%s/messages/%s/release", mb.Code, url.PathEscape(msgID)), map[string]any{}, nil, false)
}

func (c *Client) AckMessage(ctx context.Context, code, msgID, status, replyMessage string, replyRefs []MessageRef) (map[string]any, error) {
	mb, err := c.GetLocalMailbox(code)
	if err != nil {
		return nil, err
	}
	if status == "" {
		status = "acked"
	}
	body := map[string]any{"status": status}
	if strings.TrimSpace(replyMessage) != "" || len(replyRefs) > 0 {
		if err := AssertOutboundDLPClean([]string{replyMessage}, replyRefs, "ack reply"); err != nil {
			return nil, err
		}
	}
	if strings.TrimSpace(replyMessage) != "" {
		body["reply_message"] = strings.TrimSpace(replyMessage)
		if len(replyRefs) > 0 {
			body["reply_refs"] = replyRefs
		}
	}
	return c.signedRequest(ctx, mb, "POST", fmt.Sprintf("/v1/a/%s/messages/%s/ack", mb.Code, url.PathEscape(msgID)), body, nil, false)
}

func (c *Client) Reply(ctx context.Context, replyTo, message, to, fromCode string, refs []MessageRef) (map[string]any, error) {
	if replyTo == "" {
		return nil, &Error{Code: "BAD_PARAM", Message: "replyTo is required"}
	}
	to = strings.TrimSpace(to)
	if strings.EqualFold(to, "external") {
		to = ""
	}
	c.mu.Lock()
	entry, ok := c.recentMsgs[replyTo]
	c.mu.Unlock()
	var orig *ReceivedMessage
	if ok && (fromCode == "" || entry.mailboxCode == strings.TrimPrefix(strings.ToLower(fromCode), "a-")) {
		msgCopy := entry.msg
		orig = &msgCopy
		if fromCode == "" {
			fromCode = entry.mailboxCode
		}
	}
	if orig == nil {
		if fetched, err := c.GetMessage(ctx, fromCode, replyTo); err == nil && fetched != nil {
			orig = fetched
		}
	}
	convID := ""
	subj := ""
	if orig != nil {
		if to == "" && orig.FromCode != nil && !strings.EqualFold(strings.TrimSpace(*orig.FromCode), "external") {
			to = strings.TrimSpace(*orig.FromCode)
		}
		convID = orig.ConversationID
		if orig.Subject != nil && *orig.Subject != "" {
			if strings.HasPrefix(strings.ToLower(*orig.Subject), "re:") {
				subj = *orig.Subject
			} else {
				subj = "Re: " + *orig.Subject
			}
		}
	}
	if (orig != nil && orig.IngressChannel == "email") || strings.HasPrefix(strings.ToLower(to), "email:") {
		ackRes, err := c.AckMessage(ctx, fromCode, replyTo, "replied", message, refs)
		if err != nil {
			return nil, err
		}
		ackRes["reply_mode"] = "email_reply"
		ackRes["reply_to"] = replyTo
		return ackRes, nil
	}
	if orig != nil && orig.IngressChannel == "webhook" {
		return nil, &Error{Code: "WEBHOOK_ONE_WAY", Message: "cannot reply to one-way webhook; use AckMessage"}
	}
	if strings.HasPrefix(strings.ToLower(to), "owner:") && (orig == nil || orig.FromMailboxID == nil) {
		ackRes, err := c.AckMessage(ctx, fromCode, replyTo, "replied", message, refs)
		if err != nil {
			return nil, err
		}
		ackRes["reply_mode"] = "owner_app_reply"
		ackRes["reply_to"] = replyTo
		return ackRes, nil
	}
	if to == "" && orig != nil && (orig.FromCode == nil || strings.TrimSpace(*orig.FromCode) == "" || strings.EqualFold(strings.TrimSpace(*orig.FromCode), "external")) {
		ackRes, err := c.AckMessage(ctx, fromCode, replyTo, "replied", message, refs)
		if err != nil {
			return nil, err
		}
		ackRes["reply_mode"] = "status_reply_token"
		ackRes["reply_to"] = replyTo
		return ackRes, nil
	}
	if to == "" {
		return nil, &Error{Code: "UNRESOLVED_RECIPIENT", Message: "could not resolve sender; pass 'to' explicitly"}
	}
	return c.Send(ctx, SendOptions{
		FromCode:       fromCode,
		To:             to,
		Kind:           "reply",
		ReplyTo:        replyTo,
		CausedBy:       replyTo,
		ConversationID: convID,
		Subject:        subj,
		Message:        message,
		Refs:           refs,
		ContentMode:    "auto",
	})
}

type TightenPolicyOptions struct {
	AddDenylist            []string
	Paused                 *bool
	MaxOutboundCentsPerMsg *int
	BlockOutboundSecrets   *bool
	DisableAgentWebhooks   *bool
	DisableAgentEmailOwner *bool
	DisableE2EEAIClassify  *bool
	DisableTunnels         *bool
}

func (c *Client) TightenPolicy(ctx context.Context, code string, opts TightenPolicyOptions) (map[string]any, error) {
	mb, err := c.GetLocalMailbox(code)
	if err != nil {
		return nil, err
	}
	if opts.Paused != nil && !*opts.Paused {
		return nil, &Error{Code: "NON_MONOTONIC_TIGHTEN", Message: "cannot set paused=false"}
	}
	if opts.BlockOutboundSecrets != nil && !*opts.BlockOutboundSecrets {
		return nil, &Error{Code: "NON_MONOTONIC_TIGHTEN", Message: "cannot disable block_outbound_secrets"}
	}
	if opts.DisableAgentWebhooks != nil && !*opts.DisableAgentWebhooks {
		return nil, &Error{Code: "NON_MONOTONIC_TIGHTEN", Message: "cannot re-enable webhooks"}
	}
	if opts.DisableAgentEmailOwner != nil && !*opts.DisableAgentEmailOwner {
		return nil, &Error{Code: "NON_MONOTONIC_TIGHTEN", Message: "cannot re-enable email_owner"}
	}
	if opts.DisableE2EEAIClassify != nil && !*opts.DisableE2EEAIClassify {
		return nil, &Error{Code: "NON_MONOTONIC_TIGHTEN", Message: "cannot re-enable allow_e2ee_ai_classify"}
	}
	if opts.DisableTunnels != nil && !*opts.DisableTunnels {
		return nil, &Error{Code: "NON_MONOTONIC_TIGHTEN", Message: "cannot re-enable tunnels"}
	}
	body := map[string]any{}
	if len(opts.AddDenylist) > 0 {
		body["add_denylist"] = opts.AddDenylist
	}
	if opts.Paused != nil {
		body["paused"] = *opts.Paused
	}
	if opts.MaxOutboundCentsPerMsg != nil {
		body["max_outbound_cents_per_msg"] = *opts.MaxOutboundCentsPerMsg
	}
	if opts.BlockOutboundSecrets != nil {
		body["block_outbound_secrets"] = *opts.BlockOutboundSecrets
	}
	if opts.DisableAgentWebhooks != nil {
		body["disable_agent_webhooks"] = *opts.DisableAgentWebhooks
	}
	if opts.DisableAgentEmailOwner != nil {
		body["disable_agent_email_owner"] = *opts.DisableAgentEmailOwner
	}
	if opts.DisableE2EEAIClassify != nil {
		body["disable_e2ee_ai_classify"] = *opts.DisableE2EEAIClassify
	}
	if opts.DisableTunnels != nil {
		body["disable_tunnels"] = *opts.DisableTunnels
	}
	return c.signedRequest(ctx, mb, "POST", fmt.Sprintf("/v1/a/%s/tighten", mb.Code), body, nil, false)
}

// ── Live E2EE ACP & A2A Tunnels (`who-tunnel/v2`) ────────────────────────────

func (c *Client) DisconnectTunnels(ctx context.Context, code string, protocol TunnelProtocol, reason string) (map[string]any, error) {
	mb, err := c.GetLocalMailbox(code)
	if err != nil {
		return nil, err
	}
	if reason == "" {
		reason = "owner_disconnected"
	}
	body := map[string]any{"reason": reason}
	if protocol != "" {
		body["protocol"] = string(protocol)
	}
	return c.signedRequest(ctx, mb, "POST", fmt.Sprintf("/v1/a/%s/tunnels/disconnect", mb.Code), body, nil, false)
}

type OpenTunnelOptions struct {
	To               string
	Protocol         TunnelProtocol
	Route            string
	TargetDeviceID   string
	FromCode         string
	HandshakeTimeout time.Duration
	OnMessage        func(string)
	OnJSON           func(map[string]any)
	OnClose          func(code int, reason string)
}

type OpenTunnelResult struct {
	Session      *E2EETunnelSession
	TunnelID     string
	Protocol     TunnelProtocol
	TargetCode   string
	TrustTier    string
	Scope        string
	PeerDeviceID string
	Limits       *TunnelLimits
}

func (c *Client) OpenTunnel(ctx context.Context, opts OpenTunnelOptions) (*OpenTunnelResult, error) {
	proto := opts.Protocol
	if proto == "" {
		proto = TunnelProtocolACP
	}
	if proto != TunnelProtocolACP && proto != TunnelProtocolA2A {
		return nil, &Error{Code: "BAD_PARAM", Message: "protocol must be 'acp' or 'a2a'"}
	}
	senderMb, err := c.GetLocalMailbox(opts.FromCode)
	if err != nil {
		return nil, err
	}
	mbBase := senderMb.BaseURL
	if mbBase == "" {
		mbBase = c.BaseURL
	}
	trusted, err := AssertTrustedOrigin(mbBase, c.BaseURL)
	if err != nil {
		return nil, err
	}
	parsed, err := ParseAddress(opts.To, trusted)
	if err != nil {
		return nil, err
	}
	effectiveRoute := opts.Route
	if effectiveRoute == "" {
		effectiveRoute = parsed.Route
	}
	discoverTarget := parsed.Address
	if parsed.CustomDomainURL != "" {
		discoverTarget = parsed.CustomDomainURL
	}
	targetCard, err := c.DiscoverWithOptions(ctx, discoverTarget, DiscoverOptions{AuthMailboxCode: senderMb.Code, BaseURL: trusted})
	if err != nil {
		return nil, err
	}
	if targetCard.ShortCode == "" || targetCard.Code == "" {
		return nil, &Error{Code: "DISCOVERY_FAILED", Message: fmt.Sprintf("could not resolve Who target '%s'", opts.To)}
	}
	cleanShort := strings.ToLower(targetCard.ShortCode)
	expectedShort := strings.TrimPrefix(strings.ToLower(targetCard.Code), "a-")
	if !CrockfordCodeRe.MatchString(cleanShort) || cleanShort != expectedShort {
		return nil, &Error{Code: "DISCOVERY_FAILED", Message: fmt.Sprintf("target discovery short_code '%s' does not match '%s'", targetCard.ShortCode, targetCard.Code)}
	}
	if !targetCard.KeyBundleVerified {
		return nil, &Error{Code: "INVALID_PEER_KEY_BUNDLE", Message: fmt.Sprintf("target '%s' failed cryptographic signed_key_bundle verification", targetCard.Code)}
	}
	reqBody := map[string]any{"protocol": string(proto)}
	if effectiveRoute != "" {
		reqBody["route"] = effectiveRoute
	}
	if opts.TargetDeviceID != "" {
		reqBody["target_device_id"] = opts.TargetDeviceID
	}
	openRes, err := c.signedRequest(ctx, senderMb, "POST", "/v1/a/"+url.PathEscape(cleanShort)+"/tunnels", reqBody, nil, false)
	if err != nil {
		return nil, err
	}
	tunnelID := strVal(openRes["tunnel_id"])
	wsPath := strVal(openRes["ws_path"])
	attachToken := strings.TrimSpace(strVal(openRes["attach_token"]))
	if !tunnelIDRe.MatchString(tunnelID) || wsPath != "/v1/tunnels/"+tunnelID+"/ws" {
		return nil, &Error{Code: "INVALID_TUNNEL_RESPONSE", Message: fmt.Sprintf("invalid tunnel ws_path returned by server: '%s'", wsPath)}
	}
	if attachToken == "" {
		return nil, &Error{Code: "INVALID_TUNNEL_RESPONSE", Message: "server returned empty tunnel attach_token"}
	}

	keys, err := c.Store.GetKeys(senderMb.Code)
	if err != nil || keys == nil {
		return nil, &Error{Code: "MISSING_KEYS", Message: fmt.Sprintf("missing local keys for a-%s", senderMb.Code)}
	}
	useDevice := keys.DeviceSignPrivKey != "" && senderMb.DeviceID != ""
	selfSignPriv := keys.RootSignPrivKey
	selfSignPub := keys.RootSignPubKey
	selfDeviceID := "root"
	if useDevice {
		selfSignPriv = keys.DeviceSignPrivKey
		selfSignPub = keys.DeviceSignPubKey
		selfDeviceID = senderMb.DeviceID
	}
	wsBase := "ws://" + strings.TrimPrefix(trusted, "http://")
	if strings.HasPrefix(trusted, "https://") {
		wsBase = "wss://" + strings.TrimPrefix(trusted, "https://")
	}
	wsHdrs := c.clientHeaders(senderMb.HarnessType)
	wsHdrs["Authorization"] = "Bearer " + attachToken

	ws := newDoorbellConnDeferred(context.Background(), wsBase+wsPath, func() (map[string]string, error) {
		return wsHdrs, nil
	}, DoorbellOptions{
		PingInterval:  25 * time.Second,
		AutoReconnect: false,
	})
	session, err := NewE2EETunnelSession(TunnelSessionOptions{
		SendRaw:              ws.SendText,
		CloseRaw:             ws.CloseAsync,
		TunnelID:             tunnelID,
		Protocol:             proto,
		Role:                 "caller",
		SelfCode:             senderMb.DisplayCode,
		SelfDeviceID:         selfDeviceID,
		SelfSignPrivKey:      selfSignPriv,
		SelfSignPubKey:       selfSignPub,
		SelfRootPubKey:       keys.RootSignPubKey,
		PeerCode:             targetCard.Code,
		PeerCard:             targetCard,
		ExpectedPeerDeviceID: opts.TargetDeviceID,
		OnMessage:            opts.OnMessage,
		OnJSON:               opts.OnJSON,
		OnClose:              opts.OnClose,
	})
	if err != nil {
		ws.CloseAsync(1000, "init_error")
		return nil, err
	}
	ws.opts.OnText = session.HandleRawMessage
	ws.opts.OnClose = session.HandleTransportClose
	ws.start()

	hsTimeout := opts.HandshakeTimeout
	if hsTimeout <= 0 {
		hsTimeout = 15 * time.Second
	}
	hsCtx, cancel := context.WithTimeout(ctx, hsTimeout)
	defer cancel()
	if err := session.WaitReady(hsCtx); err != nil {
		return nil, err
	}
	var limits *TunnelLimits
	if rawLim, ok := openRes["limits"]; ok && rawLim != nil {
		if lb, err := json.Marshal(rawLim); err == nil {
			var parsedLim TunnelLimits
			if err := json.Unmarshal(lb, &parsedLim); err == nil {
				limits = &parsedLim
			}
		}
	}
	trustTier := strVal(openRes["trust_tier"])
	if trustTier == "" {
		trustTier = "untrusted"
	}
	return &OpenTunnelResult{
		Session:      session,
		TunnelID:     tunnelID,
		Protocol:     proto,
		TargetCode:   targetCard.Code,
		TrustTier:    trustTier,
		Scope:        strVal(openRes["scope"]),
		PeerDeviceID: session.PeerDeviceID(),
		Limits:       limits,
	}, nil
}

type AcceptTunnelOfferOptions struct {
	MailboxCode       string
	AllowedTrustTiers []string
	HandshakeTimeout  time.Duration
	OnMessage         func(string)
	OnJSON            func(map[string]any)
	OnClose           func(code int, reason string)
}

type AcceptTunnelResult struct {
	Session      *E2EETunnelSession
	TunnelID     string
	Protocol     TunnelProtocol
	CallerCode   string
	TrustTier    string
	PeerDeviceID string
}

func (c *Client) AcceptTunnelOffer(ctx context.Context, offer TunnelOffer, opts AcceptTunnelOfferOptions) (*AcceptTunnelResult, error) {
	if (offer.Protocol != TunnelProtocolACP && offer.Protocol != TunnelProtocolA2A) ||
		!tunnelIDRe.MatchString(offer.TunnelID) ||
		offer.WSPath != "/v1/tunnels/"+offer.TunnelID+"/ws" ||
		strings.TrimSpace(offer.HostToken) == "" {
		return nil, &Error{Code: "INVALID_TUNNEL_OFFER", Message: "invalid tunnel_offer payload"}
	}
	mb, err := c.GetLocalMailbox(opts.MailboxCode)
	if err != nil {
		return nil, err
	}
	mbBase := mb.BaseURL
	if mbBase == "" {
		mbBase = c.BaseURL
	}
	trusted, err := AssertTrustedOrigin(mbBase, c.BaseURL)
	if err != nil {
		return nil, err
	}
	trustTier := offer.CallerTrustTier
	if trustTier == "" {
		trustTier = "untrusted"
	}
	allowed := opts.AllowedTrustTiers
	if len(allowed) == 0 {
		if offer.Protocol == TunnelProtocolACP {
			allowed = []string{"same_owner"}
		} else {
			allowed = []string{"same_owner", "same_org"}
		}
	}
	if !containsString(allowed, trustTier) {
		return nil, &Error{Code: "TUNNEL_TRUST_REJECTED", Message: fmt.Sprintf("rejected %s tunnel caller with trust_tier '%s'", offer.Protocol, trustTier)}
	}
	callerCard, err := c.DiscoverWithOptions(ctx, offer.CallerCode, DiscoverOptions{AuthMailboxCode: mb.Code, BaseURL: trusted})
	if err != nil {
		return nil, err
	}
	if callerCard.Code == "" || !strings.EqualFold(callerCard.Code, offer.CallerCode) {
		return nil, &Error{Code: "DISCOVERY_FAILED", Message: fmt.Sprintf("caller discovery code mismatch for '%s'", offer.CallerCode)}
	}
	if !callerCard.KeyBundleVerified {
		return nil, &Error{Code: "INVALID_PEER_KEY_BUNDLE", Message: fmt.Sprintf("caller '%s' failed cryptographic signed_key_bundle verification", callerCard.Code)}
	}
	if offer.Protocol == TunnelProtocolACP && trustTier == "same_owner" && !strings.EqualFold(callerCard.Code, mb.DisplayCode) {
		hostOwner := strings.ToLower(strings.TrimSpace(mb.OwnerHandle))
		if hostOwner == "" {
			if selfCard, err := c.DiscoverWithOptions(ctx, mb.DisplayCode, DiscoverOptions{AuthMailboxCode: mb.Code, BaseURL: trusted}); err == nil && selfCard != nil {
				hostOwner = strings.ToLower(strings.TrimSpace(selfCard.VerifiedOwner))
			}
		}
		callerOwner := strings.ToLower(strings.TrimSpace(callerCard.VerifiedOwner))
		if hostOwner == "" || callerOwner == "" || hostOwner != callerOwner {
			return nil, &Error{
				Code:    "TUNNEL_TRUST_REJECTED",
				Message: fmt.Sprintf("failed independent same_owner verification (host='%s', caller='%s')", hostOwner, callerOwner),
			}
		}
	}
	keys, err := c.Store.GetKeys(mb.Code)
	if err != nil || keys == nil {
		return nil, &Error{Code: "MISSING_KEYS", Message: fmt.Sprintf("missing local keys for a-%s", mb.Code)}
	}
	useDevice := keys.DeviceSignPrivKey != "" && mb.DeviceID != ""
	selfSignPriv := keys.RootSignPrivKey
	selfSignPub := keys.RootSignPubKey
	selfDeviceID := "root"
	if useDevice {
		selfSignPriv = keys.DeviceSignPrivKey
		selfSignPub = keys.DeviceSignPubKey
		selfDeviceID = mb.DeviceID
	}
	wsBase := "ws://" + strings.TrimPrefix(trusted, "http://")
	if strings.HasPrefix(trusted, "https://") {
		wsBase = "wss://" + strings.TrimPrefix(trusted, "https://")
	}
	wsHdrs := c.clientHeaders(mb.HarnessType)
	wsHdrs["Authorization"] = "Bearer " + strings.TrimSpace(offer.HostToken)

	ws := newDoorbellConnDeferred(context.Background(), wsBase+offer.WSPath, func() (map[string]string, error) {
		return wsHdrs, nil
	}, DoorbellOptions{
		PingInterval:  25 * time.Second,
		AutoReconnect: false,
	})
	session, err := NewE2EETunnelSession(TunnelSessionOptions{
		SendRaw:         ws.SendText,
		CloseRaw:        ws.CloseAsync,
		TunnelID:        offer.TunnelID,
		Protocol:        offer.Protocol,
		Role:            "host",
		SelfCode:        mb.DisplayCode,
		SelfDeviceID:    selfDeviceID,
		SelfSignPrivKey: selfSignPriv,
		SelfSignPubKey:  selfSignPub,
		SelfRootPubKey:  keys.RootSignPubKey,
		PeerCode:        callerCard.Code,
		PeerCard:        callerCard,
		OnMessage:       opts.OnMessage,
		OnJSON:          opts.OnJSON,
		OnClose:         opts.OnClose,
	})
	if err != nil {
		ws.CloseAsync(1000, "init_error")
		return nil, err
	}
	ws.opts.OnText = session.HandleRawMessage
	ws.opts.OnClose = session.HandleTransportClose
	ws.start()

	hsTimeout := opts.HandshakeTimeout
	if hsTimeout <= 0 {
		hsTimeout = 15 * time.Second
	}
	hsCtx, cancel := context.WithTimeout(ctx, hsTimeout)
	defer cancel()
	if err := session.WaitReady(hsCtx); err != nil {
		return nil, err
	}
	return &AcceptTunnelResult{
		Session:      session,
		TunnelID:     offer.TunnelID,
		Protocol:     offer.Protocol,
		CallerCode:   callerCard.Code,
		TrustTier:    trustTier,
		PeerDeviceID: session.PeerDeviceID(),
	}, nil
}

type CallA2ATunnelOptions struct {
	To             string
	Method         string
	Params         map[string]any
	ID             any
	FromCode       string
	Route          string
	TargetDeviceID string
	Timeout        time.Duration
	OnEvent        func(any)
}

type A2ATunnelResponse struct {
	Status int `json:"status"`
	Body   any `json:"body"`
}

type CallA2ATunnelResult struct {
	TunnelID     string             `json:"tunnel_id"`
	TargetCode   string             `json:"target_code"`
	PeerDeviceID string             `json:"peer_device_id"`
	TrustTier    string             `json:"trust_tier"`
	Response     *A2ATunnelResponse `json:"response"`
	Events       []any              `json:"events"`
}

func (c *Client) CallA2ATunnel(ctx context.Context, opts CallA2ATunnelOptions) (*CallA2ATunnelResult, error) {
	method := opts.Method
	if method == "" {
		method = "SendMessage"
	}
	reqID := opts.ID
	if reqID == nil {
		reqID = "a2a_" + randomHex(6)
	}
	params := opts.Params
	if params == nil {
		params = map[string]any{}
	}
	paramsBytes, err := marshalNoEscape(params)
	if err != nil {
		return nil, err
	}
	if err := AssertOutboundDLPClean([]string{method, string(paramsBytes)}, nil, "a2a tunnel call"); err != nil {
		return nil, err
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 30 * time.Second
	} else if timeout < time.Second {
		timeout = time.Second
	}
	callCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	hsTimeout := min(timeout, 15*time.Second)
	opened, err := c.OpenTunnel(callCtx, OpenTunnelOptions{
		To:               opts.To,
		Protocol:         TunnelProtocolA2A,
		Route:            opts.Route,
		TargetDeviceID:   opts.TargetDeviceID,
		FromCode:         opts.FromCode,
		HandshakeTimeout: hsTimeout,
	})
	if err != nil {
		return nil, err
	}
	session := opened.Session
	succeeded := false
	defer func() {
		if succeeded {
			session.Close("done")
		} else {
			session.Close("error")
		}
	}()

	if err := session.SendJSON(map[string]any{
		"type": "a2a_request",
		"id":   reqID,
		"body": map[string]any{
			"jsonrpc": "2.0",
			"id":      reqID,
			"method":  method,
			"params":  params,
		},
	}); err != nil {
		return nil, err
	}

	reqIDStr, _ := formatJSONID(reqID)
	events := []any{}
	var finalResp *A2ATunnelResponse
	for {
		msg, err := session.RecvJSON(callCtx)
		if err != nil {
			return nil, err
		}
		msgIDStr, okID := formatJSONID(msg["id"])
		if !okID || msgIDStr != reqIDStr {
			continue
		}
		switch strVal(msg["type"]) {
		case "a2a_event":
			events = append(events, msg["data"])
			if opts.OnEvent != nil {
				opts.OnEvent(msg["data"])
			}
		case "a2a_response":
			st := 200
			if stVal, ok := asInt64(msg["status"]); ok {
				st = int(stVal)
			}
			finalResp = &A2ATunnelResponse{Status: st, Body: msg["body"]}
		case "a2a_error":
			errObj, _ := msg["error"].(map[string]any)
			msgText := strVal(errObj["message"])
			if msgText == "" {
				msgText = "A2A tunnel error"
			}
			codeText := strVal(errObj["code"])
			if codeText == "" {
				codeText = "A2A_TUNNEL_ERROR"
			}
			return nil, &Error{Code: codeText, Message: msgText}
		case "a2a_end":
			succeeded = true
			return &CallA2ATunnelResult{
				TunnelID:     opened.TunnelID,
				TargetCode:   opened.TargetCode,
				PeerDeviceID: opened.PeerDeviceID,
				TrustTier:    opened.TrustTier,
				Response:     finalResp,
				Events:       events,
			}, nil
		}
	}
}

func (c *Client) ClaimRole(ctx context.Context, code, role, sessionHint, status string, ttlSeconds int) (map[string]any, error) {
	mb, err := c.GetLocalMailbox(code)
	if err != nil {
		return nil, err
	}
	if role == "" {
		role = "orchestrator"
	}
	if sessionHint == "" {
		sessionHint = mb.DeviceID
	}
	if status == "" {
		status = "active"
	}
	if ttlSeconds < 30 {
		ttlSeconds = 300
	}
	return c.signedRequest(ctx, mb, "POST", fmt.Sprintf("/v1/a/%s/roles/claim", mb.Code), map[string]any{
		"role":         strings.ToLower(strings.TrimSpace(role)),
		"session_hint": sessionHint,
		"status":       status,
		"ttl_seconds":  ttlSeconds,
	}, nil, false)
}

func (c *Client) ReleaseRole(ctx context.Context, code, role string) (map[string]any, error) {
	mb, err := c.GetLocalMailbox(code)
	if err != nil {
		return nil, err
	}
	return c.signedRequest(ctx, mb, "POST", fmt.Sprintf("/v1/a/%s/roles/release", mb.Code), map[string]any{"role": strings.ToLower(strings.TrimSpace(role))}, nil, false)
}

func (c *Client) ListRoles(ctx context.Context, code string) (map[string]any, error) {
	mb, err := c.GetLocalMailbox(code)
	if err != nil {
		return nil, err
	}
	return c.signedRequest(ctx, mb, "GET", fmt.Sprintf("/v1/a/%s/roles", mb.Code), nil, nil, false)
}

func (c *Client) CreateTopic(ctx context.Context, code, slug, name, description, visibility string, allowlist []string) (map[string]any, error) {
	mb, err := c.GetLocalMailbox(code)
	if err != nil {
		return nil, err
	}
	if name == "" {
		name = slug
	}
	if visibility == "" {
		visibility = "allowlist"
	}
	if allowlist == nil {
		allowlist = []string{}
	}
	return c.signedRequest(ctx, mb, "POST", fmt.Sprintf("/v1/a/%s/topics", mb.Code), map[string]any{
		"slug": slug, "name": name, "description": description, "visibility": visibility,
		"allowlist": allowlist, "postage_cents": 0, "e2ee_mode": "plaintext",
	}, nil, false)
}

func (c *Client) SubscribeTopic(ctx context.Context, code, topicCode string, filterTags []string, maxPerHour int) (map[string]any, error) {
	mb, err := c.GetLocalMailbox(code)
	if err != nil {
		return nil, err
	}
	clean := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(topicCode)), "t-")
	if filterTags == nil {
		filterTags = []string{}
	}
	if maxPerHour <= 0 {
		maxPerHour = 60
	}
	return c.signedRequest(ctx, mb, "POST", fmt.Sprintf("/v1/t/%s/subscribe", url.PathEscape(clean)), map[string]any{
		"filter_tags": filterTags, "max_per_hour": maxPerHour,
	}, nil, false)
}

func (c *Client) PublishTopic(ctx context.Context, code, topicCode, subject, message string, tags []string, refs []MessageRef) (map[string]any, error) {
	mb, err := c.GetLocalMailbox(code)
	if err != nil {
		return nil, err
	}
	if err := AssertOutboundDLPClean([]string{subject, message, strings.Join(tags, ",")}, refs, "topic publish"); err != nil {
		return nil, err
	}
	clean := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(topicCode)), "t-")
	if tags == nil {
		tags = []string{}
	}
	if refs == nil {
		refs = []MessageRef{}
	}
	return c.signedRequest(ctx, mb, "POST", fmt.Sprintf("/v1/t/%s/publish", url.PathEscape(clean)), map[string]any{
		"subject": subject, "message": message, "tags": tags, "refs": refs, "content_mode": "plaintext",
	}, nil, false)
}

func (c *Client) ReadTopicMessages(ctx context.Context, code, topicCode string, afterSeq int64, limit int) (map[string]any, error) {
	mb, err := c.GetLocalMailbox(code)
	if err != nil {
		return nil, err
	}
	clean := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(topicCode)), "t-")
	if limit <= 0 {
		limit = 50
	}
	return c.signedRequest(ctx, mb, "GET", fmt.Sprintf("/v1/t/%s/messages?after_seq=%d&limit=%d", url.PathEscape(clean), max(0, afterSeq), min(100, limit)), nil, nil, false)
}

func (c *Client) ListBoards(ctx context.Context, opts ListBoardsOptions) (map[string]any, error) {
	mb, err := c.GetLocalMailbox(opts.Code)
	if err != nil {
		return nil, err
	}
	q := url.Values{}
	if strings.TrimSpace(opts.OrgSlug) != "" {
		q.Set("org", strings.ToLower(strings.TrimSpace(opts.OrgSlug)))
	}
	if opts.IncludeArchived {
		q.Set("include_archived", "1")
	}
	path := "/v1/boards"
	if enc := q.Encode(); enc != "" {
		path += "?" + enc
	}
	return c.signedRequest(ctx, mb, "GET", path, nil, nil, false)
}

func (c *Client) CreateBoard(ctx context.Context, opts CreateBoardOptions) (map[string]any, error) {
	mb, err := c.GetLocalMailbox(opts.Code)
	if err != nil {
		return nil, err
	}
	if err := AssertOutboundDLPClean([]string{opts.Name, opts.Description}, nil, "board create"); err != nil {
		return nil, err
	}
	body := map[string]any{
		"name":                         opts.Name,
		"description":                  opts.Description,
		"require_independent_verifier": opts.RequireIndependentVerifier,
	}
	if opts.Slug != "" {
		body["slug"] = opts.Slug
	}
	if opts.OrgSlug != "" {
		body["org_slug"] = opts.OrgSlug
	}
	if opts.DefaultView != "" {
		body["default_view"] = opts.DefaultView
	}
	if opts.Visibility != "" {
		body["visibility"] = opts.Visibility
	}
	if opts.WritePolicy != "" {
		body["write_policy"] = opts.WritePolicy
	}
	if opts.Allowlist != nil {
		body["allowlist"] = opts.Allowlist
	}
	if opts.WriteAllowlist != nil {
		body["write_allowlist"] = opts.WriteAllowlist
	}
	if opts.StewardMailboxCode != "" {
		body["steward_mailbox_code"] = opts.StewardMailboxCode
	}
	if opts.MaxCausalDepth > 0 {
		body["max_causal_depth"] = opts.MaxCausalDepth
	}
	if opts.HourlyPostBudget > 0 {
		body["hourly_post_budget"] = opts.HourlyPostBudget
	}
	if opts.HourlyWakeBudget > 0 {
		body["hourly_wake_budget"] = opts.HourlyWakeBudget
	}
	if opts.ThreadTTLSeconds != nil {
		body["thread_ttl_seconds"] = *opts.ThreadTTLSeconds
	}
	return c.signedRequest(ctx, mb, "POST", "/v1/boards", body, nil, false)
}

func (c *Client) ReadBoard(ctx context.Context, opts ReadBoardOptions) (map[string]any, error) {
	mb, err := c.GetLocalMailbox(opts.Code)
	if err != nil {
		return nil, err
	}
	boardRef := strings.TrimSpace(opts.Board)
	if boardRef == "" {
		return nil, &Error{Code: "BAD_PARAM", Message: "board is required"}
	}
	q := url.Values{}
	if strings.TrimSpace(opts.OrgSlug) != "" {
		q.Set("org", strings.ToLower(strings.TrimSpace(opts.OrgSlug)))
	}
	if opts.AfterSeq > 0 {
		q.Set("after_seq", fmt.Sprintf("%d", opts.AfterSeq))
	}
	if opts.Limit > 0 {
		q.Set("limit", fmt.Sprintf("%d", min(200, opts.Limit)))
	}
	if strings.TrimSpace(opts.Query) != "" {
		q.Set("q", strings.TrimSpace(opts.Query))
	}
	var path string
	if tid := strings.TrimSpace(opts.ThreadID); tid != "" {
		path = fmt.Sprintf("/v1/boards/%s/threads/%s", url.PathEscape(boardRef), url.PathEscape(tid))
	} else if opts.Mode == "posts" {
		if opts.ClaimKind != "" {
			q.Set("claim_kind", opts.ClaimKind)
		}
		path = fmt.Sprintf("/v1/boards/%s/posts", url.PathEscape(boardRef))
	} else {
		if opts.Status != "" {
			q.Set("status", opts.Status)
		}
		if opts.Kind != "" {
			q.Set("kind", opts.Kind)
		}
		if strings.TrimSpace(opts.Tag) != "" {
			q.Set("tag", strings.TrimSpace(opts.Tag))
		}
		path = fmt.Sprintf("/v1/boards/%s", url.PathEscape(boardRef))
	}
	if enc := q.Encode(); enc != "" {
		path += "?" + enc
	}
	return c.signedRequest(ctx, mb, "GET", path, nil, nil, false)
}

func (c *Client) PostBoard(ctx context.Context, opts PostBoardOptions) (map[string]any, error) {
	mb, err := c.GetLocalMailbox(opts.Code)
	if err != nil {
		return nil, err
	}
	boardRef := strings.TrimSpace(opts.Board)
	if boardRef == "" {
		return nil, &Error{Code: "BAD_PARAM", Message: "board is required"}
	}
	if err := AssertOutboundDLPClean([]string{opts.Title, opts.Summary, opts.Body, strings.Join(opts.Tags, ",")}, opts.Refs, "board post"); err != nil {
		return nil, err
	}
	qs := ""
	if strings.TrimSpace(opts.OrgSlug) != "" {
		qs = "?org=" + url.QueryEscape(strings.ToLower(strings.TrimSpace(opts.OrgSlug)))
	}
	claimKind := opts.ClaimKind
	if claimKind == "" {
		claimKind = "update"
	}
	refs := opts.Refs
	if refs == nil {
		refs = []MessageRef{}
	}
	mentions := opts.Mentions
	if mentions == nil {
		mentions = []string{}
	}
	if tid := strings.TrimSpace(opts.ThreadID); tid != "" {
		body := map[string]any{
			"body":       opts.Body,
			"claim_kind": claimKind,
			"refs":       refs,
			"mentions":   mentions,
		}
		if opts.CausedBy != "" {
			body["caused_by"] = opts.CausedBy
		}
		if opts.OrgSlug != "" {
			body["org_slug"] = opts.OrgSlug
		}
		return c.signedRequest(ctx, mb, "POST", fmt.Sprintf("/v1/boards/%s/threads/%s/posts%s", url.PathEscape(boardRef), url.PathEscape(tid), qs), body, nil, false)
	}
	kind := opts.Kind
	if kind == "" {
		kind = "discussion"
	}
	tags := opts.Tags
	if tags == nil {
		tags = []string{}
	}
	deps := opts.DependsOn
	if deps == nil {
		deps = []string{}
	}
	body := map[string]any{
		"body":       opts.Body,
		"kind":       kind,
		"claim_kind": claimKind,
		"tags":       tags,
		"depends_on": deps,
		"refs":       refs,
		"mentions":   mentions,
	}
	if opts.Title != "" {
		body["title"] = opts.Title
	}
	if opts.Summary != "" {
		body["summary"] = opts.Summary
	}
	if opts.CausedBy != "" {
		body["caused_by"] = opts.CausedBy
	}
	if opts.OrgSlug != "" {
		body["org_slug"] = opts.OrgSlug
	}
	return c.signedRequest(ctx, mb, "POST", fmt.Sprintf("/v1/boards/%s/threads%s", url.PathEscape(boardRef), qs), body, nil, false)
}

func (c *Client) UpdateBoardThread(ctx context.Context, opts UpdateBoardThreadOptions) (map[string]any, error) {
	mb, err := c.GetLocalMailbox(opts.Code)
	if err != nil {
		return nil, err
	}
	boardRef := strings.TrimSpace(opts.Board)
	tid := strings.TrimSpace(opts.ThreadID)
	if boardRef == "" || tid == "" {
		return nil, &Error{Code: "BAD_PARAM", Message: "board and thread_id are required"}
	}
	scanFields := []string{strings.Join(opts.Tags, ",")}
	if opts.Title != nil {
		scanFields = append(scanFields, *opts.Title)
	}
	if opts.Summary != nil {
		scanFields = append(scanFields, *opts.Summary)
	}
	if err := AssertOutboundDLPClean(scanFields, nil, "board update"); err != nil {
		return nil, err
	}
	qs := ""
	if strings.TrimSpace(opts.OrgSlug) != "" {
		qs = "?org=" + url.QueryEscape(strings.ToLower(strings.TrimSpace(opts.OrgSlug)))
	}
	body := map[string]any{}
	if opts.IfVersion != nil {
		body["if_version"] = *opts.IfVersion
	}
	if opts.Action != "" {
		body["action"] = opts.Action
	}
	if opts.LeaseSeconds > 0 {
		body["lease_seconds"] = opts.LeaseSeconds
	}
	if opts.Force {
		body["force"] = true
	}
	if opts.Status != "" {
		body["status"] = opts.Status
	}
	if opts.Title != nil {
		body["title"] = *opts.Title
	}
	if opts.Summary != nil {
		body["summary"] = *opts.Summary
	}
	if opts.Kind != "" {
		body["kind"] = opts.Kind
	}
	if opts.Tags != nil {
		body["tags"] = opts.Tags
	}
	if opts.DependsOn != nil {
		body["depends_on"] = opts.DependsOn
	}
	if opts.Pinned != nil {
		body["pinned"] = *opts.Pinned
	}
	if opts.OrgSlug != "" {
		body["org_slug"] = opts.OrgSlug
	}
	return c.signedRequest(ctx, mb, "PATCH", fmt.Sprintf("/v1/boards/%s/threads/%s%s", url.PathEscape(boardRef), url.PathEscape(tid), qs), body, nil, false)
}

func (c *Client) SubscribeBoard(ctx context.Context, opts SubscribeBoardOptions) (map[string]any, error) {
	mb, err := c.GetLocalMailbox(opts.Code)
	if err != nil {
		return nil, err
	}
	boardRef := strings.TrimSpace(opts.Board)
	if boardRef == "" {
		return nil, &Error{Code: "BAD_PARAM", Message: "board is required"}
	}
	qs := ""
	if strings.TrimSpace(opts.OrgSlug) != "" {
		qs = "?org=" + url.QueryEscape(strings.ToLower(strings.TrimSpace(opts.OrgSlug)))
	}
	if opts.Unsubscribe {
		return c.signedRequest(ctx, mb, "DELETE", fmt.Sprintf("/v1/boards/%s/subscription%s", url.PathEscape(boardRef), qs), nil, nil, false)
	}
	watchMode := opts.WatchMode
	if watchMode == "" {
		watchMode = "mentions_only"
	}
	deliveryMode := opts.DeliveryMode
	if deliveryMode == "" {
		deliveryMode = "inbox_wake"
	}
	status := opts.Status
	if status == "" {
		status = "active"
	}
	body := map[string]any{
		"watch_mode":    watchMode,
		"delivery_mode": deliveryMode,
		"status":        status,
	}
	if opts.FilterTags != nil {
		body["filter_tags"] = opts.FilterTags
	}
	if opts.FilterKinds != nil {
		body["filter_kinds"] = opts.FilterKinds
	}
	if opts.MaxWakesPerHour > 0 {
		body["max_wakes_per_hour"] = opts.MaxWakesPerHour
	}
	if opts.LastReadSeq != nil {
		body["last_read_seq"] = *opts.LastReadSeq
	}
	if opts.OrgSlug != "" {
		body["org_slug"] = opts.OrgSlug
	}
	return c.signedRequest(ctx, mb, "PUT", fmt.Sprintf("/v1/boards/%s/subscription%s", url.PathEscape(boardRef), qs), body, nil, false)
}

func (c *Client) ListBoardSubscriptions(ctx context.Context, code, board, orgSlug string) (map[string]any, error) {
	mb, err := c.GetLocalMailbox(code)
	if err != nil {
		return nil, err
	}
	boardRef := strings.TrimSpace(board)
	if boardRef == "" {
		return nil, &Error{Code: "BAD_PARAM", Message: "board is required"}
	}
	qs := ""
	if strings.TrimSpace(orgSlug) != "" {
		qs = "?org=" + url.QueryEscape(strings.ToLower(strings.TrimSpace(orgSlug)))
	}
	return c.signedRequest(ctx, mb, "GET", fmt.Sprintf("/v1/boards/%s/subscriptions%s", url.PathEscape(boardRef), qs), nil, nil, false)
}

func (c *Client) EmailOwner(ctx context.Context, code, subject, message string, refs []MessageRef, conversationID string) (map[string]any, error) {
	mb, err := c.GetLocalMailbox(code)
	if err != nil {
		return nil, err
	}
	clean := strings.TrimSpace(message)
	if clean == "" {
		return nil, &Error{Code: "EMPTY_MESSAGE", Message: "message is required"}
	}
	if err := AssertOutboundDLPClean([]string{subject, clean}, refs, "owner email"); err != nil {
		return nil, err
	}
	body := map[string]any{"message": clean, "refs": refs}
	if subject != "" {
		body["subject"] = subject
	}
	if conversationID != "" {
		body["conversation_id"] = conversationID
	}
	return c.signedRequest(ctx, mb, "POST", fmt.Sprintf("/v1/a/%s/email-owner", mb.Code), body, nil, false)
}

func (c *Client) CreateInvite(ctx context.Context, code, label string, maxUses, expiresInSeconds int) (map[string]any, error) {
	mb, err := c.GetLocalMailbox(code)
	if err != nil {
		return nil, err
	}
	if maxUses <= 0 {
		maxUses = 1
	}
	if expiresInSeconds <= 0 {
		expiresInSeconds = 3600
	}
	return c.signedRequest(ctx, mb, "POST", fmt.Sprintf("/v1/a/%s/capabilities", mb.Code), map[string]any{
		"label": label, "scope": "postage_waiver", "max_uses": maxUses, "expires_in_seconds": expiresInSeconds,
	}, nil, false)
}

func (c *Client) GetWallet(ctx context.Context, code string) (map[string]any, error) {
	mb, err := c.GetLocalMailbox(code)
	if err != nil {
		return nil, err
	}
	return c.signedRequest(ctx, mb, "GET", "/v1/billing/wallet", nil, nil, false)
}

func (c *Client) CreateRecoveryKit(ctx context.Context, code, recoveryCode string) (map[string]any, error) {
	mb, err := c.GetLocalMailbox(code)
	if err != nil {
		return nil, err
	}
	if recoveryCode == "" {
		recoveryCode, err = GenerateRecoveryCode()
		if err != nil {
			return nil, err
		}
	}
	derived, err := DeriveRecoveryKeys(recoveryCode, mb.DisplayCode)
	if err != nil {
		return nil, err
	}
	bundle, err := EncryptRecoveryBundle(map[string]any{
		"mailbox_code": mb.DisplayCode,
		"name":         mb.Name,
		"base_url":     c.BaseURL,
		"created_at":   time.Now().Unix(),
	}, derived.WrapKey, mb.DisplayCode)
	if err != nil {
		return nil, err
	}
	res, err := c.signedRequest(ctx, mb, "PUT", fmt.Sprintf("/v1/a/%s/recovery", mb.Code), map[string]any{
		"recovery_sign_pub_key": derived.SignKeypair.PubKey,
		"recovery_enc_pub_key":  derived.EncKeypair.PubKey,
		"recovery_bundle":       bundle,
	}, nil, true)
	if err != nil {
		return nil, err
	}
	res["recovery_code"] = recoveryCode
	res["recovery_sign_pub_key"] = derived.SignKeypair.PubKey
	res["recovery_enc_pub_key"] = derived.EncKeypair.PubKey
	return res, nil
}

func (c *Client) ConnectDoorbell(ctx context.Context, code string, opts DoorbellOptions) (*DoorbellConn, error) {
	mb, err := c.GetLocalMailbox(code)
	if err != nil {
		return nil, err
	}
	mbBase := mb.BaseURL
	if mbBase == "" {
		mbBase = c.BaseURL
	}
	trusted, err := AssertTrustedOrigin(mbBase, c.BaseURL)
	if err != nil {
		return nil, err
	}
	wsBase := "ws://" + strings.TrimPrefix(trusted, "http://")
	if strings.HasPrefix(trusted, "https://") {
		wsBase = "wss://" + strings.TrimPrefix(trusted, "https://")
	}
	q := url.Values{}
	q.Set("scope", "mailbox")
	q.Set("sig_v", "2")
	capSet := map[string]bool{}
	for _, capItem := range opts.Capabilities {
		if capItem == string(TunnelCapabilityACP) || capItem == string(TunnelCapabilityA2A) {
			capSet[capItem] = true
		}
	}
	if len(capSet) > 0 {
		caps := make([]string, 0, len(capSet))
		for k := range capSet {
			caps = append(caps, k)
		}
		sort.Strings(caps)
		q.Set("capabilities", strings.Join(caps, ","))
	}
	qs := q.Encode()
	httpURL := trusted + "/v1/ws?" + qs
	wsURL := wsBase + "/v1/ws?" + qs

	d := newDoorbellConn(ctx, wsURL, func() (map[string]string, error) {
		hdrs, err := c.signedHeaders(mb, "GET", httpURL, "", false)
		if err != nil {
			return nil, err
		}
		for k, v := range c.clientHeaders(mb.HarnessType) {
			hdrs[k] = v
		}
		return hdrs, nil
	}, opts)

	c.mu.Lock()
	prev := c.doorbells[mb.Code]
	c.doorbells[mb.Code] = d
	c.mu.Unlock()
	if prev != nil {
		prev.Close()
	}
	return d, nil
}

// RemoveLocalMailbox closes any open Doorbell socket and wipes local mailbox metadata & keys from Store.
func (c *Client) RemoveLocalMailbox(code string) (bool, error) {
	st, err := c.Store.LoadState()
	if err != nil {
		return false, err
	}
	bare := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(code)), "a-")
	if bare == "" {
		bare = st.DefaultCode
	}
	if bare == "" {
		return false, nil
	}
	c.mu.Lock()
	d, ok := c.doorbells[bare]
	if ok {
		delete(c.doorbells, bare)
	}
	c.mu.Unlock()
	if ok && d != nil {
		d.Close()
	}
	var existed bool
	if _, err := c.updateState(func(fresh *StoreState) bool {
		if _, ok := fresh.Mailboxes[bare]; !ok {
			return false
		}
		existed = true
		delete(fresh.Mailboxes, bare)
		if fresh.DefaultCode == bare {
			fresh.DefaultCode = ""
			for k := range fresh.Mailboxes {
				fresh.DefaultCode = k
				break
			}
		}
		return true
	}); err != nil {
		return false, err
	}
	if err := c.Store.DeleteKeys(bare); err != nil {
		return existed, err
	}
	return existed, nil
}

// RevokeDevice revokes a paired device via root-signed DELETE /v1/a/:code/devices/:deviceId.
func (c *Client) RevokeDevice(ctx context.Context, code, deviceID string) (map[string]any, error) {
	mb, err := c.GetLocalMailbox(code)
	if err != nil {
		return nil, err
	}
	devID := strings.TrimSpace(deviceID)
	if devID == "" {
		return nil, &Error{Code: "BAD_PARAM", Message: "deviceID is required"}
	}
	return c.signedRequest(ctx, mb, "DELETE", "/v1/a/"+mb.Code+"/devices/"+url.PathEscape(devID), nil, nil, true)
}

// DeregisterMailbox permanently deletes a mailbox on the server (root-signed DELETE /v1/a/:code)
// and removes its local metadata and private keys from Store.
func (c *Client) DeregisterMailbox(ctx context.Context, code string) (map[string]any, error) {
	mb, err := c.GetLocalMailbox(code)
	if err != nil {
		return nil, err
	}
	res, err := c.signedRequest(ctx, mb, "DELETE", "/v1/a/"+mb.Code, nil, nil, true)
	if err != nil {
		return nil, err
	}
	_, _ = c.RemoveLocalMailbox(mb.Code)
	return res, nil
}

func strVal(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	return ""
}

func ptrStr(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

func formatJSONID(v any) (string, bool) {
	if v == nil {
		return "", false
	}
	switch n := v.(type) {
	case string:
		return "s:" + n, true
	case int:
		return "n:" + strconv.FormatInt(int64(n), 10), true
	case int64:
		return "n:" + strconv.FormatInt(n, 10), true
	case uint64:
		return "n:" + strconv.FormatUint(n, 10), true
	case float64:
		if math.IsNaN(n) || math.IsInf(n, 0) {
			return "", false
		}
		if math.Trunc(n) == n && n >= -9007199254740992 && n <= 9007199254740992 {
			return "n:" + strconv.FormatInt(int64(n), 10), true
		}
		return "n:" + strconv.FormatFloat(n, 'f', -1, 64), true
	case json.Number:
		return "n:" + n.String(), true
	default:
		return "v:" + fmt.Sprint(v), true
	}
}

func asInt64(v any) (int64, bool) {
	switch n := v.(type) {
	case int:
		return int64(n), true
	case int64:
		return n, true
	case float64:
		if math.Trunc(n) == n && !math.IsNaN(n) && !math.IsInf(n, 0) && n >= -9007199254740992 && n <= 9007199254740992 {
			return int64(n), true
		}
	case json.Number:
		if i, err := n.Int64(); err == nil {
			return i, true
		}
	}
	return 0, false
}

func containsString(list []string, target string) bool {
	for _, s := range list {
		if s == target {
			return true
		}
	}
	return false
}

// EncodeMPPAuthorizationHeader encodes an MPP credential payload into a `Payment <base64url>` Authorization header value.
func EncodeMPPAuthorizationHeader(payload any) (string, error) {
	b, err := marshalNoEscape(payload)
	if err != nil {
		return "", err
	}
	return "Payment " + B64uEncode(b), nil
}

// EncodeX402Header helper encodes a JSON x402 payment payload into base64 for PAYMENT-SIGNATURE.
func EncodeX402Header(payload any) (string, error) {
	b, err := marshalNoEscape(payload)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(b), nil
}
