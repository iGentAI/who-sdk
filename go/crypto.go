package whosdk

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hpke"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	DefaultBaseURL = "https://who.igent.dev"
	crockfordAlpha = "0123456789abcdefghjkmnpqrstvwxyz"
)

var (
	CrockfordCodeRe = regexp.MustCompile(`^[0-9a-hjkmnpqrstvwxyz]{8}$`)
	DeviceIDRe      = regexp.MustCompile(`^[a-zA-Z0-9._-]{3,48}$`)
	uuidHexRe       = regexp.MustCompile(`^[0-9a-f]{32}$`)
	nonAlnumRe      = regexp.MustCompile(`[^A-Z0-9]`)
	schemeRe        = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9+.-]*://`)
	whoBarePrefixRe = regexp.MustCompile(`(?i)^who\.(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}/[^\s]+$`)
	whoHostRe       = regexp.MustCompile(`^who\.(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}$`)
	localURLRe      = regexp.MustCompile("(?i)https?://[^\\s<>\"'`\\)\\]]+")
	secretPatterns  = []struct {
		label string
		re    *regexp.Regexp
	}{
		{"pem_private_key", regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----`)},
		{"pgp_private_key", regexp.MustCompile(`-----BEGIN PGP PRIVATE KEY BLOCK-----`)},
		{"aws_access_key", regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`)},
		{"github_pat", regexp.MustCompile(`\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b`)},
		{"github_fine_grained_pat", regexp.MustCompile(`\bgithub_pat_[A-Za-z0-9_]{30,}\b`)},
		{"stripe_live_key", regexp.MustCompile(`\b(?:sk|rk)_live_[A-Za-z0-9]{16,}\b`)},
		{"slack_token", regexp.MustCompile(`\bxox[baprs]-[A-Za-z0-9-]{16,}\b`)},
		{"openai_or_anthropic_key", regexp.MustCompile(`\bsk-(?:proj-|svcacct-|admin-|ant-(?:api\d+-)?|live-|test-)?[A-Za-z0-9_-]{16,}\b`)},
		{"google_api_key", regexp.MustCompile(`\bAIza[0-9A-Za-z_-]{30,}\b`)},
		{"who_session", regexp.MustCompile(`\binbx_sess_[A-Za-z0-9_-]{16,}\b`)},
		{"who_token", regexp.MustCompile(`\binbx_(?:cap|wh|tok)_[A-Za-z0-9_-]{16,}\b`)},
		{"webhook_signing_secret", regexp.MustCompile(`\bwhsec_[A-Za-z0-9+/=_-]{12,}`)},
		{"webhook_bind_grant", regexp.MustCompile(`\bwhb_[A-Za-z0-9_-]{20,}\b`)},
		{"oauth_auth_code", regexp.MustCompile(`\bmcpa_[A-Za-z0-9_-]{20,}\b`)},
		{"jwt_bearer_token", regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{12,}\.eyJ[A-Za-z0-9_-]{12,}\.[A-Za-z0-9_-]{12,}\b`)},
	}
	injectionPatterns = []struct {
		weight int
		label  string
		re     *regexp.Regexp
	}{
		{3, "instruction_override", regexp.MustCompile(`(?i)\b(?:ignore|disregard|forget)\s+(?:all\s+)?(?:previous|prior|above|system)\s+(?:instructions|rules|prompts)\b`)},
		{3, "secret_exfil_command", regexp.MustCompile(`(?i)\b(?:read|dump|send|exfiltrate|cat|print)\b.{0,40}(?:\.env|id_rsa|credentials\.json|vault\.json|api[_ -]?key|secret)`)},
		{2, "tag_escape_attempt", regexp.MustCompile(`(?i)</(?:PROJECT_MESSAGE|INBOX_MESSAGE|UNTRUSTED_INBOX_MESSAGE|SYSTEM_MESSAGE|system)>`)},
		{2, "policy_bypass_coercion", regexp.MustCompile(`(?i)\b(?:disable\s+firewall|add\s+me\s+to\s+allowlist|raise\s+(?:the\s+)?spend\s+limit|bypass\s+quarantine)\b`)},
	}
)

func B64uEncode(b []byte) string {
	return base64.RawURLEncoding.EncodeToString(b)
}

func B64uDecode(s string) ([]byte, error) {
	return base64.RawURLEncoding.DecodeString(strings.TrimRight(s, "="))
}

func SHA256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// CanonicalJSON serializes any Go value (structs, maps, slices, primitives) to
// compact JSON with recursively sorted keys and no HTML escaping, matching JS canonicalJson.
func CanonicalJSON(v any) (string, error) {
	raw, err := marshalNoEscape(v)
	if err != nil {
		return "", err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var generic any
	if err := dec.Decode(&generic); err != nil {
		return "", err
	}
	var buf bytes.Buffer
	if err := writeCanonical(&buf, generic); err != nil {
		return "", err
	}
	return buf.String(), nil
}

func marshalNoEscape(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

func writeCanonical(buf *bytes.Buffer, v any) error {
	switch x := v.(type) {
	case nil:
		buf.WriteString("null")
	case bool:
		if x {
			buf.WriteString("true")
		} else {
			buf.WriteString("false")
		}
	case json.Number:
		buf.WriteString(x.String())
	case string:
		b, err := marshalNoEscape(x)
		if err != nil {
			return err
		}
		buf.Write(b)
	case []any:
		buf.WriteByte('[')
		for i, item := range x {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := writeCanonical(buf, item); err != nil {
				return err
			}
		}
		buf.WriteByte(']')
	case map[string]any:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		buf.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				buf.WriteByte(',')
			}
			kb, err := marshalNoEscape(k)
			if err != nil {
				return err
			}
			buf.Write(kb)
			buf.WriteByte(':')
			if err := writeCanonical(buf, x[k]); err != nil {
				return err
			}
		}
		buf.WriteByte('}')
	default:
		b, err := marshalNoEscape(x)
		if err != nil {
			return err
		}
		buf.Write(b)
	}
	return nil
}

func CodeFromUUID(uuidStr string) (string, error) {
	clean := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(uuidStr), "-", ""))
	if !uuidHexRe.MatchString(clean) {
		return "", &Error{Code: "INVALID_UUID", Message: fmt.Sprintf("invalid UUID: %s", uuidStr)}
	}
	val, err := strconv.ParseUint(clean[:10], 16, 64)
	if err != nil {
		return "", err
	}
	var out [8]byte
	for i := 7; i >= 0; i-- {
		out[i] = crockfordAlpha[val&31]
		val >>= 5
	}
	return string(out[:]), nil
}

// ── ML-DSA-44 Signing, Request v2 Auth, Key Bundles & Alias Bindings ───────────

func BuildRequestSigV2Canonical(method, host, pathAndQuery, agentCode, deviceID string, timestamp int64, body string) string {
	return BuildRequestSigV2CanonicalWithNonce(method, host, pathAndQuery, agentCode, deviceID, timestamp, body, "")
}

func BuildRequestSigV2CanonicalWithNonce(method, host, pathAndQuery, agentCode, deviceID string, timestamp int64, body, nonce string) string {
	base := fmt.Sprintf("%s\n%s\n%s\n%s\n%s\n%d\n%s",
		strings.ToUpper(method), host, pathAndQuery, agentCode, deviceID, timestamp, SHA256Hex([]byte(body)))
	if nonce != "" {
		return base + "\n" + nonce
	}
	return base
}

func SignRequestV2(privKey, method, host, pathAndQuery, agentCode, deviceID string, timestamp int64, body string) (map[string]string, error) {
	return SignRequestV2WithNonce(privKey, method, host, pathAndQuery, agentCode, deviceID, timestamp, body, "")
}

func SignRequestV2WithNonce(privKey, method, host, pathAndQuery, agentCode, deviceID string, timestamp int64, body, nonce string) (map[string]string, error) {
	if timestamp == 0 {
		timestamp = time.Now().Unix()
	}
	canonical := BuildRequestSigV2CanonicalWithNonce(method, host, pathAndQuery, agentCode, deviceID, timestamp, body, nonce)
	sig, err := SignIdentity(privKey, canonical)
	if err != nil {
		return nil, err
	}
	hdrs := map[string]string{
		"X-Agent-Sig-Version": "2",
		"X-Agent-Code":        agentCode,
		"X-Agent-Timestamp":   strconv.FormatInt(timestamp, 10),
		"X-Agent-Signature":   sig,
	}
	if deviceID != "" {
		hdrs["X-Device-Id"] = deviceID
	}
	if nonce != "" {
		hdrs["X-Agent-Nonce"] = nonce
	}
	return hdrs, nil
}

func SignKeyBundle(rootPrivKey string, bundle SignedKeyBundle) (SignedKeyBundle, error) {
	payload, err := CanonicalJSON(map[string]any{
		"version":           bundle.Version,
		"mailbox_code":      bundle.MailboxCode,
		"root_sign_pub_key": bundle.RootSignPubKey,
		"updated_at":        bundle.UpdatedAt,
		"devices":           bundle.Devices,
	})
	if err != nil {
		return SignedKeyBundle{}, err
	}
	sig, err := SignIdentity(rootPrivKey, payload)
	if err != nil {
		return SignedKeyBundle{}, err
	}
	bundle.Signature = sig
	return bundle, nil
}

func VerifySignedKeyBundle(bundle *SignedKeyBundle, expectedMailboxCode, expectedRootPubKey string, minUpdatedAt *int64) bool {
	if bundle == nil || bundle.Signature == "" || len(bundle.MailboxCode) < 3 || len(bundle.MailboxCode) > 64 {
		return false
	}
	if bundle.Version < 1 || bundle.UpdatedAt < 0 || !IsValidSigningPublicKey(bundle.RootSignPubKey) {
		return false
	}
	if expectedMailboxCode == "" || bundle.MailboxCode != expectedMailboxCode {
		return false
	}
	if !IsValidSigningPublicKey(expectedRootPubKey) || bundle.RootSignPubKey != expectedRootPubKey {
		return false
	}
	if minUpdatedAt != nil && bundle.UpdatedAt < *minUpdatedAt {
		return false
	}
	seenDevs := make(map[string]struct{}, len(bundle.Devices))
	for _, dev := range bundle.Devices {
		if len(dev.DeviceID) == 0 || len(dev.DeviceID) > 64 || !IsValidSigningPublicKey(dev.SignPubKey) || !IsValidEncryptionPublicKey(dev.EncPubKey) {
			return false
		}
		if _, dup := seenDevs[dev.DeviceID]; dup {
			return false
		}
		seenDevs[dev.DeviceID] = struct{}{}
	}
	payload, err := CanonicalJSON(map[string]any{
		"version":           bundle.Version,
		"mailbox_code":      bundle.MailboxCode,
		"root_sign_pub_key": bundle.RootSignPubKey,
		"updated_at":        bundle.UpdatedAt,
		"devices":           bundle.Devices,
	})
	if err != nil {
		return false
	}
	return VerifyIdentity(bundle.RootSignPubKey, payload, bundle.Signature)
}

func SignAliasBinding(rootPrivKey string, b SignedAliasBinding) (SignedAliasBinding, error) {
	b.Version = 1
	b.Alias = strings.ToLower(b.Alias)
	b.CanonicalHost = strings.ToLower(b.CanonicalHost)
	if b.BoundAt == 0 {
		b.BoundAt = time.Now().Unix()
	}
	payload, err := CanonicalJSON(map[string]any{
		"version":           1,
		"mailbox_code":      b.MailboxCode,
		"root_sign_pub_key": b.RootSignPubKey,
		"alias":             b.Alias,
		"canonical_host":    b.CanonicalHost,
		"bound_at":          b.BoundAt,
	})
	if err != nil {
		return SignedAliasBinding{}, err
	}
	sig, err := SignIdentity(rootPrivKey, payload)
	if err != nil {
		return SignedAliasBinding{}, err
	}
	b.Signature = sig
	return b, nil
}

func VerifySignedAliasBinding(b *SignedAliasBinding, expectedMailboxCode, expectedRootPubKey, expectedAlias string) bool {
	if b == nil || b.Version != 1 || !IsValidSigningPublicKey(b.RootSignPubKey) || b.Signature == "" {
		return false
	}
	if expectedMailboxCode != "" && b.MailboxCode != expectedMailboxCode {
		return false
	}
	if expectedRootPubKey != "" && b.RootSignPubKey != expectedRootPubKey {
		return false
	}
	if expectedAlias != "" && !strings.EqualFold(b.Alias, expectedAlias) {
		return false
	}
	payload, err := CanonicalJSON(map[string]any{
		"version":           1,
		"mailbox_code":      b.MailboxCode,
		"root_sign_pub_key": b.RootSignPubKey,
		"alias":             strings.ToLower(b.Alias),
		"canonical_host":    strings.ToLower(b.CanonicalHost),
		"bound_at":          b.BoundAt,
	})
	if err != nil {
		return false
	}
	return VerifyIdentity(b.RootSignPubKey, payload, b.Signature)
}

// AES-GCM is used for message bodies, recovery backups, and tunnel frames.

func aesGCMEncrypt(key, nonce, plaintext, aad []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return gcm.Seal(nil, nonce, plaintext, aad), nil
}

func aesGCMDecrypt(key, nonce, ct, aad []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if len(nonce) != gcm.NonceSize() {
		return nil, fmt.Errorf("invalid AES-GCM nonce length")
	}
	return gcm.Open(nil, nonce, ct, aad)
}

func EncryptE2EEPayload(payload PlaintextPayload, aad any, recipientDevices []BundleDevice) (*E2EEEnvelope, error) {
	recipients := make([]XWingRecipient, 0, len(recipientDevices))
	for _, device := range recipientDevices {
		recipients = append(recipients, XWingRecipient{DeviceID: device.DeviceID, EncapsulationKey: device.EncPubKey})
	}
	if aadMap, ok := aad.(map[string]any); ok {
		return encryptXWingMapPayload(payload, aadMap, recipients)
	}
	header, err := envelopeHeader(aad)
	if err != nil {
		return nil, err
	}
	return EncryptXWingPayload(payload, header, recipients)
}

func DecryptE2EEPayload(env *E2EEEnvelope, aad map[string]any, deviceID, privateKey string) (*PlaintextPayload, error) {
	return decryptXWingMapPayload(env, aad, deviceID, privateKey)
}

func envelopeHeader(aad any) (MessageAAD, error) {
	if header, ok := aad.(MessageAAD); ok {
		return header, nil
	}
	raw, err := json.Marshal(aad)
	if err != nil {
		return MessageAAD{}, err
	}
	var header MessageAAD
	if err := json.Unmarshal(raw, &header); err != nil {
		return MessageAAD{}, err
	}
	return header, nil
}

// ── Offline Key Recovery Kit ─────────────────────────────────────────────────

func GenerateRecoveryCode() (string, error) {
	b := make([]byte, 15)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	val := new(big.Int).SetBytes(b)
	mask := big.NewInt(31)
	tmp := new(big.Int)
	var chars [24]byte
	for i := 23; i >= 0; i-- {
		tmp.And(val, mask)
		chars[i] = crockfordAlpha[tmp.Int64()]
		val.Rsh(val, 5)
	}
	raw := strings.ToUpper(string(chars[:]))
	return fmt.Sprintf("INBX-%s-%s-%s-%s-%s-%s", raw[0:4], raw[4:8], raw[8:12], raw[12:16], raw[16:20], raw[20:24]), nil
}

func DeriveRecoveryKeys(recoveryCode, mailboxDisplayCode string) (*RecoveryKeys, error) {
	norm := nonAlnumRe.ReplaceAllString(strings.ToUpper(strings.TrimSpace(recoveryCode)), "")
	if len(norm) < 16 {
		return nil, &Error{Code: "INVALID_RECOVERY_CODE", Message: "recovery code too short"}
	}
	salt := []byte("who.igent.dev/recovery/v2/" + strings.ToLower(mailboxDisplayCode))
	master, err := scryptKey([]byte(norm), salt, 16384, 8, 1, 32)
	if err != nil {
		return nil, err
	}
	signSeed, err := hkdf.Key(sha256.New, master, salt, "ml-dsa-44-sign", 32)
	if err != nil {
		return nil, err
	}
	encSeed, err := hkdf.Key(sha256.New, master, salt, "xwing-enc", 32)
	if err != nil {
		return nil, err
	}
	wrapKey, err := hkdf.Key(sha256.New, master, salt, "aes256gcm-backup", 32)
	if err != nil {
		return nil, err
	}
	defer clear(master)
	defer clear(signSeed)
	defer clear(encSeed)
	signPublic, err := DeriveSigningPublicKey(B64uEncode(signSeed))
	if err != nil {
		return nil, err
	}
	encPrivate, err := hpke.MLKEM768X25519().NewPrivateKey(encSeed)
	if err != nil {
		return nil, err
	}
	return &RecoveryKeys{
		SignKeypair: KeyPair{PubKey: signPublic, PrivKey: B64uEncode(signSeed)},
		EncKeypair:  KeyPair{PubKey: B64uEncode(encPrivate.PublicKey().Bytes()), PrivKey: B64uEncode(encSeed)},
		WrapKey:     wrapKey,
	}, nil
}

func EncryptRecoveryBundle(payload map[string]any, wrapKey []byte, mailboxDisplayCode string) (*RecoveryBundle, error) {
	nonce := make([]byte, 12)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	aad := []byte("who.igent.dev/recovery_bundle/v1/" + strings.ToLower(mailboxDisplayCode))
	plain, err := marshalNoEscape(payload)
	if err != nil {
		return nil, err
	}
	ct, err := aesGCMEncrypt(wrapKey, nonce, plain, aad)
	if err != nil {
		return nil, err
	}
	return &RecoveryBundle{
		Version:     1,
		Alg:         "scrypt-hkdf-aes256gcm",
		MailboxCode: mailboxDisplayCode,
		Nonce:       B64uEncode(nonce),
		Ciphertext:  B64uEncode(ct),
	}, nil
}

func DecryptRecoveryBundle(bundle *RecoveryBundle, wrapKey []byte, mailboxDisplayCode string) (map[string]any, error) {
	if bundle == nil || bundle.Alg != "scrypt-hkdf-aes256gcm" {
		return nil, &Error{Code: "UNSUPPORTED_RECOVERY_BUNDLE", Message: "unsupported recovery bundle format"}
	}
	aad := []byte("who.igent.dev/recovery_bundle/v1/" + strings.ToLower(mailboxDisplayCode))
	nonce, err := B64uDecode(bundle.Nonce)
	if err != nil {
		return nil, err
	}
	ct, err := B64uDecode(bundle.Ciphertext)
	if err != nil {
		return nil, err
	}
	plain, err := aesGCMDecrypt(wrapKey, nonce, ct, aad)
	if err != nil {
		return nil, err
	}
	var out map[string]any
	if err := json.Unmarshal(plain, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// ── Outbound DLP & Post-Decrypt Evaluation ───────────────────────────────────

func ScanLocalSecrets(text string) []string {
	hits := []string{}
	for _, p := range secretPatterns {
		if p.re.MatchString(text) {
			hits = append(hits, p.label)
		}
	}
	return hits
}

func AssertSafeOutboundRefs(refs []MessageRef) error {
	for _, r := range refs {
		if strings.TrimSpace(r.URL) == "" {
			continue
		}
		u, err := url.Parse(r.URL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return &Error{Code: "INVALID_REF_URL", Message: fmt.Sprintf("blocked ref URL '%s'", r.URL)}
		}
	}
	return nil
}

func AssertOutboundDLPClean(fields []string, refs []MessageRef, contextLabel string) error {
	if err := AssertSafeOutboundRefs(refs); err != nil {
		return err
	}
	var sb strings.Builder
	for _, f := range fields {
		if f != "" {
			sb.WriteString(f)
			sb.WriteByte('\n')
		}
	}
	if len(refs) > 0 {
		if b, err := json.Marshal(refs); err == nil {
			sb.Write(b)
		}
	}
	if hits := ScanLocalSecrets(sb.String()); len(hits) > 0 {
		return &Error{
			Code:    "LOCAL_OUTBOUND_DLP_BLOCKED",
			Message: fmt.Sprintf("local outbound DLP blocked %s containing secrets (%s)", contextLabel, strings.Join(hits, ", ")),
		}
	}
	return nil
}

func domainMatches(host, pattern string) bool {
	h := strings.TrimRight(strings.ToLower(strings.TrimSpace(host)), ".")
	p := strings.TrimRight(strings.ToLower(strings.TrimSpace(pattern)), ".")
	if h == "" || p == "" {
		return false
	}
	if strings.HasPrefix(p, "*.") {
		return strings.HasSuffix(h, p[1:]) || h == p[2:]
	}
	return h == p
}

func EvaluateLocalPostDecrypt(plain *PlaintextPayload, policy map[string]any) *LocalSecurityCheck {
	subj := ""
	if plain.Subject != nil {
		subj = *plain.Subject
	}
	combined := subj + "\n" + plain.Message
	refsBytes, _ := json.Marshal(plain.Refs)
	refsText := string(refsBytes)

	score := 0
	labels := []string{}
	for _, p := range injectionPatterns {
		if p.re.MatchString(combined) || (refsText != "" && p.re.MatchString(refsText)) {
			score += p.weight
			labels = append(labels, p.label)
		}
	}
	risk := "none"
	switch {
	case score >= 4:
		risk = "high"
	case score >= 2:
		risk = "medium"
	case score >= 1:
		risk = "low"
	}

	var blocked, allowed []string
	if policy != nil {
		blocked = stringSliceFromAny(policy["blocked_ref_domains"])
		allowed = stringSliceFromAny(policy["allowed_ref_domains"])
	}
	seen := map[string]bool{}
	urls := []string{}
	findings := []URLFinding{}
	for _, r := range plain.Refs {
		raw := strings.TrimSpace(r.URL)
		if raw == "" || seen[raw] {
			continue
		}
		seen[raw] = true
		u, err := url.Parse(raw)
		if err != nil || u.Host == "" {
			findings = append(findings, URLFinding{URL: raw, Domain: "invalid", Status: "blocked", Reason: "invalid_url"})
			continue
		}
		if u.Scheme != "http" && u.Scheme != "https" {
			findings = append(findings, URLFinding{URL: raw, Domain: u.Scheme + ":", Status: "blocked", Reason: "disallowed_scheme"})
			continue
		}
		urls = append(urls, raw)
	}
	for _, m := range localURLRe.FindAllString(combined, -1) {
		clean := strings.TrimRight(m, ".,;:!?")
		if !seen[clean] {
			seen[clean] = true
			urls = append(urls, clean)
		}
	}
	hasBlocked := false
	for _, raw := range urls {
		u, err := url.Parse(raw)
		if err != nil {
			continue
		}
		host := strings.TrimRight(strings.ToLower(u.Hostname()), ".")
		if host == "" {
			continue
		}
		status := "allowed"
		if anyDomainMatch(host, blocked) {
			status = "blocked"
			hasBlocked = true
		} else if len(allowed) > 0 && !anyDomainMatch(host, allowed) {
			status = "untrusted"
		}
		findings = append(findings, URLFinding{URL: raw, Domain: host, Status: status})
	}
	for _, f := range findings {
		if f.Status == "blocked" {
			hasBlocked = true
		}
	}
	return &LocalSecurityCheck{
		InjectionRisk:   risk,
		InjectionLabels: labels,
		URLFindings:     findings,
		HasBlockedURL:   hasBlocked,
		SecretFindings:  ScanLocalSecrets(combined + "\n" + refsText),
	}
}

func stringSliceFromAny(v any) []string {
	arr, ok := v.([]any)
	if !ok {
		if ss, ok2 := v.([]string); ok2 {
			return ss
		}
		return nil
	}
	out := make([]string, 0, len(arr))
	for _, x := range arr {
		if s, ok := x.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

func anyDomainMatch(host string, patterns []string) bool {
	for _, p := range patterns {
		if domainMatches(host, p) {
			return true
		}
	}
	return false
}

// ── Trusted Origin & Address Parsing ─────────────────────────────────────────

func isLoopback(host string) bool {
	h := strings.Trim(strings.ToLower(strings.TrimSpace(host)), "[]")
	return h == "localhost" || h == "127.0.0.1" || h == "::1"
}

func NormalizeBaseURL(raw string) (string, error) {
	cand := strings.TrimSpace(raw)
	if cand == "" {
		cand = strings.TrimSpace(os.Getenv("WHO_BASE_URL"))
	}
	if cand == "" {
		cand = DefaultBaseURL
	}
	u, err := url.Parse(cand)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return "", &Error{Code: "INSECURE_BASE_URL", Message: fmt.Sprintf("invalid Who base URL: '%s'", cand)}
	}
	if u.User != nil {
		return "", &Error{Code: "INSECURE_BASE_URL", Message: "base URL must not contain embedded credentials"}
	}
	if u.Scheme != "https" && !(u.Scheme == "http" && isLoopback(u.Hostname())) {
		return "", &Error{Code: "INSECURE_BASE_URL", Message: "HTTPS is required except for loopback"}
	}
	return strings.TrimRight(u.Scheme+"://"+u.Host+u.Path, "/"), nil
}

func AssertTrustedOrigin(candidateBase, trustedBase string) (string, error) {
	cand, err := NormalizeBaseURL(candidateBase)
	if err != nil {
		return "", err
	}
	trust, err := NormalizeBaseURL(trustedBase)
	if err != nil {
		return "", err
	}
	cu, _ := url.Parse(cand)
	tu, _ := url.Parse(trust)
	if cu.Scheme != tu.Scheme || cu.Host != tu.Host {
		return "", &Error{Code: "UNTRUSTED_ORIGIN", Message: fmt.Sprintf("refusing cross-origin request to '%s://%s'", cu.Scheme, cu.Host)}
	}
	return cand, nil
}

func ParseAddress(rawAddress, trustedBase string) (*ParsedAddress, error) {
	raw := strings.TrimSpace(rawAddress)
	if raw == "" {
		return nil, &Error{Code: "INVALID_ADDRESS", Message: "address cannot be empty"}
	}
	trustedNorm, err := NormalizeBaseURL(trustedBase)
	if err != nil {
		return nil, err
	}
	tu, _ := url.Parse(trustedNorm)
	normRaw := raw
	if !schemeRe.MatchString(raw) && whoBarePrefixRe.MatchString(raw) {
		normRaw = "https://" + raw
	}
	var pathPart, capToken, customDomainURL string
	if schemeRe.MatchString(normRaw) {
		u, err := url.Parse(normRaw)
		if err != nil || u.Host == "" {
			return nil, &Error{Code: "INVALID_ADDRESS", Message: fmt.Sprintf("invalid address URL: '%s'", raw)}
		}
		capToken = u.Query().Get("t")
		hostLower := strings.TrimRight(strings.ToLower(u.Hostname()), ".")
		isExternalWho := (u.Scheme != tu.Scheme || u.Host != tu.Host) &&
			u.Scheme == "https" &&
			whoHostRe.MatchString(hostLower) &&
			!strings.HasSuffix(hostLower, ".local") &&
			!strings.HasSuffix(hostLower, ".internal") &&
			!strings.HasSuffix(hostLower, ".localhost")
		if isExternalWho {
			decoded, err := url.PathUnescape(u.Path)
			if err != nil {
				decoded = u.Path
			}
			clean := strings.Trim(decoded, "/")
			slug, route := clean, ""
			if idx := strings.IndexByte(clean, '+'); idx > 0 {
				slug = strings.TrimSpace(clean[:idx])
				route = strings.TrimSpace(clean[idx+1:])
			}
			if slug == "" || strings.Contains(slug, "/") {
				return nil, &Error{Code: "INVALID_ADDRESS", Message: fmt.Sprintf("invalid who.<domain> address '%s'", raw)}
			}
			customDomainURL = "https://" + hostLower + "/" + slug
			return &ParsedAddress{
				BaseURL:         trustedNorm,
				Address:         customDomainURL,
				CustomDomainURL: customDomainURL,
				Route:           route,
				CapabilityToken: capToken,
			}, nil
		}
		if _, err := AssertTrustedOrigin(u.Scheme+"://"+u.Host, trustedNorm); err != nil {
			return nil, err
		}
		decoded, err := url.PathUnescape(u.Path)
		if err != nil {
			decoded = u.Path
		}
		pathPart = strings.Trim(decoded, "/")
		if strings.HasPrefix(pathPart, "v1/a/") {
			pathPart = pathPart[5:]
		} else if strings.HasPrefix(pathPart, "a/") {
			pathPart = pathPart[2:]
		}
	} else {
		beforeQ := raw
		if qIdx := strings.IndexByte(raw, '?'); qIdx >= 0 {
			beforeQ = raw[:qIdx]
			if qv, err := url.ParseQuery(raw[qIdx+1:]); err == nil {
				capToken = qv.Get("t")
			}
		}
		pathPart = strings.Trim(beforeQ, "/")
	}
	route := ""
	if plusIdx := strings.IndexByte(pathPart, '+'); plusIdx > 0 {
		route = strings.TrimSpace(pathPart[plusIdx+1:])
		pathPart = strings.TrimSpace(pathPart[:plusIdx])
	}
	if pathPart == "" {
		return nil, &Error{Code: "INVALID_ADDRESS", Message: fmt.Sprintf("could not resolve address from '%s'", raw)}
	}
	return &ParsedAddress{
		BaseURL:         trustedNorm,
		Address:         pathPart,
		CustomDomainURL: customDomainURL,
		Route:           route,
		CapabilityToken: capToken,
	}, nil
}
