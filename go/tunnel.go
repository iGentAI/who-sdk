package whosdk

import (
	"bytes"
	"context"
	"crypto/hkdf"
	"crypto/hpke"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"math"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

const (
	TunnelProtocolVersion   = 2
	MaxTunnelPlaintextBytes = 256 * 1024
	MaxTunnelMessageBytes   = 4 * 1024 * 1024
	ChunkRawBytes           = 180 * 1024
	MaxChunksPerMessage     = 32
	MaxInflightChunkBuffers = 4
	ChunkBufferTTL          = 60 * time.Second
	MaxGCMSeq               = uint64(0xFFFFFFFF)
	maxTunnelQueueItems     = 512
)

var tunnelIDRe = regexp.MustCompile(`^tun_[A-Za-z0-9_-]{12,64}$`)

// ParseTunnelOffer unwraps either a Doorbell `tunnel_offer` event (with a nested `tunnel` object)
// or a flat TunnelOffer map into a typed TunnelOffer struct.
func ParseTunnelOffer(ev DoorbellEvent) (TunnelOffer, error) {
	if ev == nil {
		return TunnelOffer{}, &Error{Code: "INVALID_TUNNEL_OFFER", Message: "empty tunnel_offer event"}
	}
	var src any = ev
	if nested, ok := ev["tunnel"].(map[string]any); ok && nested != nil {
		src = nested
	}
	b, err := json.Marshal(src)
	if err != nil {
		return TunnelOffer{}, &Error{Code: "INVALID_TUNNEL_OFFER", Message: err.Error()}
	}
	var offer TunnelOffer
	if err := json.Unmarshal(b, &offer); err != nil {
		return TunnelOffer{}, &Error{Code: "INVALID_TUNNEL_OFFER", Message: err.Error()}
	}
	return offer, nil
}

type TunnelHandshakeParams struct {
	TunnelID        string
	Protocol        TunnelProtocol
	Role            string // "caller" or "host"
	SelfCode        string
	PeerCode        string
	DeviceID        string
	SelfRootPub     string
	PeerRootPub     string
	SelfSignPub     string
	EphPub          string
	RecipientEphPub string
}

func BuildTunnelHandshakeTranscript(p TunnelHandshakeParams) (string, error) {
	devID := p.DeviceID
	if devID == "" {
		devID = "root"
	}
	return CanonicalJSON(map[string]any{
		"v":                   TunnelProtocolVersion,
		"kind":                "who-tunnel/v2/handshake",
		"tunnel_id":           p.TunnelID,
		"protocol":            string(p.Protocol),
		"role":                p.Role,
		"self_code":           strings.ToLower(p.SelfCode),
		"peer_code":           strings.ToLower(p.PeerCode),
		"device_id":           devID,
		"self_root_pub":       p.SelfRootPub,
		"peer_root_pub":       p.PeerRootPub,
		"self_sign_pub":       p.SelfSignPub,
		"eph_pub":             p.EphPub,
		"recipient_ephemeral": p.RecipientEphPub,
	})
}

func LookupPeerTunnelVerifyKey(peerCard *DiscoveryCard, deviceID, expectedPeerCode string) string {
	if peerCard == nil {
		return ""
	}
	cardCode := strings.TrimSpace(peerCard.Code)
	if cardCode == "" {
		return ""
	}
	if expectedPeerCode != "" && !strings.EqualFold(cardCode, expectedPeerCode) {
		return ""
	}
	if !IsValidSigningPublicKey(peerCard.RootSignPubKey) {
		return ""
	}
	if peerCard.SignedKeyBundle == nil || !VerifySignedKeyBundle(peerCard.SignedKeyBundle, cardCode, peerCard.RootSignPubKey, nil) {
		return ""
	}
	revoked := map[string]bool{}
	for _, id := range peerCard.RevokedDeviceIDs {
		revoked[id] = true
	}
	for _, id := range peerCard.SignedKeyBundle.RevokedDeviceIDs {
		revoked[id] = true
	}
	if deviceID != "" && revoked[deviceID] {
		return ""
	}
	if deviceID == "" || deviceID == "root" {
		return peerCard.RootSignPubKey
	}
	for _, dev := range peerCard.SignedKeyBundle.Devices {
		if dev.DeviceID == deviceID && IsValidSigningPublicKey(dev.SignPubKey) {
			return dev.SignPubKey
		}
	}
	return ""
}

type TunnelKeyDeriveParams struct {
	SharedSecret   []byte
	TunnelID       string
	Protocol       TunnelProtocol
	CallerCode     string
	HostCode       string
	CallerRootPub  string
	HostRootPub    string
	CallerDeviceID string
	HostDeviceID   string
	CallerSignPub  string
	HostSignPub    string
	CallerEphPub   string
	HostEphPub     string
}

func DeriveTunnelDirectionalKeys(p TunnelKeyDeriveParams) (salt, c2hKey, h2cKey []byte, err error) {
	callerDev := p.CallerDeviceID
	if callerDev == "" {
		callerDev = "root"
	}
	hostDev := p.HostDeviceID
	if hostDev == "" {
		hostDev = "root"
	}
	saltPayload, err := CanonicalJSON(map[string]any{
		"v":                TunnelProtocolVersion,
		"tunnel_id":        p.TunnelID,
		"protocol":         string(p.Protocol),
		"caller_code":      strings.ToLower(p.CallerCode),
		"host_code":        strings.ToLower(p.HostCode),
		"caller_root_pub":  p.CallerRootPub,
		"host_root_pub":    p.HostRootPub,
		"caller_device_id": callerDev,
		"host_device_id":   hostDev,
		"caller_sign_pub":  p.CallerSignPub,
		"host_sign_pub":    p.HostSignPub,
		"caller_eph_pub":   p.CallerEphPub,
		"host_eph_pub":     p.HostEphPub,
	})
	if err != nil {
		return nil, nil, nil, err
	}
	sum := sha256.Sum256([]byte(saltPayload))
	salt = sum[:]
	c2hKey, err = hkdf.Key(sha256.New, p.SharedSecret, salt, "who-tunnel/v2/c2h", 32)
	if err != nil {
		return nil, nil, nil, err
	}
	h2cKey, err = hkdf.Key(sha256.New, p.SharedSecret, salt, "who-tunnel/v2/h2c", 32)
	if err != nil {
		return nil, nil, nil, err
	}
	return salt, c2hKey, h2cKey, nil
}

func MakeTunnelNonce(direction string, seq uint64) []byte {
	nonce := make([]byte, 12)
	if direction == "c2h" {
		copy(nonce[:4], "c2h\x00")
	} else {
		copy(nonce[:4], "h2c\x00")
	}
	binary.BigEndian.PutUint64(nonce[4:], seq)
	return nonce
}

func MakeTunnelAAD(tunnelID, direction string, seq uint64) []byte {
	return []byte(fmt.Sprintf("who-tunnel/v2|%s|%s|%d", tunnelID, direction, seq))
}

func EncryptTunnelFrame(key []byte, tunnelID, direction string, seq uint64, plain []byte) (ctB64u, tagB64u string, err error) {
	nonce := MakeTunnelNonce(direction, seq)
	aad := MakeTunnelAAD(tunnelID, direction, seq)
	sealed, err := aesGCMEncrypt(key, nonce, plain, aad)
	if err != nil {
		return "", "", err
	}
	if len(sealed) < 16 {
		return "", "", &Error{Code: "TUNNEL_ENCRYPT_FAILED", Message: "invalid GCM output length"}
	}
	return B64uEncode(sealed[:len(sealed)-16]), B64uEncode(sealed[len(sealed)-16:]), nil
}

func DecryptTunnelFrame(key []byte, tunnelID, direction string, seq uint64, ctB64u, tagB64u string) ([]byte, error) {
	ct, err := B64uDecode(ctB64u)
	if err != nil {
		return nil, &Error{Code: "TUNNEL_DECRYPT_FAILED", Message: "invalid ciphertext encoding"}
	}
	tag, err := B64uDecode(tagB64u)
	if err != nil || len(tag) != 16 {
		return nil, &Error{Code: "TUNNEL_DECRYPT_FAILED", Message: "invalid GCM auth tag length"}
	}
	nonce := MakeTunnelNonce(direction, seq)
	aad := MakeTunnelAAD(tunnelID, direction, seq)
	combined := make([]byte, len(ct)+len(tag))
	copy(combined, ct)
	copy(combined[len(ct):], tag)
	plain, err := aesGCMDecrypt(key, nonce, combined, aad)
	if err != nil {
		return nil, &Error{Code: "TUNNEL_DECRYPT_FAILED", Message: "GCM authentication failed: " + err.Error()}
	}
	return plain, nil
}

func IsLoopbackURL(rawURL string) bool {
	u, err := url.Parse(rawURL)
	if err != nil {
		return false
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return false
	}
	if u.User != nil {
		return false
	}
	host := strings.ToLower(u.Hostname())
	return host == "localhost" || host == "127.0.0.1" || host == "::1"
}

type ACPFilterResult struct {
	Action  string         // "forward", "reject_to_host", "drop"
	Message map[string]any // set when Action == "forward"
	Reply   map[string]any // set when Action == "reject_to_host"
}

func FilterACPMessage(msg map[string]any, direction string, stripClientFsTerminal bool) ACPFilterResult {
	if !stripClientFsTerminal {
		return ACPFilterResult{Action: "forward", Message: msg}
	}
	if msg == nil {
		return ACPFilterResult{Action: "drop"}
	}
	methodRaw, _ := msg["method"].(string)
	method := strings.ToLower(strings.TrimSpace(methodRaw))
	if direction == "caller_to_host" && method == "initialize" {
		if b, err := json.Marshal(msg); err == nil {
			var cloned map[string]any
			if err := json.Unmarshal(b, &cloned); err == nil {
				if params, ok := cloned["params"].(map[string]any); ok {
					for _, key := range []string{"clientCapabilities", "client_capabilities"} {
						if caps, ok := params[key].(map[string]any); ok {
							delete(caps, "fs")
							delete(caps, "terminal")
						}
					}
				}
				return ACPFilterResult{Action: "forward", Message: cloned}
			}
		}
		return ACPFilterResult{Action: "forward", Message: msg}
	}
	if direction == "host_to_caller" && (strings.HasPrefix(method, "fs/") || strings.HasPrefix(method, "terminal/")) {
		if idVal, hasID := msg["id"]; hasID && idVal != nil {
			return ACPFilterResult{
				Action: "reject_to_host",
				Reply: map[string]any{
					"jsonrpc": "2.0",
					"id":      idVal,
					"error": map[string]any{
						"code":    -32601,
						"message": fmt.Sprintf("ACP client capability '%s' is disabled by Who tunnel policy.", strings.TrimSpace(methodRaw)),
					},
				},
			}
		}
		return ACPFilterResult{Action: "drop"}
	}
	return ACPFilterResult{Action: "forward", Message: msg}
}

type TunnelSessionOptions struct {
	SendRaw              func(string) error
	CloseRaw             func(code int, reason string)
	TunnelID             string
	Protocol             TunnelProtocol
	Role                 string // "caller" or "host"
	SelfCode             string
	SelfDeviceID         string
	SelfSignPrivKey      string
	SelfSignPubKey       string
	SelfRootPubKey       string
	PeerCode             string
	PeerCard             *DiscoveryCard
	ExpectedPeerDeviceID string
	OnMessage            func(string)
	OnJSON               func(map[string]any)
	OnClose              func(code int, reason string)
}

type chunkAssembly struct {
	total     int
	parts     [][]byte
	received  int
	bytes     int
	createdAt time.Time
}

// E2EETunnelSession implements the mutually authenticated, forward-secret who-tunnel/v2 protocol.
type E2EETunnelSession struct {
	sendRaw              func(string) error
	closeRaw             func(code int, reason string)
	TunnelID             string
	Protocol             TunnelProtocol
	Role                 string
	SelfCode             string
	SelfDeviceID         string
	selfSignPrivKey      string
	selfSignPubKey       string
	selfRootPubKey       string
	PeerCode             string
	peerCard             *DiscoveryCard
	expectedPeerDeviceID string

	onMessage func(string)
	onJSON    func(map[string]any)
	onClose   func(code int, reason string)

	mu            sync.Mutex
	sendMu        sync.Mutex
	eph           *KeyPair
	handshakeSent bool
	ready         bool
	closed        bool
	readyCh       chan struct{}
	readyOnce     sync.Once
	readyErr      error

	sendDir      string
	recvDir      string
	sendKey      []byte
	recvKey      []byte
	sendSeq      uint64
	recvSeq      uint64
	peerDeviceID string

	chunkBuffers map[string]*chunkAssembly
	chunkOrder   []string

	textQueue  []string
	textNotify chan struct{}
	jsonQueue  []map[string]any
	jsonNotify chan struct{}
	closeCh    chan struct{}
	closeOnce  sync.Once
}

func NewE2EETunnelSession(opts TunnelSessionOptions) (*E2EETunnelSession, error) {
	if opts.Role != "caller" && opts.Role != "host" {
		return nil, &Error{Code: "BAD_PARAM", Message: "invalid tunnel role: " + opts.Role}
	}
	var eph *KeyPair
	var err error
	if opts.Role == "host" {
		key, err := GenerateXWingKeypair()
		if err != nil {
			return nil, err
		}
		eph = &key
	}
	devID := opts.SelfDeviceID
	if devID == "" {
		devID = "root"
	}
	selfSignPub := opts.SelfSignPubKey
	if selfSignPub == "" {
		selfSignPub, err = DeriveSigningPublicKey(opts.SelfSignPrivKey)
		if err != nil {
			return nil, err
		}
	}
	selfRootPub := opts.SelfRootPubKey
	if selfRootPub == "" && devID == "root" {
		selfRootPub = selfSignPub
	}
	sendDir, recvDir := "c2h", "h2c"
	if opts.Role == "host" {
		sendDir, recvDir = "h2c", "c2h"
	}
	return &E2EETunnelSession{
		sendRaw:              opts.SendRaw,
		closeRaw:             opts.CloseRaw,
		TunnelID:             opts.TunnelID,
		Protocol:             opts.Protocol,
		Role:                 opts.Role,
		SelfCode:             strings.ToLower(opts.SelfCode),
		SelfDeviceID:         devID,
		selfSignPrivKey:      opts.SelfSignPrivKey,
		selfSignPubKey:       selfSignPub,
		selfRootPubKey:       selfRootPub,
		PeerCode:             strings.ToLower(opts.PeerCode),
		peerCard:             opts.PeerCard,
		expectedPeerDeviceID: opts.ExpectedPeerDeviceID,
		onMessage:            opts.OnMessage,
		onJSON:               opts.OnJSON,
		onClose:              opts.OnClose,
		eph:                  eph,
		readyCh:              make(chan struct{}),
		sendDir:              sendDir,
		recvDir:              recvDir,
		chunkBuffers:         map[string]*chunkAssembly{},
		textNotify:           make(chan struct{}, 1),
		jsonNotify:           make(chan struct{}, 1),
		closeCh:              make(chan struct{}),
	}, nil
}

func (s *E2EETunnelSession) IsReady() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.ready
}

func (s *E2EETunnelSession) IsClosed() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.closed
}

func (s *E2EETunnelSession) PeerDeviceID() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.peerDeviceID
}

func (s *E2EETunnelSession) WaitReady(ctx context.Context) error {
	select {
	case <-s.readyCh:
		s.mu.Lock()
		err := s.readyErr
		s.mu.Unlock()
		return err
	case <-ctx.Done():
		err := &Error{Code: "TUNNEL_HANDSHAKE_TIMEOUT", Message: fmt.Sprintf("tunnel '%s' E2EE handshake timed out", s.TunnelID)}
		s.failHandshake(err)
		return err
	}
}

func (s *E2EETunnelSession) RecvText(ctx context.Context) (string, error) {
	for {
		s.mu.Lock()
		if len(s.textQueue) > 0 {
			item := s.textQueue[0]
			s.textQueue = s.textQueue[1:]
			s.mu.Unlock()
			return item, nil
		}
		closed := s.closed
		readyErr := s.readyErr
		s.mu.Unlock()
		if closed {
			if readyErr != nil {
				return "", readyErr
			}
			return "", &Error{Code: "TUNNEL_CLOSED", Message: "tunnel closed before message arrived"}
		}
		select {
		case <-s.textNotify:
		case <-s.closeCh:
		case <-ctx.Done():
			return "", &Error{Code: "TUNNEL_TIMEOUT", Message: "tunnel receive timed out"}
		}
	}
}

func (s *E2EETunnelSession) RecvJSON(ctx context.Context) (map[string]any, error) {
	for {
		s.mu.Lock()
		if len(s.jsonQueue) > 0 {
			item := s.jsonQueue[0]
			s.jsonQueue = s.jsonQueue[1:]
			s.mu.Unlock()
			return item, nil
		}
		closed := s.closed
		readyErr := s.readyErr
		s.mu.Unlock()
		if closed {
			if readyErr != nil {
				return nil, readyErr
			}
			return nil, &Error{Code: "TUNNEL_CLOSED", Message: "tunnel closed before JSON frame arrived"}
		}
		select {
		case <-s.jsonNotify:
		case <-s.closeCh:
		case <-ctx.Done():
			return nil, &Error{Code: "TUNNEL_TIMEOUT", Message: "tunnel JSON receive timed out"}
		}
	}
}

func (s *E2EETunnelSession) sendHandshakeIfNeeded() {
	s.mu.Lock()
	if s.Role != "host" || s.handshakeSent || s.closed || s.eph == nil {
		s.mu.Unlock()
		return
	}
	if s.peerCard == nil || !IsValidSigningPublicKey(s.peerCard.RootSignPubKey) {
		s.mu.Unlock()
		s.failHandshake(&Error{Code: "INVALID_PEER_KEY_BUNDLE", Message: fmt.Sprintf("peer card for '%s' missing valid root_sign_pub_key", s.PeerCode)})
		return
	}
	s.handshakeSent = true
	ephPub := s.eph.PubKey
	s.mu.Unlock()
	if err := s.sendSignedHandshake(ephPub, ""); err != nil {
		s.failHandshake(err)
	}
}

func (s *E2EETunnelSession) sendSignedHandshake(ephPub, recipientEphPub string) error {
	transcript, err := BuildTunnelHandshakeTranscript(TunnelHandshakeParams{
		TunnelID:        s.TunnelID,
		Protocol:        s.Protocol,
		Role:            s.Role,
		SelfCode:        s.SelfCode,
		PeerCode:        s.PeerCode,
		DeviceID:        s.SelfDeviceID,
		SelfRootPub:     s.selfRootPubKey,
		PeerRootPub:     s.peerCard.RootSignPubKey,
		SelfSignPub:     s.selfSignPubKey,
		EphPub:          ephPub,
		RecipientEphPub: recipientEphPub,
	})
	if err != nil {
		return err
	}
	sig, err := SignIdentity(s.selfSignPrivKey, transcript)
	if err != nil {
		return err
	}
	wireBytes, err := marshalNoEscape(map[string]any{
		"type":      "tunnel_handshake",
		"v":         TunnelProtocolVersion,
		"tunnel_id": s.TunnelID,
		"protocol":  string(s.Protocol),
		"role":      s.Role,
		"self_code": s.SelfCode,
		"peer_code": s.PeerCode,
		"device_id": s.SelfDeviceID,
		"eph_pub":   ephPub,
		"sig":       sig,
	})
	if err != nil {
		return err
	}
	if s.sendRaw == nil {
		return &Error{Code: "TUNNEL_CLOSED", Message: "tunnel transport unavailable"}
	}
	return s.sendRaw(string(wireBytes))
}

func (s *E2EETunnelSession) HandleRawMessage(raw string) {
	s.mu.Lock()
	closed := s.closed
	s.mu.Unlock()
	if closed || raw == "pong" {
		return
	}
	var msg map[string]any
	if err := json.Unmarshal([]byte(raw), &msg); err != nil || msg == nil {
		return
	}
	mtype, _ := msg["type"].(string)
	switch mtype {
	case "tunnel_attached":
		if pc, _ := msg["peer_connected"].(bool); pc {
			s.sendHandshakeIfNeeded()
		}
	case "tunnel_ready":
		s.sendHandshakeIfNeeded()
	case "tunnel_close":
		reason, _ := msg["reason"].(string)
		if reason == "" {
			reason = "peer_closed"
		}
		s.HandleTransportClose(1000, reason)
	case "tunnel_handshake":
		s.handlePeerHandshake(msg)
	case "tunnel_frame":
		s.handleEncryptedFrame(msg)
	}
}

func (s *E2EETunnelSession) handlePeerHandshake(msg map[string]any) {
	s.mu.Lock()
	if s.ready {
		s.mu.Unlock()
		return
	}
	s.mu.Unlock()

	s.sendHandshakeIfNeeded()

	s.mu.Lock()
	if s.closed || s.ready {
		s.mu.Unlock()
		return
	}
	hostEphemeral := s.eph
	s.mu.Unlock()

	expectedPeerRole := "host"
	if s.Role == "host" {
		expectedPeerRole = "caller"
	}
	vNum, okV := asInt64(msg["v"])
	peerEphPub, _ := msg["eph_pub"].(string)
	sig, _ := msg["sig"].(string)
	if !okV || vNum != TunnelProtocolVersion ||
		strVal(msg["tunnel_id"]) != s.TunnelID ||
		strVal(msg["protocol"]) != string(s.Protocol) ||
		strVal(msg["role"]) != expectedPeerRole ||
		!strings.EqualFold(strVal(msg["self_code"]), s.PeerCode) ||
		!strings.EqualFold(strVal(msg["peer_code"]), s.SelfCode) ||
		sig == "" {
		s.failHandshake(&Error{Code: "TUNNEL_HANDSHAKE_FAILED", Message: "peer tunnel handshake parameters failed validation"})
		return
	}

	peerDeviceID := strVal(msg["device_id"])
	if peerDeviceID == "" {
		peerDeviceID = "root"
	}
	if s.expectedPeerDeviceID != "" && peerDeviceID != s.expectedPeerDeviceID {
		s.failHandshake(&Error{
			Code:    "PEER_DEVICE_MISMATCH",
			Message: fmt.Sprintf("peer attached with device '%s', expected pinned target device '%s'", peerDeviceID, s.expectedPeerDeviceID),
		})
		return
	}

	verifyPub := LookupPeerTunnelVerifyKey(s.peerCard, peerDeviceID, s.PeerCode)
	if verifyPub == "" || s.peerCard == nil {
		s.failHandshake(&Error{
			Code:    "INVALID_PEER_KEY_BUNDLE",
			Message: fmt.Sprintf("peer device '%s' is missing, unverified, or revoked in key bundle for '%s'", peerDeviceID, s.PeerCode),
		})
		return
	}
	peerRootPub := s.peerCard.RootSignPubKey
	recipientEphemeral := ""
	if s.Role == "host" {
		if hostEphemeral == nil {
			s.failHandshake(&Error{Code: "TUNNEL_HANDSHAKE_FAILED", Message: "host ephemeral key unavailable"})
			return
		}
		recipientEphemeral = hostEphemeral.PubKey
	}

	transcript, err := BuildTunnelHandshakeTranscript(TunnelHandshakeParams{
		TunnelID:        s.TunnelID,
		Protocol:        s.Protocol,
		Role:            expectedPeerRole,
		SelfCode:        s.PeerCode,
		PeerCode:        s.SelfCode,
		DeviceID:        peerDeviceID,
		SelfRootPub:     peerRootPub,
		PeerRootPub:     s.selfRootPubKey,
		SelfSignPub:     verifyPub,
		EphPub:          peerEphPub,
		RecipientEphPub: recipientEphemeral,
	})
	if err != nil || !VerifyIdentity(verifyPub, transcript, sig) {
		s.failHandshake(&Error{Code: "TUNNEL_SIGNATURE_INVALID", Message: fmt.Sprintf("peer ML-DSA-44 tunnel handshake signature invalid for '%s'", s.PeerCode)})
		return
	}

	var shared []byte
	var localHandshake string
	if s.Role == "caller" {
		localHandshake, shared, err = sealTunnelSecret(peerEphPub)
	} else {
		localHandshake = hostEphemeral.PubKey
		shared, err = openTunnelSecret(hostEphemeral.PrivKey, peerEphPub)
	}
	if err != nil {
		s.failHandshake(err)
		return
	}
	defer clear(shared)
	dp := TunnelKeyDeriveParams{
		SharedSecret: shared,
		TunnelID:     s.TunnelID,
		Protocol:     s.Protocol,
	}
	if s.Role == "caller" {
		dp.CallerCode, dp.HostCode = s.SelfCode, s.PeerCode
		dp.CallerRootPub, dp.HostRootPub = s.selfRootPubKey, peerRootPub
		dp.CallerDeviceID, dp.HostDeviceID = s.SelfDeviceID, peerDeviceID
		dp.CallerSignPub, dp.HostSignPub = s.selfSignPubKey, verifyPub
		dp.CallerEphPub, dp.HostEphPub = localHandshake, peerEphPub
	} else {
		dp.CallerCode, dp.HostCode = s.PeerCode, s.SelfCode
		dp.CallerRootPub, dp.HostRootPub = peerRootPub, s.selfRootPubKey
		dp.CallerDeviceID, dp.HostDeviceID = peerDeviceID, s.SelfDeviceID
		dp.CallerSignPub, dp.HostSignPub = verifyPub, s.selfSignPubKey
		dp.CallerEphPub, dp.HostEphPub = peerEphPub, localHandshake
	}
	_, c2hKey, h2cKey, err := DeriveTunnelDirectionalKeys(dp)
	if err != nil {
		s.failHandshake(err)
		return
	}

	if s.Role == "caller" {
		s.sendMu.Lock()
		s.mu.Lock()
		if s.closed || s.ready {
			s.mu.Unlock()
			s.sendMu.Unlock()
			return
		}
		s.mu.Unlock()
		if err := s.sendSignedHandshake(localHandshake, peerEphPub); err != nil {
			s.sendMu.Unlock()
			s.failHandshake(err)
			return
		}
		s.mu.Lock()
		if s.closed || s.ready {
			s.mu.Unlock()
			s.sendMu.Unlock()
			return
		}
		s.eph = nil
		s.sendKey = c2hKey
		s.recvKey = h2cKey
		s.peerDeviceID = peerDeviceID
		s.ready = true
		s.mu.Unlock()
		s.sendMu.Unlock()
		s.readyOnce.Do(func() { close(s.readyCh) })
		return
	}
	s.mu.Lock()
	if s.closed || s.ready {
		s.mu.Unlock()
		return
	}
	s.eph = nil
	s.sendKey = h2cKey
	s.recvKey = c2hKey
	s.peerDeviceID = peerDeviceID
	s.ready = true
	s.mu.Unlock()
	s.readyOnce.Do(func() { close(s.readyCh) })
}

const tunnelHPKEInfo = "who.igent.dev/tunnel/v2"

func sealTunnelSecret(encoded string) (string, []byte, error) {
	raw, err := decodeCanonicalBase64(encoded, xWingPublicKeySize)
	if err != nil {
		return "", nil, err
	}
	key, err := hpke.MLKEM768X25519().NewPublicKey(raw)
	if err != nil {
		return "", nil, err
	}
	secret := make([]byte, contentKeySize)
	if _, err := rand.Read(secret); err != nil {
		return "", nil, err
	}
	sealed, err := hpke.Seal(key, hpke.HKDFSHA256(), hpke.AES256GCM(), []byte(tunnelHPKEInfo), secret)
	if err != nil {
		clear(secret)
		return "", nil, err
	}
	return B64uEncode(sealed), secret, nil
}

func openTunnelSecret(encodedSeed, encodedCiphertext string) ([]byte, error) {
	seed, err := decodeCanonicalBase64(encodedSeed, xWingPrivateKeySize)
	if err != nil {
		return nil, err
	}
	defer clear(seed)
	key, err := hpke.MLKEM768X25519().NewPrivateKey(seed)
	if err != nil {
		return nil, err
	}
	sealed, err := decodeCanonicalBase64(encodedCiphertext, xWingEncSize+xWingWrappedKeySize)
	if err != nil {
		return nil, err
	}
	return hpke.Open(key, hpke.HKDFSHA256(), hpke.AES256GCM(), []byte(tunnelHPKEInfo), sealed)
}

func (s *E2EETunnelSession) evictStaleChunksLocked(now time.Time) {
	kept := s.chunkOrder[:0]
	for _, cid := range s.chunkOrder {
		st, ok := s.chunkBuffers[cid]
		if !ok {
			continue
		}
		if now.Sub(st.createdAt) > ChunkBufferTTL {
			delete(s.chunkBuffers, cid)
			continue
		}
		kept = append(kept, cid)
	}
	s.chunkOrder = kept
}

func (s *E2EETunnelSession) handleEncryptedFrame(msg map[string]any) {
	s.mu.Lock()
	if !s.ready || s.recvKey == nil {
		s.mu.Unlock()
		s.failRuntime(&Error{Code: "TUNNEL_NOT_READY", Message: "received encrypted tunnel frame before E2EE handshake completed"})
		return
	}
	if s.recvSeq >= MaxGCMSeq {
		s.mu.Unlock()
		s.failRuntime(&Error{Code: "TUNNEL_REKEY_REQUIRED", Message: "tunnel AES-GCM receive sequence limit reached; open a new tunnel session to rekey"})
		return
	}
	dir := strVal(msg["dir"])
	seqVal, okSeq := asInt64(msg["seq"])
	if dir != s.recvDir || !okSeq || seqVal < 0 || uint64(seqVal) != s.recvSeq {
		expectedDir, expectedSeq := s.recvDir, s.recvSeq
		s.mu.Unlock()
		s.failRuntime(&Error{
			Code:    "TUNNEL_SEQ_MISMATCH",
			Message: fmt.Sprintf("tunnel frame sequence/direction mismatch (got dir=%s seq=%v, expected %s/%d)", dir, msg["seq"], expectedDir, expectedSeq),
		})
		return
	}
	ct, okCT := msg["ct"].(string)
	tag, okTag := msg["tag"].(string)
	if !okCT || !okTag {
		s.mu.Unlock()
		s.failRuntime(&Error{Code: "TUNNEL_DECRYPT_FAILED", Message: "malformed encrypted tunnel frame"})
		return
	}
	recvKey := s.recvKey
	recvDir := s.recvDir
	recvSeq := s.recvSeq
	s.mu.Unlock()

	plainBytes, err := DecryptTunnelFrame(recvKey, s.TunnelID, recvDir, recvSeq, ct, tag)
	if err != nil {
		s.failRuntime(err)
		return
	}
	if !utf8.Valid(plainBytes) {
		s.failRuntime(&Error{Code: "TUNNEL_DECRYPT_FAILED", Message: "decrypted tunnel frame is not valid UTF-8"})
		return
	}
	s.mu.Lock()
	s.recvSeq++
	s.mu.Unlock()

	plain := string(plainBytes)
	if strings.HasPrefix(plain, `{"__who_chunk":1,`) {
		var env map[string]any
		if err := json.Unmarshal(plainBytes, &env); err != nil {
			s.failRuntime(&Error{Code: "TUNNEL_CHUNK_INVALID", Message: "malformed chunked tunnel frame"})
			return
		}
		cid := strVal(env["cid"])
		idx64, okIdx := asInt64(env["i"])
		total64, okTotal := asInt64(env["n"])
		b64, okB64 := env["b64"].(string)
		if cid == "" || len(cid) > 64 || !okIdx || !okTotal || !okB64 || total64 < 2 || total64 > MaxChunksPerMessage || idx64 < 0 || idx64 >= total64 {
			s.failRuntime(&Error{Code: "TUNNEL_CHUNK_INVALID", Message: "invalid chunked tunnel envelope"})
			return
		}
		if strings.ContainsAny(b64, "\r\n") {
			s.failRuntime(&Error{Code: "TUNNEL_CHUNK_INVALID", Message: "invalid base64 payload in chunked tunnel frame"})
			return
		}
		chunkBuf, err := base64.StdEncoding.Strict().DecodeString(b64)
		if err != nil {
			s.failRuntime(&Error{Code: "TUNNEL_CHUNK_INVALID", Message: "invalid base64 payload in chunked tunnel frame"})
			return
		}

		s.mu.Lock()
		now := time.Now()
		s.evictStaleChunksLocked(now)
		st, exists := s.chunkBuffers[cid]
		if !exists {
			if len(s.chunkBuffers) >= MaxInflightChunkBuffers && len(s.chunkOrder) > 0 {
				oldest := s.chunkOrder[0]
				s.chunkOrder = s.chunkOrder[1:]
				delete(s.chunkBuffers, oldest)
			}
			st = &chunkAssembly{
				total:     int(total64),
				parts:     make([][]byte, int(total64)),
				createdAt: now,
			}
			s.chunkBuffers[cid] = st
			s.chunkOrder = append(s.chunkOrder, cid)
		}
		if st.total != int(total64) || st.parts[int(idx64)] != nil {
			s.mu.Unlock()
			s.failRuntime(&Error{Code: "TUNNEL_CHUNK_INVALID", Message: "conflicting or duplicate chunked tunnel frame"})
			return
		}
		st.bytes += len(chunkBuf)
		if st.bytes > MaxTunnelMessageBytes {
			delete(s.chunkBuffers, cid)
			s.mu.Unlock()
			s.failRuntime(&Error{Code: "TUNNEL_MESSAGE_TOO_LARGE", Message: fmt.Sprintf("reassembled tunnel message exceeds %d byte limit", MaxTunnelMessageBytes)})
			return
		}
		st.parts[int(idx64)] = chunkBuf
		st.received++
		if st.received < st.total {
			s.mu.Unlock()
			return
		}
		delete(s.chunkBuffers, cid)
		assembled := bytes.Join(st.parts, nil)
		s.mu.Unlock()

		if !utf8.Valid(assembled) {
			s.failRuntime(&Error{Code: "TUNNEL_CHUNK_INVALID", Message: "invalid UTF-8 payload in reassembled tunnel message"})
			return
		}
		plain = string(assembled)
	}

	s.deliverPlaintext(plain)
}

func (s *E2EETunnelSession) deliverPlaintext(plain string) {
	s.mu.Lock()
	if len(s.textQueue) >= maxTunnelQueueItems {
		s.textQueue = s.textQueue[1:]
	}
	s.textQueue = append(s.textQueue, plain)
	s.mu.Unlock()
	select {
	case s.textNotify <- struct{}{}:
	default:
	}
	if s.onMessage != nil {
		s.onMessage(plain)
	}

	for _, line := range strings.Split(plain, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		var parsed map[string]any
		if err := json.Unmarshal([]byte(trimmed), &parsed); err != nil || parsed == nil {
			continue
		}
		s.mu.Lock()
		if len(s.jsonQueue) >= maxTunnelQueueItems {
			s.jsonQueue = s.jsonQueue[1:]
		}
		s.jsonQueue = append(s.jsonQueue, parsed)
		s.mu.Unlock()
		select {
		case s.jsonNotify <- struct{}{}:
		default:
		}
		if s.onJSON != nil {
			s.onJSON(parsed)
		}
	}
}

func (s *E2EETunnelSession) sendEncryptedBuf(plainBuf []byte) error {
	s.sendMu.Lock()
	defer s.sendMu.Unlock()

	s.mu.Lock()
	if !s.ready || s.sendKey == nil {
		s.mu.Unlock()
		return &Error{Code: "TUNNEL_NOT_READY", Message: "tunnel E2EE handshake is not complete"}
	}
	if s.closed {
		s.mu.Unlock()
		return &Error{Code: "TUNNEL_CLOSED", Message: "tunnel is closed"}
	}
	if s.sendSeq >= MaxGCMSeq {
		s.mu.Unlock()
		err := &Error{Code: "TUNNEL_REKEY_REQUIRED", Message: "tunnel AES-GCM sequence limit reached; open a new tunnel session to rekey"}
		s.failRuntime(err)
		return err
	}
	seq := s.sendSeq
	ct, tag, err := EncryptTunnelFrame(s.sendKey, s.TunnelID, s.sendDir, seq, plainBuf)
	if err != nil {
		s.mu.Unlock()
		return err
	}
	s.sendSeq++
	wireBytes, err := marshalNoEscape(map[string]any{
		"type": "tunnel_frame",
		"dir":  s.sendDir,
		"seq":  seq,
		"ct":   ct,
		"tag":  tag,
	})
	s.mu.Unlock()
	if err != nil {
		return err
	}
	if s.sendRaw == nil {
		return &Error{Code: "TUNNEL_CLOSED", Message: "tunnel transport unavailable"}
	}
	return s.sendRaw(string(wireBytes))
}

func (s *E2EETunnelSession) SendText(text string) error {
	plainBuf := []byte(text)
	if len(plainBuf) > MaxTunnelMessageBytes {
		return &Error{Code: "TUNNEL_MESSAGE_TOO_LARGE", Message: fmt.Sprintf("tunnel message exceeds %d byte limit", MaxTunnelMessageBytes)}
	}
	if len(plainBuf) <= MaxTunnelPlaintextBytes {
		return s.sendEncryptedBuf(plainBuf)
	}
	cid := randomHex(6)
	total := int(math.Ceil(float64(len(plainBuf)) / float64(ChunkRawBytes)))
	for idx := 0; idx < total; idx++ {
		start := idx * ChunkRawBytes
		end := start + ChunkRawBytes
		if end > len(plainBuf) {
			end = len(plainBuf)
		}
		chunkEnv := fmt.Sprintf(`{"__who_chunk":1,"cid":%q,"i":%d,"n":%d,"b64":%q}`, cid, idx, total, base64.StdEncoding.EncodeToString(plainBuf[start:end]))
		if err := s.sendEncryptedBuf([]byte(chunkEnv)); err != nil {
			return err
		}
	}
	return nil
}

func (s *E2EETunnelSession) SendJSON(obj any) error {
	b, err := marshalNoEscape(obj)
	if err != nil {
		return err
	}
	return s.SendText(string(b))
}

func (s *E2EETunnelSession) Close(reason string) {
	if reason == "" {
		reason = "closed"
	}
	s.mu.Lock()
	already := s.closed
	s.mu.Unlock()
	if already {
		return
	}
	if s.sendRaw != nil {
		if wire, err := marshalNoEscape(map[string]any{"type": "tunnel_close", "reason": reason}); err == nil {
			_ = s.sendRaw(string(wire))
		}
	}
	s.HandleTransportClose(1000, reason)
}

func (s *E2EETunnelSession) failHandshake(err error) {
	s.mu.Lock()
	if s.readyErr == nil {
		s.readyErr = err
	}
	s.mu.Unlock()
	s.readyOnce.Do(func() { close(s.readyCh) })
	s.HandleTransportClose(4002, "handshake_failed")
}

func (s *E2EETunnelSession) failRuntime(err error) {
	s.mu.Lock()
	if s.readyErr == nil {
		s.readyErr = err
	}
	s.mu.Unlock()
	s.HandleTransportClose(4002, "e2ee_verification_failed")
}

func (s *E2EETunnelSession) HandleTransportClose(code int, reason string) {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.closed = true
	if !s.ready && s.readyErr == nil {
		s.readyErr = &Error{Code: "TUNNEL_CLOSED", Message: fmt.Sprintf("tunnel closed before handshake completed (%s)", reason)}
	}
	s.eph = nil
	s.chunkBuffers = map[string]*chunkAssembly{}
	s.chunkOrder = nil
	clear(s.sendKey)
	clear(s.recvKey)
	s.sendKey = nil
	s.recvKey = nil
	s.mu.Unlock()

	s.readyOnce.Do(func() { close(s.readyCh) })
	s.closeOnce.Do(func() { close(s.closeCh) })
	if s.closeRaw != nil {
		s.closeRaw(code, reason)
	}
	if s.onClose != nil {
		s.onClose(code, reason)
	}
}
