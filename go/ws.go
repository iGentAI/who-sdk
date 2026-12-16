package whosdk

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha1"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

const (
	wsGUID               = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
	defaultMaxWSPayload  = 1024 * 1024
)

type DoorbellOptions struct {
	OnEvent         func(DoorbellEvent)
	OnText          func(string)
	OnState         func(state, reason string)
	OnClose         func(code int, reason string)
	PingInterval    time.Duration
	AutoReconnect   bool
	Capabilities    []string
	MaxPayloadBytes int
}

// DoorbellConn maintains a zero-dependency RFC 6455 WebSocket connection with
// automatic reconnect, keepalive pings, strict frame validation, and 4003 revoke stop.
type DoorbellConn struct {
	urlStr         string
	headersFactory func() (map[string]string, error)
	opts           DoorbellOptions
	parentCtx      context.Context
	cancel         context.CancelFunc
	done           chan struct{}
	mu             sync.Mutex
	writeMu        sync.Mutex
	conn           net.Conn
	connectingConn net.Conn
	started        bool
	closeOnce      sync.Once
}

func newDoorbellConn(
	parentCtx context.Context,
	urlStr string,
	headersFactory func() (map[string]string, error),
	opts DoorbellOptions,
) *DoorbellConn {
	d := newDoorbellConnDeferred(parentCtx, urlStr, headersFactory, opts)
	d.start()
	return d
}

func newDoorbellConnDeferred(
	parentCtx context.Context,
	urlStr string,
	headersFactory func() (map[string]string, error),
	opts DoorbellOptions,
) *DoorbellConn {
	ctx, cancel := context.WithCancel(parentCtx)
	if opts.PingInterval == 0 {
		opts.PingInterval = 25 * time.Second
	}
	if opts.MaxPayloadBytes <= 0 {
		opts.MaxPayloadBytes = defaultMaxWSPayload
	}
	return &DoorbellConn{
		urlStr:         urlStr,
		headersFactory: headersFactory,
		opts:           opts,
		parentCtx:      ctx,
		cancel:         cancel,
		done:           make(chan struct{}),
	}
}

func (d *DoorbellConn) start() {
	d.mu.Lock()
	if d.started {
		d.mu.Unlock()
		return
	}
	d.started = true
	d.mu.Unlock()
	go d.runLoop(d.parentCtx)
}

func (d *DoorbellConn) emitState(state, reason string) {
	if d.opts.OnState != nil {
		d.opts.OnState(state, reason)
	}
}

func (d *DoorbellConn) emitClose(code int, reason string) {
	d.closeOnce.Do(func() {
		if d.opts.OnClose != nil {
			d.opts.OnClose(code, reason)
		}
	})
}

func truncateUTF8Bytes(s string, maxBytes int) []byte {
	b := []byte(s)
	if len(b) <= maxBytes {
		return b
	}
	end := maxBytes
	for end > 0 && !utf8.Valid(b[:end]) {
		end--
	}
	return b[:end]
}

// isValidWireCloseCode checks RFC 6455 §7.4.1 / IANA valid Close status codes permitted on the wire.
func isValidWireCloseCode(code int) bool {
	if code >= 3000 && code <= 4999 {
		return true
	}
	return (code >= 1000 && code <= 1003) || (code >= 1007 && code <= 1014)
}

func hasHeaderToken(values []string, token string) bool {
	for _, raw := range values {
		for _, part := range strings.Split(raw, ",") {
			if strings.EqualFold(strings.TrimSpace(part), token) {
				return true
			}
		}
	}
	return false
}

func (d *DoorbellConn) sendCloseFrame(conn net.Conn, code int, reason string) {
	if conn == nil {
		return
	}
	var payload []byte
	if code != 0 {
		wireCode := code
		if !isValidWireCloseCode(wireCode) {
			wireCode = 1000
		}
		rb := truncateUTF8Bytes(reason, 123)
		payload = make([]byte, 2+len(rb))
		binary.BigEndian.PutUint16(payload[:2], uint16(wireCode))
		copy(payload[2:], rb)
	}
	d.writeMu.Lock()
	_ = conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
	_, _ = conn.Write(buildClientWSFrame(0x8, payload))
	_ = conn.SetWriteDeadline(time.Time{})
	d.writeMu.Unlock()
}

func buildClientWSFrame(opcode byte, payload []byte) []byte {
	var mask [4]byte
	_, _ = rand.Read(mask[:])
	plen := len(payload)
	var hdr []byte
	switch {
	case plen < 126:
		hdr = []byte{0x80 | (opcode & 0x0f), 0x80 | byte(plen)}
	case plen < 65536:
		hdr = make([]byte, 4)
		hdr[0] = 0x80 | (opcode & 0x0f)
		hdr[1] = 0x80 | 126
		binary.BigEndian.PutUint16(hdr[2:4], uint16(plen))
	default:
		hdr = make([]byte, 10)
		hdr[0] = 0x80 | (opcode & 0x0f)
		hdr[1] = 0x80 | 127
		binary.BigEndian.PutUint64(hdr[2:10], uint64(plen))
	}
	masked := make([]byte, plen)
	for i := 0; i < plen; i++ {
		masked[i] = payload[i] ^ mask[i&3]
	}
	frame := make([]byte, 0, len(hdr)+4+plen)
	frame = append(frame, hdr...)
	frame = append(frame, mask[:]...)
	frame = append(frame, masked...)
	return frame
}

func (d *DoorbellConn) writeFrame(conn net.Conn, opcode byte, payload []byte) error {
	frame := buildClientWSFrame(opcode, payload)
	d.writeMu.Lock()
	defer d.writeMu.Unlock()
	_ = conn.SetWriteDeadline(time.Now().Add(15 * time.Second))
	_, err := conn.Write(frame)
	_ = conn.SetWriteDeadline(time.Time{})
	return err
}

// SendText writes an RFC 6455 masked text frame on the active WebSocket connection.
func (d *DoorbellConn) SendText(text string) error {
	d.mu.Lock()
	conn := d.conn
	d.mu.Unlock()
	if conn == nil {
		return errors.New("websocket is not connected")
	}
	return d.writeFrame(conn, 0x1, []byte(text))
}

func (d *DoorbellConn) dial(ctx context.Context) (net.Conn, *bufio.Reader, error) {
	u, err := url.Parse(d.urlStr)
	if err != nil {
		return nil, nil, err
	}
	isTLS := u.Scheme == "wss" || u.Scheme == "https"
	host := u.Hostname()
	port := u.Port()
	if port == "" {
		if isTLS {
			port = "443"
		} else {
			port = "80"
		}
	}
	dialer := &net.Dialer{Timeout: 15 * time.Second}
	var conn net.Conn
	if isTLS {
		tlsDialer := &tls.Dialer{
			NetDialer: dialer,
			Config:    &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12},
		}
		conn, err = tlsDialer.DialContext(ctx, "tcp", net.JoinHostPort(host, port))
	} else {
		conn, err = dialer.DialContext(ctx, "tcp", net.JoinHostPort(host, port))
	}
	if err != nil {
		return nil, nil, err
	}

	d.mu.Lock()
	if ctx.Err() != nil {
		d.mu.Unlock()
		_ = conn.Close()
		return nil, nil, ctx.Err()
	}
	d.connectingConn = conn
	d.mu.Unlock()
	clearConnecting := func() {
		d.mu.Lock()
		if d.connectingConn == conn {
			d.connectingConn = nil
		}
		d.mu.Unlock()
	}

	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))

	var keyBytes [16]byte
	_, _ = rand.Read(keyBytes[:])
	wsKey := base64.StdEncoding.EncodeToString(keyBytes[:])

	hdrs, err := d.headersFactory()
	if err != nil {
		clearConnecting()
		_ = conn.Close()
		return nil, nil, err
	}
	reqPath := u.RequestURI()
	var reqBuf strings.Builder
	fmt.Fprintf(&reqBuf, "GET %s HTTP/1.1\r\n", reqPath)
	fmt.Fprintf(&reqBuf, "Host: %s\r\n", u.Host)
	for k, v := range hdrs {
		fmt.Fprintf(&reqBuf, "%s: %s\r\n", k, v)
	}
	reqBuf.WriteString("Connection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\n")
	fmt.Fprintf(&reqBuf, "Sec-WebSocket-Key: %s\r\n\r\n", wsKey)
	if _, err := conn.Write([]byte(reqBuf.String())); err != nil {
		clearConnecting()
		_ = conn.Close()
		return nil, nil, err
	}

	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: "GET"})
	if err != nil {
		clearConnecting()
		_ = conn.Close()
		return nil, nil, err
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusSwitchingProtocols {
		clearConnecting()
		_ = conn.Close()
		return nil, nil, fmt.Errorf("websocket upgrade rejected: HTTP %d", resp.StatusCode)
	}
	sum := sha1.Sum([]byte(wsKey + wsGUID))
	expected := base64.StdEncoding.EncodeToString(sum[:])
	unsolicitedExt := strings.TrimSpace(resp.Header.Get("Sec-WebSocket-Extensions")) != ""
	unsolicitedProto := strings.TrimSpace(resp.Header.Get("Sec-WebSocket-Protocol")) != ""
	if !strings.EqualFold(strings.TrimSpace(resp.Header.Get("Upgrade")), "websocket") ||
		!hasHeaderToken(resp.Header.Values("Connection"), "upgrade") ||
		resp.Header.Get("Sec-WebSocket-Accept") != expected ||
		unsolicitedExt ||
		unsolicitedProto {
		clearConnecting()
		_ = conn.Close()
		return nil, nil, errors.New("invalid websocket upgrade handshake headers")
	}
	_ = conn.SetDeadline(time.Time{})
	clearConnecting()
	return conn, br, nil
}

func (d *DoorbellConn) runLoop(ctx context.Context) {
	defer close(d.done)
	attempt := 0
	for {
		if ctx.Err() != nil {
			d.emitState("disconnected", "closed")
			return
		}
		d.emitState("connecting", "")
		conn, br, err := d.dial(ctx)
		if err != nil {
			if !d.opts.AutoReconnect || ctx.Err() != nil {
				d.emitState("error", err.Error())
				d.emitClose(1006, err.Error())
				return
			}
			attempt++
			delay := min(15*time.Second, time.Duration(400*(1<<min(attempt, 5)))*time.Millisecond)
			d.emitState("reconnecting", err.Error())
			select {
			case <-ctx.Done():
				return
			case <-time.After(delay):
				continue
			}
		}

		d.mu.Lock()
		d.conn = conn
		d.mu.Unlock()
		attempt = 0
		d.emitState("connected", "")

		pingDone := make(chan struct{})
		if d.opts.PingInterval > 0 {
			go func() {
				ticker := time.NewTicker(d.opts.PingInterval)
				defer ticker.Stop()
				for {
					select {
					case <-pingDone:
						return
					case <-ctx.Done():
						return
					case <-ticker.C:
						_ = d.writeFrame(conn, 0x1, []byte("ping"))
					}
				}
			}()
		}

		closeCode, closeReason := d.readFrames(ctx, conn, br)
		close(pingDone)
		d.mu.Lock()
		if d.conn == conn {
			d.conn = nil
		}
		d.mu.Unlock()
		_ = conn.Close()

		if closeCode == 4003 {
			d.emitState("revoked", closeReason)
			d.emitClose(closeCode, closeReason)
			return
		}
		if ctx.Err() != nil || !d.opts.AutoReconnect {
			d.emitState("disconnected", closeReason)
			d.emitClose(closeCode, closeReason)
			return
		}
		attempt++
		delay := min(15*time.Second, time.Duration(400*(1<<min(attempt, 5)))*time.Millisecond)
		d.emitState("reconnecting", closeReason)
		select {
		case <-ctx.Done():
			return
		case <-time.After(delay):
		}
	}
}

func (d *DoorbellConn) readFrames(ctx context.Context, conn net.Conn, br *bufio.Reader) (int, string) {
	var fragOpcode byte
	var fragBuf []byte
	for {
		if ctx.Err() != nil {
			return 1000, "closed"
		}
		var hdr [2]byte
		if _, err := io.ReadFull(br, hdr[:]); err != nil {
			return 1006, err.Error()
		}
		fin := (hdr[0] & 0x80) != 0
		rsv := hdr[0] & 0x70
		opcode := hdr[0] & 0x0f
		masked := (hdr[1] & 0x80) != 0
		plen := uint64(hdr[1] & 0x7f)

		if rsv != 0 || masked {
			d.sendCloseFrame(conn, 1002, "invalid_frame_bits")
			return 1002, "invalid_frame_bits"
		}
		switch opcode {
		case 0x0, 0x1, 0x2, 0x8, 0x9, 0xa:
		default:
			d.sendCloseFrame(conn, 1002, "invalid_opcode")
			return 1002, "invalid_opcode"
		}
		if (opcode&0x08) != 0 && (!fin || plen > 125) {
			d.sendCloseFrame(conn, 1002, "invalid_control_frame")
			return 1002, "invalid_control_frame"
		}
		if plen == 126 {
			var ext [2]byte
			if _, err := io.ReadFull(br, ext[:]); err != nil {
				return 1006, err.Error()
			}
			plen = uint64(binary.BigEndian.Uint16(ext[:]))
		} else if plen == 127 {
			var ext [8]byte
			if _, err := io.ReadFull(br, ext[:]); err != nil {
				return 1006, err.Error()
			}
			plen = binary.BigEndian.Uint64(ext[:])
			if (plen >> 63) != 0 {
				d.sendCloseFrame(conn, 1002, "invalid_payload_length")
				return 1002, "invalid_payload_length"
			}
		}
		if plen > uint64(d.opts.MaxPayloadBytes) {
			d.sendCloseFrame(conn, 1009, "payload_too_large")
			return 1009, "payload_too_large"
		}
		payload := make([]byte, plen)
		if plen > 0 {
			if _, err := io.ReadFull(br, payload); err != nil {
				return 1006, err.Error()
			}
		}

		switch opcode {
		case 0x9:
			_ = d.writeFrame(conn, 0xa, payload)
		case 0xa:
			continue
		case 0x8:
			if len(payload) == 1 {
				d.sendCloseFrame(conn, 1002, "invalid_close_frame")
				return 1002, "invalid_close_frame"
			}
			if len(payload) == 0 {
				// RFC 6455 §7.4.1: echo empty Close frame and report 1005 (never write 1005 on wire)
				d.sendCloseFrame(conn, 0, "")
				return 1005, ""
			}
			code := int(binary.BigEndian.Uint16(payload[:2]))
			if !isValidWireCloseCode(code) {
				d.sendCloseFrame(conn, 1002, "invalid_close_code")
				return 1002, "invalid_close_code"
			}
			if !utf8.Valid(payload[2:]) {
				d.sendCloseFrame(conn, 1007, "invalid_close_reason_utf8")
				return 1007, "invalid_close_reason_utf8"
			}
			d.sendCloseFrame(conn, code, "")
			return code, string(payload[2:])
		case 0x0:
			if fragOpcode == 0 {
				d.sendCloseFrame(conn, 1002, "unexpected_continuation")
				return 1002, "unexpected_continuation"
			}
			if len(fragBuf)+len(payload) > d.opts.MaxPayloadBytes {
				d.sendCloseFrame(conn, 1009, "fragment_too_large")
				return 1009, "fragment_too_large"
			}
			fragBuf = append(fragBuf, payload...)
			if fin {
				if fragOpcode == 0x1 {
					if !utf8.Valid(fragBuf) {
						d.sendCloseFrame(conn, 1007, "invalid_utf8")
						return 1007, "invalid_utf8"
					}
					d.deliverText(string(fragBuf))
				}
				fragOpcode = 0
				fragBuf = nil
			}
		default:
			if fragOpcode != 0 {
				d.sendCloseFrame(conn, 1002, "interleaved_frame")
				return 1002, "interleaved_frame"
			}
			if fin {
				if opcode == 0x1 {
					if !utf8.Valid(payload) {
						d.sendCloseFrame(conn, 1007, "invalid_utf8")
						return 1007, "invalid_utf8"
					}
					d.deliverText(string(payload))
				}
			} else {
				fragOpcode = opcode
				fragBuf = append([]byte(nil), payload...)
			}
		}
	}
}

func (d *DoorbellConn) deliverText(text string) {
	if text == "pong" {
		return
	}
	if d.opts.OnText != nil {
		d.opts.OnText(text)
	}
	if d.opts.OnEvent != nil {
		var ev DoorbellEvent
		if err := json.Unmarshal([]byte(text), &ev); err != nil {
			return
		}
		if t, _ := ev["type"].(string); t != "pong" {
			d.opts.OnEvent(ev)
		}
	}
}

// CloseAsync initiates an RFC 6455 close without waiting for the read goroutine to exit,
// making it safe to invoke from OnText/OnEvent callbacks running on the read goroutine.
func (d *DoorbellConn) CloseAsync(code int, reason string) {
	d.cancel()
	d.mu.Lock()
	c := d.conn
	d.conn = nil
	cc := d.connectingConn
	d.connectingConn = nil
	d.mu.Unlock()

	if cc != nil && cc != c {
		_ = cc.Close()
	}
	if c != nil {
		wireCode := code
		if !isValidWireCloseCode(wireCode) {
			wireCode = 1000
		}
		d.sendCloseFrame(c, wireCode, reason)
		_ = c.Close()
	}
}

func (d *DoorbellConn) CloseWithCode(code int, reason string) {
	d.CloseAsync(code, reason)
	d.mu.Lock()
	started := d.started
	d.mu.Unlock()
	if started {
		<-d.done
	}
}

func (d *DoorbellConn) Close() {
	d.CloseWithCode(1000, "normal")
}
