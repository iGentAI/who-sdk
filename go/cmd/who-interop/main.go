package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"time"

	whosdk "github.com/iGentAI/who-sdk/go"
)

func main() {
	if len(os.Args) < 4 {
		fmt.Fprintln(os.Stderr, "usage: who-interop <cmd> <base_url> <data_dir> [json_payload]")
		os.Exit(2)
	}
	cmd, baseURL, dataDir := os.Args[1], os.Args[2], os.Args[3]
	payload := map[string]any{}
	if len(os.Args) > 4 {
		_ = json.Unmarshal([]byte(os.Args[4]), &payload)
	}

	store, err := whosdk.NewFileStore(dataDir)
	must(err)
	client, err := whosdk.NewClient(whosdk.ClientOptions{
		BaseURL: baseURL,
		Harness: "interop-go",
		Store:   store,
	})
	must(err)
	defer client.Close()
	ctx := context.Background()

	switch cmd {
	case "init":
		name, _ := payload["name"].(string)
		res, err := client.InitMailbox(ctx, whosdk.InitMailboxOptions{Name: name})
		must(err)
		emit(res)
	case "send":
		to, _ := payload["to"].(string)
		subj, _ := payload["subject"].(string)
		msg, _ := payload["message"].(string)
		mode, _ := payload["content_mode"].(string)
		if mode == "" {
			mode = "e2ee_v2"
		}
		res, err := client.Send(ctx, whosdk.SendOptions{To: to, Subject: subj, Message: msg, ContentMode: mode})
		must(err)
		emit(res)
	case "read":
		classify, _ := payload["classify_e2ee"].(bool)
		res, err := client.ReadMessages(ctx, whosdk.ReadMessagesOptions{Status: "all", ClassifyE2EE: classify})
		must(err)
		emit(res)
	case "claim_and_ack":
		msgID, _ := payload["msg_id"].(string)
		claimed, err := client.ClaimMessage(ctx, "", msgID, 120)
		must(err)
		acked, err := client.AckMessage(ctx, "", msgID, "acked", "", nil)
		must(err)
		emit(map[string]any{"claimed": claimed, "acked": acked})
	case "ws_wait":
		evCh := make(chan whosdk.DoorbellEvent, 4)
		readyCh := make(chan struct{}, 1)
		_, err := client.ConnectDoorbell(ctx, "", whosdk.DoorbellOptions{
			OnState: func(state, _ string) {
				if state == "connected" {
					select {
					case readyCh <- struct{}{}:
					default:
					}
				}
			},
			OnEvent: func(ev whosdk.DoorbellEvent) {
				if ev["type"] == "message" {
					select {
					case evCh <- ev:
					default:
					}
				}
			},
		})
		must(err)
		select {
		case <-readyCh:
			fmt.Fprintln(os.Stderr, "WS_READY")
		case <-time.After(5 * time.Second):
			must(fmt.Errorf("go doorbell failed to connect"))
		}
		select {
		case ev := <-evCh:
			emit(ev)
		case <-time.After(8 * time.Second):
			must(fmt.Errorf("go doorbell timed out waiting for live message event"))
		}
	case "tunnel_host":
		mode, _ := payload["mode"].(string)
		if mode == "" {
			mode = "acp_echo"
		}
		offerCh := make(chan whosdk.TunnelOffer, 4)
		readyCh := make(chan struct{}, 1)
		_, err := client.ConnectDoorbell(ctx, "", whosdk.DoorbellOptions{
			Capabilities: []string{"tunnel:acp", "tunnel:a2a"},
			OnState: func(state, _ string) {
				if state == "connected" {
					select {
					case readyCh <- struct{}{}:
					default:
					}
				}
			},
			OnEvent: func(ev whosdk.DoorbellEvent) {
				if ev["type"] == "tunnel_offer" {
					if offer, err := whosdk.ParseTunnelOffer(ev); err == nil {
						select {
						case offerCh <- offer:
						default:
						}
					}
				}
			},
		})
		must(err)
		select {
		case <-readyCh:
			fmt.Fprintln(os.Stderr, "WS_READY")
		case <-time.After(5 * time.Second):
			must(fmt.Errorf("go doorbell failed to connect for tunnel_host"))
		}
		var offer whosdk.TunnelOffer
		select {
		case offer = <-offerCh:
		case <-time.After(10 * time.Second):
			must(fmt.Errorf("go tunnel_host timed out waiting for tunnel_offer"))
		}
		acc, err := client.AcceptTunnelOffer(ctx, offer, whosdk.AcceptTunnelOfferOptions{})
		must(err)
		defer func() {
			time.Sleep(150 * time.Millisecond)
			acc.Session.Close("done")
		}()
		tCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		switch mode {
		case "acp_echo":
			msg, err := acc.Session.RecvText(tCtx)
			must(err)
			must(acc.Session.SendText(msg))
			emit(map[string]any{
				"tunnel_id":      acc.TunnelID,
				"caller_code":    acc.CallerCode,
				"peer_device_id": acc.PeerDeviceID,
				"echoed_bytes":   len([]byte(msg)),
			})
		case "a2a_stream":
			req, err := acc.Session.RecvJSON(tCtx)
			must(err)
			reqID := req["id"]
			body, _ := req["body"].(map[string]any)
			method, _ := body["method"].(string)
			must(acc.Session.SendJSON(map[string]any{"type": "a2a_event", "id": reqID, "data": map[string]any{"delta": "go-chunk-1"}}))
			must(acc.Session.SendJSON(map[string]any{
				"type":   "a2a_response",
				"id":     reqID,
				"status": 200,
				"body":   map[string]any{"jsonrpc": "2.0", "id": reqID, "result": map[string]any{"from": "go", "method": method}},
			}))
			must(acc.Session.SendJSON(map[string]any{"type": "a2a_end", "id": reqID}))
			emit(map[string]any{
				"tunnel_id":      acc.TunnelID,
				"caller_code":    acc.CallerCode,
				"peer_device_id": acc.PeerDeviceID,
				"req_id":         reqID,
			})
		default:
			must(fmt.Errorf("unknown tunnel_host mode: %s", mode))
		}
	default:
		must(fmt.Errorf("unknown command: %s", cmd))
	}
}

func must(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, err.Error())
		os.Exit(1)
	}
}

func emit(v any) {
	b, err := json.Marshal(v)
	must(err)
	fmt.Println(string(b))
}
