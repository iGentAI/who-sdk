#!/usr/bin/env python3
"""Tiny CLI driver exercising the Python SDK against a live local Who server."""
from __future__ import annotations

import json
import sys
import threading

from who_sdk import FileStore, WhoClient


def main() -> None:
    cmd = sys.argv[1]
    base_url = sys.argv[2]
    data_dir = sys.argv[3]
    payload = json.loads(sys.argv[4]) if len(sys.argv) > 4 else {}

    with WhoClient(base_url=base_url, harness="interop-python", store=FileStore(data_dir)) as client:
        if cmd == "init":
            res = client.init_mailbox(name=payload.get("name", "Python Agent"))
            print(json.dumps(res))
        elif cmd == "send":
            res = client.send(
                to=payload["to"],
                subject=payload.get("subject"),
                message=payload["message"],
                content_mode=payload.get("content_mode", "e2ee_v2"),
            )
            print(json.dumps(res))
        elif cmd == "read":
            res = client.read_messages(
                status=payload.get("status", "all"),
                classify_e2ee=bool(payload.get("classify_e2ee", False)),
            )
            print(json.dumps(res))
        elif cmd == "claim_and_reply":
            claimed = client.claim_message(payload["msg_id"])
            replied = client.reply(reply_to=payload["msg_id"], message=payload["message"])
            print(json.dumps({"claimed": claimed, "replied": replied}))
        elif cmd == "ws_wait":
            ready = threading.Event()
            got = threading.Event()
            events: list[dict] = []
            client.connect_doorbell(
                on_state=lambda state, _reason=None: ready.set() if state == "connected" else None,
                on_event=lambda ev: (events.append(ev), got.set()) if ev.get("type") == "message" else None,
            )
            if not ready.wait(5.0):
                raise RuntimeError("Python Doorbell WS failed to connect")
            # Signal readiness on stderr so parent can send while WS is connected
            sys.stderr.write("WS_READY\n")
            sys.stderr.flush()
            if not got.wait(8.0):
                raise RuntimeError("Python Doorbell WS timed out waiting for live message event")
            print(json.dumps(events[0]))
        elif cmd == "tunnel_host":
            mode = payload.get("mode", "acp_echo")
            ready = threading.Event()
            got_offer = threading.Event()
            offers: list[dict] = []

            def on_ev(ev: dict) -> None:
                if ev.get("type") == "tunnel_offer":
                    offers.append(ev)
                    got_offer.set()

            client.connect_doorbell(
                on_state=lambda state, _reason=None: ready.set() if state == "connected" else None,
                on_event=on_ev,
                capabilities=["tunnel:acp", "tunnel:a2a"],
            )
            if not ready.wait(5.0):
                raise RuntimeError("Python Doorbell WS failed to connect for tunnel_host")
            sys.stderr.write("WS_READY\n")
            sys.stderr.flush()
            if not got_offer.wait(10.0):
                raise RuntimeError("Python tunnel_host timed out waiting for tunnel_offer")
            accepted = client.accept_tunnel_offer(offers[0])
            session = accepted["session"]
            try:
                if mode == "acp_echo":
                    msg = session.recv_text(timeout=10.0)
                    session.send_text(msg)
                    print(
                        json.dumps(
                            {
                                "tunnel_id": accepted["tunnel_id"],
                                "caller_code": accepted["caller_code"],
                                "peer_device_id": accepted["peer_device_id"],
                                "echoed_bytes": len(msg.encode("utf-8")),
                            }
                        )
                    )
                elif mode == "a2a_stream":
                    req = session.recv_json(timeout=10.0)
                    req_id = req["id"]
                    session.send_json({"type": "a2a_event", "id": req_id, "data": {"delta": "py-chunk-1"}})
                    session.send_json(
                        {
                            "type": "a2a_response",
                            "id": req_id,
                            "status": 200,
                            "body": {"jsonrpc": "2.0", "id": req_id, "result": {"from": "python", "method": req["body"]["method"]}},
                        }
                    )
                    session.send_json({"type": "a2a_end", "id": req_id})
                    print(
                        json.dumps(
                            {
                                "tunnel_id": accepted["tunnel_id"],
                                "caller_code": accepted["caller_code"],
                                "peer_device_id": accepted["peer_device_id"],
                                "req_id": req_id,
                            }
                        )
                    )
                else:
                    raise ValueError(f"Unknown tunnel_host mode: {mode}")
            finally:
                # Brief grace so outbound frame flushes before closing
                threading.Event().wait(0.15)
                session.close("done")
        else:
            raise ValueError(f"Unknown command: {cmd}")


if __name__ == "__main__":
    main()
