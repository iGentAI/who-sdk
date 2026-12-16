use serde_json::{json, Value};
use std::sync::Arc;
use std::time::Duration;
use who_sdk::{
    CallA2aTunnelOptions, FileStore, InitMailboxOptions, OpenTunnelOptions, ReadMessagesOptions,
    SendOptions, TightenPolicyOptions, TunnelProtocol, WhoClient,
};

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 4 {
        eprintln!("usage: interop_driver <cmd> <base_url> <data_dir> [json_payload]");
        std::process::exit(2);
    }
    let cmd = &args[1];
    let base_url = &args[2];
    let data_dir = &args[3];
    let payload: Value = args
        .get(4)
        .and_then(|s| serde_json::from_str(s).ok())
        .unwrap_or_else(|| json!({}));

    let store = Arc::new(FileStore::new(data_dir).expect("FileStore"));
    let client = WhoClient::new(Some(base_url), Some("interop-rust"), Some(store)).expect("WhoClient");

    match cmd.as_str() {
        "init" => {
            let res = client
                .init_mailbox(InitMailboxOptions {
                    name: payload["name"].as_str().map(String::from),
                    ..Default::default()
                })
                .await
                .expect("init_mailbox");
            println!(
                "{}",
                json!({
                    "mailbox": res.mailbox,
                    "claim_url": res.claim_url,
                    "claim_token": res.claim_token,
                })
            );
        }
        "send" => {
            let res = client
                .send(SendOptions {
                    to: payload["to"].as_str().unwrap().to_string(),
                    subject: payload["subject"].as_str().map(String::from),
                    message: payload["message"].as_str().unwrap().to_string(),
                    content_mode: Some(
                        payload["content_mode"]
                            .as_str()
                            .unwrap_or("e2ee_v2")
                            .to_string(),
                    ),
                    ..Default::default()
                })
                .await
                .expect("send");
            println!("{}", res);
        }
        "read" => {
            let res = client
                .read_messages(ReadMessagesOptions {
                    classify_e2ee: payload["classify_e2ee"].as_bool().unwrap_or(false),
                    ..Default::default()
                })
                .await
                .expect("read_messages");
            println!(
                "{}",
                json!({
                    "mailbox_code": res.mailbox_code,
                    "last_seq": res.last_seq,
                    "messages": res.messages,
                })
            );
        }
        "tighten" => {
            let disable_tunnels = payload.get("disable_tunnels").and_then(|v| v.as_bool());
            let res = client
                .tighten_policy(
                    None,
                    TightenPolicyOptions {
                        disable_e2ee_ai_classify: Some(true),
                        disable_tunnels,
                        ..Default::default()
                    },
                )
                .await
                .expect("tighten_policy");
            println!("{}", res);
        }
        "tunnel_acp_echo" => {
            let to = payload["to"].as_str().unwrap().to_string();
            let marker = payload["marker"].as_str().unwrap_or("SECRET_TUNNEL_MARKER_RS_GO");
            let big_text = format!("{marker}:{}", "🚀".repeat(90_000));
            let opened = client
                .open_tunnel(OpenTunnelOptions {
                    to,
                    protocol: Some(TunnelProtocol::Acp),
                    ..Default::default()
                })
                .await
                .expect("open_tunnel");
            opened.session.send_text(&big_text).expect("send_text");
            let echoed = opened
                .session
                .recv_text(Duration::from_secs(10))
                .await
                .expect("recv_text");
            let exact = echoed == big_text;
            opened.session.close("done");
            println!(
                "{}",
                json!({
                    "tunnel_id": opened.tunnel_id,
                    "target_code": opened.target_code,
                    "peer_device_id": opened.peer_device_id,
                    "exact_match": exact,
                    "byte_len": echoed.len(),
                })
            );
        }
        "tunnel_a2a_call" => {
            let to = payload["to"].as_str().unwrap().to_string();
            let res = client
                .call_a2a_tunnel(CallA2aTunnelOptions {
                    to,
                    method: Some("SendMessage".into()),
                    params: Some(json!({ "text": "A2A_RUST_TO_GO" })),
                    id: Some(json!(0)),
                    ..Default::default()
                })
                .await
                .expect("call_a2a_tunnel");
            println!(
                "{}",
                json!({
                    "tunnel_id": res.tunnel_id,
                    "target_code": res.target_code,
                    "peer_device_id": res.peer_device_id,
                    "events": res.events,
                    "response_status": res.response.as_ref().map(|r| r.status),
                    "response_body": res.response.as_ref().map(|r| &r.body),
                })
            );
        }
        "ws_wait" => {
            let mut handle = client
                .connect_doorbell(None, Duration::from_secs(25), false)
                .expect("connect_doorbell");
            // Brief settle time before signalling parent to send
            tokio::time::sleep(Duration::from_millis(350)).await;
            eprintln!("WS_READY");
            let deadline = tokio::time::Instant::now() + Duration::from_secs(8);
            loop {
                let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
                if rem.is_zero() {
                    panic!("Rust Doorbell WS timed out waiting for live message event");
                }
                if let Ok(Some(ev)) = tokio::time::timeout(rem, handle.events.recv()).await {
                    if ev.get("type").and_then(|v| v.as_str()) == Some("message") {
                        println!("{}", ev);
                        handle.close();
                        break;
                    }
                }
            }
        }
        other => panic!("unknown cmd: {other}"),
    }
}
