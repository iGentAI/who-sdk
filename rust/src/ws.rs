use futures_util::{SinkExt, StreamExt};
use serde_json::Value;
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{mpsc, watch};
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::header::{HeaderName, HeaderValue};
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use tokio_tungstenite::tungstenite::Message;

const MAX_WS_PAYLOAD: usize = 1024 * 1024;

pub struct DoorbellHandle {
    pub events: mpsc::Receiver<Value>,
    stop_tx: watch::Sender<bool>,
}

impl DoorbellHandle {
    pub fn close(&self) {
        let _ = self.stop_tx.send(true);
    }
}

impl Drop for DoorbellHandle {
    fn drop(&mut self) {
        let _ = self.stop_tx.send(true);
    }
}

pub fn spawn_doorbell(
    ws_url: String,
    headers_factory: Arc<dyn Fn() -> crate::error::Result<BTreeMap<String, String>> + Send + Sync>,
    ping_interval: Duration,
    auto_reconnect: bool,
) -> DoorbellHandle {
    let (ev_tx, ev_rx) = mpsc::channel::<Value>(256);
    let (stop_tx, mut stop_rx) = watch::channel(false);

    tokio::spawn(async move {
        let mut attempt: u32 = 0;
        loop {
            if *stop_rx.borrow() {
                break;
            }
            let Ok(hdrs) = headers_factory() else {
                break;
            };
            let Ok(mut req) = ws_url.clone().into_client_request() else {
                break;
            };
            for (k, v) in hdrs {
                if let (Ok(hn), Ok(hv)) = (
                    HeaderName::from_bytes(k.as_bytes()),
                    HeaderValue::from_str(&v),
                ) {
                    req.headers_mut().insert(hn, hv);
                }
            }
            let mut cfg = WebSocketConfig::default();
            cfg.max_message_size = Some(MAX_WS_PAYLOAD);
            cfg.max_frame_size = Some(MAX_WS_PAYLOAD);

            let conn = tokio_tungstenite::connect_async_with_config(req, Some(cfg), false).await;
            let mut revoked = false;

            if let Ok((ws_stream, _)) = conn {
                attempt = 0;
                let (mut sink, mut stream) = ws_stream.split();
                let mut ping_tick = tokio::time::interval(if ping_interval.is_zero() {
                    Duration::from_secs(25)
                } else {
                    ping_interval
                });
                ping_tick.tick().await; // consume immediate first tick

                loop {
                    tokio::select! {
                        _ = stop_rx.changed() => {
                            if *stop_rx.borrow() {
                                let _ = sink.send(Message::Close(None)).await;
                                return;
                            }
                        }
                        _ = ping_tick.tick() => {
                            if !ping_interval.is_zero() && sink.send(Message::Text("ping".into())).await.is_err() {
                                break;
                            }
                        }
                        item = stream.next() => {
                            match item {
                                Some(Ok(Message::Text(txt))) => {
                                    if txt == "pong" {
                                        continue;
                                    }
                                    if let Ok(val) = serde_json::from_str::<Value>(&txt) {
                                        if val.get("type").and_then(|v| v.as_str()) != Some("pong") {
                                            if ev_tx.send(val).await.is_err() {
                                                return;
                                            }
                                        }
                                    }
                                }
                                Some(Ok(Message::Ping(p))) => {
                                    let _ = sink.send(Message::Pong(p)).await;
                                }
                                Some(Ok(Message::Close(frame))) => {
                                    if let Some(cf) = frame {
                                        if u16::from(cf.code) == 4003 {
                                            revoked = true;
                                        }
                                    }
                                    break;
                                }
                                Some(Err(_)) | None => break,
                                _ => {}
                            }
                        }
                    }
                }
            }

            if revoked || !auto_reconnect || *stop_rx.borrow() {
                break;
            }
            attempt = attempt.saturating_add(1);
            let delay_ms = (400u64.saturating_mul(1u64 << attempt.min(5))).min(15_000);
            tokio::select! {
                _ = stop_rx.changed() => {
                    if *stop_rx.borrow() {
                        break;
                    }
                }
                _ = tokio::time::sleep(Duration::from_millis(delay_ms)) => {}
            }
        }
    });

    DoorbellHandle {
        events: ev_rx,
        stop_tx,
    }
}
