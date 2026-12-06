use std::sync::mpsc::Sender;

use eframe::egui;
use futures_util::{SinkExt, StreamExt};
use tokio::sync::mpsc as tokio_mpsc;
use tokio_tungstenite::{connect_async, tungstenite::Message};

use crate::model::{ConnectionStatus, IdentityBundle, RelayEnvelope};

pub enum RelayEvent {
    Status(ConnectionStatus, Option<String>),
    Envelope(RelayEnvelope),
}

pub struct RelayHandle {
    tx: tokio_mpsc::UnboundedSender<String>,
}

impl RelayHandle {
    pub fn send_envelope(&self, envelope: &RelayEnvelope) -> bool {
        match serde_json::to_string(envelope) {
            Ok(json) => self.tx.send(json).is_ok(),
            Err(_) => false,
        }
    }
}

pub fn connect_relay(
    runtime: &tokio::runtime::Runtime,
    relay_url: String,
    bundle: IdentityBundle,
    ui_tx: Sender<RelayEvent>,
    ctx: egui::Context,
) -> RelayHandle {
    let (out_tx, mut out_rx) = tokio_mpsc::unbounded_channel::<String>();

    runtime.spawn(async move {
        let _ = ui_tx.send(RelayEvent::Status(ConnectionStatus::Connecting, None));
        ctx.request_repaint();

        match connect_async(relay_url.trim()).await {
            Ok((ws_stream, _)) => {
                let _ = ui_tx.send(RelayEvent::Status(ConnectionStatus::Connected, None));
                ctx.request_repaint();

                let (mut write, mut read) = ws_stream.split();

                // Send REGISTER envelope immediately
                let register = RelayEnvelope {
                    msg_type: "REGISTER".to_string(),
                    sender_id: bundle.peer_id.clone(),
                    recipient_id: String::new(),
                    payload: serde_json::to_string(&bundle).unwrap_or_default(),
                    timestamp: chrono::Utc::now().timestamp_millis(),
                };
                if let Ok(reg_json) = serde_json::to_string(&register) {
                    if write.send(Message::Text(reg_json.into())).await.is_err() {
                        let _ = ui_tx.send(RelayEvent::Status(
                            ConnectionStatus::Error,
                            Some("Failed to send REGISTER".to_string()),
                        ));
                        ctx.request_repaint();
                        return;
                    }
                }

                loop {
                    tokio::select! {
                        Some(outgoing) = out_rx.recv() => {
                            if write.send(Message::Text(outgoing.into())).await.is_err() {
                                let _ = ui_tx.send(RelayEvent::Status(
                                    ConnectionStatus::Error,
                                    Some("WebSocket write failed".to_string()),
                                ));
                                ctx.request_repaint();
                                break;
                            }
                        }
                        incoming = read.next() => {
                            match incoming {
                                Some(Ok(Message::Text(text))) => {
                                    if let Ok(env) = serde_json::from_str::<RelayEnvelope>(&text) {
                                        let _ = ui_tx.send(RelayEvent::Envelope(env));
                                        ctx.request_repaint();
                                    }
                                }
                                Some(Ok(Message::Ping(data))) => {
                                    let _ = write.send(Message::Pong(data)).await;
                                }
                                Some(Ok(Message::Close(_))) | None => {
                                    let _ = ui_tx.send(RelayEvent::Status(
                                        ConnectionStatus::Disconnected,
                                        None,
                                    ));
                                    ctx.request_repaint();
                                    break;
                                }
                                Some(Err(e)) => {
                                    let _ = ui_tx.send(RelayEvent::Status(
                                        ConnectionStatus::Error,
                                        Some(e.to_string()),
                                    ));
                                    ctx.request_repaint();
                                    break;
                                }
                                _ => {}
                            }
                        }
                    }
                }
            }
            Err(e) => {
                let _ = ui_tx.send(RelayEvent::Status(
                    ConnectionStatus::Error,
                    Some(format!("Connection failed: {e}")),
                ));
                ctx.request_repaint();
            }
        }
    });

    RelayHandle { tx: out_tx }
}
