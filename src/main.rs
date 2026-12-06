mod crypto;
mod model;
mod network;
mod ui;

use std::collections::HashMap;
use std::sync::mpsc::{self, Receiver, Sender};

use chrono::{DateTime, Local};
use eframe::egui::{self, Align, CornerRadius, Frame, Layout, Margin, RichText, Stroke, Vec2};
use uuid::Uuid;

use crate::crypto::{
    accept_handshake, compute_safety_number, decrypt_message, encrypt_message,
    generate_local_identity, initiate_handshake, verify_identity_bundle, HybridSession,
    LocalIdentity,
};
use crate::model::{
    ChatMessage, ConnectionStatus, EncryptedMessagePayload, HandshakeInitPayload, IdentityBundle,
    PeerState, RelayEnvelope,
};
use crate::network::{connect_relay, RelayEvent, RelayHandle};
use crate::ui::theme::{apply_tokyo_night, TokyoNight};

fn main() -> eframe::Result<()> {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1040.0, 680.0])
            .with_min_inner_size([720.0, 500.0])
            .with_title("YoruPQ — Post-Quantum Hybrid E2EE Messenger"),
        ..Default::default()
    };

    eframe::run_native(
        "YoruPQ",
        options,
        Box::new(|cc| {
            apply_tokyo_night(&cc.egui_ctx);
            Ok(Box::new(YoruPqApp::new()))
        }),
    )
}

struct YoruPqApp {
    runtime: tokio::runtime::Runtime,
    ui_tx: Sender<RelayEvent>,
    ui_rx: Receiver<RelayEvent>,
    relay: Option<RelayHandle>,

    // Onboarding / settings state
    display_name_input: String,
    relay_url: String,
    relay_url_edit: String,
    show_relay_modal: bool,
    show_safety_modal: bool,

    // Identity & session state
    local_identity: Option<LocalIdentity>,
    connection_status: ConnectionStatus,
    status_error: Option<String>,
    peers: HashMap<String, PeerState>,
    selected_peer_id: Option<String>,
    messages_by_peer: HashMap<String, Vec<ChatMessage>>,
    sessions_by_id: HashMap<String, HybridSession>,
    active_session_by_peer: HashMap<String, String>,
    pending_encrypted: Vec<RelayEnvelope>,
    draft_message: String,
}

impl YoruPqApp {
    fn new() -> Self {
        let runtime = tokio::runtime::Runtime::new().expect("tokio runtime");
        let (ui_tx, ui_rx) = mpsc::channel();
        Self {
            runtime,
            ui_tx,
            ui_rx,
            relay: None,
            display_name_input: String::new(),
            relay_url: String::new(),
            relay_url_edit: String::new(),
            show_relay_modal: false,
            show_safety_modal: false,
            local_identity: None,
            connection_status: ConnectionStatus::Disconnected,
            status_error: None,
            peers: HashMap::new(),
            selected_peer_id: None,
            messages_by_peer: HashMap::new(),
            sessions_by_id: HashMap::new(),
            active_session_by_peer: HashMap::new(),
            pending_encrypted: Vec::new(),
            draft_message: String::new(),
        }
    }

    fn create_identity_and_connect(&mut self, ctx: &egui::Context) {
        let name = self.display_name_input.trim();
        let clean_name = if name.is_empty() { "Shinobi" } else { name };
        let identity = generate_local_identity(clean_name);
        let bundle = identity.bundle.clone();
        self.local_identity = Some(identity);
        self.status_error = None;
        self.relay = Some(connect_relay(
            &self.runtime,
            self.relay_url.clone(),
            bundle,
            self.ui_tx.clone(),
            ctx.clone(),
        ));
    }

    fn reconnect(&mut self, new_url: Option<String>, ctx: &egui::Context) {
        if let Some(url) = new_url {
            let trimmed = url.trim().to_string();
            if !trimmed.is_empty() {
                self.relay_url = trimmed;
            }
        }
        if let Some(local) = &self.local_identity {
            self.status_error = None;
            self.relay = Some(connect_relay(
                &self.runtime,
                self.relay_url.clone(),
                local.bundle.clone(),
                self.ui_tx.clone(),
                ctx.clone(),
            ));
        }
    }

    fn initiate_rekey(&mut self, peer_id: &str) {
        let Some(local) = &self.local_identity else {
            return;
        };
        let Some(peer_state) = self.peers.get(peer_id) else {
            return;
        };
        match initiate_handshake(local, &peer_state.bundle) {
            Ok((hs_init, session)) => {
                let sid = session.session_id.clone();
                self.sessions_by_id.insert(sid.clone(), session);
                self.active_session_by_peer
                    .insert(peer_id.to_string(), sid.clone());
                if let Some(relay) = &self.relay {
                    relay.send_envelope(&RelayEnvelope {
                        msg_type: "HANDSHAKE_INIT".to_string(),
                        sender_id: local.bundle.peer_id.clone(),
                        recipient_id: peer_id.to_string(),
                        payload: serde_json::to_string(&hs_init).unwrap_or_default(),
                        timestamp: chrono::Utc::now().timestamp_millis(),
                    });
                }
                if let Some(p) = self.peers.get_mut(peer_id) {
                    p.active_session_id = Some(sid);
                }
            }
            Err(e) => {
                self.status_error = Some(format!("Handshake failed: {e}"));
            }
        }
    }

    fn send_chat_message(&mut self, peer_id: &str) {
        let text = self.draft_message.trim().to_string();
        if text.is_empty() {
            return;
        }
        let Some(local) = &self.local_identity else {
            return;
        };
        let Some(peer_state) = self.peers.get(peer_id) else {
            return;
        };

        // Ensure an active PQ hybrid session exists
        if !self.active_session_by_peer.contains_key(peer_id) {
            match initiate_handshake(local, &peer_state.bundle) {
                Ok((hs_init, session)) => {
                    let sid = session.session_id.clone();
                    self.sessions_by_id.insert(sid.clone(), session);
                    self.active_session_by_peer.insert(peer_id.to_string(), sid);
                    if let Some(relay) = &self.relay {
                        relay.send_envelope(&RelayEnvelope {
                            msg_type: "HANDSHAKE_INIT".to_string(),
                            sender_id: local.bundle.peer_id.clone(),
                            recipient_id: peer_id.to_string(),
                            payload: serde_json::to_string(&hs_init).unwrap_or_default(),
                            timestamp: chrono::Utc::now().timestamp_millis(),
                        });
                    }
                }
                Err(e) => {
                    self.status_error = Some(format!("Handshake error: {e}"));
                    return;
                }
            }
        }

        let sid = self.active_session_by_peer.get(peer_id).cloned().unwrap();
        let Some(session) = self.sessions_by_id.get_mut(&sid) else {
            return;
        };

        match encrypt_message(session, &local.bundle.peer_id, peer_id, &text) {
            Ok(encrypted) => {
                let sent = self
                    .relay
                    .as_ref()
                    .map(|r| {
                        r.send_envelope(&RelayEnvelope {
                            msg_type: "CHAT_MESSAGE".to_string(),
                            sender_id: local.bundle.peer_id.clone(),
                            recipient_id: peer_id.to_string(),
                            payload: serde_json::to_string(&encrypted).unwrap_or_default(),
                            timestamp: encrypted.timestamp,
                        })
                    })
                    .unwrap_or(false);

                if sent {
                    self.draft_message.clear();
                    self.append_message(
                        peer_id,
                        ChatMessage {
                            id: Uuid::new_v4().to_string(),
                            peer_id: peer_id.to_string(),
                            text,
                            timestamp: encrypted.timestamp,
                            is_outgoing: true,
                            counter: encrypted.counter,
                        },
                        Some(sid),
                    );
                } else {
                    self.status_error = Some("Not connected to relay".to_string());
                }
            }
            Err(e) => {
                self.status_error = Some(format!("Encryption failed: {e}"));
            }
        }
    }

    fn process_events(&mut self) {
        while let Ok(event) = self.ui_rx.try_recv() {
            match event {
                RelayEvent::Status(status, err) => {
                    self.connection_status = status;
                    self.status_error = err;
                }
                RelayEvent::Envelope(env) => {
                    self.handle_envelope(env);
                }
            }
        }
    }

    fn handle_envelope(&mut self, env: RelayEnvelope) {
        let Some(local_bundle) = self.local_identity.as_ref().map(|l| l.bundle.clone()) else {
            return;
        };

        match env.msg_type.as_str() {
            "PEERS_LIST" => {
                if let Ok(bundles) = serde_json::from_str::<Vec<IdentityBundle>>(&env.payload) {
                    let online_ids: Vec<String> =
                        bundles.iter().map(|b| b.peer_id.clone()).collect();
                    for (id, peer) in self.peers.iter_mut() {
                        if !online_ids.contains(id) {
                            peer.is_online = false;
                        }
                    }
                    for bundle in bundles {
                        if bundle.peer_id == local_bundle.peer_id {
                            continue;
                        }
                        if !verify_identity_bundle(&bundle) {
                            continue;
                        }
                        let safety = compute_safety_number(&local_bundle, &bundle);
                        if let Some(existing) = self.peers.get_mut(&bundle.peer_id) {
                            existing.bundle = bundle;
                            existing.is_online = true;
                            existing.safety_number = safety;
                        } else {
                            self.peers.insert(
                                bundle.peer_id.clone(),
                                PeerState {
                                    bundle,
                                    is_online: true,
                                    active_session_id: None,
                                    safety_number: safety,
                                    is_verified: false,
                                    last_message_preview: String::new(),
                                    last_message_time: 0,
                                    unread_count: 0,
                                },
                            );
                        }
                    }
                }
            }
            "HANDSHAKE_INIT" => {
                if let Ok(hs_init) = serde_json::from_str::<HandshakeInitPayload>(&env.payload) {
                    let Some(local) = &self.local_identity else {
                        return;
                    };
                    if let Ok(session) = accept_handshake(local, &hs_init) {
                        let sid = session.session_id.clone();
                        let pid = session.peer_id.clone();
                        self.sessions_by_id.insert(sid.clone(), session);
                        self.active_session_by_peer.insert(pid.clone(), sid.clone());

                        let sender = hs_init.sender_bundle;
                        let safety = compute_safety_number(&local.bundle, &sender);
                        self.peers
                            .entry(pid.clone())
                            .and_modify(|p| {
                                p.active_session_id = Some(sid.clone());
                                p.is_online = true;
                            })
                            .or_insert(PeerState {
                                bundle: sender,
                                is_online: true,
                                active_session_id: Some(sid),
                                safety_number: safety,
                                is_verified: false,
                                last_message_preview: String::new(),
                                last_message_time: 0,
                                unread_count: 0,
                            });

                        let buffered: Vec<RelayEnvelope> = self
                            .pending_encrypted
                            .iter()
                            .filter(|e| e.sender_id == pid)
                            .cloned()
                            .collect();
                        self.pending_encrypted.retain(|e| e.sender_id != pid);
                        for pending in buffered {
                            self.handle_chat_message(pending);
                        }
                    }
                }
            }
            "CHAT_MESSAGE" => {
                self.handle_chat_message(env);
            }
            "ERROR" => {
                self.status_error = Some(env.payload);
            }
            _ => {}
        }
    }

    fn handle_chat_message(&mut self, env: RelayEnvelope) {
        let Some(local_id) = self
            .local_identity
            .as_ref()
            .map(|l| l.bundle.peer_id.clone())
        else {
            return;
        };
        let Ok(enc) = serde_json::from_str::<EncryptedMessagePayload>(&env.payload) else {
            return;
        };

        let Some(session) = self.sessions_by_id.get_mut(&enc.session_id) else {
            if self.pending_encrypted.len() < 50 {
                self.pending_encrypted.push(env);
            }
            return;
        };

        let sid = session.session_id.clone();
        let text = match decrypt_message(session, &env.sender_id, &local_id, &enc) {
            Ok(pt) => pt,
            Err(e) => format!("[Decryption rejected: {e}]"),
        };

        self.append_message(
            &env.sender_id,
            ChatMessage {
                id: Uuid::new_v4().to_string(),
                peer_id: env.sender_id.clone(),
                text,
                timestamp: enc.timestamp,
                is_outgoing: false,
                counter: enc.counter,
            },
            Some(sid),
        );
    }

    fn append_message(&mut self, peer_id: &str, msg: ChatMessage, session_id: Option<String>) {
        let preview = msg.text.clone();
        let ts = msg.timestamp;
        let outgoing = msg.is_outgoing;

        self.messages_by_peer
            .entry(peer_id.to_string())
            .or_default()
            .push(msg);

        let is_selected = self.selected_peer_id.as_deref() == Some(peer_id);
        if let Some(peer) = self.peers.get_mut(peer_id) {
            if let Some(sid) = session_id {
                peer.active_session_id = Some(sid);
            }
            peer.last_message_preview = preview;
            peer.last_message_time = ts;
            if !outgoing && !is_selected {
                peer.unread_count += 1;
            } else {
                peer.unread_count = 0;
            }
        }
    }
}

impl eframe::App for YoruPqApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.process_events();

        if self.local_identity.is_none() {
            self.render_onboarding(ctx);
            return;
        }

        self.render_top_bar(ctx);
        self.render_peers_sidebar(ctx);
        self.render_chat_panel(ctx);
        self.render_modals(ctx);
    }
}

impl YoruPqApp {
    fn render_onboarding(&mut self, ctx: &egui::Context) {
        egui::CentralPanel::default()
            .frame(Frame::none().fill(TokyoNight::BG))
            .show(ctx, |ui| {
                ui.vertical_centered(|ui| {
                    ui.add_space(70.0);
                    ui.label(
                        RichText::new("YoruPQ")
                            .size(34.0)
                            .strong()
                            .color(TokyoNight::BLUE),
                    );
                    ui.label(
                        RichText::new("Post-Quantum Hybrid E2EE Messenger (Linux)")
                            .size(14.0)
                            .color(TokyoNight::FG_MUTED),
                    );
                    ui.add_space(24.0);

                    Frame::none()
                        .fill(TokyoNight::STORM)
                        .stroke(Stroke::new(1.0, TokyoNight::BORDER))
                        .corner_radius(CornerRadius::same(16))
                        .inner_margin(Margin::same(24))
                        .show(ui, |ui| {
                            ui.set_width(420.0);
                            ui.label(
                                RichText::new("Create Ephemeral Identity")
                                    .size(17.0)
                                    .strong()
                                    .color(TokyoNight::FG),
                            );
                            ui.label(
                                RichText::new(
                                    "Generates Ed25519 + X25519 + ML-KEM-768 keys locally.",
                                )
                                .size(12.5)
                                .color(TokyoNight::FG_MUTED),
                            );
                            ui.add_space(16.0);

                            ui.label(
                                RichText::new("Display Handle")
                                    .size(12.0)
                                    .color(TokyoNight::FG_MUTED),
                            );
                            ui.add(
                                egui::TextEdit::singleline(&mut self.display_name_input)
                                    .hint_text("e.g. Akira (Linux)")
                                    .desired_width(f32::INFINITY),
                            );
                            ui.add_space(12.0);

                            ui.label(
                                RichText::new("Relay WebSocket URL")
                                    .size(12.0)
                                    .color(TokyoNight::FG_MUTED),
                            );
                            ui.add(
                                egui::TextEdit::singleline(&mut self.relay_url)
                                    .hint_text("wss://your-relay.example.com")
                                    .desired_width(f32::INFINITY),
                            );
                            ui.add_space(8.0);

                            ui.horizontal(|ui| {
                                if ui
                                    .button(
                                        RichText::new("Localhost :8765")
                                            .size(11.0)
                                            .color(TokyoNight::CYAN),
                                    )
                                    .clicked()
                                {
                                    self.relay_url = "ws://127.0.0.1:8765".to_string();
                                }
                            });
                            ui.add_space(18.0);

                            let btn = egui::Button::new(
                                RichText::new("Generate Keys & Connect")
                                    .strong()
                                    .color(TokyoNight::BG),
                            )
                            .fill(TokyoNight::BLUE)
                            .min_size(Vec2::new(420.0, 40.0))
                            .corner_radius(CornerRadius::same(10));

                            if ui.add(btn).clicked() && !self.relay_url.trim().is_empty() {
                                self.create_identity_and_connect(ctx);
                            }
                        });

                    ui.add_space(18.0);
                    ui.label(
                        RichText::new("ML-KEM-768 • X25519 • HKDF-SHA256 • AES-256-GCM")
                            .monospace()
                            .size(11.0)
                            .color(TokyoNight::COMMENT),
                    );
                });
            });
    }

    fn render_top_bar(&mut self, ctx: &egui::Context) {
        let (display_name, peer_id) = match &self.local_identity {
            Some(id) => (id.bundle.display_name.clone(), id.bundle.peer_id.clone()),
            None => return,
        };

        let (status_color, status_text) = match self.connection_status {
            ConnectionStatus::Connected => (TokyoNight::GREEN, "Relay Connected"),
            ConnectionStatus::Connecting => (TokyoNight::YELLOW, "Connecting..."),
            ConnectionStatus::Disconnected => (TokyoNight::COMMENT, "Disconnected"),
            ConnectionStatus::Error => (TokyoNight::RED, "Relay Error"),
        };

        egui::TopBottomPanel::top("top_bar")
            .frame(
                Frame::none()
                    .fill(TokyoNight::STORM)
                    .inner_margin(Margin::symmetric(16, 10))
                    .stroke(Stroke::new(1.0, TokyoNight::BORDER)),
            )
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new(display_name)
                            .strong()
                            .size(16.0)
                            .color(TokyoNight::FG),
                    );
                    ui.label(
                        RichText::new(format!("ID: {peer_id}"))
                            .monospace()
                            .size(11.5)
                            .color(TokyoNight::CYAN),
                    );

                    ui.separator();

                    ui.label(RichText::new("●").color(status_color));
                    ui.label(RichText::new(status_text).size(12.5).color(status_color));

                    if let Some(err) = &self.status_error {
                        ui.label(RichText::new(err).size(11.5).color(TokyoNight::RED));
                    }

                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if ui.button("Relay URL").clicked() {
                            self.relay_url_edit = self.relay_url.clone();
                            self.show_relay_modal = true;
                        }
                        if ui.button("Reconnect").clicked() {
                            self.reconnect(None, ctx);
                        }
                        ui.label(
                            RichText::new("ML-KEM-768 + X25519")
                                .monospace()
                                .size(11.0)
                                .color(TokyoNight::PURPLE),
                        );
                    });
                });
            });
    }

    fn render_peers_sidebar(&mut self, ctx: &egui::Context) {
        egui::SidePanel::left("peers_sidebar")
            .default_width(280.0)
            .min_width(220.0)
            .frame(
                Frame::none()
                    .fill(TokyoNight::BG)
                    .inner_margin(Margin::same(12))
                    .stroke(Stroke::new(1.0, TokyoNight::BORDER)),
            )
            .show(ctx, |ui| {
                ui.label(
                    RichText::new(format!("PEERS ON RELAY ({})", self.peers.len()))
                        .monospace()
                        .size(11.0)
                        .color(TokyoNight::COMMENT),
                );
                ui.add_space(8.0);

                if self.peers.is_empty() {
                    ui.label(
                        RichText::new("Waiting for peers to join...")
                            .size(13.0)
                            .color(TokyoNight::FG_MUTED),
                    );
                    return;
                }

                let mut peer_list: Vec<PeerState> = self.peers.values().cloned().collect();
                peer_list.sort_by(|a, b| {
                    b.is_online
                        .cmp(&a.is_online)
                        .then_with(|| b.last_message_time.cmp(&a.last_message_time))
                        .then_with(|| a.bundle.display_name.cmp(&b.bundle.display_name))
                });

                egui::ScrollArea::vertical().show(ui, |ui| {
                    for peer in peer_list {
                        let is_selected =
                            self.selected_peer_id.as_deref() == Some(&peer.bundle.peer_id);
                        let border_color = if is_selected {
                            TokyoNight::BLUE
                        } else if peer.active_session_id.is_some() {
                            TokyoNight::BLUE.linear_multiply(0.45)
                        } else {
                            TokyoNight::BORDER
                        };

                        let resp = Frame::none()
                            .fill(if is_selected {
                                TokyoNight::SURFACE_HIGH
                            } else {
                                TokyoNight::STORM
                            })
                            .stroke(Stroke::new(1.0, border_color))
                            .corner_radius(CornerRadius::same(10))
                            .inner_margin(Margin::same(10))
                            .show(ui, |ui| {
                                ui.set_width(ui.available_width());
                                ui.horizontal(|ui| {
                                    ui.label(
                                        RichText::new(&peer.bundle.display_name)
                                            .strong()
                                            .size(14.5)
                                            .color(TokyoNight::FG),
                                    );
                                    ui.label(RichText::new("●").size(10.0).color(
                                        if peer.is_online {
                                            TokyoNight::GREEN
                                        } else {
                                            TokyoNight::COMMENT
                                        },
                                    ));
                                    if peer.is_verified {
                                        ui.label(
                                            RichText::new("[Verified]")
                                                .size(10.5)
                                                .color(TokyoNight::GREEN),
                                        );
                                    }
                                    if peer.unread_count > 0 {
                                        ui.with_layout(
                                            Layout::right_to_left(Align::Center),
                                            |ui| {
                                                ui.label(
                                                    RichText::new(format!(
                                                        " {} ",
                                                        peer.unread_count
                                                    ))
                                                    .strong()
                                                    .size(11.0)
                                                    .background_color(TokyoNight::PURPLE)
                                                    .color(TokyoNight::BG),
                                                );
                                            },
                                        );
                                    }
                                });

                                let sub = if !peer.last_message_preview.is_empty() {
                                    peer.last_message_preview.clone()
                                } else if let Some(sid) = &peer.active_session_id {
                                    format!("PQ session active ({sid})")
                                } else {
                                    format!("ID: {}", peer.bundle.peer_id)
                                };
                                ui.label(
                                    RichText::new(sub)
                                        .size(12.0)
                                        .color(TokyoNight::FG_MUTED),
                                );
                            })
                            .response
                            .interact(egui::Sense::click());

                        if resp.clicked() {
                            self.selected_peer_id = Some(peer.bundle.peer_id.clone());
                            if let Some(p) = self.peers.get_mut(&peer.bundle.peer_id) {
                                p.unread_count = 0;
                            }
                        }
                        ui.add_space(6.0);
                    }
                });
            });
    }

    fn render_chat_panel(&mut self, ctx: &egui::Context) {
        let selected_id = self.selected_peer_id.clone();
        let peer_opt = selected_id.as_ref().and_then(|id| self.peers.get(id).cloned());

        egui::CentralPanel::default()
            .frame(Frame::none().fill(TokyoNight::BG).inner_margin(Margin::same(14)))
            .show(ctx, |ui| {
                let Some(peer) = peer_opt else {
                    ui.centered_and_justified(|ui| {
                        ui.label(
                            RichText::new("Select a peer on the left to start an E2EE chat")
                                .size(15.0)
                                .color(TokyoNight::FG_MUTED),
                        );
                    });
                    return;
                };

                // Chat Header
                Frame::none()
                    .fill(TokyoNight::STORM)
                    .stroke(Stroke::new(1.0, TokyoNight::BORDER))
                    .corner_radius(CornerRadius::same(10))
                    .inner_margin(Margin::symmetric(14, 10))
                    .show(ui, |ui| {
                        ui.horizontal(|ui| {
                            ui.vertical(|ui| {
                                ui.label(
                                    RichText::new(&peer.bundle.display_name)
                                        .strong()
                                        .size(16.0)
                                        .color(TokyoNight::FG),
                                );
                                let subtitle = match &peer.active_session_id {
                                    Some(sid) => {
                                        format!("ML-KEM-768 + X25519 • Session {sid}")
                                    }
                                    None => "Handshake starts on first message".to_string(),
                                };
                                ui.label(
                                    RichText::new(subtitle)
                                        .monospace()
                                        .size(11.0)
                                        .color(TokyoNight::CYAN),
                                );
                            });

                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                let verify_label = if peer.is_verified {
                                    "Verified"
                                } else {
                                    "Safety Number"
                                };
                                let verify_color = if peer.is_verified {
                                    TokyoNight::GREEN
                                } else {
                                    TokyoNight::YELLOW
                                };
                                if ui
                                    .button(RichText::new(verify_label).color(verify_color))
                                    .clicked()
                                {
                                    self.show_safety_modal = true;
                                }
                                if ui
                                    .button(RichText::new("Rekey PQ").color(TokyoNight::PURPLE))
                                    .clicked()
                                {
                                    self.initiate_rekey(&peer.bundle.peer_id);
                                }
                            });
                        });
                    });

                ui.add_space(10.0);

                // Message Composer at Bottom
                let composer_height = 56.0;
                let messages_height = (ui.available_height() - composer_height - 10.0).max(120.0);

                ui.allocate_ui(Vec2::new(ui.available_width(), messages_height), |ui| {
                    let msgs = self
                        .messages_by_peer
                        .get(&peer.bundle.peer_id)
                        .cloned()
                        .unwrap_or_default();

                    if msgs.is_empty() {
                        ui.centered_and_justified(|ui| {
                            ui.label(
                                RichText::new(
                                    "End-to-End Post-Quantum Encrypted (AES-256-GCM)",
                                )
                                .color(TokyoNight::COMMENT),
                            );
                        });
                    } else {
                        egui::ScrollArea::vertical()
                            .stick_to_bottom(true)
                            .show(ui, |ui| {
                                for msg in msgs {
                                    let align = if msg.is_outgoing {
                                        Align::Max
                                    } else {
                                        Align::Min
                                    };
                                    ui.with_layout(Layout::top_down(align), |ui| {
                                        let bg = if msg.is_outgoing {
                                            TokyoNight::OUTGOING_BUBBLE
                                        } else {
                                            TokyoNight::STORM
                                        };
                                        let border = if msg.is_outgoing {
                                            TokyoNight::BLUE.linear_multiply(0.5)
                                        } else {
                                            TokyoNight::BORDER
                                        };
                                        Frame::none()
                                            .fill(bg)
                                            .stroke(Stroke::new(1.0, border))
                                            .corner_radius(CornerRadius::same(12))
                                            .inner_margin(Margin::symmetric(12, 8))
                                            .show(ui, |ui| {
                                                ui.set_max_width(480.0);
                                                ui.label(
                                                    RichText::new(&msg.text)
                                                        .size(14.5)
                                                        .color(TokyoNight::FG),
                                                );
                                                let ts = format_time(msg.timestamp);
                                                ui.label(
                                                    RichText::new(format!(
                                                        "#{} • {}",
                                                        msg.counter, ts
                                                    ))
                                                    .monospace()
                                                    .size(10.0)
                                                    .color(TokyoNight::COMMENT),
                                                );
                                            });
                                    });
                                    ui.add_space(6.0);
                                }
                            });
                    }
                });

                ui.add_space(8.0);

                // Bottom input bar
                ui.horizontal(|ui| {
                    let input_resp = ui.add(
                        egui::TextEdit::singleline(&mut self.draft_message)
                            .hint_text("Encrypted message...")
                            .desired_width(ui.available_width() - 86.0),
                    );
                    let enter_pressed = input_resp.lost_focus()
                        && ui.input(|i| i.key_pressed(egui::Key::Enter));

                    let send_btn = egui::Button::new(
                        RichText::new("Send").strong().color(TokyoNight::BG),
                    )
                    .fill(TokyoNight::BLUE)
                    .min_size(Vec2::new(76.0, 32.0));

                    if (ui.add(send_btn).clicked() || enter_pressed)
                        && !self.draft_message.trim().is_empty()
                    {
                        self.send_chat_message(&peer.bundle.peer_id);
                        input_resp.request_focus();
                    }
                });
            });
    }

    fn render_modals(&mut self, ctx: &egui::Context) {
        if self.show_relay_modal {
            egui::Window::new("Relay Server URL")
                .collapsible(false)
                .resizable(false)
                .show(ctx, |ui| {
                    ui.label("WebSocket URL (wss:// or ws://):");
                    ui.add(
                        egui::TextEdit::singleline(&mut self.relay_url_edit)
                            .desired_width(340.0),
                    );
                    ui.add_space(10.0);
                    ui.horizontal(|ui| {
                        if ui.button("Connect").clicked() {
                            let url = self.relay_url_edit.clone();
                            self.show_relay_modal = false;
                            self.reconnect(Some(url), ctx);
                        }
                        if ui.button("Cancel").clicked() {
                            self.show_relay_modal = false;
                        }
                    });
                });
        }

        if self.show_safety_modal {
            if let Some(pid) = self.selected_peer_id.clone() {
                if let Some(peer) = self.peers.get(&pid).cloned() {
                    egui::Window::new("Safety Number Verification")
                        .collapsible(false)
                        .resizable(false)
                        .show(ctx, |ui| {
                            ui.set_width(360.0);
                            ui.label(
                                RichText::new(format!(
                                    "Compare this 60-digit code with {} out-of-band:",
                                    peer.bundle.display_name
                                ))
                                .color(TokyoNight::FG_MUTED),
                            );
                            ui.add_space(10.0);
                            Frame::none()
                                .fill(TokyoNight::BG)
                                .stroke(Stroke::new(1.0, TokyoNight::BORDER))
                                .corner_radius(CornerRadius::same(8))
                                .inner_margin(Margin::same(12))
                                .show(ui, |ui| {
                                    ui.label(
                                        RichText::new(&peer.safety_number)
                                            .monospace()
                                            .size(14.0)
                                            .color(TokyoNight::CYAN),
                                    );
                                });
                            ui.add_space(10.0);
                            ui.horizontal(|ui| {
                                let label = if peer.is_verified {
                                    "Unmark Verified"
                                } else {
                                    "Mark Verified"
                                };
                                if ui.button(label).clicked() {
                                    if let Some(p) = self.peers.get_mut(&pid) {
                                        p.is_verified = !p.is_verified;
                                    }
                                    self.show_safety_modal = false;
                                }
                                if ui.button("Close").clicked() {
                                    self.show_safety_modal = false;
                                }
                            });
                        });
                }
            }
        }
    }
}

fn format_time(millis: i64) -> String {
    DateTime::from_timestamp_millis(millis)
        .map(|dt| dt.with_timezone(&Local).format("%H:%M").to_string())
        .unwrap_or_else(|| "--:--".to_string())
}
