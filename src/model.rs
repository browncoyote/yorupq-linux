use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IdentityBundle {
    pub peer_id: String,
    pub display_name: String,
    pub ed25519_public_key_b64: String,
    pub x25519_public_key_b64: String,
    pub mlkem768_public_key_b64: String,
    pub bundle_signature_b64: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HandshakeInitPayload {
    pub session_id: String,
    #[serde(rename = "ephemeralX25519PubB64")]
    pub ephemeral_x25519_pub_b64: String,
    pub mlkem_ciphertext_b64: String,
    pub signature_b64: String,
    pub sender_bundle: IdentityBundle,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EncryptedMessagePayload {
    pub session_id: String,
    pub counter: u64,
    pub iv_b64: String,
    pub ciphertext_b64: String,
    pub timestamp: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RelayEnvelope {
    #[serde(rename = "type")]
    pub msg_type: String,
    pub sender_id: String,
    #[serde(default)]
    pub recipient_id: String,
    #[serde(default)]
    pub payload: String,
    #[serde(default)]
    pub timestamp: i64,
}

#[derive(Debug, Clone)]
pub struct ChatMessage {
    pub id: String,
    pub peer_id: String,
    pub text: String,
    pub timestamp: i64,
    pub is_outgoing: bool,
    pub counter: u64,
}

#[derive(Debug, Clone)]
pub struct PeerState {
    pub bundle: IdentityBundle,
    pub is_online: bool,
    pub active_session_id: Option<String>,
    pub safety_number: String,
    pub is_verified: bool,
    pub last_message_preview: String,
    pub last_message_time: i64,
    pub unread_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConnectionStatus {
    Disconnected,
    Connecting,
    Connected,
    Error,
}
