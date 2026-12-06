use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Nonce,
};
use anyhow::{anyhow, bail, Context, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use hkdf::Hkdf;
use ml_kem::{
    kem::{Decapsulate, Encapsulate},
    Ciphertext, Encoded, EncodedSizeUser, KemCore, MlKem768, MlKem768Params,
};
use rand::{rngs::OsRng, RngCore};
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey as X25519Public, StaticSecret as X25519Secret};
use zeroize::Zeroize;

use crate::model::{EncryptedMessagePayload, HandshakeInitPayload, IdentityBundle};

const PROTOCOL_SALT: &[u8] = b"YORUPQ-MLKEM768-X25519-V1";

type MlKemEncapKey = <MlKem768 as KemCore>::EncapsulationKey;
type MlKemDecapKey = <MlKem768 as KemCore>::DecapsulationKey;

pub struct LocalIdentity {
    pub bundle: IdentityBundle,
    ed_signing: SigningKey,
    x_secret: X25519Secret,
    kem_decap: MlKemDecapKey,
}

#[derive(Clone)]
pub struct HybridSession {
    pub session_id: String,
    pub peer_id: String,
    pub root_key: [u8; 32],
    pub tx_counter: u64,
    pub rx_highest_counter: i64,
}

impl Drop for HybridSession {
    fn drop(&mut self) {
        self.root_key.zeroize();
    }
}

pub fn generate_local_identity(display_name: &str) -> LocalIdentity {
    let mut rng = OsRng;

    // 1. Ed25519 identity keypair
    let ed_signing = SigningKey::generate(&mut rng);
    let ed_pub = ed_signing.verifying_key().to_bytes();

    // 2. X25519 static keypair
    let x_secret = X25519Secret::random_from_rng(&mut rng);
    let x_pub = X25519Public::from(&x_secret).to_bytes();

    // 3. ML-KEM-768 keypair
    let (kem_decap, kem_encap) = MlKem768::generate(&mut rng);
    let kem_pub = kem_encap.as_bytes();

    let peer_id = hex_prefix_8(&sha256(&ed_pub));
    let transcript = bundle_signature_input(&peer_id, display_name, &x_pub, kem_pub.as_slice());
    let bundle_sig: Signature = ed_signing.sign(&transcript);

    let bundle = IdentityBundle {
        peer_id,
        display_name: display_name.to_string(),
        ed25519_public_key_b64: B64.encode(ed_pub),
        x25519_public_key_b64: B64.encode(x_pub),
        mlkem768_public_key_b64: B64.encode(kem_pub.as_slice()),
        bundle_signature_b64: B64.encode(bundle_sig.to_bytes()),
    };

    LocalIdentity {
        bundle,
        ed_signing,
        x_secret,
        kem_decap,
    }
}

pub fn verify_identity_bundle(bundle: &IdentityBundle) -> bool {
    let Ok(ed_bytes) = B64.decode(&bundle.ed25519_public_key_b64) else {
        return false;
    };
    let Ok(x_bytes) = B64.decode(&bundle.x25519_public_key_b64) else {
        return false;
    };
    let Ok(kem_bytes) = B64.decode(&bundle.mlkem768_public_key_b64) else {
        return false;
    };
    let Ok(sig_bytes) = B64.decode(&bundle.bundle_signature_b64) else {
        return false;
    };

    if hex_prefix_8(&sha256(&ed_bytes)) != bundle.peer_id {
        return false;
    }

    let Ok(ed_arr): Result<[u8; 32], _> = ed_bytes.try_into() else {
        return false;
    };
    let Ok(verifying_key) = VerifyingKey::from_bytes(&ed_arr) else {
        return false;
    };
    let Ok(sig) = Signature::from_slice(&sig_bytes) else {
        return false;
    };

    let transcript =
        bundle_signature_input(&bundle.peer_id, &bundle.display_name, &x_bytes, &kem_bytes);
    verifying_key.verify(&transcript, &sig).is_ok()
}

pub fn initiate_handshake(
    local: &LocalIdentity,
    peer: &IdentityBundle,
) -> Result<(HandshakeInitPayload, HybridSession)> {
    if !verify_identity_bundle(peer) {
        bail!("Peer identity bundle signature verification failed");
    }

    let peer_x_bytes: [u8; 32] = B64
        .decode(&peer.x25519_public_key_b64)?
        .try_into()
        .map_err(|_| anyhow!("Invalid peer X25519 public key length"))?;
    let peer_x_pub = X25519Public::from(peer_x_bytes);

    let peer_kem_bytes = B64.decode(&peer.mlkem768_public_key_b64)?;
    let peer_kem_encoded = Encoded::<MlKemEncapKey>::try_from(peer_kem_bytes.as_slice())
        .map_err(|_| anyhow!("Invalid peer ML-KEM-768 public key length"))?;
    let peer_kem_pub = MlKemEncapKey::from_bytes(&peer_kem_encoded);

    let mut rng = OsRng;

    // Ephemeral X25519 key agreement
    let eph_secret = X25519Secret::random_from_rng(&mut rng);
    let eph_pub = X25519Public::from(&eph_secret).to_bytes();
    let mut ss_x25519 = eph_secret.diffie_hellman(&peer_x_pub).to_bytes();

    // ML-KEM-768 encapsulation
    let (kem_ct, mut ss_mlkem) = peer_kem_pub
        .encapsulate(&mut rng)
        .map_err(|_| anyhow!("ML-KEM-768 encapsulation failed"))?;

    let transcript = handshake_transcript(
        &local.bundle.peer_id,
        &peer.peer_id,
        &eph_pub,
        &peer_x_bytes,
        kem_ct.as_slice(),
    );
    let session_id = hex_prefix_8(&sha256(&transcript));
    let signature: Signature = local.ed_signing.sign(&transcript);
    let root_key = derive_hybrid_root_key(&ss_x25519, ss_mlkem.as_slice(), &transcript);

    ss_x25519.zeroize();
    ss_mlkem.as_mut_slice().zeroize();

    let payload = HandshakeInitPayload {
        session_id: session_id.clone(),
        ephemeral_x25519_pub_b64: B64.encode(eph_pub),
        mlkem_ciphertext_b64: B64.encode(kem_ct.as_slice()),
        signature_b64: B64.encode(signature.to_bytes()),
        sender_bundle: local.bundle.clone(),
    };

    let session = HybridSession {
        session_id,
        peer_id: peer.peer_id.clone(),
        root_key,
        tx_counter: 0,
        rx_highest_counter: -1,
    };

    Ok((payload, session))
}

pub fn accept_handshake(
    local: &LocalIdentity,
    init_payload: &HandshakeInitPayload,
) -> Result<HybridSession> {
    let sender = &init_payload.sender_bundle;
    if !verify_identity_bundle(sender) {
        bail!("Sender identity bundle verification failed");
    }

    let eph_bytes: [u8; 32] = B64
        .decode(&init_payload.ephemeral_x25519_pub_b64)?
        .try_into()
        .map_err(|_| anyhow!("Invalid ephemeral X25519 key length"))?;
    let kem_ct_bytes = B64.decode(&init_payload.mlkem_ciphertext_b64)?;
    let sig_bytes = B64.decode(&init_payload.signature_b64)?;
    let sender_ed_bytes: [u8; 32] = B64
        .decode(&sender.ed25519_public_key_b64)?
        .try_into()
        .map_err(|_| anyhow!("Invalid sender Ed25519 key length"))?;
    let local_x_bytes: [u8; 32] = B64
        .decode(&local.bundle.x25519_public_key_b64)?
        .try_into()
        .map_err(|_| anyhow!("Invalid local X25519 key length"))?;

    let transcript = handshake_transcript(
        &sender.peer_id,
        &local.bundle.peer_id,
        &eph_bytes,
        &local_x_bytes,
        &kem_ct_bytes,
    );

    let verifying_key = VerifyingKey::from_bytes(&sender_ed_bytes)?;
    let sig = Signature::from_slice(&sig_bytes)?;
    verifying_key
        .verify(&transcript, &sig)
        .context("Handshake signature verification failed")?;

    if hex_prefix_8(&sha256(&transcript)) != init_payload.session_id {
        bail!("Handshake session ID mismatch");
    }

    let mut ss_x25519 = local
        .x_secret
        .diffie_hellman(&X25519Public::from(eph_bytes))
        .to_bytes();

    let ct_arr = Ciphertext::<MlKem768>::try_from(kem_ct_bytes.as_slice())
        .map_err(|_| anyhow!("Invalid ML-KEM-768 ciphertext length"))?;
    let mut ss_mlkem = local
        .kem_decap
        .decapsulate(&ct_arr)
        .map_err(|_| anyhow!("ML-KEM-768 decapsulation failed"))?;

    let root_key = derive_hybrid_root_key(&ss_x25519, ss_mlkem.as_slice(), &transcript);

    ss_x25519.zeroize();
    ss_mlkem.as_mut_slice().zeroize();

    Ok(HybridSession {
        session_id: init_payload.session_id.clone(),
        peer_id: sender.peer_id.clone(),
        root_key,
        tx_counter: 0,
        rx_highest_counter: -1,
    })
}

pub fn encrypt_message(
    session: &mut HybridSession,
    sender_id: &str,
    recipient_id: &str,
    plaintext: &str,
) -> Result<EncryptedMessagePayload> {
    let counter = session.tx_counter;
    session.tx_counter += 1;
    let timestamp = chrono::Utc::now().timestamp_millis();

    let mut msg_key = derive_message_key(&session.root_key, sender_id, counter);
    let mut iv = [0u8; 12];
    OsRng.fill_bytes(&mut iv);

    let aad = build_aad(&session.session_id, sender_id, recipient_id, counter, timestamp);
    let cipher = Aes256Gcm::new_from_slice(&msg_key).map_err(|_| anyhow!("AES key init failed"))?;
    let ciphertext = cipher
        .encrypt(
            Nonce::from_slice(&iv),
            Payload {
                msg: plaintext.as_bytes(),
                aad: &aad,
            },
        )
        .map_err(|_| anyhow!("AES-256-GCM encryption failed"))?;

    msg_key.zeroize();

    Ok(EncryptedMessagePayload {
        session_id: session.session_id.clone(),
        counter,
        iv_b64: B64.encode(iv),
        ciphertext_b64: B64.encode(ciphertext),
        timestamp,
    })
}

pub fn decrypt_message(
    session: &mut HybridSession,
    sender_id: &str,
    recipient_id: &str,
    payload: &EncryptedMessagePayload,
) -> Result<String> {
    // Enforce monotonic counter replay protection
    if (payload.counter as i64) <= session.rx_highest_counter {
        bail!("Replayed or out-of-order message counter rejected");
    }

    let iv = B64.decode(&payload.iv_b64)?;
    if iv.len() != 12 {
        bail!("Invalid GCM IV length");
    }
    let ciphertext = B64.decode(&payload.ciphertext_b64)?;
    let mut msg_key = derive_message_key(&session.root_key, sender_id, payload.counter);

    let aad = build_aad(
        &payload.session_id,
        sender_id,
        recipient_id,
        payload.counter,
        payload.timestamp,
    );
    let cipher = Aes256Gcm::new_from_slice(&msg_key).map_err(|_| anyhow!("AES key init failed"))?;
    let plaintext = cipher
        .decrypt(
            Nonce::from_slice(&iv),
            Payload {
                msg: &ciphertext,
                aad: &aad,
            },
        )
        .map_err(|_| anyhow!("AES-256-GCM authentication failed"))?;

    msg_key.zeroize();
    session.rx_highest_counter = payload.counter as i64;

    Ok(String::from_utf8(plaintext)?)
}

pub fn compute_safety_number(local: &IdentityBundle, peer: &IdentityBundle) -> String {
    let (first, second) = if local.peer_id <= peer.peer_id {
        (local, peer)
    } else {
        (peer, local)
    };

    let combined = format!(
        "{}{}{}{}{}{}{}{}",
        first.peer_id,
        first.ed25519_public_key_b64,
        first.x25519_public_key_b64,
        first.mlkem768_public_key_b64,
        second.peer_id,
        second.ed25519_public_key_b64,
        second.x25519_public_key_b64,
        second.mlkem768_public_key_b64
    );

    let mut digest = sha256(combined.as_bytes());
    let mut digits = String::with_capacity(60);
    for chunk in 0..12 {
        if chunk > 0 && chunk % 4 == 0 {
            digest = sha256(&digest);
        }
        let offset = (chunk % 4) * 4;
        let value = u32::from_be_bytes([
            digest[offset],
            digest[offset + 1],
            digest[offset + 2],
            digest[offset + 3],
        ]) as u64;
        digits.push_str(&format!("{:05}", value % 100_000));
    }

    digits
        .as_bytes()
        .chunks(5)
        .map(|c| std::str::from_utf8(c).unwrap())
        .collect::<Vec<_>>()
        .join(" ")
}

fn derive_hybrid_root_key(ss_x25519: &[u8], ss_mlkem: &[u8], transcript: &[u8]) -> [u8; 32] {
    let mut ikm = Vec::with_capacity(ss_x25519.len() + ss_mlkem.len());
    ikm.extend_from_slice(ss_x25519);
    ikm.extend_from_slice(ss_mlkem);

    let mut info = Vec::with_capacity(15 + transcript.len());
    info.extend_from_slice(b"hybrid-root-key");
    info.extend_from_slice(transcript);

    let hk = Hkdf::<Sha256>::new(Some(PROTOCOL_SALT), &ikm);
    let mut out = [0u8; 32];
    hk.expand(&info, &mut out).expect("valid HKDF length");
    ikm.zeroize();
    out
}

fn derive_message_key(root_key: &[u8; 32], sender_id: &str, counter: u64) -> [u8; 32] {
    let mut info = Vec::with_capacity(11 + sender_id.len() + 8);
    info.extend_from_slice(b"msg-key-v1:");
    info.extend_from_slice(sender_id.as_bytes());
    info.extend_from_slice(&counter.to_be_bytes());

    let hk = Hkdf::<Sha256>::new(Some(PROTOCOL_SALT), root_key);
    let mut out = [0u8; 32];
    hk.expand(&info, &mut out).expect("valid HKDF length");
    out
}

fn build_aad(
    session_id: &str,
    sender_id: &str,
    recipient_id: &str,
    counter: u64,
    timestamp: i64,
) -> Vec<u8> {
    format!("{session_id}|{sender_id}|{recipient_id}|{counter}|{timestamp}").into_bytes()
}

fn bundle_signature_input(
    peer_id: &str,
    display_name: &str,
    x_pub: &[u8],
    kem_pub: &[u8],
) -> Vec<u8> {
    let mut out = format!("BUNDLE|{peer_id}|{display_name}|").into_bytes();
    out.extend_from_slice(x_pub);
    out.extend_from_slice(kem_pub);
    out
}

fn handshake_transcript(
    initiator_id: &str,
    responder_id: &str,
    eph_x25519_pub: &[u8],
    peer_x25519_pub: &[u8],
    kem_ciphertext: &[u8],
) -> Vec<u8> {
    let mut out = format!("HS-INIT|{initiator_id}|{responder_id}|").into_bytes();
    out.extend_from_slice(eph_x25519_pub);
    out.extend_from_slice(peer_x25519_pub);
    out.extend_from_slice(kem_ciphertext);
    out
}

fn sha256(input: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(input);
    hasher.finalize().into()
}

fn hex_prefix_8(bytes: &[u8]) -> String {
    bytes.iter().take(8).map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identity_bundle_signs_and_verifies() {
        let alice = generate_local_identity("Alice");
        assert!(verify_identity_bundle(&alice.bundle));

        let mut tampered = alice.bundle.clone();
        tampered.display_name = "Mallory".to_string();
        assert!(!verify_identity_bundle(&tampered));
    }

    #[test]
    fn hybrid_handshake_and_bidirectional_encryption() {
        let alice = generate_local_identity("Alice");
        let bob = generate_local_identity("Bob");

        let (hs_init, mut alice_session) = initiate_handshake(&alice, &bob.bundle).unwrap();
        let mut bob_session = accept_handshake(&bob, &hs_init).unwrap();

        assert_eq!(alice_session.session_id, bob_session.session_id);
        assert_eq!(alice_session.root_key, bob_session.root_key);

        let enc = encrypt_message(
            &mut alice_session,
            &alice.bundle.peer_id,
            &bob.bundle.peer_id,
            "Hello from Linux Rust!",
        )
        .unwrap();
        let dec = decrypt_message(
            &mut bob_session,
            &alice.bundle.peer_id,
            &bob.bundle.peer_id,
            &enc,
        )
        .unwrap();
        assert_eq!(dec, "Hello from Linux Rust!");

        // Replay must be rejected
        assert!(decrypt_message(
            &mut bob_session,
            &alice.bundle.peer_id,
            &bob.bundle.peer_id,
            &enc,
        )
        .is_err());
    }

    #[test]
    fn safety_number_is_symmetric() {
        let alice = generate_local_identity("Alice");
        let bob = generate_local_identity("Bob");
        assert_eq!(
            compute_safety_number(&alice.bundle, &bob.bundle),
            compute_safety_number(&bob.bundle, &alice.bundle)
        );
    }
}
