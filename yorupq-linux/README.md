# YoruPQ for Linux (Rust)

Native Linux desktop client for **YoruPQ**, styled in **Tokyo Night** using `eframe`/`egui` and **100% wire-compatible** with the YoruPQ Android APK over the same WebSocket relay (`wss://your-relay.example.com`).

## Cryptography
- **Post-Quantum KEM:** `ML-KEM-768` (NIST FIPS 203 via `ml-kem`)
- **Classical ECDH:** `X25519` (`x25519-dalek`)
- **Identity Signatures:** `Ed25519` (`ed25519-dalek`)
- **Key Derivation:** `HKDF-SHA256` combining X25519 + ML-KEM-768 shared secrets
- **Message Cipher:** `AES-256-GCM` with AAD binding + strict monotonic counter replay protection

## Building on Linux

Install system GUI dependencies (Debian/Ubuntu):
```bash
sudo apt-get install -y libxkbcommon-dev libwayland-dev libgl-dev libgtk-3-dev pkg-config
```

Run tests and launch:
```bash
cargo test
cargo run --release
```

Or push to GitHub and download the compiled `yorupq-linux` binary from **Actions → Build Linux Binary**.
