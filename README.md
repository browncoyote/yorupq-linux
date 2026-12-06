# yorupq-linux

YoruPQ is a native Linux desktop messenger that uses post-quantum hybrid end-to-end encryption.
It connects to a YoruPQ WebSocket relay compatible with the Android client.

## Installation

### Option 1: Download the Linux binary

The GitHub Actions workflow builds a 64-bit Linux executable on pushes to `main` or `master`.

1. Open the repository's **Actions** tab.
2. Select **Build Linux Binary**.
3. Open a successful run and download **yorupq-linux-x86_64**.
4. Extract the artifact and make the executable runnable:

```bash
unzip yorupq-linux-x86_64.zip
chmod +x yorupq-linux
./yorupq-linux
```

The artifact may be wrapped in an additional ZIP depending on GitHub's download interface.
If the executable is downloaded under a different name, rename it to `yorupq-linux`.

To install it for all users:

```bash
sudo install -m 0755 yorupq-linux /usr/local/bin/yorupq-linux
yorupq-linux
```

### Option 2: Build from source

#### 1. Install Rust

Use the latest stable Rust toolchain:

```bash
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
source "$HOME/.cargo/env"
rustup default stable
```

#### 2. Install Linux GUI dependencies

**Debian/Ubuntu**

```bash
sudo apt-get update
sudo apt-get install -y \
  build-essential \
  pkg-config \
  libfontconfig1-dev \
  libxkbcommon-dev \
  libwayland-dev \
  libgl-dev \
  libgtk-3-dev
```

**Fedora**

```bash
sudo dnf install -y gcc gcc-c++ pkgconf-pkg-config fontconfig-devel libxkbcommon-devel wayland-devel mesa-libGL-devel gtk3-devel
```

**Arch Linux**

```bash
sudo pacman -S --needed base-devel pkgconf fontconfig libxkbcommon wayland mesa gtk3
```

Package names may vary on other distributions. The application requires a working
X11 or Wayland desktop session, OpenGL/graphics drivers, and a C/C++ build toolchain.

#### 3. Clone and build

```bash
git clone https://github.com/browncoyote/yorupq-linux.git
cd yorupq-linux
cargo test
cargo build --release
```

Run the release build:

```bash
./target/release/yorupq-linux
```

To make the command available system-wide:

```bash
sudo install -m 0755 target/release/yorupq-linux /usr/local/bin/yorupq-linux
yorupq-linux
```

For development runs, use `cargo run` instead of `cargo build --release`.

## Starting and connecting

Launch YoruPQ in a graphical desktop session. Enter a display name and provide a
relay WebSocket URL in `wss://` or `ws://` format, then select **Generate Keys & Connect**.

For a relay running on the same machine, use:

```text
ws://127.0.0.1:8765
```

The YoruPQ relay server is not included in this repository. The relay must be running
and reachable from both chat clients before a connection can be established.

## Troubleshooting

- **Missing `gl` or Wayland/X11 libraries:** install the GUI development packages listed above.
- **`cargo` is not found:** reload your shell or run `source "$HOME/.cargo/env"`.
- **No relay connection:** verify the URL, relay status, and firewall rules, and use `wss://`
  for a publicly hosted TLS relay.
- **The window does not open:** ensure the terminal session has a graphical display and that
  OpenGL and graphics drivers are available.
