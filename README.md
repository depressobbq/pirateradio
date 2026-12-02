# 🏴‍☠️ Pirate Radio

> **Decentralized, Resilient Peer-to-Peer Communication & Multi-Domain Static Hosting Engine**

[![Rust](https://img.shields.io/badge/rust-1.75%2B-orange.svg)](https://www.rust-lang.org)
[![License: GPL v3](https://img.shields.io/badge/License-GPLv3-blue.svg)](LICENSE)
[![Platform](https://img.shields.io/badge/platform-Linux%20%7C%20macOS%20%7C%20Windows-lightgrey.svg)]()
[![WebRTC](https://img.shields.io/badge/WebRTC-Opus%20%7C%20VP8%20%7C%201080p-brightgreen.svg)]()
[![STUN](https://img.shields.io/badge/STUN-RFC%205389%20Reflector-blueviolet.svg)]()

**Pirate Radio** is an autonomous, peer-to-peer network node written in Rust that provides censorship-resistant communications, multi-domain static web hosting, full-fidelity WebRTC voice/video mesh channels, and offline sneakernet synchronization. It operates with zero mandatory cloud relays, central authorities, or tracking intermediaries.

---

## Architecture Overview

```mermaid
flowchart TD
    subgraph Client ["Client Browser Interface"]
        UI["Swarm Spaces UI & Domains Explorer"]
        RTC_ENGINE["WebRTC Mesh & Media Engine"]
        CROPPING["Interactive Image Cropper & Adjuster"]
    end

    subgraph Node ["Pirate Radio Node (Rust / Axum)"]
        GATEWAY["HTTP / WebSocket Gateway"]
        STUN["RFC 5389 STUN Server (UDP 3478)"]
        PNS_REG["Pirate Name System (PNS)"]
        SYNC_ENGINE["DHT / Gossip & Vector Clock Engine"]
        SNEAK["Sneakernet USB Worker"]
        VAULT[("SQLite Vault & BLAKE3 Store")]
    end

    subgraph Network ["Decentralized Swarm & Mesh"]
        PEER1["Peer Node 1"]
        PEER2["Peer Node 2"]
        PEER3["Peer Node 3"]
    end

    UI --> GATEWAY
    RTC_ENGINE <--> STUN
    RTC_ENGINE <--> PEER1
    RTC_ENGINE <--> PEER2
    GATEWAY --> VAULT
    GATEWAY --> PNS_REG
    SYNC_ENGINE <--> PEER1
    SYNC_ENGINE <--> PEER2
    SYNC_ENGINE <--> PEER3
    SNEAK <--> VAULT
```

---

## Key Capabilities

### 1. Swarm Spaces (Text, Roles & Moderation)
- **Hierarchical Governance**: Spaces are sovereign communities owned by their creator. The creator defines roles with color tags, administrative flags (`is_admin`, `can_moderate`, `can_post`), and position order.
- **Moderation Audit Log**: Actions (bans, mutes, message deletions) are cryptographically stored and enforced by the hosting node.
- **Built-in Automaton**: An integrated `@RadioBot` automaton handles interactive commands directly within channels:
  - `!help`: Lists available bot capabilities.
  - `!roll <NdS>`: Cryptographic dice roller (e.g. `!roll 2d6`, `!roll 1d20`).
  - `!coin`: Cryptographic coin toss.
  - `!poll Question | Opt1 | Opt2`: Creates instant interactive polls.
  - `!stats`: Real-time node telemetry snapshot.
- **Webhook Integration**: External bots, CI/CD pipelines, and alerting tools can post directly to any channel via signed HTTP webhooks.

### 2. P2P WebRTC Mesh Voice, Video & Display Sharing
- **Full Mesh Architecture**: Audio and video streams route directly peer-to-peer over UDP without traversing a media relay or SFU server.
- **Native Opus Codec**:
  - Sample rates from **16 kHz (Low Bandwidth)** to **48 kHz (Full HD)** up to **96 kHz (Audiophile Lossless)**.
  - Bitrate scaling from **24 kbps** up to **510 kbps** constant bitrate (CBR) stereo with disabled discontinuous transmission (`usedtx=0`) for music sharing.
- **1080p Video & 60fps Display Sharing**:
  - Full HD camera streams (`1920×1080` @ 30fps) with adaptive fallback.
  - Screen capture via `navigator.mediaDevices.getDisplayMedia` with dedicated compatibility for **KDE Plasma 6 (Wayland)**, **CachyOS**, **GNOME Wayland**, **X11**, **Windows**, and **macOS**.
  - Host system/tab audio capture with graceful fallback if the display portal denies audio.
- **Adaptive Bitrate (ABR) & Dynamic Scaling**:
  - Continually computes round-trip latency (RTT) and packet loss via `RTCPeerConnection.getStats()`.
  - Automatically scales resolution (`scaleResolutionDownBy`) and audio/video bitrate per peer during network congestion, restoring full fidelity when conditions stabilize.
- **Voice Filters & Camera Controls**:
  - Web Audio API Equalizer: Bass Boost, Comms Radio, Podcast Warmth, Crisp Treble, and Gain control.
  - Video appearance filters: Real-time brightness, contrast, saturation, and mirror toggles.
- **Self-Healing Host Hopping / Failover**:
  - Peers elect a coordinator via lexicographical ordering.
  - If a coordinator or peer drops out, remaining peers automatically elect the next coordinator without interrupting audio/video streams.

### 3. Pirate Name System (PNS) & Multi-Domain Static Hosting
- **Proof-of-Work Registration**: Human-readable handles (e.g. `alice`) and domains (e.g. `retro-arcade`) are claimed via client-side Proof-of-Work mining, preventing squatting and Sybil floods without a central registry.
- **Multi-Domain Directory Watcher**: Point a directory in `site_in/<domain-name>` and the node automatically indexes files, computes BLAKE3 content-addressed hashes, generates directory manifests, and serves static multi-file websites through the gateway.
- **Immutable Content Addressed Blobs**: Static assets (HTML, CSS, JS, ROMs, images) are stored and deduplicated using BLAKE3 hashes.

### 4. Interactive Image Cropper & Framing System
- Interactive HTML5 canvas modal intercepts file uploads for user avatars, space icons, space banners, and chat wallpapers.
- Offers free-drag panning, mouse wheel and slider zoom (0.1× to 4.0×), 90° rotation, and aspect ratio guide masks (1:1 circle, 3:1 banner, 16:9 wallpaper).
- High-resolution rendering to offscreen canvas before hashing and vault storage.

### 5. Built-in RFC 5389 STUN Server
- Runs an embedded UDP STUN reflector on port `3478` (configurable).
- Enables NAT traversal and public endpoint reflection for WebRTC peer candidates without reliance on third-party STUN providers.

### 6. Sneakernet USB Air-Gap Transfer
- In disconnected or hostile network environments, nodes synchronize state and replicated bundles via portable media (USB drives, SD cards) placed into `radio_in` and `radio_out` directories.

### 7. Pirate Bridge: Stateless P2P LAN Game & Service Forwarding
- **Zero VPN / Zero Port Forwarding**: Pipe arbitrary local TCP/UDP game servers and services (SSH, VNC, co-op LAN servers) directly across the decentralized encrypted mesh to any PNS-named friend without port forwarding.
- **Config.toml Headless Bootstrapping**: Dedicated game servers and headless nodes can configure persistent bridges directly in `config.toml`. Tunnels and exposed services re-establish automatically on daemon load without requiring the web UI.
- **Public Ingress Game Relay**: A public VPS or cloud node can bind `0.0.0.0:port` via `[[bridge.tunnels]]` or `--bridge-relay`, allowing regular internet players using vanilla game clients to connect to the relay while all traffic is securely forwarded over the Pirate Radio mesh to a friend hosting on a private residential connection.
- **Host / Expose Service**: Expose local game or server ports (e.g. `127.0.0.1:25565`) with granular friend access control lists (`["*"]` for public/any friend or `["alice", "bob"]`).
- **Client Bridge Tunnels**: Bind a local listener port (e.g. `127.0.0.1:25565`) that frames and streams local socket connections into stateless mesh packets (`TransportEvent::BridgeData`) targeted at a friend's PNS handle and remote port.
- **CLI Automation**: Support for quick command-line parameters: `--bridge-expose <port|name:port>`, `--bridge-tunnel <local_port:target_handle:target_port>`, and `--bridge-relay <public_port:target_handle:target_port>`.
- **Stateless & Pluggable Transport**: Built directly into the `TransportEvent` envelope over the pluggable `TransportAdapter` trait (shipping with TCP mesh framing, UDP LAN discovery, and Sneakernet air-gap bundles).


### 8. Sovereign-Grade Free Personalization & Expressive Chat
- **In-Place Anti-Spam Reactions**: Message reactions appear as compact interactive badge pills directly under messages with user attribution counts (`👍 1`, `🔥 3`), toggleable on click with quick reaction buttons and contextual menus—never spamming the chat stream.
- **Custom Badge Fonts**: Upload and content-address custom fonts (`.ttf`, `.otf`, `.woff`, `.woff2`) into the vault to style your name badge and handle across messages and member rosters with dynamic `@font-face` injection.
- **Animated Name Badges**: Six GPU-accelerated name badge animations: Rainbow Wave (`anim-rainbow`), Celestial Glow (`anim-glow`), Pirate Hellfire (`anim-flame`), Cyber Glitch (`anim-glitch`), Golden Shimmer (`anim-shimmer`), and Sovereign Gold (`anim-gold`) with real-time live preview.
- **Unlimited Server Emojis & Shortcodes**: Upload custom server emojis with `:shortcode:` syntax and zero limits, stored sovereignly on the content-addressed block layer.
- **Shared Snap-In GIF Library**: Decentralized cross-server animated GIF directory with live search, custom categorization, quick insertion, and instant playback directly from the composer bar.

### 9. Compiled-In Peer-Hosted Application Suite (`src/apps/`)
Every Pirate Radio node ships with a modular suite of peer-hosted web services cleanly separated from the pure P2P gateway (`src/gateway.rs`). All application state is persisted locally in the SQLite vault as Ed25519-signed `AppRecord` entries and BLAKE3 content-addressed blocks, replicating automatically across peers over the mesh:

| App | Route | Category | Highlights |
|---|---|---|---|
| **Swarm Spaces** | `/spaces` | Communities & Voice | Encrypted P2P servers, text channels, roles, bots, WebRTC voice/video & DMs |
| **Tortuga** | `/#tortuga` | Microblogging | Sovereign town-square dispatches & signed public posts |
| **The Plank** | `/#plank` | LAN Bridge | Zero-port-forward P2P game hosting & TCP service tunnels |
| **PirateForge** | `/apps/forge` | Code Hosting | BLAKE3 source repos, file trees, commits, issues & stars |
| **PirateTube** | `/apps/tube` | Video Platform | Content-addressed video uploads, HTTP Range streaming, subscriptions, likes & comments |
| **PirateLive** | `/apps/live` | Live Streaming | WebRTC camera/screen live streaming, channel subscriptions & signed live chat |
| **Rotten Barnacles** | `/apps/tomatoes` | Reviews & Ratings | 100% peer-critiqued reviews & pirate ratings for movies, shows, games & music (zero paid shills) |
| **TreasureStash** | `/apps/stash` | File Sharing | BLAKE3 content-addressed file sharing, one-click seeder pinning & direct downloads |
| **The Cove** | `/apps/cove` | Community Forums | Community boards (`c/boards`), upvotes/downvotes & nested threaded comments |
| **PiratePedia** | `/apps/wiki` | Encyclopedia | Collaborative Markdown articles, `[[Wiki Links]]` & full signed edit history |
| **SoundWave** | `/apps/sound` | Music & Audio | Peer-hosted audio & music streaming, cover art & timestamped comments |
| **DeadDrop** | `/apps/paste` | Text & Code Drops | Signed code/text snippets, unlisted direct links, TTL expiry & raw `curl` endpoints |
| **Filters & Algorithm** | `/apps/curation` | Sovereign Curation | Local-only NSFW/spam/keyword filters, collaborative peer tags, pre-use per-user blocking & one-click algorithm weight reset |
---

## Quickstart

### Prerequisites
- **Rust 1.75+** (`curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh`)
- **Git**
- Modern Web Browser (Chromium / Chrome, Firefox, Brave, Safari)

### Building from Source

```bash
# Clone the repository
git clone https://github.com/depressobbq/pirateradio.git
cd pirateradio

# Build optimized release binary
cargo build --release

# Run unit and integration tests
cargo test --workspace
```

### One-Command Quick Start

```bash
# 1. Start a local node (Linux/macOS: ./start.sh · Windows: .\start.ps1 or start.bat)
./start.sh

# 2. Join a friend's network right out of the gate (supports IP:PORT, DNS hostnames, or pirate:// links)
./start.sh --join seed.example.org:9001

# 3. Host an anonymous public P2P transport relay (zero personal identity; auto-detects WAN IP via STUN)
./start.sh --public --anonymous

# 4. Host an anonymous public relay + read-only public web portal on port 8080 (requires --anonymous)
./start.sh --public --anonymous --public-gateway
```

> **Tip for Network Hosts:** Add your public node address to `[seeds] bootstrap_nodes` in `config.toml` before sharing your fork, and anyone who clones and runs `./start.sh` (or `.\start.ps1`) will join your mesh automatically with zero flags. See `Dockerfile` and `deploy/pirate-radio.service` for one-command VPS / container deployments.

Once started, open your browser at:
- **Swarm Spaces (Interactive Onboarding, Multi-Device Linking & Sign In/Out)**: `http://127.0.0.1:8080/`
  - On first launch, Swarm Spaces walks you through creating a sovereign handle, backing up your 24-word BIP-39 recovery phrase, linking a phone/secondary device via zero-trust delegated certificates (with 6-digit SAS verification and optional 1h/24h/7d expiry), or signing in with an existing key.
  - All P2P TCP mesh links use forward-secret X25519 + BLAKE3-AEAD transport encryption, and Direct Messages are end-to-end encrypted (`e2ee:v1:`) per recipient device key.
- **App Portal & Global Cross-App Search**: `http://127.0.0.1:8080/portal`
- **Vault Storage, Pinning & Sneakernet Manager**: `http://127.0.0.1:8080/storage`

---

## Command-Line Options

```
Usage: pirate-radio [OPTIONS]

Options:
  --join <ADDR[,ADDR...]>       Join one or more peers (IP:PORT, domain:PORT, or pirate://...)
  --bootstrap <ADDR>            Alias for --join
  --public                      Run as a public discovery & relay node (auto-detects public IP via STUN)
  --public-addr <HOST[:PORT]>   Override advertised public IP/domain (defaults port to --tcp-port)
  --anonymous                   Run as an anonymous transport/relay node (ephemeral key, zero personal identity)
  --public-gateway              Expose read-only HTTP web portal on 0.0.0.0 (REQUIRES --anonymous)
  --cli-wizard                  Use interactive terminal wizard instead of Swarm Spaces web onboarding
  --port <PORT>                 HTTP gateway bind port [default: 8080]
  --tcp-port <PORT>             P2P TCP mesh listener port [default: 9001]
  --udp-port <PORT>             UDP LAN discovery beacon port [default: 9999]
  --stun-port <PORT>            UDP STUN reflector port [default: 3478]
  --db <PATH>                   SQLite vault file path [default: pirate_node_vault.db]
  --identity <PATH>             Ed25519 identity key file [default: node_identity.key]
  --bridge-expose <SPEC>        Expose local port (<port> or <name>:<port>)
  --bridge-tunnel <SPEC>        Local bridge tunnel (<local_port>:<handle>[:<target_port>])
  --bridge-relay <SPEC>         Public 0.0.0.0 bridge relay (<port>:<handle>[:<target_port>])
  --kiss <ADDR|DEV>             Attach KISS TNC / LoRa RNode / Reticulum / Bluetooth RFCOMM
  --meshtastic <HOST:4403>      Attach Meshtastic LoRa mesh node (native 0x94 0xC3 stream)
  --modem <ADDR>                Attach Hayes AT Dial-Up POTS modem (--modem-dial NUM or --modem-answer)
  --pipe-transport <CMD>        Attach external KISS/PRLP plugin script via stdin/stdout
  -h, --help                    Print help
```

---

## Audio & Video Codec Specifications

| Capability | Specification | Details |
|---|---|---|
| **Audio Codec** | Opus (RFC 6716) | Stereo / Mono, 48 kHz default (16 kHz to 96 kHz configurable) |
| **Audio Bitrates** | 24 kbps – 510 kbps | Dynamic ABR scaling down to 24 kbps; Hi-Fi music mode at 510 kbps |
| **Audio Processing** | Web Audio API Graph | Echo cancellation, noise suppression, auto-gain, parametric biquad EQ |
| **Video Codec** | VP8 / H.264 | 1080p Full HD ceiling (`1920×1080`), adaptive fallback to 720p / 360p |
| **Screen Sharing** | `getDisplayMedia` | Full 60fps display/window streaming with Wayland PipeWire / KDE fallback |
| **NAT Traversal** | RFC 5389 STUN | Embedded UDP reflector on `0.0.0.0:3478` with Google STUN fallbacks |

---

## REST API Reference

| Endpoint | Method | Description |
|---|---|---|
| `/api/profile` | `GET` | Fetches sovereign profile for the active node |
| `/api/profile/update` | `POST` | Updates handle, avatar, bio, and custom status |
| `/api/spaces` | `GET` | Returns all joined spaces, channels, roles, and members |
| `/api/spaces/create` | `POST` | Creates a new space with customized theme and icon |
| `/api/spaces/update` | `POST` | Updates space metadata, theme, and chat wallpapers |
| `/api/spaces/channel/create` | `POST` | Creates a text or voice channel |
| `/api/spaces/roles/create` | `POST` | Creates a new role in a space |
| `/api/spaces/roles/assign` | `POST` | Assigns a member to a space role |
| `/api/spaces/bundle/:id` | `GET` | Exports complete space bundle for replication |
| `/api/spaces/join` | `POST` | Replicates and joins a space from a remote peer |
| `/api/spaces/discover` | `GET` | Queries announced public spaces across network pool |
| `/api/call/signal` | `POST` | Ingests WebRTC mesh signaling messages (offer, answer, candidate) |
| `/api/call/poll` | `GET` | Polls room-isolated WebRTC signaling messages |
| `/api/upload/image` | `POST` | Uploads and validates PNG, JPEG, GIF, WebP, or SVG assets |
| `/blob/:cid` | `GET` | Retrieves raw content-addressed binary asset by BLAKE3 hash |
| `/pns/:name` | `GET` | Resolves PNS name and serves multi-file static site |

---

## Testing & Quality Assurance

Pirate Radio maintains rigorous test coverage with zero compiler warnings:

```bash
# Run all workspace unit & integration tests (including 4-node mesh & HTTP load stress tests)
cargo test --workspace

# Run linter
cargo clippy --workspace --all-targets -- -D warnings

# Run live multi-node release stress test (UDP auto-discovery, 12-app load, cross-node sync & BLAKE3 transfer)
cargo build --release
python3 scripts/stress_test.py --nodes 3 --workers 18 --rounds 6
```

---

## License

Licensed under the **GNU General Public License v3.0 or later** ([LICENSE](LICENSE) or https://www.gnu.org/licenses/gpl-3.0.en.html).
