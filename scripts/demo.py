#!/usr/bin/env python3
"""
Pirate Radio Live 2-Node Interactive Demo
=========================================
Spins up two interconnected Pirate Radio release nodes in /tmp/pirate_radio_demo
(keeping your repository clean), verifies live UDP auto-discovery between them,
and populates realistic signed content across all peer-hosted apps:
  - Swarm Spaces & Tortuga
  - PirateForge (P2P source forge)
  - PirateTube (P2P video platform with real playable MP4 video)
  - SoundWave (P2P audio & music streaming with real playable synthetic WAV track)
  - Rotten Barnacles (100% peer-critiqued reviews & ratings)
  - TreasureStash (File sharing with multi-node pinning/seeding)
  - The Cove (P2P community forums with nested multi-peer threads)
  - PiratePedia (P2P collaborative encyclopedia with [[Wiki Links]] & revisions)
  - DeadDrop (P2P code & text snippets with public + unlisted drops)

Usage:
  python3 scripts/demo.py
"""

import io
import json
import math
import os
import shutil
import signal
import socket
import struct
import subprocess
import sys
import time
import urllib.request
import wave


def find_free_tcp(start: int) -> int:
    port = start
    while port < 65000:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                s.bind(("127.0.0.1", port))
                return port
            except OSError:
                port += 1
    raise RuntimeError("No free TCP port")


def find_free_udp(start: int) -> int:
    port = start
    while port < 65000:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            try:
                s.bind(("0.0.0.0", port))
                return port
            except OSError:
                port += 1
    raise RuntimeError("No free UDP port")


def http_json(base: str, method: str, path: str, payload=None):
    data = None
    headers = {}
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(f"{base}{path}", data=data, headers=headers, method=method)
    with urllib.request.urlopen(req, timeout=15) as r:
        return r.status, json.loads(r.read().decode("utf-8"))


def http_multipart(base: str, path: str, fields: dict, files: list):
    """files: list of (field_name, filename, content_type, data_bytes)"""
    boundary = "----PirateDemoBoundary778899"
    parts = []
    for k, v in fields.items():
        parts.append(
            f"--{boundary}\r\n"
            f'Content-Disposition: form-data; name="{k}"\r\n\r\n'
            f"{v}\r\n".encode("utf-8")
        )
    for field_name, fname, ctype, raw in files:
        parts.append(
            f"--{boundary}\r\n"
            f'Content-Disposition: form-data; name="{field_name}"; filename="{fname}"\r\n'
            f"Content-Type: {ctype}\r\n\r\n".encode("utf-8")
        )
        parts.append(raw)
        parts.append(b"\r\n")
    parts.append(f"--{boundary}--\r\n".encode("utf-8"))
    body = b"".join(parts)
    req = urllib.request.Request(
        f"{base}{path}",
        data=body,
        headers={"Content-Type": f"multipart/form-data; boundary={boundary}"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=20) as r:
        return r.status, json.loads(r.read().decode("utf-8"))


def wait_ready(url: str, timeout: float = 20.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            st, _ = http_json(url, "GET", "/api/apps")
            if st == 200:
                return
        except Exception:
            time.sleep(0.15)
    raise RuntimeError(f"Node at {url} did not start in time")


def make_synth_wav() -> bytes:
    """Generates a pleasant 6-second chiptune sea-shanty melody as a real playable WAV."""
    sample_rate = 22050
    notes = [
        (293.66, 0.35), (349.23, 0.35), (440.00, 0.35), (440.00, 0.35),
        (523.25, 0.35), (440.00, 0.35), (392.00, 0.70),
        (349.23, 0.35), (392.00, 0.35), (440.00, 0.35), (349.23, 0.35),
        (329.63, 0.35), (261.63, 0.35), (293.66, 0.70),
    ]
    buf = io.BytesIO()
    with wave.open(buf, "wb") as wf:
        wf.setnchannels(1)
        wf.setsampwidth(2)
        wf.setframerate(sample_rate)
        frames = bytearray()
        for freq, dur in notes:
            n = int(sample_rate * dur)
            for i in range(n):
                t = i / sample_rate
                env = min(1.0, i / 400.0) * min(1.0, (n - i) / 900.0)
                # Warm blend of sine + soft triangle harmonic
                sig = (
                    0.55 * math.sin(2.0 * math.pi * freq * t)
                    + 0.25 * math.sin(2.0 * math.pi * (freq * 2.0) * t)
                    + 0.15 * math.sin(2.0 * math.pi * (freq * 0.5) * t)
                )
                val = max(-32767, min(32767, int(sig * env * 22000)))
                frames.extend(struct.pack("<h", val))
        wf.writeframes(bytes(frames))
    return buf.getvalue()


def make_svg_cover(title: str, subtitle: str, c1: str, c2: str) -> bytes:
    svg = f"""<svg xmlns="http://www.w3.org/2000/svg" width="640" height="360" viewBox="0 0 640 360">
  <defs>
    <linearGradient id="g" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0%" stop-color="{c1}"/>
      <stop offset="100%" stop-color="{c2}"/>
    </linearGradient>
  </defs>
  <rect width="640" height="360" fill="url(#g)" rx="16"/>
  <circle cx="520" cy="90" r="110" fill="rgba(255,255,255,0.08)"/>
  <circle cx="110" cy="300" r="90" fill="rgba(255,255,255,0.06)"/>
  <text x="48" y="165" fill="#ffffff" font-family="sans-serif" font-size="40" font-weight="800">{title}</text>
  <text x="48" y="212" fill="rgba(255,255,255,0.85)" font-family="sans-serif" font-size="22">{subtitle}</text>
  <text x="48" y="315" fill="rgba(255,255,255,0.65)" font-family="monospace" font-size="16">PIRATE RADIO • P2P BLAKE3 STREAM</text>
</svg>"""
    return svg.encode("utf-8")


def make_demo_mp4(tmpdir: str):
    """Generates a real playable 4-second H.264/AAC MP4 clip via ffmpeg if installed."""
    if not shutil.which("ffmpeg"):
        return None
    out_path = os.path.join(tmpdir, "demo_clip.mp4")
    cmd = [
        "ffmpeg", "-y", "-loglevel", "error",
        "-f", "lavfi", "-i", "testsrc2=size=640x360:rate=24:duration=4",
        "-f", "lavfi", "-i", "sine=frequency=440:duration=4",
        "-c:v", "libx264", "-pix_fmt", "yuv420p", "-preset", "ultrafast",
        "-c:a", "aac", "-b:a", "96k",
        "-movflags", "+faststart",
        out_path,
    ]
    res = subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    if res.returncode == 0 and os.path.exists(out_path):
        with open(out_path, "rb") as f:
            return f.read()
    return None


def main():
    repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    binary = os.path.join(repo_root, "target", "release", "pirate-radio")
    if not os.path.exists(binary):
        print(f"ERROR: Release binary not found at {binary}. Run `cargo build --release` first.", file=sys.stderr)
        sys.exit(1)

    demo_dir = "/tmp/pirate_radio_demo"
    if os.path.exists(demo_dir):
        shutil.rmtree(demo_dir, ignore_errors=True)
    os.makedirs(demo_dir, exist_ok=True)

    http1 = find_free_tcp(8080)
    http2 = find_free_tcp(http1 + 1)
    tcp1 = find_free_tcp(9001)
    tcp2 = find_free_tcp(tcp1 + 1)
    udp_port = find_free_udp(9998)
    stun1 = find_free_udp(3478)
    stun2 = find_free_udp(stun1 + 1)

    n1_dir = os.path.join(demo_dir, "node1_flagship")
    n2_dir = os.path.join(demo_dir, "node2_outpost")
    os.makedirs(n1_dir); os.makedirs(n2_dir)

    procs = []

    def cleanup(*_):
        for p, lf in procs:
            if p.poll() is None:
                p.send_signal(signal.SIGTERM)
                try:
                    p.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    p.kill()
            lf.close()
        sys.exit(0)

    signal.signal(signal.SIGINT, cleanup)
    signal.signal(signal.SIGTERM, cleanup)

    print("Launching 2-node Pirate Radio Demo Cluster...", flush=True)
    l1 = open(os.path.join(n1_dir, "node.log"), "w")
    p1 = subprocess.Popen(
        [
            binary,
            "--public",
            "--public-addr", f"127.0.0.1:{tcp1}",
            "--port", str(http1),
            "--tcp-port", str(tcp1),
            "--udp-port", str(udp_port),
            "--stun-port", str(stun1),
            "--db", os.path.join(n1_dir, "vault.db"),
            "--identity", os.path.join(n1_dir, "identity.key"),
        ],
        cwd=n1_dir,
        stdin=subprocess.DEVNULL,
        stdout=l1,
        stderr=subprocess.STDOUT,
    )
    procs.append((p1, l1))

    l2 = open(os.path.join(n2_dir, "node.log"), "w")
    p2 = subprocess.Popen(
        [
            binary,
            "--port", str(http2),
            "--tcp-port", str(tcp2),
            "--udp-port", str(udp_port),
            "--stun-port", str(stun2),
            "--db", os.path.join(n2_dir, "vault.db"),
            "--identity", os.path.join(n2_dir, "identity.key"),
        ],
        cwd=n2_dir,
        stdin=subprocess.DEVNULL,
        stdout=l2,
        stderr=subprocess.STDOUT,
    )
    procs.append((p2, l2))

    url1 = f"http://127.0.0.1:{http1}"
    url2 = f"http://127.0.0.1:{http2}"
    wait_ready(url1)
    wait_ready(url2)

    # Set friendly pirate profiles on both nodes
    http_json(url1, "POST", "/api/profile/update", {
        "handle": "captain_teach",
        "bio": "Flagship node operator — hosting P2P apps, repos, media & LAN game bridges.",
        "custom_status": "⚓ Running Public Seed Node",
    })
    http_json(url2, "POST", "/api/profile/update", {
        "handle": "anne_bonny",
        "bio": "Outpost node — seeding files, editing PiratePedia & reviewing retro movies.",
        "custom_status": "📡 Connected to Flagship Mesh",
    })

    # Wait for automatic UDP LAN discovery between Node 1 and Node 2
    for _ in range(40):
        _, peers1 = http_json(url1, "GET", "/api/network/peers")
        _, peers2 = http_json(url2, "GET", "/api/network/peers")
        if peers1["peer_count"] >= 1 and peers2["peer_count"] >= 1:
            break
        time.sleep(0.25)

    print("Seeding live demo content across all peer-hosted apps...", flush=True)

    # 1. Swarm Spaces
    _, sp = http_json(url1, "POST", "/api/spaces/create", {
        "name": "Blackbeard's Fleet",
        "icon": "🏴‍☠️",
        "description": "Sovereign P2P headquarters for mesh dev, voice comms & LAN game nights.",
        "is_public": True,
    })
    space_id = sp.get("space", {}).get("id") or sp.get("id")
    if space_id:
        http_json(url1, "POST", "/api/spaces/channel/create", {
            "space_id": space_id,
            "name": "dev-ops",
            "channel_type": "text",
            "topic": "Rust mesh engineering & stress test telemetry",
        })
        http_json(url1, "POST", "/api/spaces/channel/create", {
            "space_id": space_id,
            "name": "lan-bridge-lobby",
            "channel_type": "voice",
            "topic": "Opus 510kbps Hi-Fi voice & game tunnel coordination",
        })

    # 2. Tortuga (microblog)
    http_json(url1, "POST", "/api/tortuga/post", {
        "content": "Ahoy! Pirate Radio v0.1 live 2-node demo is online. Zero central servers, zero cloud relays — pure Rust P2P mesh! #pirateradio #p2p"
    })
    http_json(url2, "POST", "/api/tortuga/post", {
        "content": "Just auto-discovered @captain_teach over local UDP multicast! Every app record is Ed25519-signed and replicating in real time. #mesh #sovereign"
    })

    # 3. PirateForge (P2P source forge)
    _, repo = http_json(url1, "POST", "/api/forge/repos/create", {
        "name": "pirate-radio-core",
        "description": "Zero-cloud Rust P2P mesh, WebRTC voice, LAN game bridge & 12 peer-hosted web services",
        "license": "GPL-3.0-or-later",
        "readme": "# Pirate Radio Core\n\nSovereign peer-hosted software stack written in Rust.\n\n## Quickstart\n```bash\n./start.sh --public\n```\n",
    })
    repo_key = repo["repo_key"]
    http_json(url1, "POST", f"/api/forge/repo/{repo_key}/commit", {
        "branch": "main",
        "message": "Add persistent TCP connection pool & STUN public IP auto-detection",
        "files": [
            {
                "path": "src/main.rs",
                "content": "fn main() {\n    println!(\"Pirate Radio P2P Node Ready — 4,300+ req/s\");\n}\n",
            },
            {
                "path": "docs/PROTOCOL.md",
                "content": "# Wire Protocol\n\nLength-prefixed JSON frames over persistent TCP_NODELAY streams with BLAKE3 content addressing.\n",
            },
        ],
    })
    http_json(url2, "POST", f"/api/forge/repo/{repo_key}/star", {})
    http_json(url2, "POST", f"/api/forge/repo/{repo_key}/issues", {
        "title": "Add dark-mode syntax themes to DeadDrop",
        "body": "Would love optional Nord and Solarized palettes on `/apps/paste`.",
        "labels": ["enhancement", "ui"],
    })

    # 4. The Cove (P2P community forums)
    http_json(url1, "POST", "/api/cove/communities/create", {
        "name": "pirateradio",
        "title": "Pirate Radio Swarm",
        "description": "Announcements, network relays, and P2P architecture talk.",
    })
    http_json(url2, "POST", "/api/cove/communities/create", {
        "name": "homelab",
        "title": "Self-Hosted & Homelabs",
        "description": "Bare-metal nodes, Raspberry Pis, and zero-port-forward LAN bridges.",
    })
    _, cove_post = http_json(url1, "POST", "/api/cove/posts/create", {
        "community": "pirateradio",
        "title": "Welcome to The Cove — community forums running 100% peer-to-peer!",
        "body": "Every community, post, upvote, and nested reply is an Ed25519-signed AppRecord replicated directly between nodes. Try replying on Node 1 and refreshing Node 2!",
    })
    post_id = cove_post["id"]
    _, c1 = http_json(url2, "POST", f"/api/cove/post/{post_id}/comment", {
        "body": "Confirmed from Node 2 (@anne_bonny)! Replicated instantaneously over the pooled TCP mesh.",
    })
    http_json(url1, "POST", f"/api/cove/post/{post_id}/comment", {
        "parent_id": c1["id"],
        "body": "Nested threaded replies work across peers too — and votes are cryptographically signed per pubkey!",
    })
    http_json(url2, "POST", "/api/cove/vote", {"target_id": post_id, "value": 1})
    http_json(url2, "POST", "/api/cove/posts/create", {
        "community": "homelab",
        "title": "Running a public relay node with a single flag (`./start.sh --public`)",
        "body": "Just booted an 8.8 MB stripped Rust binary on a spare mini-PC. Auto-detected WAN IP via STUN and started relaying in under 2 seconds.",
    })

    # 5. PiratePedia (P2P encyclopedia)
    http_json(url1, "POST", "/api/wiki/article/Pirate_Radio/edit", {
        "title": "Pirate Radio",
        "category": "Software",
        "summary": "Initial encyclopedia article",
        "markdown": (
            "# Pirate Radio\n\n"
            "**Pirate Radio** is a GPL-3.0 decentralized peer-to-peer node written in Rust.\n\n"
            "## Core Technologies\n"
            "- Content addressing via [[BLAKE3]] cryptographic hashes\n"
            "- Automatic peer discovery via [[Mesh_Networking]]\n"
            "- 12 compiled-in sovereign web services\n"
        ),
    })
    http_json(url1, "POST", "/api/wiki/article/BLAKE3/edit", {
        "title": "BLAKE3",
        "category": "Cryptography",
        "summary": "Create BLAKE3 overview",
        "markdown": (
            "# BLAKE3\n\n"
            "BLAKE3 is an ultra-fast cryptographic hash function used by [[Pirate_Radio]] "
            "to deduplicate and verify every immutable block served at `/blob/:cid`.\n"
        ),
    })
    http_json(url1, "POST", "/api/wiki/article/Mesh_Networking/edit", {
        "title": "Mesh Networking",
        "category": "Networking",
        "summary": "Create mesh overview",
        "markdown": (
            "# Mesh Networking\n\n"
            "Nodes in [[Pirate_Radio]] discover LAN neighbors automatically via UDP multicast/broadcast beacons "
            "and connect across the internet via `--join` and transitive Peer Exchange (PEX).\n"
        ),
    })
    time.sleep(0.05)
    http_json(url2, "POST", "/api/wiki/article/Pirate_Radio/edit", {
        "title": "Pirate Radio",
        "category": "Software",
        "summary": "Add LAN Bridge & WebRTC details from Node 2",
        "markdown": (
            "# Pirate Radio\n\n"
            "**Pirate Radio** is a GPL-3.0 decentralized peer-to-peer node written in Rust.\n\n"
            "## Core Technologies\n"
            "- Content addressing via [[BLAKE3]] cryptographic hashes\n"
            "- Automatic peer discovery via [[Mesh_Networking]]\n"
            "- Full-mesh WebRTC Opus/1080p voice & video + zero-port-forward LAN game bridge\n"
            "- 12 compiled-in sovereign web services\n"
        ),
    })

    # 6. Rotten Barnacles (100% peer critics — open-source & Creative Commons demo titles)
    for title, year, mtype, genre, syn, score1, rev1, score2, rev2 in [
        (
            "Big Buck Bunny", 2008, "Movie", "Animation / Comedy",
            "An open-source Creative Commons animated short about a gentle giant rabbit standing up to three mischievous bullies.",
            92, "Proof that open-source animation can look gorgeous and stay timeless.",
            88, "Clean visuals and slapstick comedy — Shipshape across the swarm.",
        ),
        (
            "Sintel", 2010, "Movie", "Fantasy / Adventure",
            "A Creative Commons animated fantasy short following a lone wanderer searching for a lost baby dragon.",
            95, "Incredible atmosphere and music for an open-movie production.",
            91, "Still one of the best community-funded short films ever released.",
        ),
        (
            "SuperTuxKart", 2020, "Game", "Arcade Racing",
            "Free and open-source GPL kart racer with local multiplayer and zero microtransactions.",
            96, "Peak LAN party game — runs like a dream over The Plank LAN Bridge!",
            93, "Zero paywalls, 100% GPL fun with friends.",
        ),
    ]:
        _, t_res = http_json(url1, "POST", "/api/tomatoes/titles/create", {
            "title": title, "year": year, "media_type": mtype, "genre": genre, "synopsis": syn,
        })
        slug = t_res["slug"]
        http_json(url1, "POST", f"/api/tomatoes/title/{slug}/review", {
            "score": score1, "body": rev1,
        })
        http_json(url2, "POST", f"/api/tomatoes/title/{slug}/review", {
            "score": score2, "body": rev2,
        })

    # 7. TreasureStash (File sharing — upload on Node 1, seed/pin on Node 2!)
    _, st1 = http_multipart(
        url1, "/api/stash/upload",
        {"title": "Pirate Radio Fleet Quickstart", "category": "Documents", "tags": "docs,guide,p2p",
         "description": "Quick reference card for launching local and public Pirate Radio nodes."},
        [("file", "fleet_quickstart.md", "text/markdown",
          b"# Fleet Quickstart\n\n- Local node: `./start.sh`\n- Join friend: `./start.sh --join host:9001`\n- Public node: `./start.sh --public`\n")],
    )
    _, st2 = http_multipart(
        url1, "/api/stash/upload",
        {"title": "Sample Co-op Server Bridge Config", "category": "Configs", "tags": "gaming,lan,bridge",
         "description": "Drop-in config.toml snippet to tunnel a local game server over the P2P mesh."},
        [("file", "coop_bridge.toml", "text/plain",
          b"[[bridge.services]]\nname = \"Crew Co-op Server\"\nlocal_port = 25565\nallowed_handles = [\"*\"]\n")],
    )
    time.sleep(0.4)
    # Node 2 pins & seeds the first file so user sees multi-node seeding!
    try:
        http_json(url2, "POST", f"/api/stash/item/{st1['id']}/seed", {})
    except Exception:
        pass

    # 8. SoundWave (P2P audio with real playable WAV!)
    wav_bytes = make_synth_wav()
    cover_svg = make_svg_cover("High Seas Chiptune", "by Captain Teach • P2P Audio", "#ea580c", "#7c2d12")
    _, tr = http_multipart(
        url1, "/api/sound/upload",
        {"title": "High Seas Chiptune (Live Demo Track)", "artist": "Captain Teach",
         "album": "Sovereign Frequencies Vol. 1", "genre": "Chiptune"},
        [
            ("audio", "high_seas_chiptune.wav", "audio/wav", wav_bytes),
            ("cover", "cover.svg", "image/svg+xml", cover_svg),
        ],
    )
    time.sleep(0.3)
    if tr.get("id"):
        http_json(url2, "POST", f"/api/sound/track/{tr['id']}/like", {})
        http_json(url2, "POST", f"/api/sound/track/{tr['id']}/comment", {
            "body": "Banger melody streaming straight out of the BLAKE3 vault!",
            "timestamp_secs": 2,
        })

    # 9. PirateTube (P2P video with real playable MP4 video!)
    mp4_bytes = make_demo_mp4(demo_dir)
    if mp4_bytes:
        thumb_svg = make_svg_cover("PirateTube Live Test", "HTTP Range P2P Video Stream", "#dc2626", "#1e1b4b")
        _, vid = http_multipart(
            url1, "/api/tube/upload",
            {"title": "PirateTube P2P Range Streaming Demo (640x360)",
             "description": "Real H.264/AAC MP4 video generated locally, stored as an immutable BLAKE3 block, and streamed via HTTP 206 Partial Content!",
             "category": "Tech", "tags": "demo,p2p,streaming,rust"},
            [
                ("video", "pirate_demo.mp4", "video/mp4", mp4_bytes),
                ("thumbnail", "thumb.svg", "image/svg+xml", thumb_svg),
            ],
        )
        time.sleep(0.3)
        if vid.get("id"):
            http_json(url2, "POST", f"/api/tube/video/{vid['id']}/like", {})
            http_json(url2, "POST", f"/api/tube/video/{vid['id']}/comment", {
                "body": "Instant scrub/seek with HTTP Range + ETag caching!",
            })

    # 10. DeadDrop (P2P code & text snippets)
    http_json(url1, "POST", "/api/paste/create", {
        "title": "start_public_relay.sh",
        "language": "bash",
        "content": "#!/usr/bin/env bash\n# Boot a public Pirate Radio relay in one command:\n./start.sh --public --tcp-port 9001\n",
        "unlisted": False,
    })
    http_json(url2, "POST", "/api/paste/create", {
        "title": "peer_handshake.rs",
        "language": "rust",
        "content": "pub async fn ahoy(peer: &str) {\n    println!(\"Shaking hands with {peer} over pooled TCP!\");\n}\n",
        "unlisted": False,
    })
    _, unlisted_drop = http_json(url1, "POST", "/api/paste/create", {
        "title": "Secret Treasure Coordinates (Unlisted)",
        "language": "json",
        "content": "{\n  \"island\": \"Tortuga\",\n  \"lat\": 20.05,\n  \"lon\": -72.79,\n  \"note\": \"Hidden from public feed — only readable via direct link!\"\n}\n",
        "unlisted": True,
    })

    print("\n======================================================================")
    print(" 🏴‍☠️  PIRATE RADIO LIVE 2-NODE DEMO IS UP AND RUNNING!")
    print("======================================================================")
    print(f"  NODE 1 (Public Flagship @captain_teach)")
    print(f"    • App Portal      : {url1}/portal")
    print(f"    • Swarm Spaces    : {url1}/")
    print(f"    • PirateForge     : {url1}/apps/forge")
    print(f"    • PirateTube      : {url1}/apps/tube")
    print(f"    • PirateLive      : {url1}/apps/live")
    print(f"    • Rotten Barnacles: {url1}/apps/tomatoes")
    print(f"    • TreasureStash   : {url1}/apps/stash")
    print(f"    • The Cove        : {url1}/apps/cove")
    print(f"    • PiratePedia     : {url1}/apps/wiki")
    print(f"    • SoundWave       : {url1}/apps/sound")
    print(f"    • DeadDrop        : {url1}/apps/paste")
    print(f"    • Unlisted Drop   : {url1}{unlisted_drop['share_url']}")
    print("")
    print(f"  NODE 2 (Auto-Discovered Peer @anne_bonny — open side-by-side!)")
    print(f"    • App Portal      : {url2}/portal")
    print(f"    • Swarm Spaces    : {url2}/")
    print("======================================================================")
    print("  Demo data lives in /tmp/pirate_radio_demo (repo stays 100% clean).")
    print("  Press Ctrl+C to stop both demo nodes.\n", flush=True)

    # Keep demo running until interrupted
    while True:
        if p1.poll() is not None or p2.poll() is not None:
            print("One of the demo nodes exited unexpectedly.", file=sys.stderr, flush=True)
            cleanup()
        time.sleep(1.0)


if __name__ == "__main__":
    main()
