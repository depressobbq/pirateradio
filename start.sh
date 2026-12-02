#!/usr/bin/env bash
# Pirate Radio — One-Command Launcher
#
# Examples:
#   ./start.sh                           # Start your local node (auto-discovers LAN peers)
#   ./start.sh --join friend.org:9001    # Start and immediately join a friend's network
#   ./start.sh --public                  # Start a public relay/seeder node (auto-detects public IP)
#   ./start.sh --public --public-addr my.domain.com:9001

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

BIN="$SCRIPT_DIR/target/release/pirate-radio"

if [ ! -x "$BIN" ]; then
    if ! command -v cargo >/dev/null 2>&1; then
        echo "Rust/Cargo is not installed. Install it from https://rustup.rs and re-run ./start.sh" >&2
        exit 1
    fi
    echo "[Pirate Radio] Building optimized release binary (first run only)..."
    cargo build --release
fi

exec "$BIN" "$@"
