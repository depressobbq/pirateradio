#!/usr/bin/env bash
# Pirate Radio v0.1.2 — Release Packaging Script
# Produces:
#   1. dist/pirate-radio-v0.1.2-linux-x86_64              (raw headless Linux server binary, zero GUI deps)
#   2. dist/pirate-radio-v0.1.2-linux-x86_64-server.tar.gz (headless server bundle + systemd + config)
#   3. dist/Pirate_Radio-0.1.2-x86_64.AppImage            (Linux desktop AppImage: Blinkenlights GUI + system tray)
#   4. dist/pirate-radio-v0.1.2-windows-x86_64.exe        (raw Windows CLI/headless executable)
#   5. dist/pirate-radio-v0.1.2-windows-x86_64.zip        (Windows desktop bundle: Blinkenlights GUI + system tray + node)
#   6. dist/SHA256SUMS.txt                                (verified SHA-256 checksums)

set -euo pipefail

VERSION="${VERSION:-0.1.2}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
DIST_DIR="$ROOT_DIR/dist"
LINUX_BIN="$ROOT_DIR/target/release/pirate-radio"
LINUX_DESKTOP_BIN="$ROOT_DIR/target/release/pirate-radio-desktop"
WIN_BIN="$ROOT_DIR/target/x86_64-pc-windows-gnu/release/pirate-radio.exe"
WIN_DESKTOP_BIN="$ROOT_DIR/target/x86_64-pc-windows-gnu/release/pirate-radio-desktop.exe"
RUNTIME_BIN="${APPIMAGE_RUNTIME:-/tmp/appimage-runtime-x86_64}"

rm -rf "$DIST_DIR"
mkdir -p "$DIST_DIR"

# --------------------------------------------------------------------------- #
# 1. TRADITIONAL LINUX SERVER BINARY & TARBALL                                #
# --------------------------------------------------------------------------- #
if [ ! -x "$LINUX_BIN" ]; then
    echo "Missing Linux release binary at $LINUX_BIN (run: cargo build --release)" >&2
    exit 1
fi

cp "$LINUX_BIN" "$DIST_DIR/pirate-radio-v${VERSION}-linux-x86_64"
chmod +x "$DIST_DIR/pirate-radio-v${VERSION}-linux-x86_64"

SERVER_STAGE="$DIST_DIR/stage_linux_server/pirate-radio-v${VERSION}-linux-x86_64"
mkdir -p "$SERVER_STAGE/deploy"
cp "$LINUX_BIN" "$SERVER_STAGE/pirate-radio"
chmod +x "$SERVER_STAGE/pirate-radio"
cp "$ROOT_DIR/config.toml" "$SERVER_STAGE/"
cp "$ROOT_DIR/LICENSE" "$SERVER_STAGE/"
cp "$ROOT_DIR/README.md" "$SERVER_STAGE/"
cp "$ROOT_DIR/deploy/pirate-radio.service" "$SERVER_STAGE/deploy/"
tar -C "$DIST_DIR/stage_linux_server" -czf "$DIST_DIR/pirate-radio-v${VERSION}-linux-x86_64-server.tar.gz" "pirate-radio-v${VERSION}-linux-x86_64"
rm -rf "$DIST_DIR/stage_linux_server"
echo "[OK] Linux headless server binary & tarball packaged"

# --------------------------------------------------------------------------- #
# 2. LINUX DESKTOP APPIMAGE (TYPE 2)                                          #
# --------------------------------------------------------------------------- #
if [ ! -f "$RUNTIME_BIN" ]; then
    echo "Missing AppImage Type 2 runtime at $RUNTIME_BIN" >&2
    exit 1
fi
if [ ! -x "$LINUX_DESKTOP_BIN" ]; then
    echo "Missing Linux desktop GUI binary at $LINUX_DESKTOP_BIN (run: cargo build --release -p pirate-radio-desktop)" >&2
    exit 1
fi

APPDIR="$DIST_DIR/Pirate_Radio.AppDir"
mkdir -p "$APPDIR/usr/bin" "$APPDIR/usr/share/pirate-radio" "$APPDIR/usr/share/applications" "$APPDIR/usr/share/icons/hicolor/scalable/apps"

cp "$LINUX_BIN" "$APPDIR/usr/bin/pirate-radio"
chmod +x "$APPDIR/usr/bin/pirate-radio"
cp "$LINUX_DESKTOP_BIN" "$APPDIR/usr/bin/pirate-radio-desktop"
chmod +x "$APPDIR/usr/bin/pirate-radio-desktop"
cp "$ROOT_DIR/config.toml" "$APPDIR/usr/share/pirate-radio/config.toml"
cp "$ROOT_DIR/LICENSE" "$APPDIR/usr/share/pirate-radio/LICENSE"
cp "$ROOT_DIR/README.md" "$APPDIR/usr/share/pirate-radio/README.md"

cat > "$APPDIR/pirate-radio.svg" <<'EOF'
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 256 256">
  <defs>
    <linearGradient id="bg" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0%" stop-color="#141722"/>
      <stop offset="100%" stop-color="#23283d"/>
    </linearGradient>
    <linearGradient id="wave" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0%" stop-color="#5865f2"/>
      <stop offset="100%" stop-color="#23a55a"/>
    </linearGradient>
  </defs>
  <rect width="256" height="256" rx="52" fill="url(#bg)"/>
  <circle cx="128" cy="136" r="78" fill="none" stroke="url(#wave)" stroke-width="10" stroke-dasharray="18 12" opacity="0.55"/>
  <circle cx="128" cy="136" r="52" fill="none" stroke="#5865f2" stroke-width="10" opacity="0.85"/>
  <circle cx="128" cy="136" r="22" fill="#23a55a"/>
  <path d="M128 36 L142 96 L114 96 Z" fill="#f0b232"/>
  <circle cx="128" cy="36" r="10" fill="#f0b232"/>
</svg>
EOF
cp "$APPDIR/pirate-radio.svg" "$APPDIR/.DirIcon"
cp "$APPDIR/pirate-radio.svg" "$APPDIR/usr/share/icons/hicolor/scalable/apps/pirate-radio.svg"

cat > "$APPDIR/pirate-radio.desktop" <<'EOF'
[Desktop Entry]
Type=Application
Name=Pirate Radio
Comment=Sovereign Peer-to-Peer Swarm Spaces, Encrypted Mesh & Web Suite
Exec=pirate-radio
Icon=pirate-radio
Categories=Network;P2P;Chat;
Terminal=false
StartupNotify=false
EOF
cp "$APPDIR/pirate-radio.desktop" "$APPDIR/usr/share/applications/pirate-radio.desktop"

cat > "$APPDIR/AppRun" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
HERE="$(dirname "$(readlink -f "$0")")"

# If invoked with explicit CLI/server arguments, run the headless node directly
if [ "$#" -gt 0 ]; then
    exec "$HERE/usr/bin/pirate-radio" "$@"
fi

# Desktop launch: open the native Blinkenlights status window & system tray
exec "$HERE/usr/bin/pirate-radio-desktop"
EOF
chmod +x "$APPDIR/AppRun"

SQUASH_FILE="$DIST_DIR/pirate-radio.squashfs"
APPIMAGE_OUT="$DIST_DIR/Pirate_Radio-${VERSION}-x86_64.AppImage"
mksquashfs "$APPDIR" "$SQUASH_FILE" -root-owned -noappend -comp gzip -quiet
cat "$RUNTIME_BIN" "$SQUASH_FILE" > "$APPIMAGE_OUT"
chmod +x "$APPIMAGE_OUT"
rm -rf "$APPDIR" "$SQUASH_FILE"
echo "[OK] Linux desktop AppImage packaged: $APPIMAGE_OUT"

# --------------------------------------------------------------------------- #
# 3. WINDOWS DESKTOP EXECUTABLE & ZIP BUNDLE                                  #
# --------------------------------------------------------------------------- #
if [ ! -f "$WIN_BIN" ]; then
    echo "Missing Windows release binary at $WIN_BIN" >&2
    exit 1
fi
if [ ! -f "$WIN_DESKTOP_BIN" ]; then
    echo "Missing Windows desktop GUI binary at $WIN_DESKTOP_BIN" >&2
    exit 1
fi

cp "$WIN_BIN" "$DIST_DIR/pirate-radio-v${VERSION}-windows-x86_64.exe"

WIN_STAGE="$DIST_DIR/stage_windows/pirate-radio-v${VERSION}-windows-x86_64"
mkdir -p "$WIN_STAGE"
cp "$WIN_DESKTOP_BIN" "$WIN_STAGE/pirate-radio-desktop.exe"
cp "$WIN_BIN" "$WIN_STAGE/pirate-radio.exe"
cp "$ROOT_DIR/config.toml" "$WIN_STAGE/"
cp "$ROOT_DIR/LICENSE" "$WIN_STAGE/"
cp "$ROOT_DIR/README.md" "$WIN_STAGE/"

# Convenience double-click launcher that starts the native Blinkenlights status window & system tray
cat > "$WIN_STAGE/Launch Pirate Radio.bat" <<'EOF'
@echo off
start "" "%~dp0pirate-radio-desktop.exe" %*
EOF

python3 - "$DIST_DIR/stage_windows" "$DIST_DIR/pirate-radio-v${VERSION}-windows-x86_64.zip" <<'PYEOF'
import os, sys, zipfile
src_root, out_zip = sys.argv[1], sys.argv[2]
with zipfile.ZipFile(out_zip, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
    for root, _, files in os.walk(src_root):
        for fname in sorted(files):
            full = os.path.join(root, fname)
            rel = os.path.relpath(full, src_root)
            zf.write(full, rel)
PYEOF
rm -rf "$DIST_DIR/stage_windows"
echo "[OK] Windows desktop EXE & ZIP bundle packaged"

# --------------------------------------------------------------------------- #
# 4. SHA-256 CHECKSUMS                                                        #
# --------------------------------------------------------------------------- #
(cd "$DIST_DIR" && sha256sum \
    "pirate-radio-v${VERSION}-linux-x86_64" \
    "pirate-radio-v${VERSION}-linux-x86_64-server.tar.gz" \
    "Pirate_Radio-${VERSION}-x86_64.AppImage" \
    "pirate-radio-v${VERSION}-windows-x86_64.exe" \
    "pirate-radio-v${VERSION}-windows-x86_64.zip" \
    > SHA256SUMS.txt)

echo "======================================================================"
ls -lh "$DIST_DIR"
echo "======================================================================"
cat "$DIST_DIR/SHA256SUMS.txt"
