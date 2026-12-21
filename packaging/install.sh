#!/bin/sh
# Installs commanderd as a LaunchAgent (helper.md §8.2). No administrator rights needed.
# Usage: packaging/install.sh <path-to-built-commanderd> [version]
set -eu
BIN=${1:?built commanderd binary}
VERSION=${2:-0.1.0-dev}
PREFIX="$HOME/Applications/MacCommander"
LABEL=com.maccommander.commanderd
AGENT="$HOME/Library/LaunchAgents/$LABEL.plist"
AS="$HOME/Library/Application Support/MacCommander"
HERE=$(cd "$(dirname "$0")" && pwd)
UID_=$(id -u)

mkdir -p "$PREFIX" "$HOME/Library/LaunchAgents" "$HOME/Library/Logs/MacCommander" "$AS/brain/run" "$AS/tmp"
chmod 700 "$AS"
# U35: disposable folders stay out of Time Machine.
tmutil addexclusion "$AS/brain/run" "$AS/tmp" 2>/dev/null || true

# Build the bundle next to the old one, then swap it in.
NEW="$PREFIX/commanderd.app.new"
rm -rf "$NEW"
mkdir -p "$NEW/Contents/MacOS"
sed "s|@VERSION@|$VERSION|g" "$HERE/commanderd-Info.plist" > "$NEW/Contents/Info.plist"
cp "$BIN" "$NEW/Contents/MacOS/commanderd"
chmod 755 "$NEW/Contents/MacOS/commanderd"
# SEC-01 / D10: sign with the stable self-signed identity from packaging/cert.sh (`make cert`),
# so the designated requirement survives rebuilds and macOS keeps grants such as Full Disk
# Access. MC_SIGN_IDENTITY overrides it ("-" signs ad hoc, which resets grants on each build).
SIGN_KC="$HOME/Library/Keychains/maccommander-signing.keychain-db"
if [ -n "${MC_SIGN_IDENTITY:-}" ]; then
  codesign --force --sign "$MC_SIGN_IDENTITY" --identifier com.maccommander.commanderd "$NEW" >/dev/null
elif H=$("$HERE/cert.sh" --hash 2>/dev/null) && "$HERE/cert.sh" --unlock; then
  codesign --force --keychain "$SIGN_KC" --sign "$H" --identifier com.maccommander.commanderd "$NEW" >/dev/null
else
  echo "install: no signing identity (run 'make cert'); signing ad hoc, so grants reset on each build" >&2
  codesign --force --sign - --identifier com.maccommander.commanderd "$NEW" >/dev/null
fi

launchctl bootout "gui/$UID_/$LABEL" 2>/dev/null || true
rm -rf "$PREFIX/commanderd.app"
mv "$NEW" "$PREFIX/commanderd.app"

EXTRA=""
if [ "${MC_DISCORD_ENABLE:-}" = "1" ]; then
  EXTRA='    <key>MC_DISCORD_ENABLE</key>        <string>1</string>'
fi
sed -e "s|@PREFIX@|$PREFIX|g" -e "s|@HOME@|$HOME|g" "$HERE/$LABEL.plist.in" \
  | awk -v extra="$EXTRA" '{ if ($0 == "@EXTRA_ENV@") { if (extra != "") print extra } else print }' > "$AGENT"
chmod 644 "$AGENT"
plutil -lint "$AGENT" >/dev/null

# Tailscale Serve (SPEC D2): HTTPS on the tailnet only, never Funnel. Commander gets its own
# HTTPS port so existing Serve entries (such as :443) are left alone.
TS_PORT=${MC_TAILSCALE_PORT:-7777}
CONFIG="$AS/config.toml"
if [ "${MC_TAILSCALE:-1}" = "1" ] && command -v tailscale >/dev/null 2>&1; then
  TS_HOST=$(tailscale status --json 2>/dev/null | /usr/bin/python3 -c 'import json,sys; print(json.load(sys.stdin)["Self"]["DNSName"].rstrip("."))' 2>/dev/null || true)
  if [ -n "$TS_HOST" ]; then
    if [ ! -f "$CONFIG" ]; then
      umask 077
      cat > "$CONFIG" <<CFG
# Mac Commander configuration. Every key is optional; see docs/spec/data.md §5.
[dashboard]
listen          = "127.0.0.1:7777"
tailscale_serve = true
public_url      = "https://$TS_HOST:$TS_PORT"
CFG
      echo "Wrote $CONFIG"
    elif ! grep -q '^public_url' "$CONFIG"; then
      echo "Note: add public_url = \"https://$TS_HOST:$TS_PORT\" under [dashboard] in $CONFIG"
    fi
    tailscale serve --bg --https="$TS_PORT" http://127.0.0.1:7778 >/dev/null
    echo "Tailscale Serve: https://$TS_HOST:$TS_PORT (tailnet only)"
  else
    echo "Tailscale is not running; the dashboard stays on http://127.0.0.1:7777 only."
  fi
fi

launchctl bootstrap "gui/$UID_" "$AGENT"
launchctl enable "gui/$UID_/$LABEL"

# Put `commanderd` on PATH for setup-link and reset-passphrase. Never replace a real file.
CLI="$HOME/.local/bin/commanderd"
if [ ! -e "$CLI" ] || [ -L "$CLI" ]; then
  mkdir -p "$HOME/.local/bin"
  ln -sfn "$PREFIX/commanderd.app/Contents/MacOS/commanderd" "$CLI"
fi
echo "Installed $LABEL ($VERSION) from $PREFIX/commanderd.app"
