#!/bin/sh
# Removes the LaunchAgent and the installed bundle. Data stays unless --purge (helper.md §8.4).
set -eu
LABEL=com.maccommander.commanderd
UID_=$(id -u)
launchctl bootout "gui/$UID_/$LABEL" 2>/dev/null || true
rm -f "$HOME/Library/LaunchAgents/$LABEL.plist"
# Remove only Commander's own Serve entry.
TS_PORT=${MC_TAILSCALE_PORT:-7777}
if command -v tailscale >/dev/null 2>&1 && tailscale serve status 2>/dev/null | grep -q ":$TS_PORT (tailnet only)"; then
  tailscale serve --https="$TS_PORT" off >/dev/null 2>&1 || true
fi
rm -rf "$HOME/Applications/MacCommander/commanderd.app"
CLI="$HOME/.local/bin/commanderd"
case "$(readlink "$CLI" 2>/dev/null)" in */MacCommander/commanderd.app/*) rm -f "$CLI" ;; esac
rmdir "$HOME/Applications/MacCommander" 2>/dev/null || true
if [ "${1:-}" = "--purge" ]; then
  rm -rf "$HOME/Library/Application Support/MacCommander" "$HOME/Library/Logs/MacCommander"
  for s in discord-token dashboard claude-oauth-token anthropic-api-key signing-keychain; do
    security delete-generic-password -s "com.maccommander.$s" -a default >/dev/null 2>&1 || true
  done
  # The signing identity (packaging/cert.sh). A new one means re-granting Full Disk Access.
  security delete-keychain "$HOME/Library/Keychains/maccommander-signing.keychain-db" 2>/dev/null || true
  echo "Uninstalled and purged data and secrets."
else
  echo "Uninstalled. Data kept in ~/Library/Application Support/MacCommander (run with --purge to remove)."
fi
