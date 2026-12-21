#!/bin/bash
# Creates a stable, self-signed code-signing identity for Commander (SPEC D10, helper.md §7.3).
#
# Why: an ad-hoc signature's designated requirement is the cdhash, which changes on every
# build, so macOS forgets grants such as Full Disk Access after each install. With this
# identity the requirement is `identifier "com.maccommander.commanderd" and certificate leaf
# = H"…"`, which stays the same across rebuilds.
#
# How, without any password prompt:
#   - The identity lives in its own keychain file, ~/Library/Keychains/maccommander-signing.keychain-db,
#     protected by a random password.
#   - That password is kept in the login keychain (service com.maccommander.signing-keychain),
#     readable by /usr/bin/security without a prompt because security created the item.
#   - The key's partition list allows codesign, so signing never shows "wants to use key".
#   - Nothing is added to the trust settings (that would ask for the admin password).
#
# Usage: packaging/cert.sh          create if missing, then print the identity's SHA-1
#        packaging/cert.sh --hash   print the SHA-1 only (exit 1 if missing)
#        packaging/cert.sh --unlock unlock the signing keychain (used by install.sh)
set -euo pipefail

KC="$HOME/Library/Keychains/maccommander-signing.keychain-db"
SVC=com.maccommander.signing-keychain
CN="MacCommander Local Signing"
SEC=/usr/bin/security
OPENSSL=/usr/bin/openssl   # LibreSSL: its PKCS#12 output imports cleanly on macOS

kc_password() { "$SEC" find-generic-password -s "$SVC" -a default -w 2>/dev/null; }

# Runs one security(1) command read from stdin, so passwords never appear in argv.
sec_stdin() { printf '%s\n' "$1" | "$SEC" -i >/dev/null; }

identity_hash() {
  [ -f "$KC" ] || return 1
  "$SEC" find-identity -p codesigning "$KC" 2>/dev/null |
    awk -v cn="\"$CN\"" '$0 ~ cn {print $2; exit}' | grep -E '^[0-9A-F]{40}$'
}

unlock() {
  local pw; pw=$(kc_password) || { echo "cert: no keychain password in the login keychain ($SVC)" >&2; return 1; }
  sec_stdin "unlock-keychain -p $pw $KC"
}

case "${1:-}" in
  --hash) identity_hash; exit $? ;;
  --unlock) unlock; exit $? ;;
  "") ;;
  *) echo "usage: $0 [--hash|--unlock]" >&2; exit 2 ;;
esac

if h=$(identity_hash); then
  unlock
  echo "$h"
  exit 0
fi

if [ -f "$KC" ]; then
  echo "cert: $KC exists but holds no \"$CN\" identity; move it aside and run again" >&2
  exit 1
fi

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
umask 077

PW=$("$OPENSSL" rand -hex 32)
P12PW=$("$OPENSSL" rand -hex 16)

cat >"$TMP/req.cnf" <<EOF
[req]
distinguished_name = dn
x509_extensions = ext
prompt = no
[dn]
CN = $CN
[ext]
basicConstraints = critical, CA:false
keyUsage = critical, digitalSignature
extendedKeyUsage = critical, codeSigning
subjectKeyIdentifier = hash
EOF

"$OPENSSL" req -x509 -newkey rsa:3072 -sha256 -days 3650 -nodes \
  -config "$TMP/req.cnf" -keyout "$TMP/key.pem" -out "$TMP/cert.pem" 2>/dev/null
"$OPENSSL" pkcs12 -export -inkey "$TMP/key.pem" -in "$TMP/cert.pem" -name "$CN" \
  -out "$TMP/id.p12" -passout "pass:$P12PW" 2>/dev/null

# Keep the password first, so a failure later never leaves a keychain nobody can open.
sec_stdin "add-generic-password -U -s $SVC -a default -l MacCommander-signing-keychain -w $PW"
sec_stdin "create-keychain -p $PW $KC"
"$SEC" set-keychain-settings "$KC"            # no auto-lock timeout
sec_stdin "unlock-keychain -p $PW $KC"
"$SEC" import "$TMP/id.p12" -k "$KC" -f pkcs12 -P "$P12PW" -T /usr/bin/codesign >/dev/null
sec_stdin "set-key-partition-list -S apple-tool:,apple:,codesign: -s -k $PW $KC"

h=$(identity_hash) || { echo "cert: import finished but no identity was found" >&2; exit 1; }
echo "$h"
