#!/bin/bash
# Creates a local, self-signed code-signing certificate ("MySecure Local Signing")
# in your login keychain. build_app.sh uses it automatically, so every build has the
# same signature and macOS keeps the permissions you granted (Full Disk Access etc.).
#
# This certificate is only for your own Mac. It is not an Apple Developer ID:
# copies you give to others will still show a Gatekeeper warning.
# Remove it any time:  security delete-identity -c "MySecure Local Signing"
set -euo pipefail
NAME="MySecure Local Signing"
KC="$HOME/Library/Keychains/login.keychain-db"

if security find-certificate -c "$NAME" "$KC" >/dev/null 2>&1; then
  echo "Already exists: $NAME"; exit 0
fi

TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT
cat > "$TMP/cfg" <<CFG
[req]
distinguished_name = dn
x509_extensions = ext
prompt = no
[dn]
CN = $NAME
[ext]
basicConstraints = critical, CA:false
keyUsage = critical, digitalSignature
extendedKeyUsage = critical, codeSigning
CFG

/usr/bin/openssl req -x509 -newkey rsa:2048 -nodes -days 3650 \
  -config "$TMP/cfg" -keyout "$TMP/key.pem" -out "$TMP/cert.pem" 2>/dev/null
PASS="$(/usr/bin/openssl rand -hex 16)"
/usr/bin/openssl pkcs12 -export -inkey "$TMP/key.pem" -in "$TMP/cert.pem" \
  -name "$NAME" -out "$TMP/id.p12" -passout "pass:$PASS" 2>/dev/null
security import "$TMP/id.p12" -k "$KC" -P "$PASS" -T /usr/bin/codesign >/dev/null
echo "Created: $NAME (valid 10 years, login keychain)"
echo "Now run ./build_app.sh"
