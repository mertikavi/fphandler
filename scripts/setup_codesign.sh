#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-2.1-or-later
# Creates a one-time local self-signed Code Signing certificate ("Fphandler Local Signer")
# in your macOS login Keychain so future rebuilds of FphandlerUI.app keep the exact same
# code-signing identity and never reset Accessibility or Keychain "Always Allow" grants.
set -euo pipefail

CERT_NAME="Fphandler Local Signer"
LOGIN_KC="$HOME/Library/Keychains/login.keychain-db"

if security find-identity -v -p codesigning "$LOGIN_KC" 2>/dev/null | grep -qF "$CERT_NAME"; then
    echo "[OK] Code signing identity '$CERT_NAME' already exists and is valid."
    exit 0
fi

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

cat > "$TMP_DIR/ext.cnf" <<EOF
[ req ]
default_bits       = 2048
distinguished_name = dn
x509_extensions    = v3_cs
prompt             = no

[ dn ]
CN = $CERT_NAME

[ v3_cs ]
basicConstraints       = critical,CA:FALSE
keyUsage               = critical,digitalSignature
extendedKeyUsage       = critical,codeSigning
subjectKeyIdentifier   = hash
EOF

echo "[1/3] Generating 10-year local Code Signing certificate '$CERT_NAME'..."
openssl req -x509 -newkey rsa:2048 -nodes \
    -keyout "$TMP_DIR/key.pem" \
    -out "$TMP_DIR/cert.pem" \
    -days 3650 \
    -config "$TMP_DIR/ext.cnf" 2>/dev/null

# Use legacy-compatible PKCS12 encryption so macOS 'security import' accepts it cleanly
openssl pkcs12 -export -legacy \
    -inkey "$TMP_DIR/key.pem" \
    -in "$TMP_DIR/cert.pem" \
    -passout pass:fphandler-tmp \
    -out "$TMP_DIR/id.p12" 2>/dev/null || \
openssl pkcs12 -export \
    -inkey "$TMP_DIR/key.pem" \
    -in "$TMP_DIR/cert.pem" \
    -passout pass:fphandler-tmp \
    -out "$TMP_DIR/id.p12" 2>/dev/null

echo "[2/3] Importing signing identity into login Keychain..."
security import "$TMP_DIR/id.p12" -k "$LOGIN_KC" -P "fphandler-tmp" \
    -T /usr/bin/codesign -T /usr/bin/security >/dev/null

echo "[3/3] Trusting '$CERT_NAME' for Code Signing (macOS may prompt once for confirmation)..."
security add-trusted-cert -r trustRoot -p codeSign -k "$LOGIN_KC" "$TMP_DIR/cert.pem"

echo ""
if security find-identity -v -p codesigning "$LOGIN_KC" | grep -qF "$CERT_NAME"; then
    echo "[DONE] '$CERT_NAME' is ready! Now rebuild and reinstall FphandlerUI.app:"
    echo "  ./scripts/build_ui.sh"
    echo "  sudo ./scripts/install.sh --ui"
else
    echo "[WARN] Certificate imported, but not yet marked valid for codeSigning."
    echo "       Open Keychain Access -> login -> '$CERT_NAME' -> Trust -> Code Signing: Always Trust."
fi
