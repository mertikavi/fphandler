#!/usr/bin/env bash
# Builds FphandlerAuth.bundle (native macOS Security.framework AuthorizationPlugin).
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
BUNDLE="$ROOT_DIR/build/FphandlerAuth.bundle"
MACOS_DIR="$BUNDLE/Contents/MacOS"

mkdir -p "$MACOS_DIR"

echo "[1/3] Compiling FphandlerAuthPlugin.m + fp_ipc.c ..."
clang -arch x86_64 -bundle -fobjc-arc -O2 -Wall -Wextra \
    -mmacosx-version-min=14.0 \
    -I"$ROOT_DIR/src" \
    "$ROOT_DIR/src/authplugin/FphandlerAuthPlugin.m" \
    "$ROOT_DIR/src/ipc/fp_ipc.c" \
    -framework Cocoa \
    -framework QuartzCore \
    -framework Security \
    -framework OpenDirectory \
    -framework SystemConfiguration \
    -o "$MACOS_DIR/FphandlerAuth"

echo "[2/3] Copying Info.plist ..."
cp "$ROOT_DIR/src/authplugin/Info.plist" "$BUNDLE/Contents/Info.plist"
plutil -lint "$BUNDLE/Contents/Info.plist"

echo "[3/3] Signing FphandlerAuth.bundle ..."
SIGN_ID="-"
if security find-identity -v -p codesigning 2>/dev/null | grep -qF "Fphandler Local Signer"; then
    SIGN_ID="Fphandler Local Signer"
    echo "      Using persistent identity: $SIGN_ID"
fi
codesign --force --deep --sign "$SIGN_ID" "$BUNDLE"

echo "Built: $BUNDLE"
