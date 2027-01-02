#!/usr/bin/env bash
# Build FphandlerUI.app menu bar bundle (native Swift, LSUIElement=true).
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
APP_DIR="$ROOT_DIR/build/FphandlerUI.app"
MACOS_DIR="$APP_DIR/Contents/MacOS"
RES_DIR="$APP_DIR/Contents/Resources"
SRC="$ROOT_DIR/src/ui/fphandler_ui.swift"

mkdir -p "$MACOS_DIR" "$RES_DIR"

echo "[1/4] Generating AppIcon.icns ..."
ICONSET_DIR="$ROOT_DIR/build/AppIcon.iconset"
rm -rf "$ICONSET_DIR"
swift "$ROOT_DIR/scripts/generate_icon.swift" "$ICONSET_DIR"
iconutil -c icns "$ICONSET_DIR" -o "$RES_DIR/AppIcon.icns"

echo "[2/4] Compiling fphandler_ui.swift ..."
swiftc -O -parse-as-library \
    -target x86_64-apple-macosx14.0 \
    -framework AppKit \
    -framework ApplicationServices \
    -framework Carbon \
    -framework LocalAuthentication \
    -framework Security \
    "$SRC" -o "$MACOS_DIR/FphandlerUI"

echo "[3/4] Writing Contents/Info.plist ..."
cat > "$APP_DIR/Contents/Info.plist" <<'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleDevelopmentRegion</key>
    <string>en</string>
    <key>CFBundleExecutable</key>
    <string>FphandlerUI</string>
    <key>CFBundleIconFile</key>
    <string>AppIcon</string>
    <key>CFBundleIdentifier</key>
    <string>com.fphandler.ui</string>
    <key>CFBundleInfoDictionaryVersion</key>
    <string>6.0</string>
    <key>CFBundleName</key>
    <string>FphandlerUI</string>
    <key>CFBundlePackageType</key>
    <string>APPL</string>
    <key>CFBundleShortVersionString</key>
    <string>1.5.0</string>
    <key>CFBundleVersion</key>
    <string>1</string>
    <key>LSMinimumSystemVersion</key>
    <string>14.0</string>
    <key>LSUIElement</key>
    <true/>
</dict>
</plist>
EOF

echo "[4/4] Signing FphandlerUI.app ..."
SIGN_ID="-"
if security find-identity -v -p codesigning 2>/dev/null | grep -qF "Fphandler Local Signer"; then
    SIGN_ID="Fphandler Local Signer"
    echo "      Using persistent identity: $SIGN_ID"
else
    echo "      Using ad-hoc signature (run ./scripts/setup_codesign.sh to preserve TCC/Keychain grants across rebuilds)"
fi
codesign --force --deep --sign "$SIGN_ID" --identifier com.fphandler.ui "$APP_DIR"
plutil -lint "$APP_DIR/Contents/Info.plist"
echo "Built: $APP_DIR"
