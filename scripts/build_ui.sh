#!/usr/bin/env bash
# Build FphandlerUI.app menu bar bundle (native Swift, LSUIElement=true).
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
APP_DIR="$ROOT_DIR/build/FphandlerUI.app"
MACOS_DIR="$APP_DIR/Contents/MacOS"
SRC="$ROOT_DIR/src/ui/fphandler_ui.swift"

mkdir -p "$MACOS_DIR"

echo "[1/3] Compiling fphandler_ui.swift ..."
swiftc -O -parse-as-library \
    -target x86_64-apple-macosx14.0 \
    -framework AppKit \
    -framework ApplicationServices \
    -framework Carbon \
    -framework LocalAuthentication \
    -framework Security \
    "$SRC" -o "$MACOS_DIR/FphandlerUI"

echo "[2/3] Writing Contents/Info.plist ..."
cat > "$APP_DIR/Contents/Info.plist" <<'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleDevelopmentRegion</key>
    <string>tr</string>
    <key>CFBundleExecutable</key>
    <string>FphandlerUI</string>
    <key>CFBundleIdentifier</key>
    <string>com.fphandler.ui</string>
    <key>CFBundleInfoDictionaryVersion</key>
    <string>6.0</string>
    <key>CFBundleName</key>
    <string>FphandlerUI</string>
    <key>CFBundlePackageType</key>
    <string>APPL</string>
    <key>CFBundleShortVersionString</key>
    <string>1.0.0</string>
    <key>CFBundleVersion</key>
    <string>1</string>
    <key>LSMinimumSystemVersion</key>
    <string>14.0</string>
    <key>LSUIElement</key>
    <true/>
</dict>
</plist>
EOF

echo "[3/3] Ad-hoc signing FphandlerUI.app ..."
codesign --force --sign - --identifier com.fphandler.ui "$APP_DIR"
plutil -lint "$APP_DIR/Contents/Info.plist"
echo "Built: $APP_DIR"
