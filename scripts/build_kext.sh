#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
SDK="/Library/Developer/CommandLineTools/SDKs/MacOSX14.5.sdk"
if [[ ! -d "$SDK" ]]; then
    SDK="$(xcrun --show-sdk-path)"
fi

CC_KEXT_LIB="$(find /Library/Developer/CommandLineTools/usr/lib/clang -name 'libclang_rt.cc_kext.a' | head -n 1)"
if [[ -z "$CC_KEXT_LIB" ]]; then
    echo "ERROR: libclang_rt.cc_kext.a not found" >&2
    exit 1
fi

KEXT_SRC="$ROOT_DIR/kext/GoodixSPI"
BUILD_DIR="$ROOT_DIR/build/kext_obj"
KEXT_OUT="$ROOT_DIR/build/GoodixSPI.kext"

rm -rf "$BUILD_DIR" "$KEXT_OUT"
mkdir -p "$BUILD_DIR" "$KEXT_OUT/Contents/MacOS"

cat > "$BUILD_DIR/kmod_info.c" <<'EOF'
#include <mach/mach_types.h>
#include <libkern/OSKextLib.h>

extern kern_return_t _start(kmod_info_t *ki, void *data);
extern kern_return_t _stop(kmod_info_t *ki, void *data);

KMOD_EXPLICIT_DECL(com.fphandler.driver.GoodixSPI, "1.0.0", _start, _stop)
__private_extern__ kmod_start_func_t *_realmain = 0;
__private_extern__ kmod_stop_func_t *_antimain = 0;
__private_extern__ int _kext_apple_cc = __APPLE_CC__;
EOF

COMMON_FLAGS=(
    -arch x86_64
    -mmacosx-version-min=14.5
    -isysroot "$SDK"
    -mkernel
    -fno-builtin
    -fno-common
    -DAPPLE -DKERNEL -DKERNEL_PRIVATE -DDRIVER_PRIVATE -DNeXT -D__MACTYPES__
    -I"$SDK/System/Library/Frameworks/Kernel.framework/Headers"
    -I"$SDK/System/Library/Frameworks/Kernel.framework/PrivateHeaders"
    -I"$KEXT_SRC"
    -Wall -Wextra -Wno-deprecated-declarations -Wno-inconsistent-missing-override -O2
)

clang++ "${COMMON_FLAGS[@]}" \
    -fapple-kext -std=c++17 -fno-exceptions -fno-rtti \
    -c "$KEXT_SRC/GoodixSPI.cpp" -o "$BUILD_DIR/GoodixSPI.o"

clang "${COMMON_FLAGS[@]}" \
    -c "$BUILD_DIR/kmod_info.c" -o "$BUILD_DIR/kmod_info.o"

clang++ -arch x86_64 \
    -mmacosx-version-min=14.5 \
    -isysroot "$SDK" \
    -Xlinker -kext \
    -nostdlib \
    -o "$KEXT_OUT/Contents/MacOS/GoodixSPI" \
    "$BUILD_DIR/GoodixSPI.o" \
    "$BUILD_DIR/kmod_info.o" \
    "$SDK/usr/lib/libkmodc++.a" \
    "$SDK/usr/lib/libkmod.a" \
    "$CC_KEXT_LIB"

cp "$KEXT_SRC/Info.plist" "$KEXT_OUT/Contents/Info.plist"
plutil -lint "$KEXT_OUT/Contents/Info.plist"
codesign --force --sign - "$KEXT_OUT" >/dev/null 2>&1 || true
file "$KEXT_OUT/Contents/MacOS/GoodixSPI"
echo "Built: $KEXT_OUT"
