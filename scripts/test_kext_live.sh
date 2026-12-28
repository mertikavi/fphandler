#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
KEXT_SRC="$ROOT_DIR/build/GoodixSPI.kext"
KEXT_TMP="/tmp/GoodixSPI.kext"
CLI="$ROOT_DIR/build/fphandler"

if [[ $EUID -ne 0 ]]; then
    echo "Please run with sudo: sudo $0" >&2
    exit 1
fi

if [[ ! -d "$KEXT_SRC" ]]; then
    echo "ERROR: $KEXT_SRC not found. Run ./scripts/build_kext.sh first." >&2
    exit 1
fi

echo "[1/4] Preparing root-owned temporary kext at $KEXT_TMP ..."
kmutil unload -b com.fphandler.driver.GoodixSPI >/dev/null 2>&1 || true
rm -rf "$KEXT_TMP"
cp -R "$KEXT_SRC" "$KEXT_TMP"
chown -R root:wheel "$KEXT_TMP"
chmod -R 755 "$KEXT_TMP"

echo "[2/4] Loading GoodixSPI.kext live (does not modify EFI) ..."
kmutil load -p "$KEXT_TMP"

sleep 1
echo "[3/4] Recent GoodixSPI kernel logs:"
log show --last 1m --style compact --predicate 'eventMessage CONTAINS "GoodixSPI"' 2>/dev/null | tail -n 25 || true

echo "[4/4] Running GXFP51A0 first-contact SPI probe:"
"$CLI" spi-probe -v
