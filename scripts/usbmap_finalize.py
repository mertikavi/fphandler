#!/usr/bin/env python3
"""Finalize USBMap.kext by marking the discovered fingerprint port as Internal (255)
and disabling unused discovery ports."""

import argparse
import datetime
import plistlib
import shutil
import struct
import subprocess
import sys
from pathlib import Path

EFI_OC = Path("/Volumes/EFI/EFI/OC")
USBMAP_KEXT = EFI_OC / "Kexts" / "USBMap.kext"
USBMAP_PLIST = USBMAP_KEXT / "Contents" / "Info.plist"
BACKUP_ROOT = Path(__file__).resolve().parent.parent / "backups"

BASE_PORTS = {"HS01", "HS03", "HS04", "HS05", "HS06", "HS10"}


def main() -> int:
    parser = argparse.ArgumentParser(description="Finalize USBMap.kext for fingerprint sensor")
    parser.add_argument(
        "--fp-port",
        required=True,
        help="Discovered USB port name holding the fingerprint sensor (e.g., HS07)",
    )
    args = parser.parse_args()
    fp_port = args.fp_port.upper()

    if not USBMAP_PLIST.exists():
        print(f"ERROR: {USBMAP_PLIST} not found.", file=sys.stderr)
        return 1

    timestamp = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
    backup_dir = BACKUP_ROOT / f"efi-pre-finalize-{timestamp}"
    backup_dir.mkdir(parents=True, exist_ok=True)
    shutil.copytree(USBMAP_KEXT, backup_dir / "USBMap.kext")
    print(f"Pre-finalize backup saved to: {backup_dir}")

    with USBMAP_PLIST.open("rb") as f:
        plist = plistlib.load(f)

    keep_ports = BASE_PORTS | {fp_port}

    for personality_name, personality in plist.get("IOKitPersonalities", {}).items():
        merge = personality.get("IOProviderMergeProperties", {})
        ports = merge.get("ports", {})
        if fp_port not in ports:
            print(f"ERROR: Port {fp_port} not found in {personality_name}", file=sys.stderr)
            return 1

        for name, entry in ports.items():
            if name in keep_ports:
                if "#port" in entry:
                    entry["port"] = entry.pop("#port")
                if "#usb-port-number" in entry:
                    entry["usb-port-number"] = entry.pop("#usb-port-number")
                if name == fp_port:
                    entry["UsbConnector"] = 255
                    entry["usb-port-type"] = 255
                    entry["Comment"] = "Fingerprint Sensor (Internal)"
            else:
                if "port" in entry:
                    entry["#port"] = entry.pop("port")
                if "usb-port-number" in entry:
                    entry["#usb-port-number"] = entry.pop("usb-port-number")

        enabled_ports = [
            (name, struct.unpack("<I", entry["port"])[0])
            for name, entry in ports.items()
            if "port" in entry
        ]
        enabled_ports.sort(key=lambda item: item[1])
        max_port_num = max(num for _, num in enabled_ports)
        merge["port-count"] = struct.pack("<I", max_port_num)

        print(f"Personality '{personality_name}' finalized:")
        print(f"  Fingerprint port  : {fp_port} (UsbConnector=255 Internal)")
        print(f"  Active ports ({len(enabled_ports)}): {[n for n, _ in enabled_ports]}")
        print(f"  port-count        : {max_port_num}")

    with USBMAP_PLIST.open("wb") as f:
        plistlib.dump(plist, f, fmt=plistlib.FMT_XML, sort_keys=True)

    res = subprocess.run(["plutil", "-lint", str(USBMAP_PLIST)], capture_output=True, text=True)
    print(res.stdout.strip())
    return res.returncode


if __name__ == "__main__":
    sys.exit(main())
