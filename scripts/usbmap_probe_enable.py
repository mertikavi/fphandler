#!/usr/bin/env python3
"""Safely back up OpenCore EFI USBMap/config and enable disabled HS ports for discovery."""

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
CONFIG_PLIST = EFI_OC / "config.plist"
BACKUP_ROOT = Path(__file__).resolve().parent.parent / "backups"

PORTS_TO_ENABLE = ("HS02", "HS07", "HS08", "HS09", "HS11", "HS12")


def main() -> int:
    if not USBMAP_PLIST.exists():
        print(f"ERROR: {USBMAP_PLIST} not found. Is /Volumes/EFI mounted?", file=sys.stderr)
        return 1

    timestamp = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
    backup_dir = BACKUP_ROOT / f"efi-{timestamp}"
    backup_dir.mkdir(parents=True, exist_ok=True)

    shutil.copytree(USBMAP_KEXT, backup_dir / "USBMap.kext")
    if CONFIG_PLIST.exists():
        shutil.copy2(CONFIG_PLIST, backup_dir / "config.plist")
    print(f"Backup created at: {backup_dir}")

    with USBMAP_PLIST.open("rb") as f:
        plist = plistlib.load(f)

    personalities = plist.get("IOKitPersonalities", {})
    if not personalities:
        print("ERROR: No IOKitPersonalities in USBMap.kext Info.plist", file=sys.stderr)
        return 1

    changed = []
    for personality_name, personality in personalities.items():
        merge = personality.get("IOProviderMergeProperties", {})
        ports = merge.get("ports", {})
        if not ports:
            continue

        for port_name in PORTS_TO_ENABLE:
            if port_name not in ports:
                continue
            entry = ports[port_name]
            if "#port" in entry:
                entry["port"] = entry.pop("#port")
                changed.append(port_name)
            if "#usb-port-number" in entry:
                entry["usb-port-number"] = entry.pop("#usb-port-number")

        enabled_ports = [
            (name, struct.unpack("<I", entry["port"])[0])
            for name, entry in ports.items()
            if "port" in entry
        ]
        enabled_ports.sort(key=lambda item: item[1])

        if len(enabled_ports) > 15:
            print(
                f"ERROR: Enabled port count ({len(enabled_ports)}) exceeds macOS 15-port limit!",
                file=sys.stderr,
            )
            return 1

        max_port_num = max(num for _, num in enabled_ports)
        merge["port-count"] = struct.pack("<I", max_port_num)

        print(f"Personality '{personality_name}':")
        print(f"  Newly enabled ports : {changed}")
        print(f"  Total active ports  : {len(enabled_ports)} / 15")
        print(f"  Active port list    : {[name for name, _ in enabled_ports]}")
        print(f"  Updated port-count  : {max_port_num} (0x{max_port_num:02x})")

    with USBMAP_PLIST.open("wb") as f:
        plistlib.dump(plist, f, fmt=plistlib.FMT_XML, sort_keys=True)

    res = subprocess.run(["plutil", "-lint", str(USBMAP_PLIST)], capture_output=True, text=True)
    print(res.stdout.strip())
    if res.returncode != 0:
        print(res.stderr.strip(), file=sys.stderr)
        print("Restoring backup due to lint failure!", file=sys.stderr)
        shutil.copy2(backup_dir / "USBMap.kext" / "Contents" / "Info.plist", USBMAP_PLIST)
        return 1

    return 0


if __name__ == "__main__":
    sys.exit(main())
