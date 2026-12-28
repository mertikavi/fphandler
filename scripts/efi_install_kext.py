#!/usr/bin/env python3
"""
Safely install GoodixSPI.kext into OpenCore EFI and restore the clean original
USBMap.kext backup (reverting the temporary Phase 1 12-port USB diagnostic edit).

Usage:
  sudo python3 scripts/efi_install_kext.py
  sudo python3 scripts/efi_install_kext.py --disk /dev/disk0s1
  sudo python3 scripts/efi_install_kext.py --rollback backups/efi-pre-goodix-YYYYMMDD-HHMMSS
"""
import argparse
import datetime
import os
import plistlib
import shutil
import subprocess
import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
BUILD_KEXT = ROOT_DIR / "build" / "GoodixSPI.kext"
ORIG_USBMAP_BACKUP = ROOT_DIR / "backups" / "efi-20261228-012516" / "USBMap.kext"
BACKUPS_DIR = ROOT_DIR / "backups"
EFI_MOUNT = Path("/Volumes/EFI")

KEXT_ENTRY = {
    "Arch": "x86_64",
    "BundlePath": "GoodixSPI.kext",
    "Comment": "Goodix GXFP51A0 SPI fingerprint driver (Intel CML-LP GSPI1)",
    "Enabled": True,
    "ExecutablePath": "Contents/MacOS/GoodixSPI",
    "MaxKernel": "",
    "MinKernel": "",
    "PlistPath": "Contents/Info.plist",
}


def run(cmd, check=True, capture=False):
    return subprocess.run(
        cmd,
        check=check,
        text=True,
        stdout=subprocess.PIPE if capture else None,
        stderr=subprocess.PIPE if capture else None,
    )


def find_efi_disk(explicit_disk):
    if explicit_disk:
        return explicit_disk
    out = run(["diskutil", "list", "-plist"], capture=True).stdout
    pl = plistlib.loads(out.encode("utf-8"))
    for disk in pl.get("AllDisksAndPartitions", []):
        for part in disk.get("Partitions", []):
            if part.get("Content") == "EFI":
                return "/dev/" + part["DeviceIdentifier"]
    return "/dev/disk0s1"


def mount_efi(disk_dev):
    if (EFI_MOUNT / "EFI" / "OC" / "config.plist").is_file():
        return False  # Already mounted
    print(f"[EFI] Mounting {disk_dev} ...")
    run(["diskutil", "mount", disk_dev])
    if not (EFI_MOUNT / "EFI" / "OC" / "config.plist").is_file():
        raise RuntimeError(
            f"Mounted {disk_dev} but /Volumes/EFI/EFI/OC/config.plist was not found."
        )
    return True


def unmount_efi(disk_dev):
    print(f"[EFI] Unmounting {disk_dev} ...")
    run(["diskutil", "unmount", disk_dev], check=False)


def verify_plist(plist_path):
    res = run(["plutil", "-lint", str(plist_path)], check=False, capture=True)
    if res.returncode != 0:
        raise RuntimeError(f"plutil -lint failed: {res.stdout} {res.stderr}")


def backup_current_efi(oc_dir):
    ts = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
    bdir = BACKUPS_DIR / f"efi-pre-goodix-{ts}"
    bdir.mkdir(parents=True, exist_ok=True)
    shutil.copy2(oc_dir / "config.plist", bdir / "config.plist")
    usbmap = oc_dir / "Kexts" / "USBMap.kext"
    if usbmap.exists():
        shutil.copytree(usbmap, bdir / "USBMap.kext")
    existing_goodix = oc_dir / "Kexts" / "GoodixSPI.kext"
    if existing_goodix.exists():
        shutil.copytree(existing_goodix, bdir / "GoodixSPI.kext")
    print(f"[Backup] Saved current EFI config/kexts to {bdir}")
    return bdir


def do_rollback(oc_dir, backup_dir):
    bdir = Path(backup_dir)
    if not (bdir / "config.plist").is_file():
        raise RuntimeError(f"Backup config.plist not found in {bdir}")
    shutil.copy2(bdir / "config.plist", oc_dir / "config.plist")
    verify_plist(oc_dir / "config.plist")

    target_goodix = oc_dir / "Kexts" / "GoodixSPI.kext"
    if target_goodix.exists():
        shutil.rmtree(target_goodix)
    if (bdir / "GoodixSPI.kext").exists():
        shutil.copytree(bdir / "GoodixSPI.kext", target_goodix)

    if (bdir / "USBMap.kext").exists():
        target_usb = oc_dir / "Kexts" / "USBMap.kext"
        if target_usb.exists():
            shutil.rmtree(target_usb)
        shutil.copytree(bdir / "USBMap.kext", target_usb)
    print(f"[Rollback] Restored EFI from {bdir}")


def do_install(oc_dir, restore_usbmap, dry_run):
    if not (BUILD_KEXT / "Contents" / "MacOS" / "GoodixSPI").is_file():
        raise RuntimeError(
            f"Missing {BUILD_KEXT}. Run ./scripts/build_kext.sh first."
        )

    config_path = oc_dir / "config.plist"
    kexts_dir = oc_dir / "Kexts"

    with open(config_path, "rb") as f:
        pl = plistlib.load(f)

    adds = pl.get("Kernel", {}).get("Add")
    if not isinstance(adds, list):
        raise RuntimeError("config.plist does not contain Kernel -> Add array")

    # Update existing entry or append cleanly
    replaced = False
    for idx, entry in enumerate(adds):
        if entry.get("BundlePath") == KEXT_ENTRY["BundlePath"]:
            adds[idx] = dict(KEXT_ENTRY)
            replaced = True
            break
    if not replaced:
        adds.append(dict(KEXT_ENTRY))

    if dry_run:
        print(f"[Dry-run] Would {'update' if replaced else 'append'} GoodixSPI.kext in {config_path}")
        print(f"[Dry-run] Would copy {BUILD_KEXT} -> {kexts_dir / 'GoodixSPI.kext'}")
        if restore_usbmap and ORIG_USBMAP_BACKUP.exists():
            print(f"[Dry-run] Would restore {ORIG_USBMAP_BACKUP} -> {kexts_dir / 'USBMap.kext'}")
        return

    backup_dir = backup_current_efi(oc_dir)
    try:
        # 1. Copy GoodixSPI.kext
        dst_kext = kexts_dir / "GoodixSPI.kext"
        if dst_kext.exists():
            shutil.rmtree(dst_kext)
        shutil.copytree(BUILD_KEXT, dst_kext)
        print(f"[Install] Copied GoodixSPI.kext -> {dst_kext}")

        # 2. Restore original clean 6-port USBMap.kext if backup exists
        if restore_usbmap and (ORIG_USBMAP_BACKUP / "Contents" / "Info.plist").is_file():
            dst_usb = kexts_dir / "USBMap.kext"
            if dst_usb.exists():
                shutil.rmtree(dst_usb)
            shutil.copytree(ORIG_USBMAP_BACKUP, dst_usb)
            verify_plist(dst_usb / "Contents" / "Info.plist")
            print(f"[Restore] Restored original 6-port USBMap.kext from {ORIG_USBMAP_BACKUP}")

        # 3. Atomically write and lint config.plist
        tmp_plist = oc_dir / "config.plist.tmp"
        with open(tmp_plist, "wb") as f:
            plistlib.dump(pl, f, fmt=plistlib.FMT_XML, sort_keys=False)
        verify_plist(tmp_plist)
        os.replace(tmp_plist, config_path)
        verify_plist(config_path)
        print(f"[Install] {'Updated' if replaced else 'Added'} GoodixSPI.kext in {config_path} (plutil OK)")
        print(f"[Done] Permanent EFI install complete! Rollback command if ever needed:")
        print(f"       sudo python3 {Path(__file__).resolve()} --rollback {backup_dir}")
    except Exception:
        print("[ERROR] Installation failed; rolling back EFI automatically...", file=sys.stderr)
        do_rollback(oc_dir, backup_dir)
        raise


def main():
    parser = argparse.ArgumentParser(description="Install GoodixSPI.kext into OpenCore EFI.")
    parser.add_argument("--disk", help="EFI partition device (default: auto-detect, e.g. /dev/disk0s1)")
    parser.add_argument("--keep-mounted", action="store_true", help="Do not unmount /Volumes/EFI after finishing")
    parser.add_argument("--skip-usbmap-restore", action="store_true", help="Keep current USBMap.kext unchanged")
    parser.add_argument("--dry-run", action="store_true", help="Show planned changes without modifying EFI")
    parser.add_argument("--rollback", metavar="BACKUP_DIR", help="Restore EFI from a backup directory")
    args = parser.parse_args()

    if os.geteuid() != 0 and not args.dry_run:
        print("Run with sudo.", file=sys.stderr)
        return 1

    disk_dev = find_efi_disk(args.disk)
    did_mount = False
    try:
        did_mount = mount_efi(disk_dev)
        oc_dir = EFI_MOUNT / "EFI" / "OC"
        if args.rollback:
            do_rollback(oc_dir, args.rollback)
        else:
            do_install(oc_dir, restore_usbmap=not args.skip_usbmap_restore, dry_run=args.dry_run)
    finally:
        if did_mount and not args.keep_mounted:
            unmount_efi(disk_dev)
    return 0


if __name__ == "__main__":
    sys.exit(main())
