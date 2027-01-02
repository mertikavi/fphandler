#!/usr/bin/env python3
# SPDX-License-Identifier: LGPL-2.1-or-later
"""
Safe installer / tester / rollback helper for FphandlerAuth.bundle
(native macOS Security.framework AuthorizationPlugin).

Modes:
  --status        Show bundle install state and current 'authenticate' mechanisms
  --test-right    Install bundle & create sandboxed 'com.fphandler.test.auth' right
                  (does NOT touch system 'authenticate')
  --trigger-test  Invoke Apple SecurityAgent live against 'com.fphandler.test.auth'
  --enable        Back up stock 'authenticate', install bundle, enable native Touch ID
                  + password SecurityAgent dialog for macOS admin prompts
  --rollback      Restore stock Apple 'authenticate' rule and remove FphandlerAuth.bundle
"""

import argparse
import ctypes
import os
import plistlib
import shutil
import subprocess
import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
BUILD_BUNDLE = ROOT_DIR / "build" / "FphandlerAuth.bundle"
DEST_DIR = Path("/Library/Security/SecurityAgentPlugins")
DEST_BUNDLE = DEST_DIR / "FphandlerAuth.bundle"
BACKUP_PLIST = Path("/var/db/fphandler/authenticate.stock.plist")
TEST_RIGHT = "com.fphandler.test.auth"

STOCK_MECHANISMS = [
    "builtin:authenticate",
    "builtin:reset-password,privileged",
    "builtin:authenticate,privileged",
]

FPHANDLER_MECHANISMS = [
    "FphandlerAuth:ui",
    "FphandlerAuth:verify,privileged",
]


def require_root():
    if os.geteuid() != 0:
        print("Error: run this command with sudo.", file=sys.stderr)
        sys.exit(1)


def read_right(name: str) -> dict:
    res = subprocess.run(
        ["/usr/bin/security", "authorizationdb", "read", name],
        capture_output=True,
    )
    if res.returncode != 0:
        raise RuntimeError(f"Failed to read authorizationdb right '{name}': {res.stderr.decode().strip()}")
    return plistlib.loads(res.stdout)


def write_right(name: str, data: dict):
    raw = plistlib.dumps(data, fmt=plistlib.FMT_XML)
    res = subprocess.run(
        ["/usr/bin/security", "authorizationdb", "write", name],
        input=raw,
        capture_output=True,
    )
    if res.returncode != 0:
        raise RuntimeError(f"Failed to write authorizationdb right '{name}': {res.stderr.decode().strip()}")


def remove_right(name: str):
    subprocess.run(
        ["/usr/bin/security", "authorizationdb", "remove", name],
        capture_output=True,
    )


def install_bundle():
    if not BUILD_BUNDLE.is_dir():
        print(f"Error: {BUILD_BUNDLE} not found. Run ./scripts/build_authplugin.sh first.", file=sys.stderr)
        sys.exit(1)
    DEST_DIR.mkdir(parents=True, exist_ok=True)
    if DEST_BUNDLE.exists():
        shutil.rmtree(DEST_BUNDLE)
    shutil.copytree(BUILD_BUNDLE, DEST_BUNDLE)
    subprocess.run(["/usr/sbin/chown", "-R", "root:wheel", str(DEST_BUNDLE)], check=True)
    subprocess.run(["/bin/chmod", "-R", "go-w,a+rX", str(DEST_BUNDLE)], check=True)
    # Preserve persistent local code-signing identity if already validly signed
    verify = subprocess.run(["/usr/bin/codesign", "--verify", "--deep", "--strict", str(DEST_BUNDLE)],
                            capture_output=True)
    if verify.returncode != 0:
        subprocess.run(["/usr/bin/codesign", "--force", "--deep", "--sign", "-", str(DEST_BUNDLE)],
                       capture_output=True)
    # Flush any cached plugin image in idle SecurityAgentHelper / authorizationhosthelper
    subprocess.run(["/usr/bin/killall", "SecurityAgentHelper-x86_64"], capture_output=True)
    subprocess.run(["/usr/bin/killall", "authorizationhosthelper.x86_64"], capture_output=True)
    print(f"Installed: {DEST_BUNDLE}")


def cmd_status():
    print(f"Bundle installed : {DEST_BUNDLE.is_dir()} ({DEST_BUNDLE})")
    print(f"Stock backup     : {BACKUP_PLIST.is_file()} ({BACKUP_PLIST})")
    try:
        auth = read_right("authenticate")
        mechs = auth.get("mechanisms", [])
        active = any("FphandlerAuth:" in m for m in mechs)
        print(f"Native active    : {active}")
        print(f"authenticate     : {mechs}")
    except Exception as e:
        print(f"authenticate     : error ({e})")


def cmd_test_right():
    require_root()
    install_bundle()
    rule = {
        "class": "evaluate-mechanisms",
        "comment": "Sandboxed test right for FphandlerAuth.bundle",
        "mechanisms": FPHANDLER_MECHANISMS,
        "shared": False,
        "tries": 10,
        "version": 1,
    }
    write_right(TEST_RIGHT, rule)
    print(f"Created sandboxed test right '{TEST_RIGHT}' (system 'authenticate' untouched).")
    print("Run this (without sudo!) to test the live SecurityAgent dialog:")
    print(f"  python3 {Path(__file__).resolve()} --trigger-test")


def cmd_trigger_test():
    sec = ctypes.CDLL("/System/Library/Frameworks/Security.framework/Security")

    class AuthItem(ctypes.Structure):
        _fields_ = [
            ("name", ctypes.c_char_p),
            ("valueLength", ctypes.c_size_t),
            ("value", ctypes.c_void_p),
            ("flags", ctypes.c_uint32),
        ]

    class AuthItemSet(ctypes.Structure):
        _fields_ = [
            ("count", ctypes.c_uint32),
            ("items", ctypes.POINTER(AuthItem)),
        ]

    auth_ref = ctypes.c_void_p()
    st = sec.AuthorizationCreate(None, None, 0, ctypes.byref(auth_ref))
    if st != 0:
        print(f"AuthorizationCreate failed: {st}")
        sys.exit(1)

    item = AuthItem(TEST_RIGHT.encode("utf-8"), 0, None, 0)
    rights = AuthItemSet(1, ctypes.pointer(item))
    # kAuthorizationFlagInteractionAllowed (1) | kAuthorizationFlagExtendRights (2)
    flags = 1 | 2
    print(f"Opening native macOS SecurityAgent dialog for '{TEST_RIGHT}'...")
    st = sec.AuthorizationCopyRights(auth_ref, ctypes.byref(rights), None, flags, None)
    sec.AuthorizationFree(auth_ref, 0)
    if st == 0:
        print("SUCCESS: Native SecurityAgent authorization APPROVED!")
        sys.exit(0)
    elif st == -60006:
        print("CANCELLED by user.")
        sys.exit(1)
    else:
        print(f"FAILED with OSStatus={st}")
        sys.exit(1)


def cmd_enable():
    require_root()
    install_bundle()

    auth = read_right("authenticate")
    mechs = auth.get("mechanisms", [])
    if not any("FphandlerAuth:" in m for m in mechs):
        BACKUP_PLIST.parent.mkdir(parents=True, exist_ok=True)
        with open(BACKUP_PLIST, "wb") as f:
            plistlib.dump(auth, f, fmt=plistlib.FMT_XML)
        os.chmod(BACKUP_PLIST, 0o600)
        print(f"Backed up stock 'authenticate' rule to {BACKUP_PLIST}")

    auth["mechanisms"] = FPHANDLER_MECHANISMS
    write_right("authenticate", auth)
    print("ENABLED: Native FphandlerAuth SecurityAgent plugin is now active for macOS admin prompts!")
    print("To restore stock Apple dialog anytime:")
    print(f"  sudo python3 {Path(__file__).resolve()} --rollback")


def cmd_rollback():
    require_root()
    if BACKUP_PLIST.is_file():
        with open(BACKUP_PLIST, "rb") as f:
            stock = plistlib.load(f)
        write_right("authenticate", stock)
        print(f"Restored 'authenticate' from backup: {BACKUP_PLIST}")
    else:
        auth = read_right("authenticate")
        auth["mechanisms"] = STOCK_MECHANISMS
        write_right("authenticate", auth)
        print("Restored stock Apple 'authenticate' mechanisms.")

    remove_right(TEST_RIGHT)
    if DEST_BUNDLE.exists():
        shutil.rmtree(DEST_BUNDLE)
        print(f"Removed: {DEST_BUNDLE}")
    print("Rollback complete.")


def main():
    p = argparse.ArgumentParser(description="Install/test/rollback FphandlerAuth.bundle")
    g = p.add_mutually_exclusive_group(required=True)
    g.add_argument("--status", action="store_true")
    g.add_argument("--test-right", action="store_true")
    g.add_argument("--trigger-test", action="store_true")
    g.add_argument("--enable", action="store_true")
    g.add_argument("--rollback", action="store_true")
    args = p.parse_args()

    if args.status:
        cmd_status()
    elif args.test_right:
        cmd_test_right()
    elif args.trigger_test:
        cmd_trigger_test()
    elif args.enable:
        cmd_enable()
    elif args.rollback:
        cmd_rollback()


if __name__ == "__main__":
    main()
