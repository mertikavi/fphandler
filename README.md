# fphandler

A complete, modular fingerprint authentication stack for Hackintosh laptops with a Goodix SPI fingerprint sensor (`GXFP51A0`).

It brings fingerprint authentication to macOS without needing Apple Touch ID hardware:

- **Terminal `sudo` authentication** via macOS PAM (`/etc/pam.d/sudo_local`), with instant fallback to password on wrong finger, `Ctrl+C`, timeout, or SSH sessions.
- **Lock Screen unlock** (`Control + Command + Q`) using a kernel virtual HID keyboard (`IOHIDDevice`) that works inside macOS Sonoma Secure Input.
- **Admin password dialogs (`SecurityAgent`)** in System Settings and installers.
- **Native Menu Bar app (`FphandlerUI.app`)** to enroll, list, delete, and test fingerprints without using the terminal.
- **Lock Screen feedback** via Caps Lock LED blinks and subtle system sounds (always restores the previous Caps Lock state).
- **S3 sleep/wake recovery** built directly into the kext.

## Tested Hardware

- **Laptop:** Huawei MateBook D15 (`BOHB-WAX9`, Intel Core i3-10110U)
- **SPI Host Controller:** Intel Comet Lake-LP Serial IO GSPI1 (`PCI 8086:02ab`)
- **Fingerprint Sensor:** Goodix Milan-SPI `GXFP51A0` (`Chip ID 0x2504`, MCU HDSC HC32F460, firmware `GF_HC460SEC_APP_14103`)
- **macOS Version:** macOS Sonoma 14.8.7 (`x86_64`)

Other Intel Comet Lake-LP / Cannon Lake-LP laptops with a `GXFP51A0` sensor running `GF_HC460SEC_APP_1410x` firmware may also work, because the kext parses Reset and IRQ GPIO pins dynamically from ACPI `_CRS`.

## Requirements

- macOS 14.x (`x86_64`) with OpenCore
- Fingerprint sensor enabled in BIOS
- SIP configured to allow loading unsigned kexts (`csr-active-config` with Kext Signing disabled, or sign `GoodixSPI.kext` with your own certificate)
- Xcode Command Line Tools (`clang`, `swiftc`, macOS SDK)
- CMake, Ninja, and Homebrew OpenSSL 3 (`/usr/local/opt/openssl@3`)

```bash
brew install cmake ninja openssl@3
```

## Architecture

| Component | Path | What it does |
| --- | --- | --- |
| `GoodixSPI.kext` | `kext/GoodixSPI/` | Drives Intel LPSS GSPI1 + ACPI `_CRS` GPIO pins, recovers PCI D0 across sleep/wake, and exposes a root-only virtual HID keyboard (`GoodixVirtualKeyboard`) for Lock Screen unlock. |
| `fphandler` CLI | `src/cli/main.c` | Manages TLS 1.2 (`PSK-AES128-GCM-SHA256`) sessions, one-time factory PMK recovery via the `0xF4` CRC oracle, enrollment, verification, and threshold calibration (`bench`). |
| `fphandlerd` | `src/daemon/` | Root `LaunchDaemon` listening on `/var/run/fphandler.sock`. Verifies callers with `LOCAL_PEERCRED`, runs local contrast normalization + 4x4 grid-distributed FAST-9/BRIEF-256 + ZNCC matching, and gates virtual HID typing behind a 5-second one-shot biometric token. |
| `pam_fphandler.so` | `src/pam/pam_fphandler.c` | PAM module for `/etc/pam.d/sudo_local`. Always returns `PAM_IGNORE` on any failure, timeout, wrong finger, `Ctrl+C`, or remote SSH session so you can never be locked out. |
| `FphandlerUI.app` | `src/ui/fphandler_ui.swift` | Native Swift menu bar app (`LSUIElement=true`). Handles live enrollment/deletion (protected by macOS `LAContext` authentication), Keychain password storage, active keyboard layout mapping (`UCKeyTranslate`), Lock Screen unlock, and `SecurityAgent` prompts. |
| `efi_install_kext.py` | `scripts/efi_install_kext.py` | Backs up your OpenCore EFI, installs `GoodixSPI.kext`, updates `config.plist`, validates with `plutil -lint`, and supports one-command rollback. |

## Build

```bash
# 1. Build the kernel extension
./scripts/build_kext.sh

# 2. Build the CLI, daemon, PAM module, and unit tests
cmake -S . -B build -G Ninja
cmake --build build
ctest --test-dir build --output-on-failure

# 3. Build the Menu Bar app
./scripts/build_ui.sh
```

## Step-by-Step Setup

### 1. Load `GoodixSPI.kext` Live and Test Hardware

Before touching your OpenCore EFI, test the kext safely in memory:

```bash
sudo ./scripts/test_kext_live.sh
```

You should see `GoodixSPI: Virtual HID keyboard started` in the kernel log and `GF_HC460SEC_APP_14103` in the SPI probe output.

### 2. First-Time Sensor Initialization (One-Time Key Extraction)

On the very first run, `fphandler` recovers the sensor's 48-byte factory TLS key using a read-only CRC check (takes about 1 to 2 minutes once) and caches it in `/var/db/fphandler/sensor.psk` (`0600`, root-only). Every run after that connects in under a second.

```bash
sudo ./build/fphandler init-test -v
```

### 3. Enroll Your First Fingerprint

Touch the sensor 10 times, slightly varying finger position and angle across touches:

```bash
sudo ./build/fphandler enroll
```

You can test accuracy with the built-in calibration benchmark (5 genuine touches + 5 touches with a different finger):

```bash
sudo ./build/fphandler bench 5
```

### 4. Install Daemon, `sudo` PAM, and Menu Bar App

```bash
sudo ./scripts/install.sh --all
```

This installs root binaries into `/Library/PrivilegedHelperTools/fphandler/`, enables `/etc/pam.d/sudo_local`, starts `fphandlerd`, installs `/Applications/FphandlerUI.app`, and starts its user LaunchAgent.

Test `sudo` in a **new Terminal window** (keep your current terminal open just in case):

```bash
sudo -k && sudo whoami
```

### 5. Set Up Lock Screen and Admin Dialog Unlock

Click the fingerprint icon in the macOS menu bar:

1. Select **Set Keychain Password** from the menu and enter your macOS account password. It is stored encrypted in your macOS Login Keychain (`com.fphandler.unlock`), never in plaintext on disk.
2. When macOS Keychain asks to allow `FphandlerUI` access, click **Always Allow**.
3. Lock your screen with `Control + Command + Q`, wait 1 to 2 seconds, and touch the power button sensor.

Lock Screen Caps Lock LED + sound feedback patterns:
- **1 short blink + Pop sound:** Fingerprint matched, unlocking now.
- **2 quick blinks + Basso sound:** Fingerprint did not match, try again.
- **3 long blinks + Basso sound:** Sensor temporarily locked out (1 minute after 5 consecutive mismatches).

### 6. Install `GoodixSPI.kext` Permanently to OpenCore EFI

Once everything works, install the kext to your OpenCore EFI so it loads automatically at every boot:

```bash
sudo python3 ./scripts/efi_install_kext.py
```

The script automatically backs up your existing `config.plist` and kexts into `backups/` and verifies the result with `plutil -lint`.

## Managing Fingerprints

You can add, view, or delete fingerprints directly from the **Menu Bar icon** (protected by macOS password confirmation), or from the terminal:

```bash
# Add another finger (use a unique name so it does not overwrite right-index)
sudo /Library/PrivilegedHelperTools/fphandler/fphandler enroll left-index

# List enrolled fingers
sudo /Library/PrivilegedHelperTools/fphandler/fphandler list

# Delete a finger
sudo /Library/PrivilegedHelperTools/fphandler/fphandler delete left-index

# Verify with verbose metrics (inliers, ZNCC, overlap, ridge agreement)
sudo /Library/PrivilegedHelperTools/fphandler/fphandler verify -v

# Run genuine vs impostor benchmark
sudo /Library/PrivilegedHelperTools/fphandler/fphandler bench 5
```

## Security Notes

- Root binaries (`fphandler`, `fphandlerd`, `pam_fphandler.so`) are installed in root-owned `/Library/PrivilegedHelperTools/fphandler/` and statically link OpenSSL 3 so they never load libraries from user-writable paths.
- The cached factory TLS key (`/var/db/fphandler/sensor.psk`) and templates (`/var/db/fphandler/templates/`) are stored root-only with `0600`/`0700` permissions.
- Your macOS password is never stored in files or logs; it lives only in your macOS Login Keychain.
- The kernel virtual HID keyboard (`kGoodixSPIMethodHidKey`) requires root privileges, and `fphandlerd` only accepts a virtual typing request within 5 seconds of a live fingerprint match for the exact same user UID (one-shot token, wiped from memory immediately after use).
- `pam_fphandler.so` ignores SSH sessions and always falls back to password authentication via `PAM_IGNORE`.

## Uninstall and Rollback

Remove the daemon, PAM entry, and Menu Bar app (keeps your cached sensor key and enrolled fingerprints in `/var/db/fphandler` in case you reinstall):

```bash
sudo ./scripts/uninstall.sh
```

To also remove `GoodixSPI.kext` from OpenCore EFI and restore your previous `config.plist`:

```bash
sudo python3 ./scripts/efi_install_kext.py --rollback backups/<backup-folder-name>
```

## License and Credits

Copyright (c) 2026 mertikavi. Licensed under `LGPL-2.1-or-later` (see [LICENSE](LICENSE)).

Protocol and matching references draw on open-source community research from `libfprint-goodix-spi` (PR #14 by Berke Kabagoz), `goodix-fingerprint-spi-linux`, `huawei-matebook-13-linux` (GodsQuantum), and the `sigfm` matcher authors.
