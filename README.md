<p align="center">
  <img src="assets/logo.png" alt="fphandler logo" width="128" height="128" />
</p>

<h1 align="center">fphandler</h1>

<p align="center">
  A complete, modular fingerprint authentication stack for Hackintosh laptops with a Goodix SPI fingerprint sensor (<code>GXFP51A0</code>).
</p>

It brings a Touch ID-like experience to macOS without Apple T2 / Secure Enclave hardware:

- **Terminal `sudo` authentication** via macOS PAM (`/etc/pam.d/sudo_local`), with instant (< 30 ms) password fallback on `Ctrl+C`, `Enter`, `Esc`, wrong finger, timeout, or remote SSH sessions.
- **Native macOS `AuthorizationPlugin` (`FphandlerAuth.bundle`)** for System Settings and installer admin prompts, displaying a native Touch ID + Password dialog inside Apple's `SecurityAgent` with OpenDirectory password fallback and one-command rollback.
- **Lock Screen unlock** (`Control + Command + Q`) using a kernel virtual HID keyboard (`GoodixVirtualKeyboard : IOHIDDevice`) that works inside macOS Sonoma Secure Input.
- **Always-warm sensor & automatic S3 wake recovery**: keeps the TLS 1.2 session warm while awake (0 ms cold-open delay) and automatically detects S3 wake to pre-warm the sensor in the background before you touch it.
- **Per-app encrypted Keychain passwords (`1Password`, `Bitwarden`, `KeePassXC`, browsers, etc.)**: automatically prompts for your fingerprint when a password field (`AXSecureTextField`) is focused in a saved app, or manually anywhere via **`Option + Command + F`**, with support for long master passwords up to 256 characters.
- **Frosted-glass Touch ID HUD & unified feedback**: macOS-style on-screen HUD (`NSVisualEffectView`) plus Caps Lock LED and system sounds (`Tink` on touch, `Pop` on match, `Basso` + quick blinks on mismatch) across `sudo`, admin prompts, Quick Fill, and tests.
- **Native Menu Bar app (`FphandlerUI.app`)** with 12-step guided enrollment, fingerprint management protected by `LAContext`, custom macOS Touch ID app icon, and optional persistent local code signing so Accessibility and Keychain grants survive rebuilds.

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
| `GoodixSPI.kext` | `kext/GoodixSPI/` | Drives Intel LPSS GSPI1 + ACPI `_CRS` GPIO pins, recovers PCI D0 across S3 sleep/wake, and exposes a root-only virtual HID keyboard (`GoodixVirtualKeyboard`) for Secure Input typing. |
| `fphandler` CLI | `src/cli/main.c` | Manages TLS 1.2 (`PSK-AES128-GCM-SHA256`) sessions, one-time read-only factory PMK recovery via the `0xF4` CRC oracle, 12-step guided enrollment, verification, and calibration (`bench`). |
| `fphandlerd` | `src/daemon/` | Root `LaunchDaemon` on `/var/run/fphandler.sock`. Keeps an always-warm TLS session, auto-prewarms on S3 wake, runs hold-to-read multi-frame burst matching (4x4 FAST-9/BRIEF-256 + mandatory ZNCC), broadcasts Touch ID HUD state via Darwin `notify`, and enforces 5-second one-shot tokens for HID typing (up to 256 chars) and `FphandlerAuth`. |
| `pam_fphandler.so` | `src/pam/pam_fphandler.c` | PAM module for `/etc/pam.d/sudo_local`. Uses `select()` + raw `/dev/tty` reads so `Ctrl+C`, `Enter`, or `Esc` switches immediately to `Password:`. Always returns `PAM_IGNORE` on any failure, timeout, or SSH session. |
| `FphandlerAuth.bundle` | `src/authplugin/` | Official macOS `Security.framework` `AuthorizationPlugin` (`FphandlerAuth:ui` + `FphandlerAuth:verify,privileged`). Shows a native Touch ID + Password dialog in `SecurityAgent`, approves live fingerprints via root-only `FP_OP_CHECK_TOKEN`, and verifies typed passwords (and Lock Screen credentials) natively via OpenDirectory. |
| `FphandlerUI.app` | `src/ui/fphandler_ui.swift` | Native Swift menu bar app (`LSUIElement=true`) with frosted-glass Touch ID HUD, 12-step guided enrollment, Keychain password vault, per-app password auto-prompt (`AXSecureTextField`), `Option + Command + F` Quick Fill hotkey, and Lock Screen unlock. |
| `efi_install_kext.py` | `scripts/efi_install_kext.py` | Backs up your OpenCore EFI, installs `GoodixSPI.kext`, updates `config.plist`, validates with `plutil -lint`, and supports one-command rollback. |

## Build

```bash
# 1. (Optional, recommended) Create a one-time local code-signing certificate
#    so Accessibility and Keychain "Always Allow" permissions survive rebuilds
./scripts/setup_codesign.sh

# 2. Build the kernel extension
./scripts/build_kext.sh

# 3. Build the CLI, daemon, PAM module, and unit tests
cmake -S . -B build -G Ninja
cmake --build build
ctest --test-dir build --output-on-failure

# 4. Build the native AuthorizationPlugin and Menu Bar app
./scripts/build_authplugin.sh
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

On the very first run, `fphandler` recovers the sensor's 48-byte factory TLS key using a read-only CRC check (takes about 1 to 2 minutes once) and caches it in `/var/db/fphandler/sensor.psk` (`0600`, root-only). Every session after that connects in about a second and stays warm in `fphandlerd`.

```bash
sudo ./build/fphandler init-test -v
```

### 3. Enroll Your First Fingerprint

Complete 12 guided touches covering the center, tip, lower pad, and edges of your finger:

```bash
sudo ./build/fphandler enroll
```

You can verify accuracy with the built-in genuine vs impostor calibration benchmark:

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

The frosted-glass Touch ID HUD will appear automatically. Touch the power button to approve, or press `Ctrl+C`, `Enter`, or `Esc` to switch immediately to the standard `Password:` prompt.

### 5. Set Up Lock Screen, Quick Fill, and Per-App Passwords (e.g. 1Password)

Click the Touch ID icon in the macOS menu bar:

1. Select **Set Keychain Password...** and enter your macOS account password. It is stored encrypted in your macOS Login Keychain (`com.fphandler.unlock`), never in plaintext on disk.
2. Select **Grant Accessibility Permission...** and enable `/Applications/FphandlerUI.app` in *System Settings -> Privacy & Security -> Accessibility* (needed for automatic app password-field detection).
3. Click **Refresh Status** and confirm **Accessibility Permission: Granted**.
4. To add a separate password for apps like **1Password**, **Bitwarden**, or **KeePassXC**: click **App Passwords -> Add / Update App Password...**, pick the app, and save its password encrypted in Keychain.
   - Focusing a password field (`AXSecureTextField`) in that app automatically triggers the frosted-glass Touch ID HUD and unlocks it on touch.
   - You can also press **`Option + Command + F`** in any app to manually trigger Quick Password Fill.
5. Lock your screen with `Control + Command + Q` and touch the power button sensor to unlock.

Unified feedback (Caps Lock LED + system sounds, always restores previous Caps Lock state):
- **Finger detected:** Caps Lock LED turns on + subtle `Tink` sound (and HUD switches to `Scanning...`).
- **Match:** LED restores + `Pop` sound + green checkmark HUD + instant unlock/approval.
- **No match:** `Basso` sound + 2 quick Caps Lock blinks + red shake HUD.
- **Locked out (5 consecutive failures):** `Basso` sound + 3 longer Caps Lock blinks + 1-minute cooldown.

### 6. (Optional) Enable Native macOS `AuthorizationPlugin` for Admin Dialogs

First test `FphandlerAuth.bundle` safely on a sandboxed test right without modifying system rules:

```bash
sudo python3 ./scripts/install_authplugin.py --test-right
python3 ./scripts/install_authplugin.py --trigger-test
```

Once verified, enable it for macOS admin prompts (`authenticate` right; your stock Apple rule is backed up automatically and `system.login.console` is never modified):

```bash
sudo python3 ./scripts/install_authplugin.py --enable
```

To restore the stock Apple dialog at any time:

```bash
sudo python3 ./scripts/install_authplugin.py --rollback
```

### 7. Install `GoodixSPI.kext` Permanently to OpenCore EFI

Once everything works, install the kext to your OpenCore EFI so it loads automatically at every boot:

```bash
sudo python3 ./scripts/efi_install_kext.py
```

The script automatically backs up your existing `config.plist` and kexts into `backups/` and validates the result with `plutil -lint`.

## Managing Fingerprints

You can add, view, or delete fingerprints directly from the **Menu Bar icon** (protected by macOS authentication), or from the terminal:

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
- Passwords (both macOS login and per-app passwords) are never stored in files or logs; they live encrypted inside your macOS Login Keychain.
- The kernel virtual HID keyboard (`kGoodixSPIMethodHidKey`) requires root privileges, and `fphandlerd` only accepts virtual typing or `FP_OP_CHECK_TOKEN` within 5 seconds of a live fingerprint match for the exact same user.
- Auto-prompt for app passwords double-checks both the frontmost app PID and `AXSecureTextField` focus immediately before typing so a password is never typed into a non-password field.
- `pam_fphandler.so` ignores SSH sessions and always falls back to password authentication via `PAM_IGNORE`.

## Uninstall and Rollback

Remove the daemon, PAM entries, `FphandlerAuth.bundle` (restoring the stock Apple `authenticate` rule), and `FphandlerUI.app` while keeping your cached sensor key and enrolled fingerprints in `/var/db/fphandler`:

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
