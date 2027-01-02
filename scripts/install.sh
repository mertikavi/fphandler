#!/usr/bin/env bash
# Installs fphandlerd, CLI, optional PAM integration (--sudo-pam, --screensaver-pam),
# and optional Menu Bar UI LaunchAgent (--ui). Use --all for --sudo-pam + --ui.
# Does not touch the EFI or the kext (use scripts/efi_install_kext.py for EFI).
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
# Not /usr/local: Homebrew makes that user-writable, and these files run as root.
DEST=/Library/PrivilegedHelperTools/fphandler
PLIST=/Library/LaunchDaemons/com.fphandler.daemon.plist
SUDO_LOCAL=/etc/pam.d/sudo_local
PAM_LINE="auth       sufficient     $DEST/pam_fphandler.so"

ENABLE_SUDO_PAM=0
ENABLE_SCREENSAVER_PAM=0
ENABLE_UI=0

for arg in "$@"; do
    case "$arg" in
        --sudo-pam)        ENABLE_SUDO_PAM=1 ;;
        --screensaver-pam) ENABLE_SCREENSAVER_PAM=1 ;;
        --ui)              ENABLE_UI=1 ;;
        --all)             ENABLE_SUDO_PAM=1; ENABLE_UI=1 ;;
        -h|--help)
            echo "Usage: sudo $0 [--sudo-pam] [--screensaver-pam] [--ui] [--all]"
            exit 0
            ;;
        *)
            echo "Unknown option: $arg" >&2
            exit 1
            ;;
    esac
done

[[ $EUID -eq 0 ]] || { echo "Run with sudo." >&2; exit 1; }
for f in fphandler fphandlerd pam_fphandler.so; do
    [[ -f "$ROOT_DIR/build/$f" ]] || { echo "Missing build/$f; build first." >&2; exit 1; }
done

launchctl bootout system/com.fphandler.daemon 2>/dev/null || true
install -d -o root -g wheel -m 755 /Library/PrivilegedHelperTools "$DEST"
install -o root -g wheel -m 755 "$ROOT_DIR"/build/{fphandler,fphandlerd,pam_fphandler.so} "$DEST/"
codesign --force --sign - "$DEST/pam_fphandler.so" >/dev/null 2>&1 || true
install -o root -g wheel -m 644 "$ROOT_DIR/scripts/com.fphandler.daemon.plist" "$PLIST"
launchctl bootstrap system "$PLIST"
echo "[OK] fphandlerd installed and started."

if [[ $ENABLE_SUDO_PAM -eq 1 ]]; then
    grep -q '^auth.*include.*sudo_local' /etc/pam.d/sudo || {
        echo "/etc/pam.d/sudo does not include sudo_local; PAM left unchanged." >&2; exit 1; }
    if ! grep -qF "$DEST/pam_fphandler.so" "$SUDO_LOCAL" 2>/dev/null; then
        tmp="$(mktemp "$SUDO_LOCAL.XXXXXX")"
        { echo "$PAM_LINE"; cat "$SUDO_LOCAL" 2>/dev/null || true; } > "$tmp"
        chown root:wheel "$tmp"
        chmod 444 "$tmp"
        mv "$tmp" "$SUDO_LOCAL"
    fi
    echo "[OK] sudo fingerprint enabled (/etc/pam.d/sudo_local)."
    echo "     Keep this terminal open and test 'sudo -k && sudo whoami' in a new one."
fi

if [[ $ENABLE_SCREENSAVER_PAM -eq 1 ]]; then
    BACKUP_DIR="$ROOT_DIR/backups/pam-$(date +%Y%m%d-%H%M%S)"
    mkdir -p "$BACKUP_DIR"
    for pf in /etc/pam.d/screensaver /etc/pam.d/screensaver_new; do
        [[ -f "$pf" ]] || continue
        cp -p "$pf" "$BACKUP_DIR/"
        if ! grep -qF "$DEST/pam_fphandler.so" "$pf"; then
            tmp="$(mktemp "$pf.XXXXXX")"
            { echo "$PAM_LINE"; cat "$pf"; } > "$tmp"
            chown root:wheel "$tmp"
            chmod 644 "$tmp"
            mv "$tmp" "$pf"
        fi
    done
    echo "[OK] screensaver PAM enabled (backups saved in $BACKUP_DIR)."
fi

if [[ $ENABLE_UI -eq 1 ]]; then
    APP_SRC="$ROOT_DIR/build/FphandlerUI.app"
    APP_DST="/Applications/FphandlerUI.app"
    [[ -d "$APP_SRC" ]] || { echo "Missing $APP_SRC; run ./scripts/build_ui.sh first." >&2; exit 1; }

    TARGET_USER="${SUDO_USER:-}"
    if [[ -z "$TARGET_USER" ]]; then
        echo "Warning: SUDO_USER not set; copying FphandlerUI.app only." >&2
    fi

    if [[ -n "$TARGET_USER" ]]; then
        TARGET_UID="$(id -u "$TARGET_USER")"
        TARGET_HOME="$(eval echo "~$TARGET_USER")"
        AGENT_DIR="$TARGET_HOME/Library/LaunchAgents"
        AGENT_PLIST="$AGENT_DIR/com.fphandler.ui.plist"
        launchctl bootout "gui/$TARGET_UID/com.fphandler.ui" 2>/dev/null || true
    fi

    rm -rf "$APP_DST"
    cp -R "$APP_SRC" "$APP_DST"
    chown -R root:wheel "$APP_DST"
    # Preserve persistent local code-signing identity if already validly signed
    if ! codesign --verify --deep --strict "$APP_DST" >/dev/null 2>&1; then
        codesign --force --sign - --identifier com.fphandler.ui "$APP_DST" >/dev/null 2>&1 || true
    fi

    if [[ -n "$TARGET_USER" ]]; then
        mkdir -p "$AGENT_DIR"
        cp "$ROOT_DIR/scripts/com.fphandler.ui.plist" "$AGENT_PLIST"
        chown "$TARGET_USER:staff" "$AGENT_DIR" "$AGENT_PLIST"
        chmod 644 "$AGENT_PLIST"
        launchctl bootstrap "gui/$TARGET_UID" "$AGENT_PLIST"
        echo "[OK] FphandlerUI.app installed and started for user '$TARGET_USER'."
    fi
fi
