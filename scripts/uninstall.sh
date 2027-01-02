#!/usr/bin/env bash
# Removes fphandlerd, PAM entries (sudo_local, screensaver), and FphandlerUI.app.
# Keeps enrolled fingerprints and cached sensor key in /var/db/fphandler.
set -euo pipefail

DEST=/Library/PrivilegedHelperTools/fphandler

[[ $EUID -eq 0 ]] || { echo "Run with sudo." >&2; exit 1; }

remove_pam_line() {
    local pf="$1"
    local delete_if_empty="$2"
    if [[ -f "$pf" ]] && grep -qF "$DEST/pam_fphandler.so" "$pf" 2>/dev/null; then
        local tmp
        tmp="$(mktemp "$pf.XXXXXX")"
        grep -vF "$DEST/pam_fphandler.so" "$pf" > "$tmp" || true
        chown root:wheel "$tmp"
        chmod 644 "$tmp"
        if [[ "$delete_if_empty" == "1" && ! -s "$tmp" ]]; then
            rm -f "$tmp" "$pf"
        else
            mv "$tmp" "$pf"
        fi
    fi
}

# Restore stock Apple 'authenticate' authorizationdb rule if FphandlerAuth was enabled
if [[ -d /Library/Security/SecurityAgentPlugins/FphandlerAuth.bundle ]]; then
    python3 "$(cd "$(dirname "$0")" && pwd)/install_authplugin.py" --rollback || true
fi

# Remove PAM entries first so sudo/screensaver never reference a missing module.
remove_pam_line /etc/pam.d/sudo_local 1
remove_pam_line /etc/pam.d/screensaver 0
remove_pam_line /etc/pam.d/screensaver_new 0

# Stop and remove Menu Bar UI LaunchAgent
TARGET_USER="${SUDO_USER:-}"
if [[ -n "$TARGET_USER" ]]; then
    TARGET_UID="$(id -u "$TARGET_USER")"
    TARGET_HOME="$(eval echo "~$TARGET_USER")"
    AGENT_PLIST="$TARGET_HOME/Library/LaunchAgents/com.fphandler.ui.plist"
    launchctl bootout "gui/$TARGET_UID/com.fphandler.ui" 2>/dev/null || true
    rm -f "$AGENT_PLIST"
fi
rm -rf /Applications/FphandlerUI.app

# Stop and remove LaunchDaemon
launchctl bootout system/com.fphandler.daemon 2>/dev/null || true
rm -f /Library/LaunchDaemons/com.fphandler.daemon.plist /var/run/fphandler.sock
rm -f "$DEST"/{fphandler,fphandlerd,pam_fphandler.so}
rmdir "$DEST" 2>/dev/null || true
echo "Removed fphandlerd, PAM entries, and FphandlerUI.app. Data kept in /var/db/fphandler."
