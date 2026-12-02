#!/bin/sh
# Trinetra capture access for macOS: lets members of the access_bpf group read the packet
# capture devices (/dev/bpf*), the same arrangement Wireshark's ChmodBPF uses. Trinetra itself
# never runs as root. Run once with administrator rights:
#     sudo sh capture-access.sh install     # adds you ($SUDO_USER) to access_bpf
#     sudo sh capture-access.sh uninstall
set -eu
LABEL=app.trinetra.capture-access
SCRIPT="/Library/Application Support/Trinetra/capture-access-boot.sh"
PLIST="/Library/LaunchDaemons/$LABEL.plist"

[ "$(id -u)" = 0 ] || { echo "Run with sudo." >&2; exit 1; }

case "${1:-}" in
install)
    dseditgroup -q -o read access_bpf >/dev/null 2>&1 || dseditgroup -q -o create access_bpf
    if [ -n "${SUDO_USER:-}" ]; then
        dseditgroup -q -o edit -a "$SUDO_USER" -t user access_bpf
    fi
    mkdir -p "$(dirname "$SCRIPT")"
    cat > "$SCRIPT" <<'BOOT'
#!/bin/sh
# open each device once so macOS creates the clone devices, then grant the group read access
i=0
while [ $i -lt 64 ]; do : < /dev/bpf$i 2>/dev/null || true; i=$((i + 1)); done
chgrp access_bpf /dev/bpf*
chmod g+r /dev/bpf*
BOOT
    chmod 0755 "$SCRIPT"
    cat > "$PLIST" <<PL
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>$LABEL</string>
  <key>ProgramArguments</key><array><string>/bin/sh</string><string>$SCRIPT</string></array>
  <key>RunAtLoad</key><true/>
</dict></plist>
PL
    chmod 0644 "$PLIST"
    launchctl bootstrap system "$PLIST" 2>/dev/null || launchctl kickstart -k "system/$LABEL"
    echo "Done. Sign out and back in (group membership), then open Trinetra."
    ;;
uninstall)
    launchctl bootout "system/$LABEL" 2>/dev/null || true
    rm -f "$PLIST" "$SCRIPT"
    echo "Removed. The access_bpf group is kept (Wireshark uses it too)."
    ;;
*)
    echo "usage: sudo sh $0 install|uninstall" >&2
    exit 1
    ;;
esac
