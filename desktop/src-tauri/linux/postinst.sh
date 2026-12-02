#!/bin/sh
# Grants packet capture to the trinetra-capture helper only (never to the Trinetra app), and
# only for members of the trinetra-capture group, like Wireshark's dumpcap.
set -e
HELPER=/usr/lib/Trinetra/trinetra-capture
getent group trinetra-capture >/dev/null || groupadd --system trinetra-capture
if [ -f "$HELPER" ]; then
    chown root:trinetra-capture "$HELPER"
    chmod 0750 "$HELPER"
    setcap cap_net_raw=ep "$HELPER" || echo "Trinetra: could not set CAP_NET_RAW on $HELPER; capture will need it" >&2
fi
echo "Trinetra: to capture traffic, add your account to the trinetra-capture group:"
echo "    sudo usermod -aG trinetra-capture \$USER   (then sign out and back in)"
exit 0
