#!/bin/sh
# Grants capabilities to Trinetra's two helpers only (never to the Trinetra app), and only for
# members of the trinetra-capture group, like Wireshark's dumpcap:
#   trinetra-capture  CAP_NET_RAW              packet capture
#   trinetra-ebpf     CAP_BPF, CAP_PERFMON     which process opened each outgoing TCP connection
set -e
DIR=/usr/lib/Trinetra
getent group trinetra-capture >/dev/null || groupadd --system trinetra-capture
grant() {
    if [ -f "$DIR/$1" ]; then
        chown root:trinetra-capture "$DIR/$1"
        chmod 0750 "$DIR/$1"
        setcap "$2" "$DIR/$1" || echo "Trinetra: could not set $2 on $DIR/$1" >&2
    fi
}
grant trinetra-capture cap_net_raw=ep
grant trinetra-ebpf cap_bpf,cap_perfmon=ep
echo "Trinetra: to capture traffic, add your account to the trinetra-capture group:"
echo "    sudo usermod -aG trinetra-capture \$USER   (then sign out and back in)"
exit 0
