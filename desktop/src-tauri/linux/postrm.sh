#!/bin/sh
set -e
if [ "$1" = purge ] && getent group trinetra-capture >/dev/null; then
    groupdel trinetra-capture || true
fi
exit 0
