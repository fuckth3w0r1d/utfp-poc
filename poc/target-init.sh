#!/bin/sh
set -e

mkdir -p /srv/rx
/usr/bin/uftpd -d -L /dev/stdout -D /srv/rx -t -x ${UFTP_LOG_LEVEL:-4} &
exec sleep infinity
