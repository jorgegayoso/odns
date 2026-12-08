#!/bin/sh
# Writes /etc/odns/odns-server.env with this machine's public addresses, so
# no address is hard-coded in the service file. Run by the setup scripts;
# re-run by hand (then restart odns-server) if the VPS's addresses change.
set -eu
V4=$(ip -4 -o addr show scope global | awk '{print $4}' | cut -d/ -f1 | head -n1)
V6=$(ip -6 -o addr show scope global | awk '{print $4}' | cut -d/ -f1 | head -n1)
if [ -z "$V4" ] && [ -z "$V6" ]; then
    echo "no public address found" >&2
    exit 1
fi
LISTEN=""
[ -n "$V4" ] && LISTEN="$V4:53"
[ -n "$V6" ] && LISTEN="${LISTEN:+$LISTEN,}[$V6]:53"
install -d -m 750 -o root -g odns /etc/odns
printf 'ODNS_LISTEN=%s\n' "$LISTEN" > /etc/odns/odns-server.env
chmod 644 /etc/odns/odns-server.env
echo "Listening addresses: $LISTEN"
