#!/bin/sh
# Sets up the ODNS server on the VPS (Ubuntu 24.04). Run as root from the
# folder holding odns-server, odns-keytool and the deploy files:
#   sh setup-server.sh
# Safe to run again: it never replaces an existing HPKE key.
set -eu
cd "$(dirname "$0")"

echo "== Installing Unbound"
apt-get update -q
apt-get install -y -q unbound dnsutils

echo "== Creating the odns system user"
id odns >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin odns

echo "== Installing binaries and config"
install -m 755 odns-server odns-keytool /usr/local/bin/
install -m 644 unbound-odns.conf /etc/unbound/unbound.conf.d/odns.conf
unbound-checkconf
systemctl enable unbound
systemctl restart unbound
install -m 644 odns-server.service /etc/systemd/system/odns-server.service
systemctl daemon-reload

echo "== Listening addresses"
sh ./listen-env.sh

echo "== Server key"
install -d -m 750 -o root -g odns /etc/odns
if [ ! -f /etc/odns/hpke-1.key ]; then
    odns-keytool hpke-gen -id 1 -dir /etc/odns
fi
chgrp odns /etc/odns/hpke-*.key
chmod 640 /etc/odns/hpke-*.key

if command -v ufw >/dev/null 2>&1 && ufw status | grep -q "Status: active"; then
    echo "== Opening port 53 in ufw"
    ufw allow 53/udp
    ufw allow 53/tcp
fi

echo "== Checking Unbound"
dig +short @127.0.0.1 -p 5353 example.com A || true

cat <<'EOF'

Done. Next, on the laptop: fetch /etc/odns/hpke-1.pub, sign it with your
root key, and copy keys.rec back to /etc/odns/keys.rec (see README.md).
Then start the server:
    chgrp odns /etc/odns/keys.rec && chmod 640 /etc/odns/keys.rec
    systemctl enable --now odns-server
    systemctl status odns-server
EOF
