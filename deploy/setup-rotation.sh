#!/bin/sh
# Turns on automatic key rotation. Run as root from the folder holding the
# new binaries, the deploy files and root.pub:
#   sh setup-rotation.sh "ssh-ed25519 AAAA... odns-upload"
# The argument is the laptop's upload_key.pub. That key gets an account
# (odnscert) that can do exactly one thing: replace the online-key
# certificate. The server checks every uploaded certificate against root.pub.
set -eu
cd "$(dirname "$0")"
if [ $# -ne 1 ]; then
    echo 'usage: sh setup-rotation.sh "ssh-ed25519 AAAA... odns-upload"' >&2
    exit 2
fi
PUBKEY="$1"
case "$PUBKEY" in
    ssh-ed25519\ *) ;;
    *) echo "that is not an ssh-ed25519 public key" >&2; exit 2 ;;
esac
if [ ! -f root.pub ]; then
    echo "root.pub is missing from this folder (copy it from the laptop)" >&2
    exit 2
fi

echo "== Installing binaries and service"
install -m 755 odns-server odns-keytool /usr/local/bin/
install -m 644 odns-server.service /etc/systemd/system/odns-server.service
systemctl daemon-reload

echo "== Listening addresses"
sh ./listen-env.sh

echo "== Online signing key"
if [ ! -f /etc/odns/online.key ]; then
    odns-keytool online-gen -dir /etc/odns
fi
chgrp odns /etc/odns/online.key
chmod 640 /etc/odns/online.key
install -m 644 root.pub /etc/odns/root.pub

echo "== Upload account"
if ! id odnscert >/dev/null 2>&1; then
    useradd --system --create-home --home-dir /var/lib/odnscert-home --shell /bin/sh odnscert
fi
usermod -p '*' odnscert   # no password, but not "locked" (sshd refuses locked accounts)
install -d -m 2750 -o odnscert -g odns /var/lib/odns-cert
install -d -m 700 -o odnscert -g odnscert /var/lib/odnscert-home/.ssh
printf '%s\n' "command=\"umask 027 && cat > /var/lib/odns-cert/online.cert.tmp && mv -f /var/lib/odns-cert/online.cert.tmp /var/lib/odns-cert/online.cert\",restrict $PUBKEY" \
    > /var/lib/odnscert-home/.ssh/authorized_keys
chown odnscert:odnscert /var/lib/odnscert-home/.ssh/authorized_keys
chmod 600 /var/lib/odnscert-home/.ssh/authorized_keys

cat <<'EOF'

Done. Next, on the laptop:
  1. scp root@ns-odns.jorgegayoso.com:/etc/odns/online.pub %USERPROFILE%\.odns\
  2. odns-keytool renew -force          (signs and uploads the certificate)
Then here:
  systemctl restart odns-server && journalctl -u odns-server -n 5 --no-pager
EOF
