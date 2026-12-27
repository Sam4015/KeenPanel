#!/bin/bash
# Run only after provisioning a dedicated test host and unprivileged Django user.
set -euo pipefail
umask 077
cd "$(dirname "$0")/.."
[[ $EUID == 0 && $# == 2 ]] || { echo 'Usage (root): install-wg-test.sh 10.77.0.0/24 51871'; exit 2; }
[[ $1 =~ ^[0-9.]+/[0-9]+$ && $2 =~ ^[1-9][0-9]{3,4}$ ]] || exit 2
getent group keenetic-webpanel >/dev/null
command -v systemd-creds >/dev/null
command -v awg >/dev/null || { echo 'Install amneziawg with AWG 2.0 support first.'; exit 1; }
[[ ! -e /etc/keen-wg/hub.env ]] || { echo 'Existing hub. Migrate explicitly.'; exit 1; }
modprobe amneziawg
apt-get install -y --no-install-recommends nftables iproute2
install -d -m 0700 /etc/keen-wg /usr/local/lib/keen-wg
if [[ ! -e /etc/keen-wg/hub.cred ]]; then
    awg genkey | systemd-creds encrypt --with-key=host --name=hub.key - /etc/keen-wg/hub.cred.tmp
    mv /etc/keen-wg/hub.cred{.tmp,}
fi
printf 'WG_NETWORK=%s\nWG_PORT=%s\n' "$1" "$2" >/etc/keen-wg/hub.env.tmp
mv /etc/keen-wg/hub.env{.tmp,}
install -m 0600 deploy/wireguard/awg2.py deploy/wireguard/hub.py /usr/local/lib/keen-wg/
install -m 0644 deploy/wireguard/keen-wg*.service deploy/wireguard/keen-wg-sync.socket /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now keen-wg.service keen-wg-sync.socket
