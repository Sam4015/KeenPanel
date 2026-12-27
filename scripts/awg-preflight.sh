#!/bin/bash
# Single-use compatibility check for the current systemd-managed hub.
set -euo pipefail
export LC_ALL=C
[[ "$1" == /srv/keenetic-router-manager && "$2" == /var/lib/keenetic-webpanel/data.sqlite3 ]]
systemctl is-active --quiet keenetic-panel.service
echo "Platform $(uname -rm)"
grep '^PRETTY_NAME=' /etc/os-release
for tool in awg awg-quick dkms gcc make modprobe git; do
    if command -v "$tool" >/dev/null; then echo "Available: $tool"; fi
done
if modinfo amneziawg >/dev/null 2>&1; then echo "AmneziaWG present"; fi
if [[ -f /lib/modules/$(uname -r)/build/Makefile ]]; then echo "Current headers installed"; fi
if [[ -e /var/run/reboot-required ]]; then echo "Reboot pending"; fi
if [[ -e /sys/kernel/security/lockdown ]]; then cat /sys/kernel/security/lockdown; fi
if [[ -d /sys/module/amneziawg ]]; then echo "AmneziaWG loaded"; fi
apt-cache policy "linux-headers-$(uname -r)" amneziawg-tools amneziawg-dkms dkms | grep -E '^[-a-z0-9.]+:|Installed:|Candidate:' || true
df -m --output=avail /var /usr /tmp
echo "Hub fingerprint"
sha256sum /usr/local/lib/keen-wg/hub.py "$1/deploy/wireguard/hub.py"
echo "Installed kernels"
ls /lib/modules | grep -E '^[0-9.]+-[a-zA-Z0-9.-]+$' || true
python3 -I - "$2" <<'PY'
import sqlite3,sys
with sqlite3.connect("file:"+sys.argv[1]+"?mode=ro",uri=True) as db:
    print("Schema",db.execute("select max(name) from django_migrations where app='panel'").fetchone()[0])
    print("Peers, enabled, pending cleanup:",db.execute("select count(*),sum(enabled),sum(deleting) from panel_wireguardpeer").fetchone())
    print("DB MiB",db.execute("pragma page_count").fetchone()[0]*db.execute("pragma page_size").fetchone()[0]//1048576)
PY
echo "Verified current hub prerequisites"
