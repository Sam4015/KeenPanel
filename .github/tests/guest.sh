#!/bin/bash
# NoCloud user-data. All commands below run only in the temporary QEMU guest.
set -Eeuo pipefail
exec >/dev/ttyS1 2>&1
stty -F /dev/ttyS1 115200
trap 'rc=$?; if (( rc )); then echo "RESULT FAIL (line $LINENO, exit $rc)"; fi; systemctl poweroff --no-block' EXIT
mkdir -p /mnt/seed /home/runner/work/KeenWEBPANEL
mount -o ro /dev/disk/by-label/cidata /mnt/seed
source /etc/os-release
expected=$(cat /mnt/seed/expected)
echo "SYSTEM $ID-$VERSION_ID kernel=$(uname -r) $(systemctl --version | head -1)"
test "$ID-$VERSION_ID" = "$expected"
cd /home/runner/work/KeenWEBPANEL
tar -xzf /mnt/seed/project.tgz
GITHUB_SHA=$(cat /mnt/seed/revision)
export GITHUB_SHA DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=l
apt-get -o Acquire::Retries=3 -qq update
apt-get -y -qq install git ca-certificates sudo
if [[ $expected == ubuntu-22.04 ]] && ! command -v systemd-creds; then
    # Exercise the actual prerequisite check on the stock OS.
    if bash scripts/install-amneziawg.sh >/tmp/prereqs 2>&1; then exit 1; fi
    cat /tmp/prereqs
    grep -Fq 'нужен systemd-creds' /tmp/prereqs
    echo "RESULT UNSUPPORTED $expected (systemd-creds unavailable)"
    exit 0
fi
bash .github/tests/full-install.sh clean
echo "RESULT PASS $expected (install, AWG, database rollback, update, uninstall)"
