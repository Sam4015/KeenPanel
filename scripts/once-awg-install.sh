#!/bin/bash
# Prepare the exact upstream revisions used in the Linux integration test.
set -Eeuo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=l
umask 022
[[ $EUID = 0 && -f /lib/modules/$(uname -r)/build/Makefile ]]
ver=3.1.20261113
if ! command -v awg >/dev/null && ! modinfo amneziawg >/dev/null 2>&1; then
    [[ ! -e /usr/bin/awg-quick && ! -d /usr/src/amneziawg-$ver ]]
    builddir=$(mktemp -d /var/tmp/keen-awg-build.XXXXXXXX)
    trap 'rm -rf -- "$builddir"' EXIT
    cd "$builddir"
    fetch_source() {
        git init -q "$1"
        git -C "$1" fetch --quiet --depth=1 "https://github.com/amnezia-vpn/$1.git" "$2"
        git -C "$1" checkout --quiet --detach "$2"
        [[ $(git -C "$1" rev-parse HEAD) = "$2" ]]
    }
    fetch_source amneziawg-tools ee0f0a9aa34ff0a0da4b3433b9512781cfe02843
    fetch_source amneziawg-linux-kernel-module 63ed35de3d3f135b17e8eae0b84949e7700303be
    apt-get -qq update
    apt-get -qq install --no-install-recommends --no-remove --no-upgrade -y dkms build-essential
    make -s -C amneziawg-tools/src -j2
    mkdir -p pkg/DEBIAN
    cat > pkg/DEBIAN/control <<EOF
Package: keen-amneziawg-tools
Version: 3.1.20260812-1
Architecture: $(dpkg --print-architecture)
Maintainer: KeenWEBPANEL <root@localhost>
Description: Pinned AmneziaWG tools for the KeenWEBPANEL hub
Conflicts: amneziawg-tools
EOF
    install -Dm755 amneziawg-tools/src/wg pkg/usr/bin/awg
    install -Dm755 amneziawg-tools/src/wg-quick/linux.bash pkg/usr/bin/awg-quick
    dpkg-deb --build pkg tools.deb
    make -s -C amneziawg-linux-kernel-module/src dkms-install DKMSDIR="/usr/src/amneziawg-$ver" >/dev/null
    sed -i -e "s/^PACKAGE_VERSION=.*/PACKAGE_VERSION=\"$ver\"/" -e '/^REMAKE_INITRD=/d' "/usr/src/amneziawg-$ver/dkms.conf"
    if ! dkms install -m amneziawg -v "$ver" -k "$(uname -r)" -j 2; then
        tail -n 25 "/var/lib/dkms/amneziawg/$ver/build/make.log" || true
        exit 1
    fi
    dpkg -i ./tools.deb
fi
modprobe amneziawg
awg --version
[[ -d /etc/amnezia/amneziawg ]] || install -d -m 0700 /etc/amnezia/amneziawg
echo 'AmneziaWG kernel and tools installed'
