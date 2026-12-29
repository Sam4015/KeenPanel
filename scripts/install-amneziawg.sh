#!/usr/bin/env bash
# Prepare the server before creating any panel data. Use the same revisions as the hub tests.
set -Eeuo pipefail
umask 022
[[ $EUID == 0 ]] || exit 1
export DEBIAN_FRONTEND=noninteractive
root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
kernel=$(uname -r)
build=$(mktemp -d)
trap 'rm -rf -- "$build"' EXIT
fail() { echo "$*" >&2; exit 1; }

fetch_source() {
    local dir="$build/$1"
    git init -q "$dir"
    git -C "$dir" fetch --quiet --depth=1 "https://github.com/amnezia-vpn/$1.git" "$2"
    [[ "$(git -C "$dir" rev-parse FETCH_HEAD)" == "$2" ]] || fail "Неожиданная ревизия $1."
    git -C "$dir" checkout --quiet --detach "$2"
}

apt-get install -y --no-install-recommends --no-remove git kmod nftables iputils-ping util-linux procps
command -v systemd-creds >/dev/null || fail "Для хранения ключа хаба нужен systemd-creds."
python3 -I - "$root" <<'PY'
import runpy, sys
from pathlib import Path
activation = runpy.run_path(str(Path(sys.argv[1]) / 'scripts/activate-hub.py'))
activation['network_check']('10.77.0.0/24', 51871)
PY

if ! modinfo -k "$kernel" amneziawg >/dev/null 2>&1 && [[ ! -d /sys/module/amneziawg ]]; then
    apt-get install -y --no-install-recommends --no-remove dkms
    if [[ ! -f "/lib/modules/$kernel/build/Makefile" ]]; then
        apt-get install -y --no-install-recommends --no-remove "linux-headers-$kernel" ||
            fail "Нужны заголовки ядра $kernel. Проверьте ядро VPS и пакеты linux-headers."
    fi
    module=amneziawg-linux-kernel-module
    revision=63ed35de3d3f135b17e8eae0b84949e7700303be
    # Keep the upstream DKMS package version separate from the AWG 2.0 protocol version.
    source_dir=/usr/src/amneziawg-1.0.0
    if [[ ! -e "$source_dir" ]]; then
        fetch_source "$module" "$revision"
        make -s -C "$build/$module/src" dkms-install
        printf '%s\n' "$revision" > "$source_dir/.keenpanel-revision"
    fi
    grep -Fxq "$revision" "$source_dir/.keenpanel-revision" ||
        fail "Обнаружена другая сборка AmneziaWG. Существующие исходники оставлены без изменений."
    if [[ ! -e /var/lib/dkms/amneziawg/1.0.0/source ]]; then
        dkms add -m amneziawg -v 1.0.0
    fi
    dkms install -m amneziawg -v 1.0.0 -k "$kernel" -j 2
fi
modprobe amneziawg || fail "Модуль amneziawg не загрузился. Проверьте поддержку модулей ядра и Secure Boot."

if [[ ! -x /usr/bin/awg && ! -x /usr/bin/awg-quick ]]; then
    fetch_source amneziawg-tools ee0f0a9aa34ff0a0da4b3433b9512781cfe02843
    make -C "$build/amneziawg-tools/src" -j2
    make -C "$build/amneziawg-tools/src" WITH_WGQUICK=yes install
fi
[[ -x /usr/bin/awg && -x /usr/bin/awg-quick ]] || fail "Проверьте установку awg и awg-quick в /usr/bin."
echo "Проверяю AmneziaWG 2.0 в изолированной сети…"
unshare --net /usr/bin/python3 -I "$root/scripts/wg-smoke.py" ||
    fail "Проверка двух тестовых туннелей не прошла. Проверьте поддержку AmneziaWG 2.0 на VPS."
