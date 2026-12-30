#!/bin/bash
# Boot a disposable amd64 guest. No forwarded ports, host filesystem or credentials.
set -Eeuo pipefail
[[ ${GITHUB_ACTIONS:-} == true && $GITHUB_SHA =~ ^[0-9a-f]{40}$ ]]
case $1 in
    ubuntu-22.04) suite=jammy ;;
    ubuntu-24.04) suite=noble ;;
    ubuntu-26.04) suite=resolute ;;
    debian-12) suite=bookworm ;;
    debian-13) suite=trixie ;;
    *) exit 2 ;;
esac
if [[ $1 == ubuntu-* ]]; then
    url="https://cloud-images.ubuntu.com/releases/$suite/release"
    image="$1-server-cloudimg-amd64.img"
    bits=256
else
    url="https://cloud.debian.org/images/cloud/$suite/latest"
    image="$1-generic-amd64.qcow2"
    bits=512
fi
test -c /dev/kvm
sudo apt-get -qq update
sudo apt-get install -qq -y --no-install-recommends qemu-system-x86 qemu-utils genisoimage acl
sudo setfacl -m "u:$(id -un):rw" /dev/kvm
dir=$(mktemp -d)
git archive --format=tar.gz "$GITHUB_SHA" > "$dir/project.tgz"
cp .github/tests/guest.sh "$dir/user-data"
cd "$dir"
printf '%s\n' "$GITHUB_SHA" > revision
printf '%s\n' "$1" > expected
printf 'instance-id: keen-ci\nlocal-hostname: keen-ci\n' > meta-data
genisoimage -quiet -output seed.iso -volid cidata -joliet -rock user-data meta-data project.tgz revision expected
fetch() { curl --fail --silent --show-error --location --retry 3 --max-time 240 "$url/$1" -o "$1"; }
fetch "SHA${bits}SUMS"
fetch "$image"
awk -v name="$image" '$2 == name || $2 == "*" name {print $1 "  " name}' "SHA${bits}SUMS" | "sha${bits}sum" -c -
qemu-img resize -f qcow2 "$image" 16G
# ttyS0 is reserved for boot diagnostics. Only the test writes to ttyS1.
timeout 16m qemu-system-x86_64 -accel kvm -cpu host -smp 2 -m 3072 -display none -no-reboot \
    -drive "file=$image,format=qcow2,if=virtio" -drive file=seed.iso,format=raw,if=virtio,readonly=on \
    -nic user,model=virtio-net-pci -device virtio-rng-pci -serial file:boot.log -serial file:checks.log &
vm=$!
trap 'kill "$vm" 2>/dev/null || true' EXIT
touch checks.log
tail -n +1 -F --pid="$vm" checks.log &
stream=$!
wait "$vm" || echo 'Guest stopped abnormally'
wait "$stream"
if ! grep -q '^RESULT ' checks.log; then
    tail -60 boot.log
    exit 1
fi
grep -E '^(SYSTEM|RESULT) ' checks.log >> "$GITHUB_STEP_SUMMARY"
grep -Eq '^RESULT (PASS|UNSUPPORTED)' checks.log
