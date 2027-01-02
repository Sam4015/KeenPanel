#!/bin/bash
set -Eeuo pipefail
# Only run on a disposable GitHub runner or its throwaway systemd guest.
[[ -d /home/runner/work && $GITHUB_SHA =~ ^[0-9a-f]{40}$ ]]
setup=$1
[[ $setup == clean || $setup == existing-vpn ]]
lab=$(mktemp -d)
app=/opt/keenetic-webpanel
test ! -e "$app"
network=10.77.0.0/24
port=51871
if [[ "$setup" == existing-vpn ]]; then
    sudo bash scripts/install-amneziawg.sh
    sudo ip link add awg0 type amneziawg
    awg genkey | sudo awg set awg0 private-key /dev/stdin listen-port 51902
    peer=$(awg genkey | awg pubkey)
    sudo awg set awg0 peer "$peer" allowed-ips 10.77.0.2/32
    sudo ip address add 10.77.0.1/24 dev awg0
    sudo ip link set awg0 up
    public=$(sudo awg show awg0 public-key)
    sudo docker network create --internal --subnet 10.77.1.0/24 kp-test
    network=10.77.2.0/24
    port=51903
fi
cat >"$lab/getent" <<'STUB'
#!/bin/bash
if [[ -n ${KP_WAIT_FOR_DNS:-} && "$2" == *.panel.example.invalid ]]; then exit 2; fi
if [[ "$1" == ahostsv4 && "$2" == *panel.example.invalid ]]; then
    echo '127.0.0.1 STREAM'
else
    exec /usr/bin/getent "$@"
fi
STUB
cat >"$lab/certbot" <<'STUB'
#!/bin/bash
set -eu
[[ " $* " == *' --register-unsafely-without-email '* && " $* " != *' --email '* ]]
[[ " $* " == *' --webroot '* && " $* " != *' --manual '* ]]
name=panel.example.invalid
san=
while (( $# )); do
    case "$1" in
        --cert-name) shift; name=$1 ;;
        -d)
            shift
            [[ "$1" == panel.example.invalid || "$1" =~ ^[0-9a-f]{32}\.panel\.example\.invalid$ ]]
            san="${san:+$san,}DNS:$1"
            ;;
    esac
    shift
done
if [[ "$name" != panel.example.invalid ]]; then
    echo ok >/var/www/letsencrypt/.well-known/acme-challenge/test
    chmod 0644 /var/www/letsencrypt/.well-known/acme-challenge/test
    host=${san%%,*}
    curl -q --noproxy '*' -fsS --retry 5 --retry-all-errors --retry-delay 1 -H "Host: ${host#DNS:}" \
        http://127.0.0.1/.well-known/acme-challenge/test | grep -Fx ok
fi
base=/etc/letsencrypt/live/$name
mkdir -p "$base"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 3 \
  -subj /CN="$name" -addext "subjectAltName=$san" \
  -keyout "$base/privkey.pem" -out "$base/fullchain.pem"
cat "$base/fullchain.pem" >> "$CURL_CA_BUNDLE"
STUB
chmod 700 "$lab"/{certbot,getent}
cp /etc/ssl/certs/ca-certificates.crt "$lab/ca.crt"
# Keep setup links out of CI output, including the resumed installation.
check_first_login() {
    local output="$lab/install-output"
    sed -E 's|(/login/#setup=)[a-zA-Z0-9_-]{43}$|\1[redacted]|' | tee "$output"
    tail -n 12 "$output" | grep -Fxq 'https://panel.example.invalid/login/#setup=[redacted]'
    tail -n 12 "$output" | grep -Eq 'Логин +admin$'
    tail -n 12 "$output" | grep -Eq 'Временный пароль +admin$'
}
labenv=(sudo env PATH="$lab:/usr/sbin:/usr/bin:/sbin:/bin" CURL_CA_BUNDLE="$lab/ca.crt")
if [[ "$setup" == existing-vpn ]]; then
    if "${labenv[@]}" KP_WAIT_FOR_DNS=yes bash scripts/install.sh --domain panel.example.invalid </dev/null |
            sed '/#setup=/d'; then exit 1; fi
    sudo grep -Fxq "$network $port" "$app/.finish-install"
    before=$(sudo awg show wg-panel public-key)
    "${labenv[@]}" bash "$app/scripts/finish-install.sh" </dev/null | check_first_login
    test "$before" = "$(sudo awg show wg-panel public-key)"
    test "$public" = "$(sudo awg show awg0 public-key)"
    test "$peer" = "$(sudo awg show awg0 peers)"
    test "$(sudo awg show awg0 listen-port)" = 51902
    sudo ip -4 route get 10.77.0.2 | grep -F 'dev awg0'
    sudo docker network inspect kp-test >/dev/null
else
    "${labenv[@]}" bash scripts/install.sh --domain panel.example.invalid </dev/null | check_first_login
fi
sudo grep -Fxq "WG_NETWORK=$network" /etc/keen-wg/panel.env
sudo grep -Fxq "WG_PORT=$port" /etc/keen-wg/hub.env
sudo test ! -e "$app/.finish-install"
sudo systemctl is-active keen-wg-proxy.service keen-wg-origins.timer
sudo grep -Fxq 'WG_HTTP_ORIGINS=1' /etc/keen-wg/panel.env
sudo -u keenetic-webpanel python3 - <<'PY'
import sqlite3
with sqlite3.connect('/var/lib/keenetic-webpanel/data.sqlite3') as db:
    assert db.execute('select count(*) from panel_proxyorigin where target is null').fetchone() == (20,)
    db.execute("update panel_proxyorigin set target=host_id")
PY
sudo env PATH="$lab:/usr/sbin:/usr/bin:/sbin:/bin" CURL_CA_BUNDLE="$lab/ca.crt" \
  /usr/bin/python3 -I /usr/local/lib/keen-wg/app_certificates.py refill panel.example.invalid
sudo -u keenetic-webpanel python3 - <<'PY'
import sqlite3
with sqlite3.connect('/var/lib/keenetic-webpanel/data.sqlite3') as db:
    assert db.execute('select count(*), count(target) from panel_proxyorigin').fetchone() == (40, 20)
PY
sudo dkms status amneziawg | grep installed
sudo grep -Fxq 'WG_LAN_SLOTS=32' /etc/keen-wg/panel.env
test "$(sudo awg show wg-panel listen-port)" = "$port"
test "$(sudo awg show kwg-lan-31 listen-port)" = "$((port + 31))"
key=$(sudo awg show wg-panel public-key)
sudo bash scripts/test-maintenance.sh --github-hosted-lab "$GITHUB_SHA" "$lab/ca.crt"
if [[ "$setup" == existing-vpn ]]; then
    test "$public" = "$(sudo awg show awg0 public-key)"
    test "$peer" = "$(sudo awg show awg0 peers)"
    test "$(sudo awg show awg0 listen-port)" = 51902
    sudo ip -4 route get 10.77.0.2 | grep -F 'dev awg0'
    sudo docker network inspect kp-test >/dev/null
fi
