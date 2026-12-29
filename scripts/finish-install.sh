#!/usr/bin/env bash
# Resume the new installation after DNS propagation without reissuing the tunnel keys.
set -Eeuo pipefail
umask 077
export LC_ALL=C.UTF-8
app=/opt/keenetic-webpanel
pending="$app/.finish-install"
conf=/etc/keen-wg/panel.env
slots=32
fail() { echo "$*" >&2; exit 1; }
[[ $EUID == 0 && -f "$pending" && ! -L "$pending" ]] || fail "Нет незавершённой установки KeenPanel."
exec 9<"$pending"
flock -n 9 || fail "Установка уже выполняется."
domain=$(sed -n 's/^KEENETIC_HOSTS=//p' /etc/keenetic-webpanel.env)
[[ "$domain" =~ ^[a-z0-9][a-z0-9.-]+$ ]] || fail "Проверьте домен панели."
trap 'echo "После устранения ошибки продолжите установку командой sudo bash $app/scripts/finish-install.sh" >&2' ERR
activate=(/usr/bin/python3 -I "$app/scripts/activate-hub.py" "$domain")
if [[ ! -e "$conf" ]]; then
    "${activate[@]}" --check
    "${activate[@]}"
fi
grep -Fxq "WG_ENDPOINT=$domain" "$conf"
systemctl is-active --quiet keen-wg.service
echo "Сервер AmneziaWG 2.0 запущен. Для первого клиента нужен порт 51871/UDP."

if ! grep -q '^WG_PROXY_DOMAIN=' "$conf"; then
    # Compare IPv4 records before issuing a certificate. No DNS-provider-specific
    # credentials are needed when the owner already maintains a wildcard.
    addresses() { getent ahostsv4 "$1" | awk '{print $1}' | sort -u; }
    base=$(addresses "$domain" || true)
    probe="kp-$(openssl rand -hex 12).$domain"
    wildcard=$(addresses "$probe" || true)
    if [[ -z "$base" || "$base" != "$wildcard" ]]; then
        echo "Панель и туннель работают. Для приложений направьте *.$domain на тот же IPv4, что и $domain."
        echo "После обновления DNS выполните sudo bash $app/scripts/finish-install.sh"
        exit 1
    fi

    cert=keen-wg-apps
    covers_apps() {
        local dir=/etc/letsencrypt/live/$1
        [[ -s "$dir/privkey.pem" && -s "$dir/fullchain.pem" ]] &&
            openssl x509 -in "$dir/fullchain.pem" -noout -checkhost "$probe" | grep -q 'does match certificate'
    }
    if covers_apps "$domain"; then
        cert=$domain
    elif ! covers_apps "$cert"; then
        if [[ "$domain" =~ ^[a-z0-9-]+\.duckdns\.org$ ]]; then
            /usr/bin/python3 -I "$app/scripts/duckdns_apps.py" install
            /usr/bin/python3 -I /usr/local/lib/keen-wg/duckdns_apps.py activate --slots "$slots"
        else
            if [[ -e "/etc/letsencrypt/live/$cert" || -f "/etc/letsencrypt/renewal/$cert.conf" ]]; then
                fail "Имя сертификата $cert занято. Проверьте сертификат для *.$domain и повторите установку."
            fi
            echo "Certbot покажет имя и значение TXT-записи. Создайте её у своего DNS-провайдера."
            echo "Подтвердите проверку, когда TXT появится в DNS. Этот сертификат продлевается вручную."
            certbot certonly --manual --preferred-challenges dns --agree-tos --register-unsafely-without-email \
                --cert-name "$cert" -d "*.$domain"
        fi
    fi
    if ! grep -q '^WG_PROXY_DOMAIN=' "$conf"; then
        proxy=("${activate[@]}" --apps-domain "$domain" --cert-name "$cert" --lan-slots "$slots")
        "${proxy[@]}" --check
        "${proxy[@]}"
    fi
fi
grep -Fxq "WG_PROXY_DOMAIN=$domain" "$conf"
grep -Fxq "WG_LAN_SLOTS=$slots" "$conf"
if command -v ufw >/dev/null && LC_ALL=C ufw status | grep -q '^Status: active'; then
    ufw allow 51872:51902/udp comment keen-wg-panel
fi
for unit in keenetic-panel.service keenetic-traffic.service keen-wg.service keen-wg-sync.socket \
            keen-wg-refresh.timer keen-wg-check.timer keen-wg-onboard.service keen-wg-proxy.service; do
    systemctl is-active --quiet "$unit"
done
test "$(awg show kwg-lan-31 listen-port)" = 51902
unlink "$pending"
echo "Готово. KeenPanel, AmneziaWG 2.0 и HTTPS-прокси работают на https://$domain"
echo "Проверьте доступность UDP 51871–51902 у провайдера VPS. Нажмите «Добавить объект» в панели."
