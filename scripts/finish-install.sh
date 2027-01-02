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
read -r network port extra < "$pending" || fail "Не найден сохранённый план сети."
[[ -z "$extra" && "$port" =~ ^[1-9][0-9]{3,4}$ && "$network" =~ ^[0-9.]+/24$ ]] ||
    fail "Проверьте сохранённую сеть и UDP-порт."
last=$((port + slots - 1))
params=(--network "$network" --port "$port")
planner=(/usr/bin/python3 -I "$app/scripts/install_network.py")
activate=(/usr/bin/python3 -I "$app/scripts/activate-hub.py" "$domain" "${params[@]}")
if [[ ! -e "$conf" ]]; then
    "${planner[@]}" activate "${params[@]}" >/dev/null
    "${activate[@]}" --check
    "${activate[@]}"
fi
for setting in "WG_ENDPOINT=$domain" "WG_NETWORK=$network" "WG_PORT=$port"; do
    grep -Fxq "$setting" "$conf" || fail "Параметры действующего хаба отличаются от плана установки."
done
systemctl is-active --quiet keen-wg.service
echo "Сервер AmneziaWG 2.0 запущен. Для первого клиента нужен порт $port/UDP."

pool=/etc/keen-wg/https
lib=/usr/local/lib/keen-wg
certs=(/usr/bin/python3 -I "$lib/app_certificates.py")
if ! grep -q '^WG_PROXY_DOMAIN=' "$conf"; then
    addresses() { getent ahostsv4 "$1" | awk '{print $1}' | sort -u; }
    dns_ready() {
        base=$(addresses "$domain" || true)
        probe="$(openssl rand -hex 16).$domain"
        wildcard=$(addresses "$probe" || true)
        [[ -n "$base" && "$base" == "$wildcard" ]]
    }
    if ! dns_ready; then
        echo "Для входа до завершения установки выполните sudo bash $app/scripts/first-login.sh"
        echo "Панель и туннель работают. Для приложений добавьте у DNS-провайдера запись типа A."
        echo "Имя  *.$domain"
        echo "IPv4  ${base:-тот же, что у $domain}"
        echo "Если провайдер дописывает имя зоны, укажите только часть до неё."
        echo "Чтобы продолжить позже, выполните sudo bash $app/scripts/finish-install.sh"
        [[ -t 0 ]] || exit 1
        echo "Ждём обновления DNS до 5 минут. Установка продолжится автоматически."
        deadline=$((SECONDS + 300))
        until dns_ready; do
            if (( SECONDS >= deadline )); then
                echo "DNS ещё не обновился. Позже выполните sudo bash $app/scripts/finish-install.sh"
                exit 1
            fi
            sleep 15
        done
    fi

    echo "Поддомены доступны. Готовим HTTPS-адреса для приложений."
    "${planner[@]}" active "${params[@]}" >/dev/null
    install -d -m 0700 "$pool"
    install -m 0700 "$app/scripts/app_certificates.py" "$lib/app_certificates.py"
    install -m 0600 "$app/deploy/wireguard/gateway.nginx" "$lib/gateway.nginx"
    "${certs[@]}" prepare "$domain"
    "${planner[@]}" active "${params[@]}" >/dev/null
    proxy=("${activate[@]}" --apps-domain "$domain" --cert-name keenpanel-apps-1 --http-origins --lan-slots "$slots")
    "${proxy[@]}" --check
    "${proxy[@]}"
fi
if grep -Fxq 'WG_HTTP_ORIGINS=1' "$conf"; then
    "${certs[@]}" publish "$domain"
    install -m 0644 "$app"/deploy/wireguard/keen-wg-origins.{service,timer} /etc/systemd/system/
    systemctl daemon-reload
    systemctl enable --now keen-wg-origins.timer
    systemctl is-active --quiet keen-wg-origins.timer
fi
grep -Fxq "WG_PROXY_DOMAIN=$domain" "$conf"
grep -Fxq "WG_LAN_SLOTS=$slots" "$conf"
if command -v ufw >/dev/null && LC_ALL=C ufw status | grep -q '^Status: active'; then
    ufw allow "$((port + 1)):$last/udp" comment keen-wg-panel
fi
for unit in keenetic-panel.service keenetic-traffic.service keen-wg.service keen-wg-sync.socket \
            keen-wg-refresh.timer keen-wg-check.timer keen-wg-onboard.service keen-wg-syslog.service keen-wg-proxy.service; do
    systemctl is-active --quiet "$unit"
done
test "$(awg show wg-panel listen-port)" = "$port"
test "$(awg show "kwg-lan-$((slots - 1))" listen-port)" = "$last"
echo "Готово. KeenPanel, AmneziaWG 2.0 и HTTPS-прокси работают на https://$domain"
echo "Проверьте доступность UDP $port–$last у провайдера VPS. Нажмите «Добавить объект» в панели."
bash "$app/scripts/first-login.sh"
unlink "$pending"
