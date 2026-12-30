#!/usr/bin/env bash
# Select the installed layout. Never fall through to standalone removal for a hub.
set -Eeuo pipefail
umask 077
app=/opt/keenetic-webpanel
data=/var/lib/keenetic-webpanel
env_file=/etc/keenetic-webpanel.env
site=/etc/nginx/sites-available/keenetic-webpanel
link=/etc/nginx/sites-enabled/keenetic-webpanel
hook=/etc/letsencrypt/renewal-hooks/deploy/keenpanel-reload-nginx
unit_dir=/etc/systemd/system
units=(keenetic-check-status.timer keenetic-check-panels.timer keenetic-check-status.service
       keenetic-check-panels.service keenetic-traffic.service keenetic-panel.service)
abort() { echo "$*" >&2; exit 1; }

case "${1:-}" in
    -h|--help) echo "sudo bash scripts/uninstall.sh [--check]"; exit 0 ;;
    --check|"") ;;
    *) abort "Неизвестный параметр. Для проверки используйте --check." ;;
esac
(( $# <= 1 && EUID == 0 )) || abort "Запустите через sudo без параметров или с --check."
if [[ -e /etc/keen-wg || -e /usr/local/lib/keen-wg ]] || systemctl cat keen-wg.service >/dev/null 2>&1; then
    helper="$(dirname -- "${BASH_SOURCE[0]}")/hub_maintenance.py"
    [[ -f "$helper" ]] || abort "Сначала обновите KeenPanel."
    exec /usr/bin/python3 -I "$helper" remove "$@"
fi
[[ -d "$app" && -d "$data" && -f "$app/manage.py" && -f "$data/data.sqlite3" &&
   -f "$env_file" && -f "$site" && -L "$link" && "$(readlink "$link")" == "$site" ]] ||
    abort "Не найдена стандартная установка KeenPanel."
for path in "$app" "$data" "$site" "$env_file"; do
    [[ "$(realpath -e "$path")" == "$path" ]] || abort "Нестандартный путь $path"
done
grep -Fxq "KEENETIC_DATABASE=$data/data.sqlite3" "$env_file" || abort "Нестандартный путь к базе."
if grep -Eq '^[[:space:]]*(export[[:space:]]+)?WG_' "$env_file"; then abort "Включён AmneziaWG."; fi
domain=$(sed -n 's/^KEENETIC_HOSTS=//p' "$env_file")
[[ "$domain" =~ ^[a-z0-9.-]+$ ]] || abort "Проверьте домен панели."
sed "s/PANEL_DOMAIN/$domain/g" "$app/deploy/keenetic-panel.nginx" | cmp -s - "$site" ||
    abort "Конфигурация Nginx изменена. Проверьте её вручную."
for unit in "${units[@]}"; do
    path="$unit_dir/$unit"
    [[ -f "$path" && ! -L "$path" && "$(systemctl show "$unit" -p FragmentPath --value)" == "$path" &&
       -z "$(systemctl show "$unit" -p DropInPaths --value)" ]] || abort "Нестандартная служба $unit"
    if [[ "$unit" == *.service ]]; then
        grep -Fxq "WorkingDirectory=$app" "$path" || abort "Другой каталог службы $unit"
    fi
done
nginx -t
echo "KeenPanel ($domain) будет остановлена. Файлы, база, настройки и службы перейдут в закрытую резервную копию."
[[ "${1:-}" != --check ]] || exit 0
read -r -p "Для удаления введите домен панели: " answer
[[ "$answer" == "$domain" ]] || abort "Отменено."

cd /
mkdir -p /var/backups/keenetic-webpanel
backup=$(mktemp -d /var/backups/keenetic-webpanel/removed-XXXXXXXX)
echo "Резервная копия — $backup"
# Check the remaining sites before stopping any application service.
mv "$link" "$backup/nginx-link"
if ! nginx -t || ! systemctl reload nginx; then
    mv "$backup/nginx-link" "$link"
    abort "Не удалось отключить сайт. Ссылка восстановлена."
fi
systemctl disable --now keenetic-check-status.timer keenetic-check-panels.timer keenetic-traffic.service keenetic-panel.service
systemctl stop "${units[@]}"
for unit in "${units[@]}"; do mv "$unit_dir/$unit" "$backup/"; done
systemctl daemon-reload
mv "$site" "$backup/nginx-site"
if [[ -f "$hook" && ! -L "$hook" ]] && printf '#!/bin/sh\nsystemctl reload nginx\n' | cmp -s - "$hook"; then
    mv "$hook" "$backup/"
fi
mv "$env_file" "$backup/"
mv "$data" "$backup/data"
mv "$app" "$backup/app"
echo "KeenPanel удалена. Сертификаты, системная учётная запись и общие пакеты сохранены."
