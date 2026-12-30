#!/usr/bin/env bash
set -Eeuo pipefail
umask 022

APP_DIR="/opt/keenetic-webpanel"
DATA_DIR="/var/lib/keenetic-webpanel"
ENV_FILE="/etc/keenetic-webpanel.env"
NGINX_SITE="/etc/nginx/sites-available/keenetic-webpanel"
SERVICE_USER="keenetic-webpanel"
DOMAIN=""
LE_EMAIL=""
SOURCE_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"

usage() {
    cat <<'EOF'
sudo bash scripts/install.sh [--domain panel.example.com] [--email admin@example.com]
Устанавливает KeenPanel, сервер AmneziaWG 2.0 и HTTPS-прокси приложений.
Если домен не указан, установщик спросит его. Почта для Certbot необязательна.
Откройте TCP 80 и 443. Диапазон UDP выбирается автоматически (обычно 51871–51902).
Для приложений настройте DNS *.домен.
EOF
}

while (($#)); do
    case "$1" in
        --domain) DOMAIN="${2:-}"; shift 2 ;;
        --email) LE_EMAIL="${2:-}"; shift 2 ;;
        -h|--help) usage; exit 0 ;;
        *) echo "Unknown option: $1" >&2; usage >&2; exit 2 ;;
    esac
done

if [[ -z "$DOMAIN" ]]; then
    read -r -p "Домен панели (например, panel.example.com): " DOMAIN
fi
DOMAIN="${DOMAIN,,}"

if [[ $EUID -ne 0 ]]; then
    echo "Запустите установщик от root: sudo bash scripts/install.sh --domain ..." >&2
    exit 1
fi
if [[ ! -f "$SOURCE_DIR/manage.py" || ! -f "$SOURCE_DIR/requirements.txt" || ! -d "$SOURCE_DIR/panel" ]]; then
    echo "Исходники проекта не найдены. Запустите скрипт из корня KeenWEBPANEL." >&2
    exit 1
fi
for path in "$APP_DIR" "$ENV_FILE" "$DATA_DIR" "$NGINX_SITE" /etc/nginx/sites-enabled/keenetic-webpanel /etc/keen-wg /usr/local/lib/keen-wg /etc/nginx/conf.d/keen-wg-apps.conf \
            /etc/nginx/conf.d/keen-wg-acme.conf /etc/systemd/system/keen-wg-origins.{service,timer}; do
    if [[ -e "$path" || -L "$path" ]]; then
        echo "Путь $path уже занят. Проверьте прежнюю установку KeenPanel." >&2
        exit 1
    fi
done
if systemctl cat keenetic-panel.service >/dev/null 2>&1; then
    echo "Обнаружена существующая установка панели, установщик остановлен, чтобы сохранить имеющиеся данные." >&2
    exit 1
fi
if ! command -v systemctl >/dev/null || [[ "$(ps -p 1 -o comm= | tr -d ' ')" != "systemd" ]]; then
    echo "Требуется VPS на Debian/Ubuntu с systemd." >&2
    exit 1
fi

contact=(--register-unsafely-without-email)
if [[ -n "$LE_EMAIL" ]]; then
    contact=(--email "$LE_EMAIL")
fi
if [[ -n "$LE_EMAIL" && ! "$LE_EMAIL" =~ ^[^[:space:]@]+@[^[:space:]@]+\.[^[:space:]@]+$ ]]; then
    echo "Введите корректный email для выпуска HTTPS-сертификата." >&2
    exit 2
fi

export DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=l
# Minimal images may lack the tools needed for a read-only inventory.
if [[ ! -x /usr/bin/python3 ]] || ! command -v ip >/dev/null; then
    apt-get update
    apt-get install -y --no-upgrade --no-remove python3 iproute2
fi
if ! DOMAIN=$(/usr/bin/python3 -I - "$DOMAIN" <<'PYTHON'
import re, sys
try:
    name = sys.argv[1].removesuffix(".").encode("idna").decode("ascii").lower()
except UnicodeError:
    raise SystemExit(1)
label = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
if len(name) > 220 or not re.fullmatch(rf"{label}(?:\.{label})*\.[a-z][a-z0-9-]{{0,61}}[a-z0-9]", name):
    raise SystemExit(1)
print(name)
PYTHON
); then
    echo "Укажите домен без https://, пути и порта, например panel.example.com." >&2
    exit 2
fi
if ! getent ahostsv4 "$DOMAIN" >/dev/null; then
    echo "Для $DOMAIN не найден IPv4. Направьте A-запись на адрес VPS и повторите установку." >&2
    exit 2
fi

echo "Проверяю сети и порты VPS, включая Docker…"
planner=(/usr/bin/python3 -I "$SOURCE_DIR/scripts/install_network.py")
plan=$("${planner[@]}" initial)
read -r network port <<< "$plan"
echo "Для KeenPanel выбраны $network и UDP $port–$((port + 31))."
bash "$SOURCE_DIR/scripts/install-amneziawg.sh"
apt-get install -y --no-upgrade --no-remove python3-venv python3-pip libffi-dev libssl-dev openssl nginx certbot
# Recheck after package installation and module tests, before creating panel data.
"${planner[@]}" verify --network "$network" --port "$port" >/dev/null

id -u "$SERVICE_USER" >/dev/null 2>&1 || useradd --system --home-dir "$APP_DIR" --shell /usr/sbin/nologin "$SERVICE_USER"
install -d -o root -g root -m 0755 "$APP_DIR"
# Some hosts grant extra users inherited write permissions under /opt.
# Only strip the default ACL on the directory we just created.
python3 -I - "$APP_DIR" <<'PYTHON'
import os, sys
acl = "system.posix_acl_default"
if acl in os.listxattr(sys.argv[1]):
    os.removexattr(sys.argv[1], acl)
PYTHON
tar -C "$SOURCE_DIR" --exclude=.git --exclude=.venv --exclude='.env*' --exclude=__pycache__ --exclude=staticfiles --exclude=work --exclude='*.sqlite3*' -cf - . | tar -C "$APP_DIR" -xf -
chown -R root:root "$APP_DIR"
find "$APP_DIR" -type d -exec chmod 0755 {} +
find "$APP_DIR" -type f -exec chmod 0644 {} +
chmod 0755 "$APP_DIR/scripts/install.sh"
install -d -o "$SERVICE_USER" -g "$SERVICE_USER" -m 0750 "$DATA_DIR"
install -d -o root -g root -m 0755 /var/www/letsencrypt/.well-known/acme-challenge

python3 -m venv "$APP_DIR/.venv"
"$APP_DIR/.venv/bin/pip" install --upgrade pip
"$APP_DIR/.venv/bin/pip" install -r "$APP_DIR/requirements.txt"
chmod -R go-w "$APP_DIR/.venv"

SECRET_KEY="$(openssl rand -hex 48)"
install -o root -g "$SERVICE_USER" -m 0640 /dev/null "$ENV_FILE"
printf 'KEENETIC_SECRET_KEY=%s\nKEENETIC_HOSTS=%s\nKEENETIC_DATABASE=%s\n' \
    "$SECRET_KEY" "$DOMAIN" "$DATA_DIR/data.sqlite3" > "$ENV_FILE"

# Keep the webroot available for all subsequent HTTP-01 renewals.
cat > /etc/nginx/conf.d/keen-wg-acme.conf <<EOF
server_names_hash_bucket_size 512;
server {
    listen 80;
    server_name *.$DOMAIN;
    location ^~ /.well-known/acme-challenge/ { root /var/www/letsencrypt; }
    location / { return 404; }
}
EOF
cat > "$NGINX_SITE" <<EOF
server {
    listen 80;
    server_name $DOMAIN;
    location ^~ /.well-known/acme-challenge/ { root /var/www/letsencrypt; }
    location / { return 404; }
}
EOF
ln -sfn "$NGINX_SITE" /etc/nginx/sites-enabled/keenetic-webpanel
nginx -t
systemctl enable --now nginx
systemctl reload nginx
certbot certonly --webroot -w /var/www/letsencrypt -d "$DOMAIN" \
    "${contact[@]}" --agree-tos --non-interactive --keep-until-expiring

sed "s/PANEL_DOMAIN/$DOMAIN/g" "$APP_DIR/deploy/keenetic-panel.nginx" > "$NGINX_SITE"
nginx -t

cat > /etc/systemd/system/keenetic-panel.service <<EOF
[Unit]
Description=KeenWEBPANEL Django application
After=network-online.target
Wants=network-online.target
[Service]
Type=simple
WorkingDirectory=$APP_DIR
EnvironmentFile=$ENV_FILE
ExecStart=$APP_DIR/.venv/bin/gunicorn wsgi:application --bind 127.0.0.1:8000 --workers 2 --timeout 30
Restart=on-failure
User=$SERVICE_USER
Group=$SERVICE_USER
UMask=0027
NoNewPrivileges=true
PrivateTmp=true
[Install]
WantedBy=multi-user.target
EOF

for spec in "status:check_status" "panels:check_panel_status"; do
    name="${spec%%:*}"
    command="${spec#*:}"
    cat > "/etc/systemd/system/keenetic-check-$name.service" <<EOF
[Unit]
Description=KeenWEBPANEL $name check
After=network-online.target keenetic-panel.service
[Service]
Type=oneshot
WorkingDirectory=$APP_DIR
EnvironmentFile=$ENV_FILE
ExecStart=$APP_DIR/.venv/bin/python manage.py $command
User=$SERVICE_USER
Group=$SERVICE_USER
UMask=0027
EOF
done

cp "$APP_DIR/deploy/keenetic-check-status.timer" /etc/systemd/system/
cp "$APP_DIR/deploy/keenetic-check-panels.timer" /etc/systemd/system/
install -d -o root -g root -m 0755 /etc/letsencrypt/renewal-hooks/deploy
cat > /etc/letsencrypt/renewal-hooks/deploy/keenpanel-reload-nginx <<'EOF'
#!/bin/sh
systemctl reload nginx
EOF
chmod 0755 /etc/letsencrypt/renewal-hooks/deploy/keenpanel-reload-nginx
systemctl daemon-reload
run_as_app() {
    runuser -u "$SERVICE_USER" -- env \
        KEENETIC_SECRET_KEY="$SECRET_KEY" KEENETIC_HOSTS="$DOMAIN" \
        KEENETIC_DATABASE="$DATA_DIR/data.sqlite3" "$@"
}
run_as_app "$APP_DIR/.venv/bin/python" "$APP_DIR/manage.py" migrate --noinput
install -d -o "$SERVICE_USER" -g "$SERVICE_USER" -m 0755 "$APP_DIR/staticfiles"
run_as_app "$APP_DIR/.venv/bin/python" "$APP_DIR/manage.py" collectstatic --noinput
chown -R root:root "$APP_DIR/staticfiles"
chmod -R a+rX "$APP_DIR/staticfiles"
systemctl enable --now keenetic-panel.service keenetic-check-status.timer keenetic-check-panels.timer certbot.timer
bash "$APP_DIR/scripts/install-traffic.sh" "$APP_DIR" "$APP_DIR/.venv" "$ENV_FILE" "$SERVICE_USER" "$SERVICE_USER"
systemctl reload nginx

echo
run_as_app "$APP_DIR/.venv/bin/python" "$APP_DIR/manage.py" shell -c \
    'import secrets
from django.contrib.auth import get_user_model
password = secrets.token_urlsafe(20)
get_user_model().objects.create_superuser("admin", password=password, must_change_password=True)
print("Первый вход — admin. Временный пароль:", password)'
systemctl is-active --quiet keenetic-panel.service
curl -q --fail --silent --show-error --retry 5 --retry-connrefused --retry-delay 1 --max-time 8 \
    --noproxy '*' --resolve "$DOMAIN:443:127.0.0.1" "https://$DOMAIN/login/" | grep -F 'KeenPanel</title>' >/dev/null
echo
echo "Панель доступна на https://$DOMAIN. При первом входе смените пароль."
echo "Не публикуйте вывод установщика."
install -m 0600 /dev/null "$APP_DIR/.finish-install"
printf '%s %s\n' "$network" "$port" > "$APP_DIR/.finish-install"
bash "$APP_DIR/scripts/finish-install.sh"
