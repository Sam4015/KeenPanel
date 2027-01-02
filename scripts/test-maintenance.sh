#!/bin/bash
# Disposable GitHub runner with test certificates. Never run on a live installation.
set -Eeuo pipefail
app=/opt/keenetic-webpanel
data=/var/lib/keenetic-webpanel/data.sqlite3
[[ $EUID = 0 && ${1:-} == --github-hosted-lab && -d /home/runner/work ]]
grep -Fxq 'KEENETIC_HOSTS=panel.example.invalid' /etc/keenetic-webpanel.env
export CURL_CA_BUNDLE=$3
stat -c '%n %U %G %a' "$app" "$app"/{.venv,staticfiles,scripts}
key=$(awg show wg-panel public-key)
(
    cd "$app"
    set -a
    source /etc/keenetic-webpanel.env
    source /etc/keen-wg/panel.env
    set +a
    runuser -u keenetic-webpanel -- .venv/bin/python manage.py shell -c '
from panel.models import User, Router
from panel.wireguard import synchronize
router = Router.objects.create(owner=User.objects.get(username="admin"), name="maintenance-test")
synchronize(router, "create")'
)
client=$(awg show wg-panel peers)
test -n "$client"
check_data() {
    test "$key" = "$(awg show wg-panel public-key)"
    test "$client" = "$(awg show wg-panel peers)"
    systemctl is-active --quiet keenetic-traffic.service
    runuser -u keenetic-webpanel -- python3 - "$data" <<'PY'
import sqlite3, sys
with sqlite3.connect(sys.argv[1]) as db:
    assert db.execute('pragma quick_check').fetchall() == [('ok',)]
    assert db.execute("select count(*) from panel_firmwarebatch").fetchone() == (0,)
    assert db.execute("select count(*) from panel_router where name='maintenance-test'").fetchone() == (1,)
    assert db.execute("select count(*) from panel_wireguardlease where router_id is not null").fetchone() == (1,)
    assert db.execute("select count(*) from panel_proxyorigin where target is not null").fetchone() == (20,)
    assert not db.execute("select 1 from sqlite_master where name='rollback_probe'").fetchone()
PY
}
check_data
# The installed launcher can read the live environment and must refuse an unconfigured router.
if result=$(python3 -I "$app/scripts/syslog_trial.py" --owner admin --client maintenance-test 2>&1); then exit 1; fi
grep -Fq 'Не настроен доступ RCI' <<<"$result"
if grep -Fq 'CalledProcessError' <<<"$result"; then exit 1; fi
python3 -I "$app/scripts/syslog_trial.py" --owner admin --list | grep -Fq 'maintenance-test'
if bash scripts/install.sh --domain panel.example.invalid; then exit 1; fi
# A broken release passes migrations, then fails the actual HTTPS health check.
lab=$(mktemp -d)
# Exercise migration from an installation without the optional receiver,
# including rollback after the service has already been installed.
unit=/etc/systemd/system/keen-wg-syslog.service
helper=/usr/local/lib/keen-wg/syslog_rules.py
check_receiver() {
    systemctl is-active --quiet keen-wg-syslog
    test "$(systemctl show -p User --value keen-wg-syslog)" = keenetic-webpanel
    test "$(nft list chain inet keen_wg_panel input | grep -c 'keenpanel-syslog-v1')" = 32
}
check_receiver
systemctl disable --now keen-wg-syslog
mv "$unit" "$helper" "$lab/"
systemctl daemon-reload
if nft list chain inet keen_wg_panel input | grep -q 'keenpanel-syslog-v1'; then exit 1; fi
cp -r panel scripts deploy manage.py settings.py wsgi.py requirements.txt "$lab/"
sed -i 's/KeenPanel<\/title>/Broken<\/title>/' "$lab/panel/templates/panel/base.html"
# Append the probe to this release's migration graph, without creating a second leaf.
parent=$(runuser -u keenetic-webpanel -- env KEENETIC_SECRET_KEY=lab-only \
    "$app/.venv/bin/python" "$app/manage.py" shell -v 0 -c '
from django.db.migrations.loader import MigrationLoader
(leaf,) = MigrationLoader(None).graph.leaf_nodes("panel")
print(leaf[1])')
[[ "$parent" =~ ^[0-9]{4}_[a-zA-Z0-9_]+$ ]]
cat > "$lab/panel/migrations/9999_rollback_probe.py" <<PY
from django.db import migrations
class Migration(migrations.Migration):
    dependencies = [('panel', '$parent')]
    operations = [migrations.RunSQL("CREATE TABLE rollback_probe (id INTEGER)")]
PY
if python3 -I "$lab/scripts/hub_maintenance.py" update > "$lab/result" 2>&1; then exit 1; fi
cat "$lab/result"
grep -Fq 'Applying panel.9999_rollback_probe... OK' "$lab/result"
grep -Fq 'Предыдущая версия работает.' "$lab/result"
test ! -e "$app/panel/migrations/9999_rollback_probe.py"
test ! -e "$unit" && test ! -e "$helper"
check_data
echo '/* old release */' >>"$app/panel/static/panel/app.css"
echo '/* old release */' >>"$app/staticfiles/panel/app.css"
bash "$app/scripts/update.sh" --source-ref "$2"
check_receiver
cmp panel/static/panel/app.css "$app/staticfiles/panel/app.css"
# Exercise rollback and re-upgrade while the terminal is the only migration
# after the recovery release. No real installation runs this disposable lab.
if [[ "$parent" == 0041_terminal_profiles ]]; then
    bash "$app/scripts/update.sh" --source-ref b5355be33894f98562c8db5f68d27ccdfb76b9fc
    test ! -e "$app/panel/terminal.py"
    check_receiver
    check_data
    runuser -u keenetic-webpanel -- python3 -I - "$data" <<'PYROLLBACK'
import sqlite3, sys
with sqlite3.connect(sys.argv[1]) as db:
    assert not db.execute("SELECT 1 FROM sqlite_master WHERE name LIKE 'panel_terminal%'").fetchone()
    assert not db.execute("SELECT 1 FROM django_migrations WHERE app='panel' AND name='0041_terminal_profiles'").fetchone()
PYROLLBACK
    bash "$app/scripts/update.sh" --source-ref "$2"
    test -f "$app/panel/terminal.py"
    check_receiver
    check_data
fi
cmp panel/static/panel/app.css "$app/panel/static/panel/app.css"
pid=$(systemctl show -p MainPID --value keenetic-panel)
bash "$app/scripts/update.sh" --source-ref "$2"
test "$pid" = "$(systemctl show -p MainPID --value keenetic-panel)"
uninstall=$app/scripts/uninstall.sh
bash "$uninstall" --check
if echo wrong.invalid | bash "$uninstall"; then exit 1; fi
echo '# custom gateway' >> /etc/nginx/conf.d/keen-wg-apps.conf
if bash "$uninstall" --check; then exit 1; fi
sed -i '$d' /etc/nginx/conf.d/keen-wg-apps.conf
check_data
echo panel.example.invalid | bash "$uninstall"
for item in "$app" "$data" /etc/keen-wg /usr/local/lib/keen-wg /etc/nginx/conf.d/keen-wg-{apps,acme}.conf \
    /etc/systemd/system/keen-wg* /sys/class/net/{wg-panel,kwg-lan-31} /etc/letsencrypt/live/keenpanel-apps-1; do
    test ! -e "$item"
done
test -d /etc/letsencrypt/live/panel.example.invalid
nginx -t
test -f /var/backups/keenetic-webpanel/removed-*/etc/keen-wg/hub.cred
test -f /var/backups/keenetic-webpanel/removed-*/var/lib/keenetic-webpanel/data.sqlite3
