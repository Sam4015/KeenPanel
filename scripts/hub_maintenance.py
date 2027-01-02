"""Transactional maintenance for KeenPanel installations with a dedicated AWG hub."""
import fcntl
import hashlib
import json
import os
from pathlib import Path
import pwd
import re
import runpy
import shutil
import stat
import subprocess
import sys
import tempfile
import time

SOURCE = Path(__file__).resolve().parents[1]
STANDARD = Path("/opt/keenetic-webpanel")
LEGACY = Path("/srv/keenetic-router-manager")
LAYOUTS = {STANDARD: Path("/etc/keenetic-webpanel.env"),
           LEGACY: Path("/etc/keenetic-panel.env")}
CONF = Path("/etc/keen-wg")
LIB = Path("/usr/local/lib/keen-wg")
UNITS = Path("/etc/systemd/system")
DATA = Path("/var/lib/keenetic-webpanel")
DB = DATA / "data.sqlite3"
LETSENCRYPT = Path("/etc/letsencrypt")
BACKUPS = Path("/var/backups/keenetic-webpanel")
USER = "keenetic-webpanel"
PANEL = "keenetic-panel.service"
HUB = "keen-wg.service"
SOCKET = "keen-wg-sync.socket"
PROXY = "keen-wg-proxy.service"
SYSLOG = "keen-wg-syslog.service"
WORKERS = [PANEL, "keenetic-traffic.service", "keen-wg-onboard.service"]
TIMERS = ["keenetic-check-status.timer", "keenetic-check-panels.timer",
          "keen-wg-refresh.timer", "keen-wg-check.timer"]
MANAGED = ["panel", "scripts", "deploy", "manage.py", "settings.py", "wsgi.py", "requirements.txt"]
SITE = Path("/etc/nginx/sites-available/keenetic-webpanel")
LINK = Path("/etc/nginx/sites-enabled/keenetic-webpanel")
GATEWAY = Path("/etc/nginx/conf.d/keen-wg-apps.conf")
ACME = Path("/etc/nginx/conf.d/keen-wg-acme.conf")
HOOK = Path("/etc/letsencrypt/renewal-hooks/deploy/keenpanel-reload-nginx")


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def run(*cmd, **kwargs):
    return subprocess.check_output(cmd, text=True, **kwargs).strip()


def prop(unit, key):
    return run("systemctl", "show", unit, "-p", key, "--value")


def active(unit):
    return prop(unit, "ActiveState") == "active"


def trusted(path):
    info = path.lstat()
    require(path.resolve() == path and info.st_uid == 0 and not info.st_mode & 0o022,
            f"Проверьте путь, владельца и права {path} (uid={info.st_uid}, mode={info.st_mode & 0o777:o})")


def backup_dir(prefix):
    BACKUPS.mkdir(mode=0o700, parents=True, exist_ok=True)
    trusted(BACKUPS)
    return Path(tempfile.mkdtemp(prefix=prefix, dir=BACKUPS))


def https(host, path, expected):
    for _ in range(15):
        result = subprocess.run(["curl", "-q", "--noproxy", "*", "--resolve", f"{host}:443:127.0.0.1",
                                 "-s", "--max-time", "3", "-w", "%{http_code}", f"https://{host}/{path}"],
                                capture_output=True)
        if (result.returncode == 0 and result.stdout.endswith(expected)
                and (not path or b"KeenPanel</title>" in result.stdout)):
            return
        time.sleep(.5)
    raise RuntimeError("Не прошла проверка HTTPS " + host)


# Only the service account opens SQLite, including when restoring a snapshot.
SQL = """
from contextlib import closing
from pathlib import Path
import sqlite3, sys
with closing(sqlite3.connect(Path(sys.argv[1]).as_uri() + '?mode=ro', uri=True)) as db:
    if db.execute('pragma quick_check').fetchall() != [('ok',)] or db.execute('pragma foreign_key_check').fetchone():
        raise RuntimeError('SQLite integrity check failed')
    print(*[row[0] for row in db.execute("select name from django_migrations where app='panel'")])
    if len(sys.argv) == 4:
        db.execute("ATTACH DATABASE ? AS old", (Path(sys.argv[3]).as_uri() + '?mode=ro',))
        for table, fields in [
            ('router', 'id,owner_id,name'),
            ('wireguardpeer', 'id,router_id,public,encrypted_key,enabled'),
            ('wireguardlease', 'id,router_id,ip'),
            ('connection', 'id,router_id'),
            ('localapp', 'id,peer_id,scheme,port,lan_ip,login_mode,encrypted_credentials'),
        ]:
            query = f"SELECT {fields} FROM old.panel_{table} EXCEPT SELECT {fields} FROM main.panel_{table}"
            if db.execute(query).fetchone():
                raise RuntimeError(f"Migration changed existing client data in {table}")
    elif len(sys.argv) == 3:
        with closing(sqlite3.connect(sys.argv[2])) as dest:
            db.backup(dest)
"""


def database(path, *dest):
    return set(run("runuser", "-u", USER, "--", "/usr/bin/python3", "-I", "-c", SQL, path, *dest).split())


def syslog_files(app, env):
    activation = runpy.run_path(str(SOURCE / "scripts/activate-hub.py"))
    files = activation["installed_files"](SOURCE, {name: activation["FILES"][name]
                                                  for name in (SYSLOG, "syslog_rules.py")})
    units = dict(activation["units"](files, USER, USER, str(env), app, app/".venv"))
    return {LIB/"syslog_rules.py": files["syslog_rules.py"], UNITS/SYSLOG: units[UNITS/SYSLOG]}


def add_syslog_service(hub, created):
    for path, content in syslog_files(hub.app, hub.env).items():
        with path.open("x") as stream:
            created.append(path)
            stream.write(content)
        path.chmod(0o644 if path.parent == UNITS else 0o600)
    run("systemctl", "daemon-reload")
    run("systemctl", "enable", SYSLOG)
    hub.workers.append(SYSLOG)


class Hub:
    def __init__(self):
        self.app = Path(prop(PANEL, "WorkingDirectory"))
        require(self.app in LAYOUTS and prop(PANEL, "User") == USER and active(PANEL),
                "Нужна работающая штатная панель с отдельным пользователем.")
        self.env = LAYOUTS[self.app]
        for path in (self.app, self.env, CONF, LIB, CONF/"panel.env", CONF/"hub.env", CONF/"hub.cred"):
            trusted(path)
        require(not (self.app / ".finish-install").exists(), "Сначала завершите установку KeenPanel.")
        pid = int(prop(PANEL, "MainPID"))
        live = (Path(f"/proc/{pid}/environ")).read_bytes().split(b"\0")
        self.variables = dict(item.decode().split("=", 1) for item in live
                              if item.startswith((b"KEENETIC_", b"WG_")) and b"=" in item)
        require(self.variables["KEENETIC_DATABASE"] == str(DB) and DB.resolve() == DB and DB.is_file()
                and DB.stat().st_uid == pwd.getpwnam(USER).pw_uid, "Проверьте базу панели.")
        self.host = self.variables["WG_ENDPOINT"]
        self.proxy = self.variables.get("WG_PROXY_DOMAIN")
        self.origins = self.variables.get("WG_HTTP_ORIGINS") == "1"
        self.workers = WORKERS + ([PROXY] if self.proxy else [])
        timers = TIMERS + (["keen-wg-origins.timer"] if self.origins else [])
        self.timers = [t for t in timers if active(t)]
        require(all(t in self.timers for t in timers[2:]), "Проверьте таймеры хаба.")
        self.jobs = [t.removesuffix(".timer") + ".service" for t in timers]
        self.port = int(self.variables["WG_PORT"])
        slots = int(self.variables.get("WG_LAN_SLOTS", 0))
        require(0 <= slots <= 128 and 1024 <= self.port <= 65535 - max(slots-1, 0), "Проверьте порты.")
        self.devices = ["wg-panel"] + [f"kwg-lan-{i}" for i in range(1, slots)]
        for name in ("hub.py", "awg2.py"):
            trusted(LIB/name)
            require((LIB/name).read_bytes() == (SOURCE/"deploy/wireguard"/name).read_bytes(),
                    "Изменился системный компонент хаба. Нужен отдельный перенос.")
        if os.path.lexists(UNITS/SYSLOG):
            for path, content in syslog_files(self.app, self.env).items():
                trusted(path)
                require(path.read_text() == content, f"Изменён файл {path}.")
            require(prop(SYSLOG, "FragmentPath") == str(UNITS/SYSLOG) and not prop(SYSLOG, "DropInPaths"),
                    "Проверьте службу Syslog.")
            self.workers.append(SYSLOG)
        else:
            require(not os.path.lexists(LIB/"syslog_rules.py") and not prop(SYSLOG, "FragmentPath")
                    and not prop(SYSLOG, "DropInPaths"), "Найдена другая служба Syslog.")
        self.state = self.snapshot()
        require(all(active(u) for u in [HUB, SOCKET, *self.workers]), "Проверьте службы KeenPanel.")

    def snapshot(self):
        layout = json.loads(Path("/run/keen-wg/layout").read_text())
        require(layout[:3] == [self.variables["WG_NETWORK"], self.port, int(self.variables.get("WG_LAN_SLOTS", 0))],
                "Сеть хаба отличается от настроек.")
        key = Path("/run/keen-wg/public").read_text().strip()
        def rows(field):
            return sorted(line for line in run("awg", "show", "all", field).splitlines()
                          if line.split()[0] in self.devices)
        for field, values in (("public-key", [key]*len(self.devices)),
                              ("listen-port", [str(self.port+i) for i in range(len(self.devices))])):
            require(dict(line.split() for line in rows(field)) == dict(zip(self.devices, values)),
                    "Проверьте принадлежность интерфейсов KeenPanel.")
        return key, rows("allowed-ips")

    def pause(self):
        run("systemctl", "stop", *self.timers)
        for _ in range(60):
            if all(prop(task, "ActiveState") in ("inactive", "failed") for task in self.jobs):
                break
            time.sleep(1)
        else:
            raise RuntimeError("Идут фоновые проверки. Повторите позже.")
        run("systemctl", "stop", *self.workers)

    def resume(self):
        run("systemctl", "start", *self.workers, *self.timers)

    def healthy(self):
        https(self.host, "login/", b"200")
        if self.proxy:
            label = (CONF/"https/1.names").read_text().splitlines()[0] if self.origins else "0"*32
            require(re.fullmatch("[0-9a-f]{32}", label), "Проверьте адреса HTTPS.")
            https(label+"."+self.proxy, "", b"403")
        require(all(active(u) for u in [HUB, SOCKET, *self.workers, *self.timers]), "Ошибка запуска служб.")
        require(self.snapshot() == self.state, "Изменились интерфейсы или подключения AmneziaWG.")

    def manage(self, root, db, *args):
        env = dict(self.variables, PATH="/usr/sbin:/usr/bin:/sbin:/bin", KEENETIC_DATABASE=str(db))
        subprocess.run(["runuser", "-u", USER, "--", self.app/".venv/bin/python", "-B",
                        root/"manage.py", *args], env=env, cwd=root, check=True)


def release_files(root):
    return {p.relative_to(root): p.read_bytes() for name in MANAGED
            for p in (list((root/name).rglob("*")) if (root/name).is_dir() else [root/name])
            if p.is_file() and "__pycache__" not in p.parts}


def check_release_paths(app):
    trusted(app)
    trusted(app/".venv")
    for name in MANAGED + ["staticfiles"]:
        path = app/name
        if not os.path.lexists(path):
            continue
        # Older /srv releases retained group-write bits from the source archive.
        # Only tighten direct root-owned entries under the verified app directory.
        if app == LEGACY:
            info = path.lstat()
            mode = stat.S_IMODE(info.st_mode)
            directory = name in ("panel", "scripts", "deploy", "staticfiles")
            if (info.st_uid == info.st_gid == 0 and
                    ((directory and stat.S_ISDIR(info.st_mode) and mode == 0o775) or
                     (not directory and stat.S_ISREG(info.st_mode) and info.st_nlink == 1
                      and mode in (0o664, 0o775)))):
                path.chmod(mode & ~stat.S_IWGRP)
        trusted(path)


def update(hub):
    app = hub.app
    check_release_paths(app)
    # A change in the privileged helper, service layout or origin manager needs
    # an explicit migration. Never silently replace the running hub's contracts.
    for name in ("deploy/wireguard", "deploy/keenetic-traffic.service"):
        src = SOURCE/name
        for path in (src.glob("*") if src.is_dir() else [src]):
            installed = app/path.relative_to(SOURCE)
            if path.is_file() and installed.exists():
                require(path.read_bytes() == installed.read_bytes(), f"Изменён системный файл {path.name}.")
    if hub.origins:
        require((LIB/"app_certificates.py").read_bytes() == (SOURCE/"scripts/app_certificates.py").read_bytes(),
                "Нужен отдельный перенос службы сертификатов.")
    migrations = {p.stem for p in (SOURCE/"panel/migrations").glob("[0-9]*.py")}
    installed = database(DB)
    # This pinned recovery release can undo only the two new terminal tables.
    # Run the verified reverse migration on a fresh copy of the current data.
    rollback = installed == migrations | {"0041_terminal_profiles"} and "0041_terminal_profiles" not in migrations
    if rollback:
        migration = app/"panel/migrations/0041_terminal_profiles.py"
        trusted(migration)
        require(hashlib.sha256(migration.read_bytes()).hexdigest() ==
                "ffa6520dc00c9953ff95581dafea7de7fac44a1dbf1c06672fcb91041cf23f46",
                "Неизвестная версия миграции терминала.")
    require(rollback or installed <= migrations, "База новее релиза. Обновление отменено.")
    files = release_files(SOURCE)
    assets = {Path("staticfiles")/p.relative_to("panel/static"): v for p, v in files.items()
              if p.is_relative_to("panel/static")}
    if (SYSLOG in hub.workers and installed == migrations and release_files(app) == files and
            all((app/p).is_file() and (app/p).read_bytes() == v for p, v in assets.items())):
        hub.healthy()
        print("KeenPanel уже обновлена. Службы и HTTPS работают.")
        return

    hub.healthy()
    backup = backup_dir("update-")
    print("Резервная копия", backup, flush=True)
    require(shutil.disk_usage(app).free > DB.stat().st_size*3 + 64_000_000, "Недостаточно места.")
    # Keep both releases on the same filesystem for reversible renames.
    with tempfile.TemporaryDirectory(prefix=".release-", dir=app) as folder:
        stage = Path(folder)
        if "system.posix_acl_default" in os.listxattr(stage):
            os.removexattr(stage, "system.posix_acl_default")
        # Python must enumerate the import directory as the service user.
        shutil.chown(stage, group=USER)
        stage.chmod(0o750)
        old = stage/"previous"
        old.mkdir()
        for path, data in (files | assets).items():
            dest = stage/path
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(data)
            dest.chmod(0o644)
        for directory in stage.rglob("*"):
            if directory.is_dir() and directory != old:
                directory.chmod(0o755)
        scratch = stage/"db"
        scratch.mkdir()
        shutil.chown(scratch, USER, USER)
        original, trial = scratch/"original", scratch/"trial"
        created = []
        swapped = []
        changed_db = False
        dependencies = (app/"requirements.txt").read_bytes() != (stage/"requirements.txt").read_bytes()
        try:
            hub.pause()
            require(hub.snapshot() == hub.state, "Список клиентов изменился. Повторите обновление.")
            # Store a private, persistent copy independent of the working stage.
            run("tar", "--acls", "--xattrs", "-czf", backup/"installation.tar.gz",
                "-C", "/", *(str(p.relative_to("/")) for p in
                             [hub.env, CONF, LIB, DATA, *[app/n for n in MANAGED+["staticfiles", ".venv"]
                                                       if (app/n).exists()]]))
            # Fail before switching releases if the archive is unreadable or incomplete.
            run("tar", "-tzf", backup/"installation.tar.gz",
                *(str(p.relative_to("/")) for p in (DB, hub.env, CONF/"hub.cred",
                                                   app/"manage.py", app/"panel/models.py", app/"requirements.txt")))
            run("gzip", "-t", backup/"installation.tar.gz")
            print("Проверен архив установки, базы и конфигурации.", flush=True)
            database(DB, original)
            database(original, trial)
            if dependencies:
                (app/".venv").rename(old/".venv")
                swapped.append(".venv")
                mask = os.umask(0o022)
                try:
                    run("/usr/bin/python3", "-m", "venv", app/".venv")
                    run(app/".venv/bin/pip", "install", "-r", stage/"requirements.txt")
                finally:
                    os.umask(mask)
            if rollback:
                hub.manage(app, trial, "migrate", "panel", "0040_router_interface_alerts", "--noinput")
            hub.manage(stage, trial, "check")
            hub.manage(stage, trial, "migrate", "--noinput")
            hub.manage(stage, trial, "migrate", "--check")
            require(database(trial, "--compare", original) == migrations, "Не прошла проверка миграций.")
            for name in [*MANAGED, "staticfiles"]:
                if (app/name).exists():
                    (app/name).rename(old/name)
                swapped.append(name)
                (stage/name).rename(app/name)
            if installed != migrations:
                changed_db = True
                database(trial, DB)
            hub.manage(app, DB, "migrate", "--check")
            if SYSLOG not in hub.workers:
                add_syslog_service(hub, created)
            hub.resume()
            hub.healthy()
        except BaseException:
            print("Возвращаю предыдущую версию.", flush=True)
            if swapped:
                hub.pause()
                if created:
                    if SYSLOG in hub.workers:
                        hub.workers.remove(SYSLOG)
                    if UNITS/SYSLOG in created:
                        subprocess.run(["systemctl", "disable", SYSLOG], check=False)
                    for path in reversed(created):
                        path.unlink()
                    run("systemctl", "daemon-reload")
                if changed_db:
                    database(original, DB)
                for name in reversed(swapped):
                    if (app/name).exists():
                        (app/name).rename(stage/name)
                    if (old/name).exists():
                        (old/name).rename(app/name)
            hub.resume()
            hub.healthy()
            print("Предыдущая версия работает.", flush=True)
            raise
    print("KeenPanel обновлена. Проверены HTTPS, службы, ключи и подключения хаба.")


def application_certs(domain):
    # Only the batches issued for the exact labels in this installation.
    base = LETSENCRYPT
    for path in (CONF/"https").glob("*.names"):
        require(re.fullmatch("[1-9][0-9]*", path.stem), "Неизвестный набор сертификатов.")
        name = "keenpanel-apps-" + path.stem
        live = base/"live"/name
        if not live.exists():
            continue
        trusted(live)
        expected = {label+"."+domain for label in path.read_text().splitlines()}
        san = run("openssl", "x509", "-in", live/"fullchain.pem", "-noout", "-ext", "subjectAltName")
        require(expected and set(re.findall(r"DNS:([^,\s]+)", san)) == expected,
                f"Проверьте принадлежность сертификата {name}.")
        yield live
        for other in (base/"archive"/name, base/"renewal"/(name+".conf")):
            if other.exists():
                trusted(other)
                yield other


def removal_plan(hub):
    require(hub.app == STANDARD and hub.origins and hub.host == hub.proxy == hub.variables["KEENETIC_HOSTS"]
            and re.fullmatch(r"[a-z0-9][a-z0-9.-]+", hub.host),
            "Автоудаление доступно только для штатной полной установки KeenPanel.")
    require(LINK.is_symlink() and LINK.readlink() == SITE, "Проверьте сайт Nginx.")
    for path in (SITE, GATEWAY, ACME, HOOK):
        trusted(path)
    require(SITE.read_text() == (SOURCE/"deploy/keenetic-panel.nginx").read_text().replace("PANEL_DOMAIN", hub.host),
            "Настройки сайта изменены.")
    gateway = (SOURCE/"deploy/wireguard/gateway.nginx").read_text().split("server {")[0]
    require(GATEWAY.read_text() == gateway + "include /etc/keen-wg/https/*.site;\n"
            and ACME.read_text() == """server_names_hash_bucket_size 512;
server {
    listen 80;
    server_name *.DOMAIN;
    location ^~ /.well-known/acme-challenge/ { root /var/www/letsencrypt; }
    location / { return 404; }
}
""".replace("DOMAIN", hub.host)
            and HOOK.read_text() == "#!/bin/sh\nsystemctl reload nginx\n", "Изменены настройки HTTPS.")

    # Use the same pinned unit rendering as the installer, including SocketUser.
    activation = runpy.run_path(str(SOURCE/"scripts/activate-hub.py"))
    templates = activation["installed_files"](SOURCE, activation["FILES"] | activation["APP_FILES"])
    templates.pop("gateway.nginx")
    units = dict(activation["units"](templates, USER, USER, str(hub.env), hub.app, hub.app/".venv"))
    for name in ("keen-wg-origins.service", "keen-wg-origins.timer"):
        units[UNITS/name] = (SOURCE/"deploy/wireguard"/name).read_text()
    for name in (TIMERS[0], TIMERS[1], "keenetic-traffic.service"):
        units[UNITS/name] = (SOURCE/"deploy"/name).read_text()
    dropin = UNITS/(PANEL+".d")/"50-keen-wg.conf"
    trusted(dropin)
    require(dropin.read_text() == "[Service]\nEnvironmentFile=/etc/keen-wg/panel.env\n", "Изменён файл хаба.")
    for name in (PANEL, "keenetic-check-status.service", "keenetic-check-panels.service"):
        require(prop(name, "WorkingDirectory") == str(STANDARD) and prop(name, "User") == USER
                and f"EnvironmentFile={hub.env}\n" in (UNITS/name).read_text(), f"Другая служба {name}")
        units[UNITS/name] = None
    for path, template in units.items():
        trusted(path)
        require(not template or path.read_text() == template, f"Изменён файл {path}")
        if "@" not in path.name:
            require(prop(path.name, "FragmentPath") == str(path)
                    and prop(path.name, "DropInPaths") == (str(dropin) if path.name == PANEL else ""),
                    f"Проверьте переопределения {path}")
    require(DATA.resolve() == DATA and not any(p.is_mount() for p in (DATA, STANDARD, CONF, LIB)),
            "Нестандартное размещение данных.")
    run("nginx", "-t")
    return [*units, dropin, HOOK, *application_certs(hub.host), hub.env, CONF, LIB, DATA, STANDARD]


def firewall_cleanup(port, slots):
    if not shutil.which("ufw"):
        return
    # Delete by number, never by port alone. Preserve even overlapping manual rules.
    ports = {str(port), f"{port+1}:{port+slots-1}"}
    for _ in range(4):
        lines = run("ufw", "status", "numbered").splitlines()
        for line in reversed(lines):
            match = re.fullmatch(r"\[\s*(\d+)\]\s+([0-9:]+)/udp(?: \(v6\))?\s+ALLOW IN\s+"
                                 r"Anywhere(?: \(v6\))?\s+# keen-wg-panel\s*", line)
            if match and match[2] in ports:
                run("ufw", "--force", "delete", match[1])
                break
        else:
            return


def remove(hub, check_only):
    removal_plan(hub)
    print(f"Будут отключены KeenPanel, её прокси и хаб {hub.host}. Клиенты потеряют доступ через хаб.")
    print("Код, база, ключи и настройки перейдут в закрытую резервную копию. Другие VPN останутся.")
    if check_only:
        print("Проверка пройдена. Ничего не удалено.")
        return
    require(input("Для удаления введите домен панели: ") == hub.host, "Удаление отменено.")
    os.chdir("/")
    backup = backup_dir("removed-")
    print("Резервная копия", backup, flush=True)
    enabled = [unit for unit in [*hub.workers, HUB, SOCKET, *hub.timers]
               if prop(unit, "UnitFileState") == "enabled"]
    moved = []

    def archive(path):
        dest = backup/path.relative_to("/")
        dest.parent.mkdir(parents=True, exist_ok=True)
        run("mv", "-T", "--", path, dest)
        moved.append((path, dest))

    try:
        hub.pause()
        paths = removal_plan(hub)
        require(hub.snapshot() == hub.state, "Изменился состав подключений.")
        database(DB)
        for path in (LINK, SITE, ACME, GATEWAY):
            archive(path)
        run("nginx", "-t")
        run("systemctl", "reload", "nginx")
        # Only the installed ExecStop knows this hub's live layout and key.
        run("systemctl", "stop", SOCKET, HUB)
        require(prop(HUB, "Result") == "success" and not any((Path("/sys/class/net")/n).exists()
                for n in hub.devices), "Не удалось выключить хаб.")
        run("systemctl", "disable", *enabled)
        for path in paths:
            archive(path)
        run("nginx", "-t")
        run("systemctl", "daemon-reload")
    except BaseException:
        for path, dest in reversed(moved):
            run("mv", "-T", "--", dest, path)
        run("systemctl", "daemon-reload")
        run("systemctl", "enable", *enabled)
        if not active(HUB) or not active(SOCKET):
            run("systemctl", "start", HUB, SOCKET)
            run("systemctl", "start", "keen-wg-refresh.service")
        hub.resume()
        run("systemctl", "reload", "nginx")
        raise
    dropins = UNITS/(PANEL+".d")
    if dropins.is_dir() and not any(dropins.iterdir()):
        dropins.rmdir()
    try:
        firewall_cleanup(hub.port, len(hub.devices))
    except subprocess.CalledProcessError:
        print("Проверьте правила UFW с меткой keen-wg-panel.")
    print("KeenPanel и её хаб удалены. Общие пакеты, сертификат основного домена и другие VPN сохранены.")


def main(args):
    require(os.geteuid() == 0 and args in (["update"], ["remove"], ["remove", "--check"]),
            "Запустите скрипт обслуживания через sudo.")
    os.umask(0o077)
    os.environ.update(PATH="/usr/sbin:/usr/bin:/sbin:/bin", LC_ALL="C.UTF-8")
    with open("/run/keen-wg-activate.lock", "a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        hub = Hub()
        if args == ["update"]:
            update(hub)
        else:
            remove(hub, "--check" in args)


if __name__ == "__main__":
    try:
        main(sys.argv[1:])
    except (OSError, ValueError, RuntimeError, subprocess.CalledProcessError, EOFError, KeyError) as error:
        sys.exit(f"Операция остановлена. {error}")
