"""Maintain spare HTTPS origins for fresh KeenPanel installations (root only)."""
import argparse
import fcntl
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys
import time

POOL = Path("/etc/keen-wg/https")
LIVE = Path("/etc/letsencrypt/live")
GATEWAY = Path("/usr/local/lib/keen-wg/gateway.nginx")
BATCH = 20
RESERVE = 8

# Do not open the panel's writable database as root. No application data
# is used in DNS names, filenames, shell commands or nginx configuration.
DB_COMMAND = """
import sqlite3, sys
with sqlite3.connect("file:/var/lib/keenetic-webpanel/data.sqlite3?mode=rw", uri=True) as db:
    if len(sys.argv) > 1:
        db.executemany("INSERT INTO panel_proxyorigin (host_id) VALUES (?) ON CONFLICT(host_id) DO NOTHING",
                       [(name,) for name in sys.argv[1:]])
    print(db.execute("SELECT COUNT(*) FROM panel_proxyorigin WHERE target IS NULL").fetchone()[0])
"""


def database(labels=()):
    return int(subprocess.check_output([
        "runuser", "-u", "keenetic-webpanel", "--", "/usr/bin/python3", "-I", "-c", DB_COMMAND, *labels
    ], timeout=15))


def run(*cmd):
    subprocess.run(cmd, check=True, stdin=subprocess.DEVNULL, timeout=600)


def atomic(path, text):
    temp = path.with_suffix(path.suffix + ".tmp")
    temp.write_text(text)
    temp.replace(path)


def names(number):
    # Retry the exact same order after a reboot, CA outage or nginx error.
    path = POOL / f"{number}.names"
    if not path.exists():
        atomic(path, "".join(secrets.token_hex(16) + "\n" for _ in range(BATCH)))
    labels = path.read_text().splitlines()
    if len(set(labels)) != BATCH or len(labels) != BATCH or not all(
            re.fullmatch("[a-f0-9]{32}", item) for item in labels):
        raise ValueError(f"Проверьте адреса в {path}")
    return labels


def render(template, domain, labels, cert):
    # A regex avoids nginx server_names_hash_bucket_size limits on long FQDNs.
    server = template[template.index("server {"):]
    pattern = "~^(?:" + "|".join(labels) + ")\\." + re.escape(domain) + "$"
    return server.replace("*.apps.example.net", pattern).replace(
        "/etc/letsencrypt/live/apps.example.net", str(LIVE / cert))


def issue(domain, number, labels):
    cert = f"keenpanel-apps-{number}"
    hosts = [label + "." + domain for label in labels]
    chain = LIVE / cert / "fullchain.pem"
    if not chain.exists():
        run("certbot", "certonly", "--webroot", "-w", "/var/www/letsencrypt",
            "--preferred-challenges", "http", "--non-interactive", "--agree-tos",
            "--register-unsafely-without-email", "--keep-until-expiring", "--cert-name", cert,
            *[arg for host in hosts for arg in ("-d", host)])
    run("openssl", "x509", "-in", chain, "-noout", "-checkend", "86400")
    for host in hosts:
        output = subprocess.check_output(["openssl", "x509", "-in", chain, "-noout", "-checkhost", host])
        if b"does match certificate" not in output:
            raise ValueError(f"Сертификат {cert} не подходит для {host}")
    return render(GATEWAY.read_text(), domain, labels, cert)


def verify(host):
    for _ in range(12):
        result = subprocess.run(["curl", "-q", "--noproxy", "*", "--resolve", f"{host}:443:127.0.0.1",
                                 "-s", "-o", "/dev/null", "-w", "%{http_code}", "--max-time", "3",
                                 f"https://{host}/"], capture_output=True)
        if result.returncode == 0 and result.stdout == b"403":
            return
        time.sleep(.5)
    raise RuntimeError("Проверка HTTPS-прокси не прошла.")


def maintain(domain, action):
    if action == "prepare":
        atomic(POOL / "1.site", issue(domain, 1, names(1)))
        return
    if action == "publish":
        labels = names(1)
        verify(labels[0] + "." + domain)
        database(labels)
        if not (POOL / "published").exists():
            atomic(POOL / "published", "1")
        return
    if database() >= RESERVE:
        return
    number = int((POOL / "published").read_text()) + 1
    labels = names(number)
    site = POOL / f"{number}.site"
    retry = POOL / "retry"
    if retry.exists() and time.time() - retry.stat().st_mtime < 3600:
        return
    retry.touch()
    config = issue(domain, number, labels)
    atomic(site, config)
    try:
        run("nginx", "-t")
        run("systemctl", "reload", "nginx")
        verify(labels[0] + "." + domain)
    except BaseException:
        site.unlink(missing_ok=True)
        run("systemctl", "reload", "nginx")
        raise
    database(labels)
    atomic(POOL / "published", str(number))
    retry.unlink()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("prepare", "publish", "refill"))
    parser.add_argument("domain")
    args = parser.parse_args()
    if os.geteuid() or len(args.domain) > 220 or not re.fullmatch(
            r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]", args.domain):
        sys.exit("Проверьте домен и права root.")
    os.umask(0o077)
    with (POOL / "lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        maintain(args.domain, args.action)


if __name__ == "__main__":
    main()
