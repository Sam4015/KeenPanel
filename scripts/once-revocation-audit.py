"""Read-only preflight for an authorized pending-removal repair. No client data in logs."""
from hashlib import sha256
import sqlite3
import sys
from pathlib import Path

REASONS = {
    "Правило или привязка изменены.": "acl-conflict",
    "Сверка не завершена.": "rci-unavailable",
    "Отзыв правил приостановлен": "blocked",
    "Не удалось проверить правила": "unreadable",
    "Не найден единственный": "interface",
    "Туннель недоступен": "disabled",
    "Настройте HTTPS": "auth",
    "Проверяем отзыв": "queued",
    "Изменение не подтверждено": "write-unconfirmed",
    "Привязка снята": "unbound",
    "Удаление отложено": "permits",
    "Неизвестный формат": "format",
    "RCI вернул пустой": "empty",
    "Другие правила": "concurrent",
    "Ожидаем проверки профиля": "profile",
}
dbfile = Path(sys.argv[1])
if dbfile != Path("/var/lib/keenetic-webpanel/data.sqlite3") or dbfile.is_symlink():
    raise RuntimeError("Unexpected database")
db = sqlite3.connect(dbfile.as_uri() + "?mode=ro", uri=True)
db.execute("PRAGMA query_only=ON")
db.execute("BEGIN")
rows = db.execute("""
SELECT r.name,p.id,r.id,p.public,p.firewall_message,p.registered,p.enabled,p.firewall_enabled,
       p.profile_cleanup='requested',p.handshake IS NOT NULL AND julianday('now')-julianday(p.handshake)<180./86400,
       (SELECT count(*) FROM panel_managedpermit WHERE peer_id=p.id),
       (SELECT count(*) FROM panel_managedpermit WHERE peer_id=p.id AND attached),
       (SELECT count(*) FROM panel_localapp WHERE peer_id=p.id),
       (SELECT count(*) FROM panel_connection WHERE wg_peer_id=p.id),
       (SELECT count(*) FROM panel_wireguardlease WHERE router_id=r.id),
       p.firewall_checked_at IS NOT NULL, julianday('now')-julianday(p.firewall_checked_at)<190./1440
FROM panel_wireguardpeer p JOIN panel_router r ON r.id=p.router_id
JOIN panel_user u ON u.id=r.owner_id
WHERE p.deleting=1 AND u.username='admin' ORDER BY p.id
""").fetchall()
print("Pending count", len(rows))
if sha256("\n".join(sorted(row[0] for row in rows)).encode()).hexdigest() != "93c88f4864e7f2df0666637b10d0164f8e8ccbd5519749641603db304cb19d4f":
    raise RuntimeError("Pending group changed")
print("Confirmed group", sha256(repr([row[1:4] for row in rows]).encode()).hexdigest())
for i,row in enumerate(rows):
    reason = next((v for k,v in REASONS.items() if row[4].startswith(k)), "other")
    print("Pending",i+1,reason,"registered enabled managing requested live rules attached apps rci leases checked recent",*row[5:])
print("Other peers",db.execute("SELECT COUNT(*) FROM panel_wireguardpeer WHERE deleting=0").fetchone()[0])
