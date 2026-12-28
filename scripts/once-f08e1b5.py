"""One-time template change. Verify current version, preserve ACLs and check HTTPS."""
import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time

app, backup = map(Path, sys.argv[1:])
source = Path(__file__).resolve().parents[1]
file = 'panel/templates/panel/wg_login.html'
target = app / file
service = "keenetic-panel.service"
def check(ok):
    if not ok:
        raise RuntimeError("Unexpected installation or template state")

def out(*args):
    return subprocess.check_output(args, text=True).strip()

check(os.geteuid() == 0 and app == Path('/srv/keenetic-router-manager'))
check(target.resolve()==target and target.stat().st_uid==0)
check(out("systemctl","show",service,"-p","WorkingDirectory","--value")==str(app))
check(out("systemctl","show",service,"-p","User","--value")=="keenetic-webpanel")
check(backup.stat().st_uid == 0 and backup.stat().st_mode & 0o077 == 0)
before=target.read_bytes()
after=(source / file).read_bytes()
check(hashlib.sha256(before).hexdigest()=="bfdf381303bc08d9aa2a493431b1a249a7649d8ab9d385db197b752fe8ad3a9e")
check(after == before.replace("{{ app.name }} · {{ app.port }}</span>".encode(), b"{{ app.name }}</span>") and after != before)
for item in ['panel/wireguard.py','panel/wg_firewall.py','panel/templates/panel/clients.html','panel/templates/panel/settings.html']:
    check((app/item).read_bytes()==(source/item).read_bytes())
host=Path('/etc/keen-wg/panel.env').read_text().split('WG_ENDPOINT=')[-1].splitlines()[0]
def health():
    for _ in range(20):
        res=subprocess.run(['curl','-q','--noproxy','*','--resolve',f'{host}:443:127.0.0.1','-fs','--max-time','3',f'https://{host}/login/'],capture_output=True)
        if res.returncode==0 and b'manifest.webmanifest' in res.stdout and out("systemctl","is-active",service)=="active":
            return
        time.sleep(1)
    raise RuntimeError("Panel HTTPS check")
def install(blob):
    with tempfile.NamedTemporaryFile(dir=target.parent,delete=False) as tmp:
        tmp.write(blob)
    try:
        shutil.chown(tmp.name,uid_name,gid_name)
        shutil.copystat(backup/'wg_login.html',tmp.name)
        os.replace(tmp.name,target)
    finally:
        Path(tmp.name).unlink(missing_ok=True)
    check(target.read_bytes()==blob)
    subprocess.run(["runuser","-u","keenetic-webpanel","--","test","-r",target],check=True)
    subprocess.run(["systemctl","restart",service],check=True)
    health()
health()
uid_name,gid_name=target.stat().st_uid,target.stat().st_gid
shutil.copy2(target,backup/'wg_login.html')
try:
    install(after)
except BaseException:
    install(before)
    raise
print("Verified name-only template and HTTPS",backup)
