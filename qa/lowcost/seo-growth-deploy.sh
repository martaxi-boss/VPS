#!/usr/bin/env bash
set -Eeuo pipefail
umask 022
TARGET="$1"
[[ "$TARGET" =~ ^[0-9a-f]{40}$ ]]
BASELINE=88c1eb57552c1822c83b77ee54298c4239a0f038
ROOT=/srv/projects/lowcost-europa
ENVFILE="$ROOT/private/systemd-env/lowcost-europa.env"
METRICS="$ROOT/.local-metrics"
REPORT="$METRICS/search-referrers.json"
test "$(realpath "$ROOT")" = "$ROOT"
test -d "$ROOT/.git" && test -s "$ENVFILE" && test ! -L "$ENVFILE"
test "$(realpath "$METRICS")" = "$METRICS"
test -d "$METRICS" && test ! -L "$METRICS"
test "$(realpath "$ROOT/private/ops")" = "$ROOT/private/ops"
exec 9>"$ROOT/private/ops/ptes-deploy.lock"
flock -w 60 9
g(){ git -c safe.directory="$ROOT" -C "$ROOT" "$@"; }
BEFORE=$(g rev-parse HEAD)
test "$BEFORE" = "$BASELINE" || test "$BEFORE" = "$TARGET"
test -z "$(g status --porcelain=v1 --untracked-files=all)"
test "$(g for-each-ref --format='%(refname:short)' refs/heads)" = main
g fetch --quiet --prune --no-tags origin
test "$(g rev-parse origin/main)" = "$TARGET"
g merge-base --is-ancestor "$BASELINE" "$TARGET"
while IFS= read -r path; do
  case "$path" in
    apps/integrations/aliexpress/client.py|apps/integrations/tests/test_aliexpress_safety.py|docs/integrations/aliexpress.md|.github/workflows/source-storefront-browser-qa.yml) ;;
    *) echo "UNEXPECTED_DEPLOY_PATH=$path"; exit 13 ;;
  esac
done < <(g diff --name-only "$BASELINE" "$TARGET")
APPUSER="$(systemctl show lowcost-europa.service -p User --value)"
test "$APPUSER" = le001_1789265592
APP_PID="$(systemctl show lowcost-europa.service -p MainPID --value)"
ENV_SHA="$(sha256sum "$ENVFILE" | awk '{print $1}')"
for u in lowcost-europa.service nginx postgresql lowcost-europa-cavitation-availability.timer; do systemctl is-active --quiet "$u"; done
# Verify latest database recovery archive without printing its contents.
python3 - <<'PYBACKUP'
from pathlib import Path
import subprocess
root=Path('/srv/projects/lowcost-europa/backups/daily')
dumps=sorted((p for p in root.glob('*.dump') if p.is_file() and not p.is_symlink()),key=lambda p:p.stat().st_mtime,reverse=True)
assert dumps
p=dumps[0]
side=Path(str(p)+'.sha256')
assert side.is_file() and not side.is_symlink()
assert subprocess.run(['sha256sum','-c',side.name],cwd=root,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL).returncode==0
assert subprocess.run(['pg_restore','--list',str(p)],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=30).returncode==0
print('SEO_RECOVERY_BACKUP=PASS')
PYBACKUP
cd "$ROOT"
set -a
. "$ENVFILE"
set +a
export DJANGO_SETTINGS_MODULE=config.settings.production PYTHONDONTWRITEBYTECODE=1
verify_ready(){
  for n in $(seq 1 30); do
    if curl -fsS --max-time 10 https://www.lowcost-europa.eu/health/ready/ >/dev/null; then return 0; fi
    sleep 2
  done
  return 1
}
rollback(){
  result=$?
  trap - ERR
  if test "$result" != 0; then
    echo "SEO_DEPLOY_ROLLBACK_REQUIRED=$result"
    if test "$(g rev-parse HEAD)" = "$TARGET" && test -z "$(g status --porcelain=v1 --untracked-files=all)"; then
      g reset --keep "$BEFORE"
    fi
    systemctl reload lowcost-europa.service
    verify_ready
    echo "SEO_DEPLOY_ROLLBACK_SOURCE=$(g rev-parse HEAD)"
  fi
  exit "$result"
}
trap rollback ERR
g merge --ff-only "$TARGET"
runuser -u "$APPUSER" -- "$ROOT/.venv/bin/python" manage.py check
runuser -u "$APPUSER" -- "$ROOT/.venv/bin/python" manage.py makemigrations --check --dry-run
runuser -u "$APPUSER" -- "$ROOT/.venv/bin/python" manage.py migrate --check
runuser -u "$APPUSER" -- "$ROOT/.venv/bin/python" -m pip check
# Exercise only synthetic upstream responses and an isolated temporary runtime directory.
runuser -u "$APPUSER" -- "$ROOT/.venv/bin/python" - <<'PYCOOLDOWN'
from email.message import Message
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.error import HTTPError
from apps.integrations.aliexpress.client import AliExpressClient
from apps.integrations.aliexpress.config import AliExpressConfig
from apps.integrations.aliexpress.exceptions import AliExpressRateLimitError

clock={"now":1000.0}
calls=[]
def opener(*args,**kwargs):
    calls.append(1)
    headers=Message()
    headers["Retry-After"]="120"
    raise HTTPError("https://example.invalid",429,"synthetic",headers,None)
with TemporaryDirectory() as tmp:
    cfg=AliExpressConfig(app_key="synthetic",app_secret="synthetic",tracking_id="synthetic",
                         min_interval_seconds=0,max_retry_after_seconds=5)
    opts=dict(opener=opener,sleeper=lambda _:None,wall_clock=lambda:clock["now"],
              lock_path=str(Path(tmp)/"lock"),cadence_path=str(Path(tmp)/"cadence"))
    first=AliExpressClient(cfg,**opts)
    second=AliExpressClient(cfg,**opts)
    for client in (first,second):
        try:
            client._call("synthetic.method")
        except AliExpressRateLimitError:
            pass
        else:
            raise AssertionError("Expected explicit provider cooldown")
    assert len(calls)==1 and second.last_call_metrics.attempts==0
    assert Path(first._cooldown_path).read_text()=="1120.000000"
print("LOWCOST_PROVIDER_COOLDOWN_SYNTHETIC=PASS")
PYCOOLDOWN
systemctl reload lowcost-europa.service
verify_ready
# Check public content and all original sitemap routes after reloading the application.
runuser -u "$APPUSER" -- "$ROOT/.venv/bin/python" - <<'PYSEO'
from html.parser import HTMLParser
from urllib.request import urlopen
from urllib.parse import urlsplit
from xml.etree import ElementTree
from apps.storefront.seo_editorial import ES_CATEGORY_GUIDES, PT_CATEGORY_GUIDES
base='https://www.lowcost-europa.eu'
def fetch(path):
    with urlopen(base+path,timeout=20) as r:
        assert r.status==200 and r.geturl()==base+path
        assert 'noindex' not in r.headers.get('X-Robots-Tag','').lower()
        return r.read(2000000).decode('utf-8')
class Meta(HTMLParser):
    def __init__(self):
        super().__init__();self.canonical=[];self.desc=[];self.h1=0
        self.title_parts=[];self.in_title=False;self.title_count=0
    def handle_starttag(self,tag,attrs):
        a=dict(attrs)
        if tag=='link' and a.get('rel')=='canonical':self.canonical.append(a.get('href'))
        if tag=='meta' and a.get('name')=='description':self.desc.append(a.get('content'))
        if tag=='meta' and a.get('name')=='robots':assert 'noindex' not in a.get('content','').lower()
        if tag=='h1':self.h1+=1
        if tag=='title':self.in_title=True;self.title_count+=1
    def handle_endtag(self,tag):
        if tag=='title':self.in_title=False
    def handle_data(self,data):
        if self.in_title:self.title_parts.append(data)
xml_text=fetch('/sitemap.xml')
assert xml_text==fetch('/sitemap-search.xml')
xml=ElementTree.fromstring(xml_text)
urls=[n.text.strip() for n in xml.iter() if n.tag.rsplit('}',1)[-1]=='loc' and n.text]
assert len(urls)==23 and len(set(urls))==23 and urls==fetch('/sitemap.txt').strip().splitlines()
for url in urls:
    parts=urlsplit(url)
    assert parts.scheme=='https' and parts.netloc=='www.lowcost-europa.eu' and not parts.query
    parser=Meta();parser.feed(fetch(parts.path))
    title=''.join(parser.title_parts).strip()
    assert parser.canonical==[url] and parser.h1==1 and len(parser.desc)==1 and parser.desc[0]
    assert parser.title_count==1 and title,parts.path
    for locale,guides in (('pt',PT_CATEGORY_GUIDES),('es',ES_CATEGORY_GUIDES)):
        for slug,guide in guides.items():
            if parts.path==f'/{locale}/products/{slug}/':
                assert parser.desc==[guide['description']] and title==guide['title'],(locale,slug)
    if parts.path=='/pt/':
        assert title=='Equipamentos de Estética Profissional | Lowcost Europa'
        assert parser.desc==['Compare equipamentos de estética profissional em Portugal: HIFU/EMS, cavitação, Aqua Facial, pressoterapia/Tecar e laser. Veja preços no vendedor.']
print('SEO_PUBLIC_23_URLS_AND_10_LOCALIZED_CATEGORY_METADATA=PASS')
print('SEO_PT_HOME_COMMERCIAL_METADATA=PASS')
PYSEO
test "$(g rev-parse HEAD)" = "$TARGET"
test "$(g rev-parse origin/main)" = "$TARGET"
test -z "$(g status --porcelain=v1 --untracked-files=all)"
test "$(sha256sum "$ENVFILE" | awk '{print $1}')" = "$ENV_SHA"
test "$(systemctl show lowcost-europa.service -p MainPID --value)" = "$APP_PID"
for u in lowcost-europa.service nginx postgresql lowcost-europa-cavitation-availability.timer; do systemctl is-active --quiet "$u"; done
trap - ERR
echo "LOWCOST_PROVIDER_COOLDOWN_DEPLOY=PASS commit=$TARGET"
