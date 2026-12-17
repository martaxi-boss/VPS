#!/usr/bin/env bash
set -Eeuo pipefail
umask 022
TARGET="$1"
test "$TARGET" = 902e56f6a906bf71d58d3f96eb8e01c4e1032cbb
BASELINE=87e7d1369aceebb1ebfbb3b67c1b618c49ae1881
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
[[ "$BEFORE" = "$BASELINE" || "$BEFORE" = "$TARGET" ]]
test "$(g symbolic-ref -q HEAD)" = refs/heads/main
echo "LOWCOST_ACTIVE_BEFORE=$BEFORE"
test -z "$(g status --porcelain=v1 --untracked-files=all)"
test "$(g for-each-ref --format='%(refname:short)' refs/heads)" = main
g fetch --quiet --no-tags origin refs/heads/main:refs/remotes/origin/main
test "$(g rev-parse origin/main)" = "$TARGET"
g merge-base --is-ancestor "$BASELINE" "$TARGET"
test "$(g rev-list --count "$BASELINE..$TARGET")" = 1
expected=$(printf 'M\t%s\n' apps/storefront/seo_editorial.py apps/storefront/templates/storefront/home.html apps/storefront/tests/test_seo_editorial_pt.py)
test "$(g diff --no-renames --name-status "$BASELINE" "$TARGET")" = "$expected"
APPUSER="$(systemctl show lowcost-europa.service -p User --value)"
test "$APPUSER" = le001_1789265592
APP_PID="$(systemctl show lowcost-europa.service -p MainPID --value)"
ENV_SHA="$(sha256sum "$ENVFILE" | awk '{print $1}')"
for u in lowcost-europa.service nginx postgresql lowcost-europa-cavitation-availability.timer lowcost-europa-search-referrers.timer; do systemctl is-active --quiet "$u"; done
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
  if test "$result" != 0 && test "$BEFORE" != "$TARGET"; then
    echo "LOWCOST_PT317_ROLLBACK_REQUIRED=$result"
    if test "$(g rev-parse HEAD)" = "$TARGET" && test -z "$(g status --porcelain=v1 --untracked-files=all)"; then
      g reset --keep "$BEFORE"
    fi
    systemctl reload lowcost-europa.service
    verify_ready
    echo "LOWCOST_PT317_ROLLBACK_SOURCE=$(g rev-parse HEAD)"
  fi
  exit "$result"
}
trap rollback ERR
if test "$BEFORE" != "$TARGET"; then g merge --ff-only "$TARGET"; fi
runuser -u "$APPUSER" -- "$ROOT/.venv/bin/python" manage.py check
runuser -u "$APPUSER" -- "$ROOT/.venv/bin/python" manage.py makemigrations --check --dry-run
runuser -u "$APPUSER" -- "$ROOT/.venv/bin/python" manage.py migrate --check
runuser -u "$APPUSER" -- "$ROOT/.venv/bin/python" -m pip check
if test "$BEFORE" != "$TARGET"; then systemctl reload lowcost-europa.service; fi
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
        if 'text/html' in r.headers.get('Content-Type','').lower():
            assert r.headers.get('Content-Security-Policy') == "base-uri 'self'; object-src 'none'; frame-ancestors 'none'", path
            assert r.headers.get('Permissions-Policy') == 'camera=(), microphone=(), geolocation=()', path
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
    html=fetch(parts.path)
    parser=Meta();parser.feed(html)
    if parts.path=="/pt/":
        assert 'id="guias-portugal"' in html and 'href="/pt/products/hifu/"' in html and 'href="/pt/products/hydrodermoabrasao-aqua-facial-multifuncoes/"' in html
        assert "preços, cartuchos e assistência" in html and "consumíveis e custo total" in html
    if parts.path=="/es/": assert 'id="guias-portugal"' not in html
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
print('LOWCOST_PT317_PRIORITY_GUIDES_AND_ES_ISOLATION=PASS')
PYSEO
test "$(g rev-parse HEAD)" = "$TARGET"
test "$(g rev-parse origin/main)" = "$TARGET"
test -z "$(g status --porcelain=v1 --untracked-files=all)"
test "$(sha256sum "$ENVFILE" | awk '{print $1}')" = "$ENV_SHA"
test "$(systemctl show lowcost-europa.service -p MainPID --value)" = "$APP_PID"
for u in lowcost-europa.service nginx postgresql lowcost-europa-cavitation-availability.timer lowcost-europa-search-referrers.timer; do systemctl is-active --quiet "$u"; done
# Count ignored entries without listing sensitive names or deleting any files.
python3 - <<'PYHYGIENE'
import json,subprocess
from pathlib import Path
root=Path('/srv/projects/lowcost-europa')
def git(*args):
    return subprocess.check_output(['git', '-c', f'safe.directory={root}', '-C',str(root),*args],text=True)
allowed={'data','private','backups','staticfiles','.venv','venv','.geoip','.legal','.indexnow','.local-metrics','www','bin','.pm2','archive'}
ignored=git('ls-files','--others','--ignored','--exclude-standard','--directory').splitlines()
counts={'runtime_or_preserved':0,'generated_cache':0,'other_preserved':0}
for name in ignored:
    top=name.split('/',1)[0]
    if top in allowed or top.startswith('.env'):counts['runtime_or_preserved']+=1
    elif '__pycache__' in name or name.endswith(('.pyc','.pyo')) or top in {'.ruff_cache','.pytest_cache','node_modules','.cache'}:counts['generated_cache']+=1
    else:counts['other_preserved']+=1
print('LOWCOST_IGNORED_RESIDUE_COUNTS='+json.dumps(counts,sort_keys=True))
PYHYGIENE
test "$(g rev-parse refs/heads/main)" = "$TARGET"
test "$(g symbolic-ref -q HEAD)" = refs/heads/main
test "$(g for-each-ref --format='%(refname:short)' refs/heads)" = main
trap - ERR
echo "LOWCOST_PT317_DEPLOY=PASS commit=$TARGET"
