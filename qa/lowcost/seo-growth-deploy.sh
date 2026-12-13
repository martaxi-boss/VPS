#!/usr/bin/env bash
set -Eeuo pipefail
umask 022
TARGET="$1"
[[ "$TARGET" =~ ^[0-9a-f]{40}$ ]]
BASELINE=2989a5b6605061ed5f5395f88d523e53aa1089c1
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
profile_only=1
while IFS= read -r path; do
  case "$path" in
    PROJECT_STATE.md|docs/operations/seo-market-profile.json|.github/workflows/ci.yml|.github/workflows/source-storefront-browser-qa.yml) ;;
    apps/storefront/views.py|apps/storefront/seo_editorial.py|apps/storefront/tests/test_seo_editorial_pt.py) profile_only=0 ;;
    *) echo "UNEXPECTED_DEPLOY_PATH=$path"; exit 13 ;;
  esac
done < <(g diff --name-only "$BASELINE" "$TARGET")
APPUSER="$(systemctl show lowcost-europa.service -p User --value)"
test "$APPUSER" = le001_1789265592
APP_PID="$(systemctl show lowcost-europa.service -p MainPID --value)"
ENV_SHA="$(sha256sum "$ENVFILE" | awk '{print $1}')"
for u in lowcost-europa.service nginx postgresql lowcost-europa-cavitation-availability.timer; do systemctl is-active --quiet "$u"; done
# A verified profile/CI/documentation-only release cannot affect the live application.
# No runtime reload, database mutation, or private-metric regeneration is necessary.
if test "$profile_only" = 1; then
  test "$APP_PID" -gt 0
  g show "$TARGET:docs/operations/seo-market-profile.json" | python3 -c 'import json,sys; s=json.load(sys.stdin)["sites"]; assert len(s)==1 and s[0]["id"]=="lowcost-europa" and s[0]["gsc_country"]=="prt" and s[0]["editorial_path_prefixes"]==["/pt/"]'
  curl -fsS --max-time 15 https://www.lowcost-europa.eu/health/ready/ >/dev/null
  rollback_profile(){
    code=$?
    trap - ERR
    if test "$BEFORE" != "$TARGET" && test "$(g rev-parse HEAD)" = "$TARGET" && test -z "$(g status --porcelain=v1 --untracked-files=all)"; then
      g reset --keep "$BEFORE"
    fi
    echo "LOWCOST_SEO_PROFILE_ALIGNMENT_FAILED=$code"
    exit "$code"
  }
  trap rollback_profile ERR
  g merge --ff-only "$TARGET"
  test "$(g rev-parse HEAD)" = "$TARGET"
  test "$(g rev-parse origin/main)" = "$TARGET"
  test -z "$(g status --porcelain=v1 --untracked-files=all)"
  test "$(sha256sum "$ENVFILE" | awk '{print $1}')" = "$ENV_SHA"
  test "$(systemctl show lowcost-europa.service -p MainPID --value)" = "$APP_PID"
  curl -fsS --max-time 15 https://www.lowcost-europa.eu/health/ready/ >/dev/null
  for u in lowcost-europa.service nginx postgresql lowcost-europa-cavitation-availability.timer; do systemctl is-active --quiet "$u"; done
  trap - ERR
  echo "LOWCOST_SEO_PROFILE_ALIGNMENT=PASS commit=$TARGET"
  echo "LOWCOST_RUNTIME_UNCHANGED=PASS"
  exit 0
fi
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
# Private report staged alongside the existing report; do not modify it until validated.
STAGED=$(mktemp "$METRICS/.seo-trend-XXXXXX")
trap 'rm -f -- "$STAGED"' EXIT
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
python3 -m apps.catalog.services.search_referral_metrics --log-dir /var/log/nginx --output "$STAGED"
chown "$APPUSER:$APPUSER" "$STAGED"
chmod 600 "$STAGED"
runuser -u "$APPUSER" -- "$ROOT/.venv/bin/python" - "$STAGED" <<'PYREPORT'
from pathlib import Path
import sys
from apps.catalog.services.search_referral_metrics import read_private_report
r=read_private_report(Path(sys.argv[1]))
assert r is not None and r['trend'] is not None
assert len(r['trend']['landings'])==7
print('SEO_PRIVATE_TREND_VALIDATED=PASS')
PYREPORT
systemctl reload lowcost-europa.service
verify_ready
# Check public content and all original sitemap routes before swapping the report.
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
# Atomic update only after all deploy gates; older schema remains valid until this point.
test ! -L "$REPORT"
mv -f -- "$STAGED" "$REPORT"
trap - ERR
echo "LOWCOST_SEO_DEPLOY=PASS commit=$TARGET"
echo "LOWCOST_PRIVATE_TREND_PUBLISHED=PASS"
