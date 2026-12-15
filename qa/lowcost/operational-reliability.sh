#!/usr/bin/env bash
set -Eeuo pipefail
umask 022
TARGET="$1"
[[ "$TARGET" =~ ^[0-9a-f]{40}$ ]]
BASELINE=711b2c73eda41551cdcb17f872f7c301449b5877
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
test "$BEFORE" = "$BASELINE"
test -z "$(g status --porcelain=v1 --untracked-files=all)"
test "$(g for-each-ref --format='%(refname:short)' refs/heads)" = main
g fetch --quiet --prune --no-tags origin
test "$(g rev-parse origin/main)" = "$TARGET"
g merge-base --is-ancestor "$BASELINE" "$TARGET"
while IFS= read -r path; do
  case "$path" in
    .github/workflows/ci.yml|.github/workflows/source-storefront-browser-qa.yml|apps/core/middleware.py|apps/core/tests/test_document_security_headers.py|apps/core/tests/test_production_settings.py|config/settings/base.py|config/settings/production.py|config/settings/test.py|apps/catalog/services/search_referral_metrics.py|apps/catalog/templates/catalog/owner_panel/dashboard.html|apps/catalog/tests/test_search_referral_metrics.py|deploy/scripts/refresh-search-referrers.sh|deploy/systemd/README.md|deploy/systemd/lowcost-europa-search-referrers.service|deploy/systemd/lowcost-europa-search-referrers.timer|docs/operations/operational-reliability-20261215.md|docs/operations/seo-market-profile.json|tests/browser/source-storefront-qa.cjs) ;;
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
UNIT=lowcost-europa-search-referrers
UNIT_FILES=0
LOCK_HELD=1
for suffix in service timer; do
  test ! -e "/etc/systemd/system/$UNIT.$suffix" && test ! -L "/etc/systemd/system/$UNIT.$suffix"
  test "$(systemctl show "$UNIT.$suffix" -p LoadState --value)" = not-found
done
rollback(){
  result=$?
  trap - ERR
  if test "$result" != 0; then
    echo "LOWCOST_OPERATIONAL_ROLLBACK_REQUIRED=$result"
    if test "$LOCK_HELD" = 0; then
      flock -w 120 9 || { echo LOWCOST_ROLLBACK_LOCK_UNAVAILABLE; exit "$result"; }
    fi
    if test "$UNIT_FILES" = 1; then
      systemctl disable --now "$UNIT.timer" >/dev/null 2>&1 || true
      systemctl stop "$UNIT.service" >/dev/null 2>&1 || true
      for suffix in service timer; do
        installed="/etc/systemd/system/$UNIT.$suffix"
        if test -f "$installed" && test ! -L "$installed" && cmp -s "$installed" "$ROOT/deploy/systemd/$UNIT.$suffix"; then
          rm -- "$installed"
        fi
      done
      systemctl daemon-reload
    fi
    if test "$(g rev-parse HEAD)" = "$TARGET" && test -z "$(g status --porcelain=v1 --untracked-files=all)"; then
      g reset --keep "$BEFORE"
    fi
    systemctl reload lowcost-europa.service
    verify_ready
    echo "LOWCOST_OPERATIONAL_ROLLBACK_SOURCE=$(g rev-parse HEAD)"
  fi
  exit "$result"
}
trap rollback ERR
g merge --ff-only "$TARGET"
runuser -u "$APPUSER" -- "$ROOT/.venv/bin/python" manage.py check
runuser -u "$APPUSER" -- "$ROOT/.venv/bin/python" manage.py makemigrations --check --dry-run
runuser -u "$APPUSER" -- "$ROOT/.venv/bin/python" manage.py migrate --check
runuser -u "$APPUSER" -- "$ROOT/.venv/bin/python" -m pip check
bash -n "$ROOT/deploy/scripts/refresh-search-referrers.sh"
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
# Install only the two new app-specific units after the app and public gates.
systemd-analyze verify "$ROOT/deploy/systemd/$UNIT.service" "$ROOT/deploy/systemd/$UNIT.timer"
UNIT_FILES=1
for suffix in service timer; do
  install -o root -g root -m 0644 "$ROOT/deploy/systemd/$UNIT.$suffix" "/etc/systemd/system/$UNIT.$suffix"
  cmp -s "$ROOT/deploy/systemd/$UNIT.$suffix" "/etc/systemd/system/$UNIT.$suffix"
done
systemctl daemon-reload
# The oneshot uses the same deployment lock; release it for this verified run.
flock -u 9
LOCK_HELD=0
systemctl start "$UNIT.service"
flock -w 120 9
LOCK_HELD=1
test "$(g rev-parse HEAD)" = "$TARGET"
test "$(systemctl show "$UNIT.service" -p Result --value)" = success
runuser -u "$APPUSER" -- "$ROOT/.venv/bin/python" - <<'PYFRESH'
from datetime import datetime, timedelta, timezone
from pathlib import Path
from apps.catalog.services.search_referral_metrics import read_private_report
now=datetime.now(timezone.utc)
report=read_private_report(Path('/srv/projects/lowcost-europa/.local-metrics/search-referrers.json'),now=now)
assert report is not None
assert timedelta(0) <= now-report["checked_at"] <= timedelta(minutes=5)
print("LOWCOST_PRIVATE_REPORT_FRESH=PASS")
PYFRESH
systemctl enable --now "$UNIT.timer"
systemctl is-active --quiet "$UNIT.timer"
systemctl is-enabled --quiet "$UNIT.timer"
echo LOWCOST_LOCAL_HOURLY_TIMER_INSTALLED=PASS
# Observe natural provider history only. No affiliate API or synthetic clicks.
python3 - <<'PYAVAIL'
import json,re,subprocess
unit='lowcost-europa-cavitation-availability.service'
keys=['Result','ExecMainStartTimestamp','ExecMainExitTimestamp','ExecMainStatus']
raw=subprocess.check_output(['systemctl','show',unit,*sum((['-p',k] for k in keys),[])],text=True)
print('LOWCOST_PROVIDER_LATEST_STATUS='+json.dumps(dict(x.split('=',1) for x in raw.splitlines() if '=' in x)),flush=True)
journal=subprocess.check_output(['journalctl','-u',unit,'--since','2026-12-13 17:00:24 UTC','-o','cat','--no-pager'],text=True,errors='replace')
patterns={'RATE_LIMIT':r'ApiCallLimit|AliExpressRateLimitError|rate.limit|too many requests',
          'FAILED':r'Failed with result|Failed to start',
          'SUCCESS':r'CAVITATION_MANUAL_AVAILABILITY selected='}
print('LOWCOST_PROVIDER_NATURAL_EVENTS='+json.dumps({k:len(re.findall(v,journal,re.I)) for k,v in patterns.items()}),flush=True)
PYAVAIL
test -z "$(g status --porcelain=v1 --untracked-files=all)"
test "$(sha256sum "$ENVFILE" | awk '{print $1}')" = "$ENV_SHA"
trap - ERR
echo "LOWCOST_OPERATIONAL_DEPLOY=PASS commit=$TARGET"

