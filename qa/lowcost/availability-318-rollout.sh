#!/usr/bin/env bash
# One-time, approved Low Cost #318; no new service, credentials or supplier calls.
set -Eeuo pipefail
umask 077
MODE="${1:?mode}"
TARGET="${2:?target}"
BASE=902e56f6a906bf71d58d3f96eb8e01c4e1032cbb
TREE=dc5463d9c5678448b7c435b475239275714778be
ROOT=/srv/projects/lowcost-europa
ENVFILE="$ROOT/private/systemd-env/lowcost-europa.env"
AV=lowcost-europa-cavitation-availability
APP=lowcost-europa.service
test "$MODE" = recover || test "$MODE" = deploy
[[ "$TARGET" =~ ^[0-9a-f]{40}$ ]]
test "$(realpath "$ROOT")" = "$ROOT"
test -d "$ROOT/.git" && test -s "$ENVFILE" && test ! -L "$ENVFILE"
test "$(realpath "$ROOT/private/ops")" = "$ROOT/private/ops"
g(){ git -c safe.directory="$ROOT" -C "$ROOT" "$@"; }
test "$(g rev-parse HEAD)" = "$BASE"
test "$(g symbolic-ref -q HEAD)" = refs/heads/main
test "$(g rev-parse origin/main)" = "$TARGET"
test "$(g for-each-ref --format='%(refname:short)' refs/heads)" = main
test -z "$(g status --porcelain=v1 --untracked-files=all)"
remote="$(g remote get-url origin 2>/dev/null)"
[[ "$remote" = https://github.com/martaxi-boss/lowcost-europa.git || "$remote" = https://github.com/martaxi-boss/lowcost-europa ]]
unset remote
observed="$(GIT_TERMINAL_PROMPT=0 GCM_INTERACTIVE=Never timeout 25s git -c safe.directory="$ROOT" -C "$ROOT" ls-remote --exit-code origin refs/heads/main 2>/dev/null)" 
test "$observed" = "$TARGET"$'\t'refs/heads/main
unset observed
echo LOWCOST_GIT_ADMIN_REMOTE_READ=PASS
APPUSER="$(systemctl show "$APP" -p User --value)"
test "$APPUSER" = le001_1789265592
for unit in nginx postgresql; do systemctl is-active --quiet "$unit"; done
cmp -s "$ROOT/deploy/systemd/$AV.timer" "/etc/systemd/system/$AV.timer"
cmp -s "$ROOT/deploy/systemd/$AV.service" "/etc/systemd/system/$AV.service"
ENV_SHA="$(sha256sum "$ENVFILE" | awk '{print $1}')"
cd "$ROOT"
set -a
. "$ENVFILE"
set +a
export DJANGO_SETTINGS_MODULE=config.settings.production PYTHONDONTWRITEBYTECODE=1
app(){ timeout 120 runuser -u "$APPUSER" -- "$ROOT/.venv/bin/python" "$@"; }
health(){ curl -fsS --max-time 15 https://www.lowcost-europa.eu/health/ready/ >/dev/null; }
ready(){ for i in $(seq 1 30); do if health; then return 0; fi; sleep 2; done; return 1; }
# Repair only tracked non-executable public source files changed by this exact rollout.
repair_source_readability(){
  test "$(g rev-parse "$TARGET^{tree}")" = "$TREE"
  while IFS= read -r path; do
    test -f "$ROOT/$path" && test ! -L "$ROOT/$path"
    test "$(g ls-files -s -- "$path" | cut -d' ' -f1)" = 100644
    chmod 0644 "$ROOT/$path"
    runuser -u "$APPUSER" -- test -r "$ROOT/$path"
  done < <(g diff --name-only --diff-filter=M "$BASE" "$TARGET")
}
if test "$MODE" = recover; then
  exec 9>"$ROOT/private/ops/ptes-deploy.lock"
  flock -w 60 9
  repair_source_readability
  app manage.py check
  app manage.py migrate --check
  if ! health; then
    systemctl restart "$APP"
    ready
  fi
  systemctl is-active --quiet "$APP"
  systemctl is-active --quiet "$AV.timer"
  test -z "$(g status --porcelain=v1 --untracked-files=all)"
  echo LOWCOST_318_BASELINE_READABILITY_AND_RECOVERY=PASS
  exit 0
fi
for unit in "$APP" "$AV.timer"; do systemctl is-active --quiet "$unit"; done
app manage.py check
app manage.py migrate --check
health
python3 - <<'PY'
import pathlib,subprocess,time
b=pathlib.Path('/srv/projects/lowcost-europa/backups/daily')
d=sorted((p for p in b.glob('*.dump') if p.is_file() and not p.is_symlink()),key=lambda p:p.stat().st_mtime,reverse=True)
assert d and time.time()-d[0].stat().st_mtime < 36*3600
side=pathlib.Path(str(d[0])+'.sha256')
assert side.is_file() and not side.is_symlink()
assert subprocess.run(['sha256sum','-c',side.name],cwd=b,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL).returncode==0
assert subprocess.run(['pg_restore','--list',str(d[0])],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=30).returncode==0
print('LOWCOST_RECENT_BACKUP=PASS')
PY
# Do not proceed if another approved deployment owns the lock.
exec 9>"$ROOT/private/ops/ptes-deploy.lock"
flock -w 60 9
test "$(g rev-parse HEAD)" = "$BASE"
test -z "$(g status --porcelain=v1 --untracked-files=all)"
GIT_TERMINAL_PROMPT=0 GCM_INTERACTIVE=Never timeout 60s git -c safe.directory="$ROOT" -C "$ROOT" fetch --quiet --no-tags origin refs/heads/main:refs/remotes/origin/main
test "$(g rev-parse origin/main)" = "$TARGET"
test "$(g rev-parse "$TARGET^{tree}")" = "$TREE"
g merge-base --is-ancestor "$BASE" "$TARGET"
test "$(g rev-list --count "$BASE..$TARGET")" = 1
# Exactly one additive migration, reviewed tree fixes the entire delta.
test "$(g diff --name-only "$BASE" "$TARGET" -- apps/catalog/migrations)" = apps/catalog/migrations/0023_offer_availability_probed_at.py
BACKUP="$(mktemp -d "$ROOT/private/ops/availability-318-XXXXXXXX")"
printf '%s\n' "$BASE" > "$BACKUP/source.before"
paused=()
promoted=0
complete=0
restore_timers(){
  local t fail=0
  for t in "${paused[@]}"; do systemctl start "$t" && systemctl is-active --quiet "$t" || fail=1; done
  return "$fail"
}
cleanup(){
  local rc=$?
  trap - EXIT
  set +e
  if test "$complete" = 0 && test "$promoted" = 1; then
    echo LOWCOST_318_CODE_ROLLBACK_REQUIRED
    if test "$(g rev-parse HEAD)" = "$TARGET" && test -z "$(g status --porcelain=v1 --untracked-files=all)" && (umask 022; g reset --keep "$BASE") && repair_source_readability && systemctl reload "$APP" && ready; then
      echo LOWCOST_318_CODE_ROLLBACK=PASS_SCHEMA_PRESERVED
    else
      echo LOWCOST_318_CODE_ROLLBACK=FAILED_MANUAL_RECOVERY
      rc=71
    fi
  fi
  restore_timers || { echo LOWCOST_318_TIMERS_RESTORE=FAIL; rc=72; }
  exit "$rc"
}
trap cleanup EXIT
# Pause only existing Low Cost timers; allow already running jobs to finish.
for base in "$AV" lowcost-europa-catalog-maintenance lowcost-europa-weekly-discovery; do
  t="$base.timer"
  if systemctl is-active --quiet "$t"; then
    paused+=("$t")
    systemctl stop "$t"
  fi
done
for base in "$AV" lowcost-europa-catalog-maintenance lowcost-europa-weekly-discovery; do
  for n in $(seq 1 100); do
    state="$(systemctl show "$base.service" -p ActiveState --value)"
    case "$state" in active|activating|deactivating) sleep 5;; *) break;; esac
  done
  case "$(systemctl show "$base.service" -p ActiveState --value)" in active|activating|deactivating) echo LOWCOST_BUSY_SAFE_ABORT; exit 14;; esac
done
echo LOWCOST_MONITORS_QUIESCED=PASS
# A fresh independent dump; never modify/delete the regular backup or offsite policy.
test -n "${POSTGRES_DB:-}"
timeout 240 runuser -u postgres -- pg_dump -Fc "$POSTGRES_DB" > "$BACKUP/database.dump"
test -s "$BACKUP/database.dump"
(cd "$BACKUP"; sha256sum database.dump > database.dump.sha256; sha256sum -c database.dump.sha256 >/dev/null)
timeout 30 pg_restore --list "$BACKUP/database.dump" >/dev/null
echo LOWCOST_318_FRESH_RECOVERY_ARCHIVE=PASS
snapshot(){
  app - <<'PY'
import django,hashlib,json
django.setup()
from django.db import connection,transaction
from apps.catalog.models import Offer,OfferFamilyPlacement
ignore={'availability_probed_at','availability_review_since','availability_negative_at','availability_pt_unavailable_since'}
with transaction.atomic():
    with connection.cursor() as c:
        c.execute('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY')
        c.execute("SET LOCAL statement_timeout = '15s'")
    for model in (Offer,OfferFamilyPlacement):
        names=[f.attname for f in model._meta.concrete_fields if f.name not in ignore]
        rows=list(model.objects.order_by('pk').values(*names))
        print(model.__name__,len(rows),hashlib.sha256(json.dumps(rows,default=str,sort_keys=True).encode()).hexdigest())
PY
}
snapshot > "$BACKUP/catalog.before"
(umask 022; g merge --ff-only "$TARGET")
promoted=1
while IFS= read -r path; do runuser -u "$APPUSER" -- test -r "$ROOT/$path"; done < <(g diff --name-only "$BASE" "$TARGET")
echo LOWCOST_318_APP_SOURCE_READABILITY=PASS
test "$(g rev-parse HEAD)" = "$TARGET"
app manage.py check
app manage.py makemigrations --check --dry-run
# Fail closed on any other pending migration; migration is four nullable fields.
PLAN="$(app manage.py showmigrations --plan)"
test "$(printf '%s\n' "$PLAN" | grep -c '^\[ \]')" = 1
printf '%s\n' "$PLAN" | grep -Eq '^\[ \]  catalog\.0023_offer_availability_probed_at$'
PGOPTIONS='-c lock_timeout=5000 -c statement_timeout=60000' app manage.py migrate catalog 0023 --noinput
app manage.py migrate --check
app -m pip check
snapshot > "$BACKUP/catalog.after"
cmp -s "$BACKUP/catalog.before" "$BACKUP/catalog.after"
echo LOWCOST_318_COMMERCIAL_DATA_PARITY=PASS
# ORM canary in read-only transaction. No provider calls; no write to catalogue.
app - <<'PY'
import django
django.setup()
from django.db import connection,transaction
from apps.catalog.models import Offer
from apps.catalog.services.cavitation_availability import select_manual_cavitation_batch
with transaction.atomic():
    with connection.cursor() as c:
        c.execute('SET TRANSACTION READ ONLY')
        c.execute("SET LOCAL statement_timeout = '15s'")
    assert Offer.objects.filter(availability_probed_at__isnull=False).count()==0
    selected=select_manual_cavitation_batch(10)
    assert 0<len(selected)<=10
    print('LOWCOST_318_READ_ONLY_CANARY=PASS selected='+str(len(selected)))
PY
pid="$(systemctl show "$APP" -p MainPID --value)"
test "$pid" -gt 1
old_workers="$(pgrep -P "$pid" || true)"
test -n "$old_workers"
systemctl reload "$APP"
for i in $(seq 1 30); do
  workers="$(pgrep -P "$pid" || true)"
  if test -n "$workers" && ! grep -Fxqf <(printf '%s\n' "$old_workers") <(printf '%s\n' "$workers"); then break; fi
  sleep 2
done
test -n "$workers"
if grep -Fxqf <(printf '%s\n' "$old_workers") <(printf '%s\n' "$workers"); then echo LOWCOST_318_WORKER_RELOAD_FAILED; exit 15; fi
ready
test "$(systemctl show "$APP" -p MainPID --value)" = "$pid"
echo LOWCOST_318_GUNICORN_WORKERS_RELOADED=PASS
# Verify all existing sitemap pages, canonical and public health, without following affiliate links.
app - <<'PY'
from urllib.request import urlopen
from urllib.parse import urlsplit
from xml.etree import ElementTree
from html.parser import HTMLParser
base='https://www.lowcost-europa.eu'
def fetch(path):
    with urlopen(base+path,timeout=12) as res:
        assert res.status==200 and res.geturl()==base+path
        assert 'noindex' not in res.headers.get('X-Robots-Tag','').lower()
        return res.read(2_000_000).decode()
class Meta(HTMLParser):
    def __init__(self): super().__init__();self.canonical=[]
    def handle_starttag(self,tag,attrs):
        a=dict(attrs)
        if tag=='link' and a.get('rel')=='canonical':self.canonical.append(a.get('href'))
xml=fetch('/sitemap.xml')
assert xml==fetch('/sitemap-search.xml')
urls=[n.text.strip() for n in ElementTree.fromstring(xml).iter() if n.tag.rsplit('}',1)[-1]=='loc' and n.text]
assert len(urls)==len(set(urls))==23
assert urls==fetch('/sitemap.txt').strip().splitlines()
for u in urls:
    p=urlsplit(u)
    assert p.scheme=='https' and p.netloc=='www.lowcost-europa.eu' and not p.query
    meta=Meta();meta.feed(fetch(p.path));assert meta.canonical==[u]
print('LOWCOST_318_PUBLIC_23_URLS=PASS')
PY
test "$(sha256sum "$ENVFILE" | awk '{print $1}')" = "$ENV_SHA"
test "$(g rev-parse HEAD)" = "$TARGET"
test "$(g rev-parse origin/main)" = "$TARGET"
test "$(g symbolic-ref -q HEAD)" = refs/heads/main
test "$(g for-each-ref --format='%(refname:short)' refs/heads)" = main
test -z "$(g status --porcelain=v1 --untracked-files=all)"
for u in "$APP" nginx postgresql; do systemctl is-active --quiet "$u"; done
restore_timers
paused=()
complete=1
echo "LOWCOST_318_DEPLOY=PASS commit=$TARGET"
echo LOWCOST_318_PRODUCTION_GIT_ALIGNMENT=PASS
echo LOWCOST_318_TIMERS_RESTORED=PASS
echo LOWCOST_318_NATURAL_MONITOR_PENDING_NEXT_SCHEDULED_RUN
