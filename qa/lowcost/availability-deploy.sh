#!/usr/bin/env bash
set -Eeuo pipefail
TARGET="$1"
[[ "$TARGET" =~ ^[0-9a-f]{40}$ ]]
BASELINE=4636762020b397a9c1dee7281586dc089b5fcdd9
ROOT=/srv/projects/lowcost-europa
ENVFILE="$ROOT/private/systemd-env/lowcost-europa.env"
TIMER=lowcost-europa-cavitation-availability.timer
SERVICE=lowcost-europa-cavitation-availability.service
UNIT=/etc/systemd/system/$TIMER
test "$(realpath "$ROOT")" = "$ROOT"
test -d "$ROOT/.git" && test -s "$ENVFILE" && test ! -L "$ENVFILE"
test "$(realpath "$ROOT/private/ops")" = "$ROOT/private/ops"
exec 9>"$ROOT/private/ops/ptes-deploy.lock"
flock -n 9
g(){ git -c safe.directory="$ROOT" -C "$ROOT" "$@"; }
BEFORE=$(g rev-parse HEAD)
test "$BEFORE" = "$BASELINE" || test "$BEFORE" = "$TARGET"
test -z "$(g status --porcelain=v1 --untracked-files=all)"
g fetch --quiet --prune --no-tags origin
test "$(g rev-parse origin/main)" = "$TARGET"
g merge-base --is-ancestor "$BASELINE" "$TARGET"
# The approved PR is confined to the monitor and its tests/documentation.
while IFS= read -r path; do
  case "$path" in
    apps/catalog/services/cavitation_availability.py|apps/catalog/tests/test_cavitation_manual_only.py|apps/catalog/tests/test_catalog_maintenance_systemd.py|apps/catalog/tests/test_owner_analytics_dashboard.py|apps/catalog/tests/test_owner_engine_comparison.py|deploy/systemd/lowcost-europa-cavitation-availability.timer|deploy/systemd/README.md|PROJECT_STATE.md) ;;
    *) echo "UNEXPECTED_DEPLOY_PATH=$path"; exit 13 ;;
  esac
done < <(g diff --name-only "$BASELINE" "$TARGET")
APPUSER="$(systemctl show lowcost-europa.service -p User --value)"
test "$APPUSER" = le001_1789265592
APP_PID="$(systemctl show lowcost-europa.service -p MainPID --value)"
ENV_SHA="$(sha256sum "$ENVFILE" | awk '{print $1}')"
for u in lowcost-europa.service nginx postgresql; do systemctl is-active --quiet "$u"; done
systemctl is-active --quiet "$TIMER"
test -f "$UNIT" && test ! -L "$UNIT"
cmp "$UNIT" "$ROOT/deploy/systemd/$TIMER"
# Verify a recent recoverable database backup; do not dump secrets into logs.
python3 - <<'PY'
import pathlib,subprocess,time
b=pathlib.Path('/srv/projects/lowcost-europa/backups/daily')
d=sorted((p for p in b.glob('*.dump') if p.is_file() and not p.is_symlink()),key=lambda p:p.stat().st_mtime,reverse=True)
assert d and time.time()-d[0].stat().st_mtime < 36*3600
assert subprocess.run(['sha256sum','-c',d[0].name+'.sha256'],cwd=b,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL).returncode==0
assert subprocess.run(['pg_restore','--list',str(d[0])],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=30).returncode==0
print('LOWCOST_RECENT_BACKUP=PASS')
PY
BACKUP="$ROOT/private/ops/availability-deploy-$TARGET"
install -d -m 0700 "$BACKUP"
test "$(realpath "$BACKUP")" = "$BACKUP"
test ! -e "$BACKUP/timer.before" || test "$BEFORE" = "$TARGET"
if test ! -e "$BACKUP/timer.before"; then install -m 0600 "$UNIT" "$BACKUP/timer.before"; fi
printf '%s\n' "$BEFORE" > "$BACKUP/source.before"
# Stop the timer, not a running API operation. The old service is allowed to finish.
systemctl stop "$TIMER"
restore_timer(){ systemctl start "$TIMER"; }
trap restore_timer EXIT
for n in $(seq 1 50); do
  state="$(systemctl show "$SERVICE" -p ActiveState --value)"
  if test "$state" != activating && test "$state" != active && test "$state" != deactivating; then break; fi
  sleep 5
done
state="$(systemctl show "$SERVICE" -p ActiveState --value)"
case "$state" in active|activating|deactivating) echo 'MONITOR_BUSY_SAFE_ABORT'; exit 14;; esac
cd "$ROOT"
set -a
. "$ENVFILE"
set +a
export DJANGO_SETTINGS_MODULE=config.settings.production PYTHONDONTWRITEBYTECODE=1
snapshot(){
  runuser -u "$APPUSER" -- "$ROOT/.venv/bin/python" - <<'PY'
import django,hashlib,json
django.setup()
from apps.catalog.models import Offer,OfferFamilyPlacement
from django.db import connection,transaction
with transaction.atomic():
    with connection.cursor() as c:c.execute('SET TRANSACTION READ ONLY')
    for model in (Offer,OfferFamilyPlacement):
        data=list(model.objects.order_by('pk').values())
        print(model.__name__,len(data),hashlib.sha256(json.dumps(data,sort_keys=True,default=str).encode()).hexdigest())
PY
}
CATALOG_BEFORE="$(snapshot)"
printf '%s\n' "$CATALOG_BEFORE" > "$BACKUP/catalog.before"
rollback(){
  result=$?
  trap - ERR
  if test "$result" != 0; then
    echo "DEPLOY_ROLLBACK_REQUIRED=$result"
    if test "$(g rev-parse HEAD)" = "$TARGET" && test -z "$(g status --porcelain=v1 --untracked-files=all)"; then
      g reset --keep "$BEFORE"
    fi
    install -m 0644 "$BACKUP/timer.before" "$UNIT"
    systemctl daemon-reload
    systemctl start "$TIMER"
    echo "DEPLOY_ROLLBACK_SOURCE=$(g rev-parse HEAD)"
  fi
  exit "$result"
}
trap rollback ERR
g merge --ff-only "$TARGET"
test "$(g rev-parse HEAD)" = "$TARGET"
runuser -u "$APPUSER" -- "$ROOT/.venv/bin/python" manage.py check
runuser -u "$APPUSER" -- "$ROOT/.venv/bin/python" manage.py makemigrations --check --dry-run
runuser -u "$APPUSER" -- "$ROOT/.venv/bin/python" manage.py migrate --check
systemd-analyze verify "$ROOT/deploy/systemd/$TIMER" "$ROOT/deploy/systemd/$SERVICE"
install -m 0644 "$ROOT/deploy/systemd/$TIMER" "$UNIT"
systemctl daemon-reload
cmp "$UNIT" "$ROOT/deploy/systemd/$TIMER"
test "$(snapshot)" = "$CATALOG_BEFORE"
test "$(sha256sum "$ENVFILE" | awk '{print $1}')" = "$ENV_SHA"
test "$(systemctl show lowcost-europa.service -p MainPID --value)" = "$APP_PID"
test -z "$(g status --porcelain=v1 --untracked-files=all)"
curl -fsS --max-time 25 https://www.lowcost-europa.eu/health/ready/ >/dev/null
echo "LOWCOST_APPROVED_MONITOR_DEPLOY=PASS commit=$TARGET"
# Real provider probe, no _record_check, no observations, no publication changes.
# If the external provider still limits access, keep the safer reduced schedule
# and explicitly fail the provider-validation step instead of hiding the fault.
trap - ERR
set +e
runuser -u "$APPUSER" -- "$ROOT/.venv/bin/python" - <<'PY'
from dataclasses import replace
import django
django.setup()
from apps.catalog.services.cavitation_availability import select_manual_cavitation_batch
from apps.catalog.services.offer_maintenance import maintenance_run_lock
from apps.integrations.aliexpress.client import AliExpressClient
from apps.integrations.aliexpress.config import AliExpressConfig
from apps.integrations.aliexpress.exceptions import AliExpressError
from django.db import connection,transaction
with transaction.atomic():
    with connection.cursor() as cur:cur.execute('SET TRANSACTION READ ONLY')
    offers=select_manual_cavitation_batch(10)
    ids=[x.external_product_id for x in offers]
assert ids,'No public manual offers to probe'
config=AliExpressConfig.from_env()
client=AliExpressClient(replace(config,min_interval_seconds=max(10.0,config.min_interval_seconds),backoff_base_seconds=max(10.0,config.backoff_base_seconds),backoff_max_seconds=max(30.0,config.backoff_max_seconds)))
try:
    with maintenance_run_lock():products=client.get_product_details(ids,'PT','EUR')
except AliExpressError as exc:
    print('LOWCOST_PROVIDER_PROBE_FAIL='+type(exc).__name__)
    raise SystemExit(4) from None
returned={x.product_id for x in products}
print(f'LOWCOST_PROVIDER_PROBE requested={len(ids)} returned={len(returned)} attempts={client.last_call_metrics.attempts}')
assert returned and returned.issubset(set(ids)), 'No valid batch detail from provider'
print('LOWCOST_PROVIDER_READ_ONLY=PASS')
PY
PROBE_RC=$?
set -e
test "$(snapshot)" = "$CATALOG_BEFORE"
test "$(sha256sum "$ENVFILE" | awk '{print $1}')" = "$ENV_SHA"
systemctl start "$TIMER"
trap - EXIT
systemctl is-active --quiet "$TIMER"
systemctl is-active --quiet lowcost-europa.service
test "$(g rev-parse HEAD)" = "$TARGET"
test "$(g rev-parse origin/main)" = "$TARGET"
echo LOWCOST_CATALOG_AND_CREDENTIALS_PRESERVED=PASS
echo LOWCOST_TIMER_ALIGNMENT=PASS
test "$PROBE_RC" = 0
echo LOWCOST_AVAILABILITY_DEPLOY_AND_READ_ONLY_PROBE=PASS
