#!/usr/bin/env bash
set -Eeuo pipefail
TARGET="$1"
[[ "$TARGET" =~ ^[0-9a-f]{40}$ ]]
BASELINE=924ecbc87c280449e5415f671fd8a043ad156d44
ROOT=/srv/projects/lowcost-europa
ENVFILE="$ROOT/private/systemd-env/lowcost-europa.env"
ASSET=storefront/product-images.js
SOURCE="$ROOT/apps/storefront/static/$ASSET"
STATIC="$ROOT/staticfiles/$ASSET"
test "$(realpath "$ROOT")" = "$ROOT"
test -d "$ROOT/.git" && test -s "$ENVFILE" && test ! -L "$ENVFILE"
test "$(realpath "$ROOT/private/ops")" = "$ROOT/private/ops"
test "$(realpath "$STATIC")" = "$STATIC" && test -f "$STATIC"
exec 9>"$ROOT/private/ops/ptes-deploy.lock"
flock -n 9
g(){ git -c safe.directory="$ROOT" -C "$ROOT" "$@"; }
BEFORE=$(g rev-parse HEAD)
test "$BEFORE" = "$BASELINE" || test "$BEFORE" = "$TARGET"
test -z "$(g status --porcelain=v1 --untracked-files=all)"
g fetch --quiet --prune --no-tags origin
test "$(g rev-parse origin/main)" = "$TARGET"
g merge-base --is-ancestor "$BASELINE" "$TARGET"
while IFS= read -r path; do
  case "$path" in
    apps/storefront/static/storefront/product-images.js|apps/storefront/templates/storefront/base.html|apps/storefront/templates/storefront/components/product_family_card.html|docs/operations/lowcost-photo-completion-20261211.md|tests/js/product-images.test.cjs|apps/storefront/tests/test_image_safety.py|PROJECT_STATE.md|.github/workflows/closed-pr-branch-hygiene.yml) ;;
    *) echo "UNEXPECTED_DEPLOY_PATH=$path"; exit 13 ;;
  esac
done < <(g diff --name-only "$BASELINE" "$TARGET")
APPUSER="$(systemctl show lowcost-europa.service -p User --value)"
test "$APPUSER" = le001_1789265592
ENV_SHA="$(sha256sum "$ENVFILE" | awk '{print $1}')"
APP_PID="$(systemctl show lowcost-europa.service -p MainPID --value)"
for u in lowcost-europa.service nginx postgresql lowcost-europa-cavitation-availability.timer; do systemctl is-active --quiet "$u"; done
cmp "$ROOT/deploy/systemd/lowcost-europa-cavitation-availability.timer" /etc/systemd/system/lowcost-europa-cavitation-availability.timer
BACKUP="$ROOT/private/ops/image-deploy-$TARGET"
install -d -m 0700 "$BACKUP"
test "$(realpath "$BACKUP")" = "$BACKUP"
test ! -e "$BACKUP/product-images.js.before" || test "$BEFORE" = "$TARGET"
if test ! -e "$BACKUP/product-images.js.before"; then install -m 0600 "$STATIC" "$BACKUP/product-images.js.before"; fi
printf '%s\n' "$BEFORE" > "$BACKUP/source.before"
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
    echo "IMAGE_DEPLOY_ROLLBACK_REQUIRED=$result"
    if test "$(g rev-parse HEAD)" = "$TARGET" && test -z "$(g status --porcelain=v1 --untracked-files=all)"; then
      g reset --keep "$BEFORE"
    fi
    install -m 0644 "$BACKUP/product-images.js.before" "$STATIC"
    systemctl reload lowcost-europa.service
    verify_ready
    echo "IMAGE_DEPLOY_ROLLBACK_SOURCE=$(g rev-parse HEAD)"
  fi
  exit "$result"
}
trap rollback ERR
g merge --ff-only "$TARGET"
runuser -u "$APPUSER" -- "$ROOT/.venv/bin/python" manage.py check
runuser -u "$APPUSER" -- "$ROOT/.venv/bin/python" manage.py makemigrations --check --dry-run
runuser -u "$APPUSER" -- "$ROOT/.venv/bin/python" manage.py migrate --check
# Publish only the approved static asset, atomically in its existing directory.
tmp="$(mktemp "$(dirname "$STATIC")/.product-images.XXXXXX")"
install -m 0644 "$SOURCE" "$tmp"
mv -f "$tmp" "$STATIC"
cmp "$SOURCE" "$STATIC"
systemctl reload lowcost-europa.service
verify_ready
for n in $(seq 1 20); do
  html="$(curl -fsS --max-time 20 https://www.lowcost-europa.eu/)"
  if grep -Fq 'product-images.js?v=complete-load-20261211' <<< "$html"; then break; fi
  sleep 2
done
grep -Fq 'product-images.js?v=complete-load-20261211' <<< "$html"
want="$(sha256sum "$SOURCE" | awk '{print $1}')"
got="$(curl -fsS --max-time 25 -H 'Cache-Control: no-cache' 'https://www.lowcost-europa.eu/static/storefront/product-images.js?v=complete-load-20261211' | sha256sum | awk '{print $1}')"
test "$want" = "$got"
test "$(sha256sum "$ENVFILE" | awk '{print $1}')" = "$ENV_SHA"
test "$(g rev-parse HEAD)" = "$TARGET"
test "$(g rev-parse origin/main)" = "$TARGET"
test -z "$(g status --porcelain=v1 --untracked-files=all)"
for u in lowcost-europa.service nginx postgresql lowcost-europa-cavitation-availability.timer; do systemctl is-active --quiet "$u"; done
test "$(systemctl show lowcost-europa.service -p MainPID --value)" = "$APP_PID"
echo "LOWCOST_PHOTO_ASSET_MATCH=PASS sha256=$want"
echo "LOWCOST_PHOTO_DEPLOY=PASS commit=$TARGET"
trap - ERR
