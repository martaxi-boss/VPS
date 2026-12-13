#!/usr/bin/env bash
set -Eeuo pipefail
ROOT=/srv/projects/lowcost-europa
EXPECTED="$1"
[[ "$EXPECTED" =~ ^[0-9a-f]{40}$ ]]
ENVFILE="$ROOT/private/systemd-env/lowcost-europa.env"
test "$(realpath "$ROOT")" = "$ROOT"
test -d "$ROOT/.git" && test ! -L "$ROOT/.git" && test -s "$ENVFILE" && test ! -L "$ENVFILE"
test -d "$ROOT/private/ops" && test "$(realpath "$ROOT/private/ops")" = "$ROOT/private/ops"
exec 9>"$ROOT/private/ops/ptes-deploy.lock"
flock -w 60 9
g(){ git -c safe.directory="$ROOT" -C "$ROOT" "$@"; }
BEFORE=$(g rev-parse HEAD)
test -z "$(g status --porcelain=v1 --untracked-files=all)"
g fetch --quiet --prune --no-tags origin
test "$(g rev-parse origin/main)" = "$EXPECTED"
echo "LOWCOST_MAIN=$EXPECTED"
echo "LOWCOST_VPS_BEFORE=$BEFORE"
# Every guard is explicit; never reset or rewrite production source.
guard(){ local label="$1"; shift; "$@" || { echo "LOWCOST_GUARD_FAILED=$label"; exit 1; }; }
APPUSER="$(systemctl show lowcost-europa.service -p User --value)"
APP_PID="$(systemctl show lowcost-europa.service -p MainPID --value)"
ENV_SHA="$(sha256sum "$ENVFILE" | awk '{print $1}')"
for u in lowcost-europa.service nginx postgresql; do guard "service:$u" systemctl is-active --quiet "$u"; done
guard exact_head test "$BEFORE" = "$EXPECTED"
guard exact_current test "$(g rev-parse HEAD)" = "$EXPECTED"
guard single_worktree test "$(g worktree list --porcelain | grep -c '^worktree ')" = 1
guard remote_main_only test "$(g for-each-ref --format='%(refname:short)' refs/remotes/origin/ | grep -v '^origin/HEAD$')" = origin/main
attached="$(g symbolic-ref -q HEAD || :)"
locals="$(g for-each-ref --format='%(refname:short)' refs/heads)"
if [ -z "$attached" ]; then
    # A missing or stale local main may be created/fast-forwarded to the
    # already installed exact protected commit, never forced backwards.
    if [ -z "$locals" ]; then
        g update-ref refs/heads/main "$EXPECTED" 0000000000000000000000000000000000000000
    else
        guard only_local_main test "$locals" = main
        old="$(g rev-parse refs/heads/main)"
        if [ "$old" != "$EXPECTED" ]; then
            guard local_main_ancestor g merge-base --is-ancestor "$old" "$EXPECTED"
            g update-ref refs/heads/main "$EXPECTED" "$old"
        fi
    fi
    g symbolic-ref -m 'Attach existing aligned Low Cost HEAD to main' HEAD refs/heads/main
    echo LOWCOST_DETACHED_HEAD_REPAIRED=PASS
else
    guard correct_branch test "$attached" = refs/heads/main
fi
guard only_local_main test "$(g for-each-ref --format='%(refname:short)' refs/heads)" = main
guard exact_local_main test "$(g rev-parse refs/heads/main)" = "$EXPECTED"
guard attached_main test "$(g symbolic-ref HEAD)" = refs/heads/main
guard clean_tree test -z "$(g status --porcelain=v1 --untracked-files=all)"
echo LOWCOST_ATTACHED_MAIN=PASS
guard expected_application_user test "$APPUSER" = le001_1789265592
g fsck --connectivity-only --no-dangling >/dev/null 2>&1
echo LOWCOST_GIT_INTEGRITY=PASS
echo SOURCE_ALIGNMENT=PASS
cd "$ROOT"
set -a
. "$ENVFILE"
set +a
export DJANGO_SETTINGS_MODULE=config.settings.production PYTHONDONTWRITEBYTECODE=1
nginx -t >/dev/null 2>&1
runuser -u "$APPUSER" -- "$ROOT/.venv/bin/python" -m pip check
cmp -s "$ROOT/apps/storefront/static/storefront/product-images.js" "$ROOT/staticfiles/storefront/product-images.js"
echo LOWCOST_INSTALLED_PHOTO_ASSET_MATCH=PASS
runuser -u "$APPUSER" -- "$ROOT/.venv/bin/python" manage.py check
runuser -u "$APPUSER" -- "$ROOT/.venv/bin/python" manage.py makemigrations --check --dry-run
runuser -u "$APPUSER" -- "$ROOT/.venv/bin/python" manage.py migrate --check
python3 - <<'PYHOST'
import hashlib,json,os,pathlib,re,stat,subprocess,time
root=pathlib.Path('/srv/projects/lowcost-europa')
assert root.resolve()==root
def run(*a):return subprocess.check_output(a,text=True).strip()
def git(*a):return run('git','-c','safe.directory='+str(root),'-C',str(root),*a)
def emit(k,v):print(k+'='+json.dumps(v,ensure_ascii=False,sort_keys=True),flush=True)
mounts=run('findmnt','-rn','-o','TARGET').splitlines()
tracked=set(git('ls-files').splitlines())
refs=[]
for proc in pathlib.Path('/proc').iterdir():
    if not proc.name.isdigit():continue
    for p in (proc/'cwd',proc/'root',proc/'exe'):
        try:refs.append(os.readlink(p))
        except OSError:pass
    try:
        for fd in (proc/'fd').iterdir():
            try:refs.append(os.readlink(fd))
            except OSError:pass
    except OSError:pass
def safe(p):
    return not p.is_symlink() and p.resolve()==p and not any(m==str(p) or m.startswith(str(p)+'/') for m in mounts) and not any(r==str(p) or r.startswith(str(p)+'/') for r in refs)
# Check backup integrity before deleting generated caches or moving old staging folders.
backups=root/'backups/daily'
dumps=sorted((p for p in backups.glob('*.dump') if p.is_file() and not p.is_symlink()),key=lambda p:p.stat().st_mtime,reverse=True)
assert dumps,'No local backups'
latest=dumps[0]
sidecar=pathlib.Path(str(latest)+'.sha256')
assert sidecar.is_file() and not sidecar.is_symlink()
assert subprocess.run(['sha256sum','-c',sidecar.name],cwd=backups,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL).returncode==0
assert subprocess.run(['pg_restore','--list',str(latest)],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=30).returncode==0
emit('LOWCOST_BACKUP',{'count':len(dumps),'latest':latest.name,'checksum':True,'archive_readable':True,'age_hours':round((time.time()-latest.stat().st_mtime)/3600,2)})
marker=root/'data/offsite-backup.last-success'
if marker.is_file() and not marker.is_symlink():
    values=dict(line.strip().split('=',1) for line in marker.read_text().splitlines() if '=' in line)
    emit('LOWCOST_OFFSITE_MARKER',{'timestamp':values.get('timestamp')})
else:emit('LOWCOST_OFFSITE_MARKER',{'present':False})
# Generated bytecode only, no source, databases, secret files, media or venv.
removed=0;bytes_removed=0;dirs_removed=0
for scope in ('apps','config','tests'):
    base=root/scope
    if not base.is_dir() or base.is_symlink():continue
    for p in sorted(base.rglob('*.pyc')):
        if p.parent.name!='__pycache__' or p.relative_to(root).as_posix() in tracked or not safe(p):continue
        s=p.stat()
        if not stat.S_ISREG(s.st_mode) or time.time()-s.st_mtime<86400:continue
        p.unlink();removed+=1;bytes_removed+=s.st_size
    for p in sorted(base.rglob('__pycache__'),key=lambda x:len(x.parts),reverse=True):
        if p.is_dir() and safe(p) and not any(p.iterdir()):
            p.rmdir();dirs_removed+=1
# Archived deploy snapshots remain recoverable outside the active worktree.
archive=root/'private/ops/deploy-backups-archived-20261210'
staging=root/'.deploy-backups'
archived=0
if staging.is_dir() and safe(staging):
    for p in sorted(staging.iterdir()):
        if not p.is_dir() or not safe(p) or time.time()-p.stat().st_mtime<86400:continue
        if not re.fullmatch(r'[a-z0-9-]+-\d{8}-\d{6}',p.name):continue
        files=list(p.rglob('*'))
        if any(f.is_symlink() or not safe(f) or f.relative_to(root).as_posix() in tracked for f in files):continue
        if any(f.is_file() and not stat.S_ISREG(f.stat().st_mode) for f in files):continue
        archive.mkdir(mode=0o700,parents=True,exist_ok=True)
        assert archive.resolve()==archive
        dest=archive/p.name
        assert not dest.exists()
        def hashes(d):return {str(f.relative_to(d)):hashlib.sha256(f.read_bytes()).hexdigest() for f in d.rglob('*') if f.is_file()}
        before=hashes(p)
        os.rename(p,dest)
        assert hashes(dest)==before
        archived+=1
    if not any(staging.iterdir()):staging.rmdir();dirs_removed+=1
emit('LOWCOST_HYGIENE',{'old_bytecode_removed':removed,'bytes_removed':bytes_removed,'empty_dirs_removed':dirs_removed,'deploy_snapshots_archived':archived})
# Systemd drift: check every currently versioned unit, including disabled legacy timers.
mismatch=[]
for p in sorted((root/'deploy/systemd').iterdir()):
    if p.suffix not in ('.service','.timer'):continue
    fields=run('systemctl','show',p.name,'--no-pager','-p','LoadState','-p','ActiveState','-p','UnitFileState','-p','FragmentPath','-p','NeedDaemonReload')
    d=dict(x.split('=',1) for x in fields.splitlines() if '=' in x)
    frag=pathlib.Path(d['FragmentPath']) if d.get('FragmentPath') else None
    d['versioned_match']=bool(frag and frag.is_file() and p.read_bytes()==frag.read_bytes())
    d['unit']=p.name;emit('LOWCOST_UNIT',d)
    if d.get('LoadState')!='loaded' or not d['versioned_match'] or d.get('NeedDaemonReload')=='yes':mismatch.append(p.name)
emit('LOWCOST_UNIT_DRIFT',mismatch)
assert not mismatch,'Installed systemd unit drift'
for timer in ('lowcost-europa-weekly-discovery.timer','lowcost-europa-catalog-maintenance.timer'):
    assert subprocess.run(['systemctl','is-active','--quiet',timer]).returncode!=0,'Legacy automated publication timer active'
    assert subprocess.run(['systemctl','is-enabled','--quiet',timer]).returncode!=0,'Legacy automated publication timer enabled'
for timer in ('lowcost-europa-affiliate-report.timer','lowcost-europa-backup.timer','lowcost-europa-cavitation-availability.timer','lowcost-europa-indexnow.timer','lowcost-europa-offsite-backup.timer','lowcost-europa-offsite-backup-health.timer'):
    assert subprocess.run(['systemctl','is-active','--quiet',timer]).returncode==0,'Required timer inactive: '+timer
emit('LOWCOST_WORKTREE',{'tracked_clean':not git('status','--porcelain=v1','--untracked-files=no'),'untracked_count':len(git('ls-files','--others','--exclude-standard').splitlines()),'local_branches':git('for-each-ref','--format=%(refname:short)','refs/heads/').splitlines(),'remote_branches':git('for-each-ref','--format=%(refname:short)','refs/remotes/origin/').splitlines()})
# Inventory ignored worktree residues without printing paths of private data.
# Runtime, backups, logs, legal and recovery assets are not cleanup targets.
allowed={'data','private','backups','staticfiles','.venv','venv','.geoip','.legal','.indexnow','.local-metrics','www','bin','.pm2','archive'}
ignored=git('ls-files','--others','--ignored','--exclude-standard','--directory').splitlines()
counts={'runtime_or_preserved':0,'generated_cache':0,'other_preserved':0}
for name in ignored:
    top=name.split('/',1)[0]
    if top in allowed or top.startswith('.env'):counts['runtime_or_preserved']+=1
    elif '__pycache__' in name or name.endswith(('.pyc','.pyo')) or top in {'.ruff_cache','.pytest_cache','node_modules','.cache'}:counts['generated_cache']+=1
    else:counts['other_preserved']+=1
emit('LOWCOST_IGNORED_RESIDUE_COUNTS',counts)
emit('LOWCOST_DISK_USAGE',{'free_gib':round(os.statvfs(root).f_bavail*os.statvfs(root).f_frsize/1073741824,2)})
print('LOWCOST_HOST_HYGIENE=PASS',flush=True)
PYHOST
runuser -u "$APPUSER" -- "$ROOT/.venv/bin/python" - <<'PYCATALOG'
import django, hashlib, json
from concurrent.futures import ThreadPoolExecutor
from html.parser import HTMLParser
from urllib import request, error
from urllib.parse import urlsplit
from xml.etree import ElementTree
django.setup()
from django.db import connection, transaction
from django.db.models import Count
from apps.catalog.models import Offer, OfferFamilyPlacement, OfferObservation, ProductFamily, OfferClick
from apps.catalog.services.public_eligibility import public_eligibility_q
from apps.catalog.services.manual_storefront import MANUAL_ONLY_FAMILY_SLUGS
from apps.catalog.services.offer_maintenance import maintenance_run_lock
BASE='https://www.lowcost-europa.eu'
def out(marker,value):
    print(marker+'='+json.dumps(value,ensure_ascii=False,sort_keys=True),flush=True)
def canonical(value):
    return hashlib.sha256(json.dumps(value,sort_keys=True,default=str,separators=(',',':')).encode()).hexdigest()
class Cards(HTMLParser):
    def __init__(self): super().__init__();self.ids=[];self.images={};self.current=None
    def handle_starttag(self,tag,attrs):
        attrs=dict(attrs)
        if tag=='article' and 'data-offer-card' in attrs:
            self.current=int(attrs['data-offer-id']);self.ids.append(self.current)
        if tag=='img' and 'data-product-image' in attrs and self.current is not None:
            self.images[self.current]=attrs.get('src') or attrs.get('data-src')
    def handle_endtag(self,tag):
        if tag=='article':self.current=None
class NoRedirect(request.HTTPRedirectHandler):
    def redirect_request(self,req,fp,code,msg,headers,newurl): return None
def check_redirect(row):
    opener=request.build_opener(NoRedirect)
    try:response=opener.open(request.Request(BASE+'/go/'+str(row['offer__id'])+'/',method='HEAD'),timeout=20)
    except error.HTTPError as exc:response=exc
    try:
        assert response.code==302 and response.headers.get('Location')==row['offer__affiliate_url'],row['offer__id']
        assert 'noindex' in response.headers.get('X-Robots-Tag','').lower(),row['offer__id']
    finally:response.close()
    return row['offer__id']
with maintenance_run_lock():
    with transaction.atomic():
        with connection.cursor() as cursor:cursor.execute('SET TRANSACTION READ ONLY')
        all_placements=list(OfferFamilyPlacement.objects.order_by('pk').values())
        offers=list(Offer.objects.order_by('pk').values())
        rows=list(OfferFamilyPlacement.objects.filter(public_eligibility_q(prefix='offer__'), product_family__slug__in=MANUAL_ONLY_FAMILY_SLUGS).exclude(product_family__status=ProductFamily.Status.RETIRED).order_by('product_family__display_order','pk').values(
            'id','product_family__slug','offer__id','offer__external_product_id','offer__source','offer__affiliate_url','offer__image_url','offer__title'))
        groups={}
        for family in ProductFamily.objects.order_by('display_order','pk'):
            placements=OfferFamilyPlacement.objects.filter(product_family=family)
            visible=[r for r in rows if r['product_family__slug']==family.slug]
            groups[family.slug]={'name':family.name,'order':family.display_order,'status':family.status,
                'placements':placements.count(),'public':len(visible),
                'hidden_placements':placements.filter(offer__owner_hidden=True).count(),
                'inactive_placements':placements.filter(offer__is_active=False).count(),
                'duplicate_public_product_ids':len(visible)-len({r['offer__external_product_id'] for r in visible})}
            out('LOWCOST_AUDIT_CATEGORY',{'slug':family.slug,**groups[family.slug]})
        assert set(MANUAL_ONLY_FAMILY_SLUGS).issubset(groups)
        current={slug:groups[slug] for slug in MANUAL_ONLY_FAMILY_SLUGS}
        assert all(g['public']<=20 and g['placements']<=20 for g in current.values()),'Category cap'
        assert all(g['duplicate_public_product_ids']==0 for g in current.values()),'Duplicate public IDs'
        assert all(r['offer__source']=='ALIEXPRESS_OWNER' for r in rows),'Unexpected public source'
        assert all(r['offer__affiliate_url'].startswith('https://s.click.aliexpress.com/e/') for r in rows),'Unexpected manual URL'
        assert all(r['offer__image_url'].startswith('https://') and r['offer__title'] for r in rows),'Missing public metadata'
        for row in rows:
            assert OfferObservation.objects.filter(offer_id=row['offer__id'],destination_country='PT',currency='EUR',price__gt=0).exists(),row['offer__id']
        snapshot={'placements_sha256':canonical(all_placements),'offers_sha256':canonical(offers),'offer_count':len(offers),
            'placement_count':len(all_placements),'public_cards':len(rows),'public_distinct_offers':len({r['offer__id'] for r in rows}),
            'public_distinct_product_ids':len({r['offer__external_product_id'] for r in rows})}
        out('LOWCOST_AUDIT_CATALOG_SNAPSHOT',snapshot)
        assert snapshot['public_cards']==snapshot['public_distinct_offers']==snapshot['public_distinct_product_ids'],'Cross-category duplicates'
        for slug in sorted(MANUAL_ONLY_FAMILY_SLUGS):
            expected=[r for r in rows if r['product_family__slug']==slug]
            for locale in ('pt','es'):
                with request.urlopen(BASE+'/'+locale+'/products/'+slug+'/',timeout=25) as response:
                    assert response.status==200
                    parser=Cards();parser.feed(response.read(2000000).decode('utf-8'))
                assert len(parser.ids)==len(expected) and set(parser.ids)=={r['offer__id'] for r in expected},(slug,locale)
                for row in expected:assert parser.images.get(row['offer__id'])==row['offer__image_url'],(slug,locale,row['offer__id'])
                out('LOWCOST_AUDIT_PUBLIC_PAGE',{'slug':slug,'locale':locale,'status':200,'cards':len(parser.ids),'images_match':True})
        with ThreadPoolExecutor(max_workers=4) as pool:
            checked=list(pool.map(check_redirect,rows))
        print('LOWCOST_AUDIT_ALL_MANUAL_REDIRECTS=PASS checked='+str(len(checked)),flush=True)
        for path in ('/pt/','/es/','/robots.txt','/sitemap.txt','/sitemap.xml'):
            with request.urlopen(BASE+path,timeout=25) as response:
                assert response.status==200,path
                payload=response.read(2000000)
                assert payload,path
                out('LOWCOST_AUDIT_PUBLIC_ENDPOINT',{'path':path,'status':response.status,'bytes':len(payload)})
        def fetch_public(url):
            opener=request.build_opener(NoRedirect)
            with opener.open(url,timeout=25) as response:
                assert response.status==200 and response.geturl()==url
                return response.read(2000000).decode('utf-8'),response.headers
        xml,_=fetch_public(BASE+'/sitemap.xml')
        txt,_=fetch_public(BASE+'/sitemap.txt')
        urls=[n.text.strip() for n in ElementTree.fromstring(xml).iter() if n.tag.rsplit('}',1)[-1]=='loc' and n.text]
        assert len(urls)==23 and len(set(urls))==23 and urls==txt.strip().splitlines(),'Sitemap mismatch'
        class Seo(HTMLParser):
            def __init__(self):super().__init__();self.canonical=[];self.robots=[];self.h1=0;self.titles=0;self.desc=0
            def handle_starttag(self,tag,attrs):
                a=dict(attrs)
                if tag=='link' and a.get('rel')=='canonical':self.canonical.append(a.get('href'))
                if tag=='meta' and a.get('name','').lower()=='robots':self.robots.append(a.get('content','').lower())
                if tag=='meta' and a.get('name','').lower()=='description' and a.get('content','').strip():self.desc+=1
                if tag=='h1':self.h1+=1
                if tag=='title':self.titles+=1
        for url in urls:
            assert urlsplit(url).scheme=='https' and urlsplit(url).netloc=='www.lowcost-europa.eu' and not urlsplit(url).query
            body,headers=fetch_public(url)
            parser=Seo();parser.feed(body)
            assert parser.canonical==[url] and parser.h1==1 and parser.titles==1 and parser.desc==1,'SEO metadata mismatch: '+urlsplit(url).path
            assert not any('noindex' in x for x in parser.robots) and 'noindex' not in headers.get('X-Robots-Tag','').lower(),'Indexing block'
        out('LOWCOST_SITEMAP_FULL_AUDIT',{'urls':len(urls),'http_200':len(urls),'canonical_ok':len(urls),'noindex':0,'one_h1':len(urls)})
        assert canonical(list(OfferFamilyPlacement.objects.order_by('pk').values()))==snapshot['placements_sha256']
        assert canonical(list(Offer.objects.order_by('pk').values()))==snapshot['offers_sha256']
        print('LOWCOST_AUDIT_CATALOG_READ_ONLY_AND_PRESERVED=PASS',flush=True)
PYCATALOG
test "$(g rev-parse HEAD)" = "$EXPECTED"
test "$(g rev-parse origin/main)" = "$EXPECTED"
test "$(g symbolic-ref HEAD)" = refs/heads/main
test -z "$(g status --porcelain=v1 --untracked-files=all)"
test "$(sha256sum "$ENVFILE" | awk '{print $1}')" = "$ENV_SHA"
test "$(systemctl show lowcost-europa.service -p MainPID --value)" = "$APP_PID"
for u in lowcost-europa.service nginx postgresql; do systemctl is-active --quiet "$u"; done
curl -fsS --max-time 25 https://www.lowcost-europa.eu/health/ready/ >/dev/null
echo LOWCOST_HYGIENE_ALIGNMENT_AUDIT=PASS
