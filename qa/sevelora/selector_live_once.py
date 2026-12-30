"""Exact selector-only adapter. Called by the protected, pinned main workflow."""
import hashlib, json, os, pathlib, re, shutil, stat, subprocess, time
from pathlib import Path
BASE='8730d482994445b95c41a9851dc73a140ffbcb80'
BACK='4a0d538a41944f3700067551fcc7f13dc636078f'
HEAD='8d51fc8910c1f533ef57cc1f80aaf2f7f6057163'
OLD='bdd1455c86af31d45e4dd703ef32394add8c9763'
NEW='142057f7f39fea26ba87973c07e822e8b4d45e2f'
OLD256='94f155747192f74f162bd617ea67c14aa221df9d7e7a5e174b875f48e6fb7bb4'
NEW256='f1465b2c1099469f0dd621270eea4adc811430e5d8e755d023107f9c48c19b3d'
def digest(b):return hashlib.sha256(b).hexdigest()
def blob(b):return hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()
def need(x,name):
    if not x:raise ValueError(name)
def promote(f,tx,policy,lock,release,proof,code):
    root=lock.ROOT
    need(os.geteuid()==0 and root==Path('/srv/projects/Sexshop') and root.resolve()==root,'scope')
    os.umask(0o077)
    me=lock.Live()
    s=me.observe();lock.plan(s,me.now(),True);me.canary(s)
    def protected(path):
        lock.compare(s,me.observe(),me.now(),True)
        return path==me.lock and lock.ident(path)==s['lock']
    old=root/'releases'/BASE
    current=root/'scripts'/f.OPS
    timer=Path('/etc/systemd/system/sexshop-vivelavita-sync.timer')
    catalog=root/'data/vivelavita-catalog.json'
    overlay=root/'data/localization/vivelavita-catalog.json.translations.json'
    before=f.regular(current).read_bytes()
    need(digest(before)==OLD256 and blob(before)==OLD and digest(code)==NEW256 and blob(code)==NEW,'selector_mismatch')
    need(release.read_release_pointers()==(BASE,BACK),'stale_pointers')
    release.verify_release_ops(old/'ops',old/'ops')
    target=proof['source_main']
    need(target==APPROVED_SHA and proof['source_pr_head']==HEAD,'approval_scope')
    plan=dict(schema=1,kind="supplier-selector-only",repository="martaxi-boss/Sexshop",baseline=BASE,previous_rollback=BACK,
              source_commit=target,pr_head=HEAD,source_pr=15,before_blob=OLD,after_blob=NEW,paths=list(policy.PATHS),
              provider_requests_extra=0,change_timer=False,change_overlay=False,change_selection_policy=False)
    proof.update(live=BASE,live_rollback=BACK,live_sync_blob=blob(before),new_sync_blob=blob(code))
    policy.validate_plan(plan,proof)
    record=json.dumps([plan,proof],sort_keys=True).encode()
    ticket_id=digest(record)
    parent=f.directory(root/'.incoming')
    stage=parent/('selector-'+ticket_id)
    need(not os.path.lexists(stage) and not os.path.lexists(root/'infra/.supplier-selector-transaction.json'),'existing_stage')
    need(not os.path.lexists(root/'releases'/target),'duplicate_target')
    # Identical application bytes. The already running web process remains on those
    # bytes in the retained rollback tree. No restart, no new feed, no web deploy.
    app=f.tree_digest(old/'app')
    pid=lock.run(['systemctl','show','sexshop.service','-p','MainPID','--value'])
    need(pid.isdigit() and int(pid)>1,'service_pid')
    def live(a):
        need(a in (target,BASE),'foreign_active')
        root_app=f.directory(root/'releases'/a/'app')
        st=root_app.stat()
        need((st.st_dev,st.st_ino)==identities[a],'app_identity_changed')
        need(lock.run(['systemctl','show','sexshop.service','-p','MainPID','--value'])==pid,'service_changed')
        return (app,f.fingerprint(timer),f.fingerprint(catalog),f.fingerprint(overlay),pid)
    identities={BASE:((old/'app').stat().st_dev,(old/'app').stat().st_ino)}
    initial=live(BASE)
    t=tx.Ticket(ticket_id,tx.Snapshot(BASE,BACK,OLD256,*initial),tx.Snapshot(target,BASE,NEW256,*initial))
    snap=release.language_api_snapshot(3418)
    def health(ticket,restored):
        expected=(BASE,BACK) if restored else (target,BASE)
        need(ticket==t and release.read_release_pointers()==expected,'release_identity')
        need(protected(me.lock),'lock_guard')
        active=root/'releases'/expected[0]
        release.verify_release_ops(active/'ops',active/'ops')
        need(f.tree_digest(active/'app')==app,'app_bytes')
        for u in ('sexshop.service','nginx'):
            lock.run(['systemctl','is-active','--quiet',u])
        release.direct_listener(3418)
        return release.language_api_snapshot(3418,True)==snap and release.language_api_snapshot(3418)==snap
    def approval(marker,ticket):
        return (ticket==t and marker==stage/'approval.json' and marker.stat().st_uid==0
                and f.regular(marker).read_bytes()==record and policy.validate_plan(plan,proof))
    def verified_stage(a,b,ticket):
        return f.identical_stage(a,b,ticket) and f.fingerprint(b/'ops'/f.OPS)==NEW256
    need(shutil.disk_usage(parent).free>512*1024*1024,'insufficient_space')
    stage.mkdir(mode=0o700)
    try:
        lock.dirsafe(stage,0)
        marker=stage/'approval.json'
        with marker.open('xb') as h:
            h.write(record);h.flush();os.fsync(h.fileno())
        subprocess.run(['/usr/bin/cp','-a','--reflink=auto','--',str(old),str(stage/'release')],check=True,capture_output=True,timeout=60)
        new=stage/'release'/'ops'/f.OPS
        f.atomic(new,code,like=new)
        f.syncdir(stage)
        st=(stage/'release'/'app').stat();identities[target]=(st.st_dev,st.st_ino)
        adapter=f.Files(root,t,tx.Snapshot,approved=approval,shared_guard=protected,health=health,
                        operational=live,verify_stage=verified_stage)
        need(tx.preflight(adapter,t)=='ready','preflight')
        print('SELECTOR_PREVIEW_PASS',flush=True)
        need(tx.commit(adapter,t)=='committed','commit')
        print('SELECTOR_PROMOTED_APP_UNCHANGED_TIMER_ACTIVE_ROLLBACK_RETAINED',flush=True)
    finally:
        # Keep the older redundant release privately until the first regular sync.
        # If interrupted, retain stage, evidence and transaction journal for recovery.
        if (not os.path.lexists(root/'infra/.supplier-selector-transaction.json') and
            not os.path.lexists(stage/'held-rollback') and not os.path.lexists(root/'releases'/target)
            and os.readlink(root/'current')=='releases/'+BASE+'/app' and stage.resolve()==stage
            and stage.stat().st_uid==0 and set(x.name for x in stage.iterdir())<={'approval.json','release'}):
            shutil.rmtree(stage)
