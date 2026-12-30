"""One reviewed migration of the private returning-translation worker only."""
import contextlib
import fcntl
import hashlib
import json
import os
from pathlib import Path
import pwd
import re
import stat
import subprocess
import sys
import tempfile
import traceback

ACTIVE="558019d9835b8d2438658516f3bf2d7fc0e1b037"
SOURCE_SHA="e88cf60f4e70029aa9389e94ac6c6c5f62fe34041fb09397bea3d81dbdc786cb"
DAILY="sevelora-google-daily.py"
PROMOTE="sevelora-google-promote.py"
RETURNS="sevelora-google-returns.py"
ORDER=(RETURNS,PROMOTE)


class Stop(Exception):pass


def need(ok,key):
    if not ok:raise Stop(key)


def blob(raw):
    return hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()


def write(path,raw,mode,uid,gid):
    fd,tmp=tempfile.mkstemp(prefix=".return-release-",dir=path.parent)
    try:
        with os.fdopen(fd,"wb") as stream:
            os.fchown(fd,uid,gid)
            os.fchmod(fd,mode)
            stream.write(raw);stream.flush();os.fsync(fd)
        os.replace(tmp,path)
        flush(path.parent)
    finally:
        if os.path.lexists(tmp):os.unlink(tmp)


def flush(folder):
    fd=os.open(folder,os.O_NOFOLLOW|os.O_DIRECTORY)
    try:os.fsync(fd)
    finally:os.close(fd)


def install(runtime,backup,changes,verify):
    need(set(changes)==set(ORDER),"DELTA")
    prior={};meta={}
    for name in ORDER:
        p=runtime/name
        st=p.lstat()
        need(stat.S_ISREG(st.st_mode) and st.st_nlink==1 and p.resolve()==p,"FILE_TYPE")
        prior[name]=p.read_bytes()
        meta[name]=(stat.S_IMODE(st.st_mode),st.st_uid,st.st_gid)
    backup.mkdir(mode=0o700)
    for name,raw in prior.items():
        dest=backup/name
        with dest.open("xb") as h:
            os.fchmod(h.fileno(),0o600);h.write(raw);h.flush();os.fsync(h.fileno())
        need(dest.read_bytes()==raw,"BACKUP")
    flush(backup);flush(backup.parent)
    verify(False)
    attempted=[]
    try:
        for name in ORDER:
            p=runtime/name
            need(p.resolve()==p and p.read_bytes()==prior[name],"RACE")
            attempted.append(name)
            write(p,changes[name],*meta[name])
            need(p.read_bytes()==changes[name],"READBACK")
        verify(True)
    except BaseException:
        for name in reversed(attempted):
            p=runtime/name
            need(p.resolve()==p and p.read_bytes() in (prior.get(name),changes[name]),"ROLLBACK_CONFLICT")
            if p.read_bytes()!=prior[name]:
                write(p,prior[name],*meta[name])
        verify(False)
        print("RETURN_ROLLBACK_VERIFIED",flush=True)
        raise


def offline_test():
    from unittest.mock import patch
    for phase in range(4):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);runtime=root/"runtime";runtime.mkdir()
            old={PROMOTE:b"old-promoter",RETURNS:b"old-returns"}
            new={k:("new-"+k).encode() for k in ORDER}
            for k,v in old.items():(runtime/k).write_bytes(v)
            seen=[]
            def current():return {p.name:p.read_bytes() for p in runtime.iterdir()}
            def verify(active):
                assert current()==(new if active else old)
                if active and phase==3:raise OSError("preview")
            original=write
            def inject(p,*args):
                original(p,*args);seen.append(p)
                if len(seen)==phase and phase<=2:raise OSError("write")
            with patch.dict(install.__globals__,{"write":inject}):
                try:
                    install(runtime,root/"backup",new,verify)
                    assert not phase
                except OSError:assert phase
            assert current()==(old if phase else new)
            assert all((root/"backup"/k).read_bytes()==v for k,v in old.items())
    print("RETURN_WORKER_FAILURE_BOUNDARIES_PASS")


# Executed as the service user, without provider credentials. All data writes
# take place in a temporary directory, including the private recovery file.
PROBE=r"""
import contextlib,importlib.util,io,json,os,sys,tempfile,shutil
from pathlib import Path
def no_net(event,args):
    if event.startswith("socket.") or event=="subprocess.Popen":raise RuntimeError("offline")
sys.addaudithook(no_net)
assert os.geteuid()!=0
os.umask(0o077)
base=Path("/srv/projects/Sexshop")
live=base/".private/google-localization-runtime"
priv=base/".private/google-localization"
phase=sys.argv[1]
with tempfile.TemporaryDirectory() as tmp:
    root=Path(tmp)
    run=live
    if phase=="staged":
        run=root/"runtime";run.mkdir()
        for name in FILES:
            dest=run/name;dest.parent.mkdir(exist_ok=True)
            dest.write_bytes(PAYLOAD[name] if name in PAYLOAD else (live/name).read_bytes())
    sys.path.insert(0,str(run))
    spec=importlib.util.spec_from_file_location('checked_daily',run/'sevelora-google-daily.py')
    daily=importlib.util.module_from_spec(spec);spec.loader.exec_module(daily)
    m=daily.m
    doc=root/"data";(doc/"localization").mkdir(parents=True)
    test=root/".private/google-localization";test.mkdir(parents=True)
    for name in ("activation.json","candidates.json","review.json","review-queue.json"):
        (test/name).write_bytes((priv/name).read_bytes())
    source=doc/"vivelavita-catalog.json"
    real=(base/"data/vivelavita-catalog.json").read_bytes()
    source.write_bytes(real)
    out=doc/"localization/vivelavita-catalog.json.translations.json"
    out.write_bytes((base/"data/localization"/out.name).read_bytes())
    c,digest=daily.fresh_catalog(source)
    overlay=m.read(out)
    cache=m.read(test/"candidates.json")
    review=m.read(test/"review.json")
    assert len(c["products"])==300 and cache["sourceCatalogSha256"]==digest
    assert m.read(test/"activation.json")==dict(schema=1,engine=m.ENGINE,enabled=True)
    assert m.build(c,cache,review,overlay,require_complete=True)[0]==overlay
    assert m.pilot.make_plan(c,cache)[1]==[]
    def forbidden(*args,**kwargs):raise SystemExit(92)
    m.pilot.call_google=forbidden
    def step(amount):
        before=source.read_bytes()
        with contextlib.redirect_stdout(io.StringIO()):
            report=daily.refresh(root,root/"no_credentials",invoke=forbidden)
        assert before==source.read_bytes() and m.read(test/"review.json")==review
        assert report["approved_pairs"]==amount*4 and report["pending_pairs"]==0
        q=m.read(test/"review-queue.json")
        assert not q["records"] and all(q["counts"][l]["approved"]==amount for l in m.pilot.LANGS)
        return m.read(out)
    assert step(300)==overlay
    if phase!="before":
        ids=[p["id"] for p in c["products"]]
        groups={p["id"]:p["categories"][0] for p in c["products"]}
        picked=[i for i in ids if groups[i]=="casais"][-2:]+[i for i in ids if groups[i]!="casais"][:3]
        assert len(set(picked))==5
        fewer=dict(c,products=[p for p in c["products"] if p["id"] not in picked])
        m.pilot.save(source,fewer)
        reduced=step(295)
        assert not set(picked).intersection(reduced["entries"])
        archive=test/m.returns.NAME
        rows=m.returns.read_private(m,archive)["entries"]
        assert len(rows)==20 and all(r["text"]==overlay["entries"][r["id"]]["translations"][r["language"]] for r in rows)
        # Simulate the approval manifest after new items filled all slots.
        decisions=m.decisions(review)
        detached=[m.returns.detach(row) for (i,l),row in decisions.items() if i in picked]
        assert len(detached)==20 and all(detached)
        assert all(m.returns.detach(row) is not None for row in decisions.values())
        review=dict(review,approvals=[row for (i,l),row in decisions.items() if i not in picked],
                    returnProofs=detached)
        m.pilot.save(test/"review.json",review)
        source.write_bytes(real)
        assert step(300)==overlay and step(300)==overlay
        assert not m.returns.read_private(m,archive)["entries"]
        assert m.pilot.make_plan(c,m.read(test/"candidates.json"))[1]==[]
print("PASS")
"""


def probe(phase,after,changes):
    code="FILES="+repr(sorted(after))+"\nPAYLOAD="+repr(changes if phase=="staged" else {})+"\n"+PROBE
    result=subprocess.run(["/usr/sbin/runuser","-u","ubuntu","--","/usr/bin/python3","-I","-B","-",phase],
          env={"PATH":"/usr/bin:/bin","LANG":"C.UTF-8"},cwd="/",input=code.encode(),
          capture_output=True,timeout=85)
    if result.returncode or result.stdout.strip()!=b"PASS":
        # No private values, paths or interpreter messages leave the host.
        stack=re.findall(rb'File "<stdin>", line ([0-9]{1,5})',result.stderr)
        if stack:print("RETURN_PROBE_LINE_"+stack[-1].decode(),flush=True)
        raise Stop("PROBE_"+phase.upper())
    print("RETURN_PROBE_"+phase.upper()+"_PASS",flush=True)


def migrate(lock,before,after,changes):
    os.umask(0o077)
    root=lock.ROOT
    need(os.geteuid()==0 and root.resolve()==root==Path("/srv/projects/Sexshop"),"SCOPE")
    runtime=root/".private/google-localization-runtime"
    priv=root/".private/google-localization"
    backup=root/"infra/.translation-before-proofs-20261230"
    uid=pwd.getpwnam("ubuntu").pw_uid
    lock.dirsafe(runtime,0);lock.dirsafe(runtime/"sevelora_google_core",0)
    lock.dirsafe(backup.parent,0)
    need(priv.resolve()==priv and priv.is_dir() and not priv.stat().st_mode&0o022,"PRIVATE")
    need(set(changes)==set(ORDER) and set(after)==set(before) and
         {k for k in after if before.get(k)!=after[k]}==set(ORDER) and
         all(blob(raw)==after[name] for name,raw in changes.items()),"CODES")
    def check_runtime(expected):
        for name,digest in expected.items():
            path=runtime/name
            st=lock.filesafe(path,0)
            need(st.st_nlink==1 and blob(path.read_bytes())==digest,"RUNTIME")
    source=root/"data/vivelavita-catalog.json"
    out=root/"data/localization/vivelavita-catalog.json.translations.json"
    def snapshot():
        need((root/"current").readlink()==Path("releases/"+ACTIVE+"/app"),"ACTIVE")
        archive=priv/"returning-approved.json"
        if os.path.lexists(archive):
            need(archive.resolve()==archive and stat.S_ISREG(archive.lstat().st_mode) and archive.stat().st_nlink==1
                 and archive.stat().st_uid==uid and stat.S_IMODE(archive.stat().st_mode)==0o600
                 and archive.stat().st_size<=16000000,"ARCHIVE_META")
        files=[source,out]+[priv/n for n in ("activation.json","candidates.json","review.json","review-queue.json")]
        if archive.exists():files.append(archive)
        result=[]
        for p in files:
            st=p.lstat()
            need(p.resolve()==p and stat.S_ISREG(st.st_mode) and st.st_nlink==1 and st.st_uid in (0,uid)
                 and st.st_size<=32*1024*1024 and (stat.S_IMODE(st.st_mode)==0o600 if p!=source else not st.st_mode&0o022),"METADATA")
            result.append(hashlib.sha256(p.read_bytes()).hexdigest())
        need(result[0]==SOURCE_SHA,"SNAPSHOT")
        return result
    live=lock.Live()
    s=live.observe();lock.plan(s,live.now(),True);live.canary(s)
    with lock.exclusive(live.lock,s["lock"]),contextlib.ExitStack() as stack:
        lock.compare(s,live.observe(),live.now(),True)
        for t in (priv/"refresh",priv/"candidates.json",out):
            f=Path(str(t)+".lock")
            need(f.resolve()==f and f.is_file() and f.stat().st_uid==uid and f.stat().st_nlink==1,"LOCK_PATH")
            h=stack.enter_context(f.open("rb"))
            fcntl.flock(h,fcntl.LOCK_EX|fcntl.LOCK_NB)
        check_runtime(before)
        prior=snapshot()
        def verify(active):
            lock.compare(s,live.observe(),live.now(),True)
            check_runtime(after if active else before)
            need(snapshot()==prior,"LIVE_CHANGED")
            if active:probe("installed",after,changes)
            need(snapshot()==prior,"POST_CHECK")
            lock.compare(s,live.observe(),live.now(),True)
        probe("before",after,changes)
        probe("staged",after,changes)
        install(runtime,backup,changes,verify)
        print("RETURN_INSTALLED_PROOFS_RESTORED_20_PAIRS_ZERO_CALLS_LIVE_DATA_PRESERVED",flush=True)
