#!/usr/bin/env python3
"""Proposed Sevelora interlock bootstrap only. No CLI, deployment or provider call.

Caller must separately authorize the two persistent systemd drop-ins and invoke
from a reviewed protected workflow. Use actual observations, never fixture values.
"""
import contextlib, fcntl, os, pathlib, pwd, re, select, shlex, stat, subprocess, time
ROOT=pathlib.Path("/srv/projects/Sexshop")
LOCK=ROOT/"infra/.supplier-alignment.lock"
SYSTEMD=pathlib.Path("/etc/systemd/system")
NAME="60-sevelora-shared-interlock.conf"
SUPPLIER="sexshop-vivelavita-sync.service"
TRANSLATION="sexshop-google-localization.service"
COMMANDS={
    SUPPLIER:(str(ROOT/"runtimes/node26/node"),str(ROOT/"scripts/sync-vivelavita.mjs")),
    TRANSLATION:("/usr/bin/python3",str(ROOT/".private/google-localization-runtime/sevelora-google-daily.py")),
}
TIMERS={"sexshop-vivelavita-sync.timer":SUPPLIER,"sexshop-google-localization-retry.timer":TRANSLATION}
WRAPPER=("/usr/bin/flock","--shared","--no-fork","--wait","15",str(LOCK))
MIN_MARGIN=300
SERVICE_PROPERTIES=(
    "Id","LoadState","ActiveState","SubState","Result","NeedDaemonReload","MainPID","ControlPID",
    "ExecMainPID","ExecMainStartTimestampMonotonic","ExecMainExitTimestampMonotonic","InvocationID",
    "ExecStart","User","Group","Type","WorkingDirectory","OnSuccess","TimeoutStartUSec","TimeoutStopUSec",
    "Restart","FragmentPath","DropInPaths","UnitFileState","EnvironmentFiles","LoadCredential","LoadCredentialEncrypted",
    "ProtectSystem","ProtectHome","PrivateTmp","PrivateNetwork","NoNewPrivileges","ReadWritePaths","ReadOnlyPaths",
    "RootDirectory","RootImage","BindPaths","BindReadOnlyPaths","InaccessiblePaths","TemporaryFileSystem",
    "DynamicUser","RemainAfterExit","ExecStartPre","ExecStartPost","ExecStop","ExecStopPost",
)
TIMER_PROPERTIES=(
    "Id","LoadState","ActiveState","SubState","UnitFileState","Unit","TimersCalendar",
    "Persistent","RandomizedDelayUSec","AccuracyUSec","NextElapseUSecRealtime","LastTriggerUSec",
    "LastTriggerUSecMonotonic","FragmentPath","DropInPaths",
)
S_REQUIRED={"Id","LoadState","ActiveState","SubState","Result","NeedDaemonReload","MainPID",
    "ControlPID","ExecMainPID","ExecMainStartTimestampMonotonic","ExecMainExitTimestampMonotonic",
    "InvocationID","ExecStart","User","Group","OnSuccess","TimeoutStartUSec","FragmentPath","DropInPaths",
    "DynamicUser","RootDirectory","RootImage"}
T_REQUIRED={"Id","LoadState","ActiveState","SubState","UnitFileState","Unit","TimersCalendar","Persistent",
    "RandomizedDelayUSec","AccuracyUSec","NextElapseUSecRealtime","LastTriggerUSec","LastTriggerUSecMonotonic",
    "FragmentPath","DropInPaths"}
class Refused(Exception): pass
def require(test,code):
    if not test:raise Refused(code)
def dropin(unit):
    return ("[Service]\nExecStart=\nExecStart="+" ".join(WRAPPER+COMMANDS[unit])+"\n").encode()
def argv(data):
    # Reject multiple ExecStart records, semicolon-containing args, ignore-failure prefixes.
    m=re.fullmatch(r"\{\s*path=([^;]+?)\s*;\s*argv\[\]=([^;]+?)\s*;\s*ignore_errors=no\s*;(?:[^{}]*)\}",data)
    require(m is not None,"EXECSTART_UNRECOGNIZED")
    try:a=tuple(shlex.split(m.group(2)))
    except ValueError:raise Refused("EXECSTART_UNRECOGNIZED")
    require(bool(a) and m.group(1).strip()==a[0],"EXECSTART_UNRECOGNIZED")
    return a
def dirsafe(p,uid):
    require(p.resolve()==p and p.is_dir() and not p.is_symlink(),"UNSAFE_DIRECTORY")
    s=p.stat();require(s.st_uid==uid and not s.st_mode&0o022,"UNSAFE_DIRECTORY")
def filesafe(p,uid):
    require(p.resolve()==p and p.is_file() and not p.is_symlink(),"UNSAFE_FILE")
    s=p.stat();require(s.st_uid==uid and not s.st_mode&0o022,"UNSAFE_FILE");return s
def syncdir(p):
    fd=os.open(p,os.O_DIRECTORY|os.O_NOFOLLOW)
    try:os.fsync(fd)
    finally:os.close(fd)
def ident(p):
    require(p.resolve()==p and not p.is_symlink(),"LOCK_UNSAFE")
    s=p.stat();require(stat.S_ISREG(s.st_mode) and s.st_nlink==1 and not s.st_mode&0o022,"LOCK_UNSAFE")
    return s.st_dev,s.st_ino,s.st_uid,s.st_gid,stat.S_IMODE(s.st_mode)
@contextlib.contextmanager
def exclusive(path,expected):
    require(ident(path)==expected,"LOCK_IDENTITY_CHANGED")
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
    try:
        s=os.fstat(fd);require((s.st_dev,s.st_ino)==expected[:2],"LOCK_IDENTITY_CHANGED")
        fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB);yield
    finally:os.close(fd)
def calendar(text):
    found=re.findall(r"OnCalendar=([^;}]+)",text)
    require(len(found)==1,"TIMER_CALENDAR_UNVERIFIED")
    return found[0].strip()
def plan(snapshot,now,wrapped=False):
    require(set(snapshot["services"])==set(COMMANDS) and set(snapshot["timers"])==set(TIMERS)
            and not snapshot["jobs"],"UNEXPECTED_UNITS_OR_PENDING_JOB")
    require(type(snapshot["lock"]) is tuple and len(snapshot["lock"])==5,"LOCK_UNPROVEN")
    for unit,orig in COMMANDS.items():
        s=snapshot["services"][unit]
        require(S_REQUIRED<=s.keys(),"SERVICE_OBSERVATION_INCOMPLETE")
        require(s["Id"]==unit and s["LoadState"]=="loaded" and s["ActiveState"]=="inactive"
                and s["SubState"]=="dead" and s["Result"]=="success" and s["NeedDaemonReload"]=="no"
                and s["MainPID"]=="0" and s["ControlPID"]=="0","SERVICE_NOT_IDLE")
        require(s["User"] and re.fullmatch(r"[a-z_][a-z0-9_-]*",s["User"])
                and s["DynamicUser"]=="no" and s["User"]==s["Group"]=="ubuntu"
                and s.get("Type")=="oneshot" and s.get("ProtectSystem")=="strict"
                and s.get("NoNewPrivileges")=="yes","SERVICE_USER_OR_SANDBOX_UNVERIFIED")
        # No inference about inode inside an alternate root or mount namespace.
        require(s.get("RootDirectory","") in ("","/") and not any(s.get(k) for k in ("RootImage","BindPaths","BindReadOnlyPaths",
                                         "InaccessiblePaths","TemporaryFileSystem")),"SERVICE_PATH_NAMESPACE_UNVERIFIED")
        require(argv(s["ExecStart"])==(WRAPPER+orig if wrapped else orig),"EXECSTART_MISMATCH")
        present=s["DropInPaths"].split()
        path=str(SYSTEMD/f"{unit}.d"/NAME)
        require((path in present)==wrapped,"DROPIN_UNEXPECTED")
        require(s.get("LockUserIdentity")==snapshot["lock"][:2],"LOCK_USER_INODE_MISMATCH")
    require(TRANSLATION in snapshot["services"][SUPPLIER]["OnSuccess"].split(),"ONSUCCESS_MISMATCH")
    for timer,unit in TIMERS.items():
        t=snapshot["timers"][timer]
        require(T_REQUIRED<=t.keys() and t["Id"]==timer and t["Unit"]==unit
                and t["LoadState"]=="loaded" and t["UnitFileState"]=="enabled"
                and t["ActiveState"]=="active" and t["SubState"]=="waiting" and t["Persistent"]=="yes"
                and t["TimersCalendar"],"TIMER_STATE_UNVERIFIED")
        expected_calendar="*-*-* 00:00:00 Europe/Lisbon" if unit==SUPPLIER else "*-*-* *:00:00"
        require(calendar(t["TimersCalendar"])==expected_calendar,"TIMER_CALENDAR_CHANGED")
        require(type(t.get("NextEpoch")) in (float,int) and t["NextEpoch"]>=now+MIN_MARGIN,"TIMER_WINDOW_TOO_CLOSE")
    return {u:dropin(u) for u in COMMANDS}
def compare(before,after,now,wrapped):
    plan(after,now,wrapped)
    require(before["lock"]==after["lock"],"LOCK_IDENTITY_CHANGED")
    for u in COMMANDS:
        b=before["services"][u]; a=after["services"][u]
        # All observed properties except exact expected ExecStart and our one new drop-in are unchanged.
        require({k:v for k,v in b.items() if k not in ("ExecStart","DropInPaths")}==
                {k:v for k,v in a.items() if k not in ("ExecStart","DropInPaths")},"SERVICE_METADATA_CHANGED")
        paths=set(b["DropInPaths"].split())
        if wrapped:paths.add(str(SYSTEMD/f"{u}.d"/NAME))
        require(paths==set(a["DropInPaths"].split()),"OTHER_DROPIN_CHANGED")
    for t in TIMERS:
        b=before["timers"][t]; a=after["timers"][t]
        # daemon-reload may recompute a randomized deadline; accept only the same configured schedule,
        # no new invocation, and a shift no larger than observed, parsed jitter/accuracy.
        skip={"NextEpoch","NextElapseUSecRealtime","TimersCalendar"}
        require({k:v for k,v in b.items() if k not in skip}=={k:v for k,v in a.items() if k not in skip},"TIMER_METADATA_CHANGED")
        require(calendar(a["TimersCalendar"])==calendar(b["TimersCalendar"]),"TIMER_CALENDAR_CHANGED")
        require(abs(a["NextEpoch"]-b["NextEpoch"])<=b["JitterSeconds"],"NEXT_TRIGGER_CHANGED")
def run(argv_,timeout=10):
    return subprocess.run(argv_,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=timeout,check=True,
                          env={**os.environ,"LC_ALL":"C","TZ":"UTC"}).stdout.decode().strip()
def props(unit,properties):
    raw=run(["/usr/bin/systemctl","show","--no-pager","--all",*["--property="+p for p in properties],unit])
    d={}
    for line in raw.splitlines():
        p,sep,v=line.partition("=");require(bool(sep) and p not in d and p in properties,"SYSTEMD_SHOW_FORMAT");d[p]=v
    return d
def duration(s):
    # Exact systemd's C-locale sec/min/us/ms/h notation, never estimate unknown.
    if s=="0":return 0.0
    units={"h":3600,"min":60,"s":1,"ms":.001,"us":.000001}
    pieces=re.findall(r"(\d+(?:\.\d+)?)(min|ms|us|h|s)",s)
    require(" ".join(n+u for n,u in pieces)==s and bool(pieces),"SYSTEMD_DURATION_UNVERIFIED")
    return sum(float(n)*units[u] for n,u in pieces)
class Live:
    """No mutation except a single daemon-reload; caller controls fixed drop-in writes."""
    root=SYSTEMD;lock=LOCK;uid=0
    def user_prefix(self,user): return ["/usr/sbin/runuser","-u",user,"--"]
    def observe(self):
        require(os.geteuid()==0,"ROOT_REQUIRED")
        dirsafe(self.lock.parent,0)
        fingerprint=ident(self.lock); services={};timers={}
        require(fingerprint[2] in (0,pwd.getpwnam("ubuntu").pw_uid),"LOCK_OWNER_UNVERIFIED")
        for u in COMMANDS:
            p=props(u,SERVICE_PROPERTIES); user=p.get("User","")
            require(re.fullmatch(r"[a-z_][a-z0-9_-]*",user) is not None,"SERVICE_USER_UNVERIFIED")
            raw=run(self.user_prefix(user)+["/usr/bin/stat","-Lc","%d:%i","--",str(self.lock)])
            require(re.fullmatch(r"\d+:\d+",raw) is not None,"LOCK_USER_INODE_UNVERIFIED")
            p["LockUserIdentity"]=tuple(map(int,raw.split(":")));services[u]=p
        for t in TIMERS:
            p=props(t,TIMER_PROPERTIES)
            require(T_REQUIRED<=p.keys(),"TIMER_OBSERVATION_INCOMPLETE")
            raw=run(["/usr/bin/date","-d",p["NextElapseUSecRealtime"],"+%s"])
            require(raw.isdecimal(),"TIMER_WINDOW_UNVERIFIED")
            p["NextEpoch"]=int(raw);p["JitterSeconds"]=duration(p["RandomizedDelayUSec"])+duration(p["AccuracyUSec"]);timers[t]=p
        alljobs=run(["/usr/bin/systemctl","list-jobs","--no-legend","--no-pager"])
        jobs=tuple(u for u in (*COMMANDS,*TIMERS) if re.search(r"(?<!\S)"+re.escape(u)+r"(?!\S)",alljobs))
        return {"services":services,"timers":timers,"jobs":jobs,"lock":fingerprint}
    def reload(self):run(["/usr/bin/systemctl","daemon-reload"],timeout=30)
    def now(self):return time.time()
    def canary(self,snapshot):
        probe(self.lock,snapshot["lock"],[self.user_prefix(snapshot["services"][u]["User"]) for u in COMMANDS])
def probe(path,expected,prefixes):
    """Only stat/flock/true/Python stdin; no supplier, provider, credentials or runtime."""
    cmd=["/usr/bin/flock","--shared","--no-fork","--nonblock","-E","73",str(path)]
    with exclusive(path,expected):
        for prefix in prefixes:
            r=subprocess.run(prefix+cmd+["/usr/bin/true"],capture_output=True,timeout=5)
            require(r.returncode==73,"EXCLUSIVE_DID_NOT_BLOCK_SHARED")
    for prefix in prefixes:
        child=subprocess.Popen(prefix+cmd+["/usr/bin/python3","-I","-B","-c","import sys;print('LOCKED',flush=True);sys.stdin.readline()"],
                               stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
        try:
            require(select.select([child.stdout],[],[],5)[0] and child.stdout.readline()==b"LOCKED\n","SHARED_CANARY_FAILED")
            try:
                with exclusive(path,expected):raise Refused("SHARED_DID_NOT_BLOCK_EXCLUSIVE")
            except BlockingIOError:pass
        finally:
            try:child.stdin.close();child.wait(timeout=5)
            except Exception:child.kill();child.wait(timeout=5)
            child.stdout.close();child.stderr.close()
    with exclusive(path,expected):pass
def bootstrap(io):
    """Reversible two-file operation, deliberately no standalone executable entrypoint."""
    require(not any(os.path.lexists(io.root/f"{u}.d"/NAME) for u in COMMANDS),"DROPIN_ALREADY_EXISTS")
    before=io.observe(); changes=plan(before,io.now());io.canary(before)
    # This exclusive lock does NOT protect old services yet. A fresh idle/trigger snapshot
    # immediately before write and post-reload catches an unwrapped invocation; no starts.
    made=[]; dirs=[]
    try:
        with exclusive(io.lock,before["lock"]):
            current=io.observe();compare(before,current,io.now(),False)
            dirsafe(io.root,io.uid)
            for u,data in changes.items():
                p=io.root/f"{u}.d"; f=p/NAME
                if not p.exists():
                    p.mkdir(mode=0o755,exist_ok=False);dirs.append(p);syncdir(io.root)
                dirsafe(p,io.uid)
                tmp=p/("."+NAME+".part")
                fd=os.open(tmp,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o644)
                try:
                    with os.fdopen(fd,"wb") as stream:
                        stream.write(data);stream.flush();os.fsync(stream.fileno())
                    os.link(tmp,f,follow_symlinks=False); st=f.stat();made.append((f,data,(st.st_dev,st.st_ino)));tmp.unlink();syncdir(p)
                finally:tmp.unlink(missing_ok=True)
            io.reload()
            after=io.observe();compare(before,after,io.now(),True)
        io.canary(after)
        compare(before,io.observe(),io.now(),True)
        return "INTERLOCK_BOOTSTRAP_PASS"
    except BaseException as e:
        if not made and not dirs:raise
        try:
            # Remove only our installed bytes; never stop a service or replace another file.
            with exclusive(io.lock,before["lock"]):
                for f,data,inode in reversed(made):
                    st=filesafe(f,io.uid); require((st.st_dev,st.st_ino)==inode and f.read_bytes()==data,"ROLLBACK_FILE_CHANGED")
                    f.unlink();syncdir(f.parent)
                for p in reversed(dirs):
                    p.rmdir();syncdir(io.root)
                io.reload()
                compare(before,io.observe(),io.now(),False)
        except BaseException:raise Refused("ROLLBACK_REQUIRES_OPERATOR_INSPECTION") from None
        raise Refused("BOOTSTRAP_ROLLBACK_PASS") from e
