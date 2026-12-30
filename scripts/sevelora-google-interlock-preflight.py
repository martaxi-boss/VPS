#!/usr/bin/env python3
"""One-use, read-only interlock preflight. Never writes, locks or starts units."""
import datetime, json, os, pathlib, pwd, re, shlex, stat, subprocess, time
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
SERVICE_PROPERTIES=("Id","LoadState","ActiveState","SubState","Result","NeedDaemonReload","MainPID","ControlPID",
    "ExecMainPID","ExecMainStartTimestampMonotonic","ExecMainExitTimestampMonotonic","InvocationID","ExecStart",
    "User","Group","Type","OnSuccess","TimeoutStartUSec","FragmentPath","DropInPaths","DynamicUser","ProtectSystem",
    "NoNewPrivileges","RootDirectory","RootImage","BindPaths","BindReadOnlyPaths","InaccessiblePaths","TemporaryFileSystem")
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

# No mutation helpers or bootstrap entrypoint in this read-only adapter.
SERVICE_KEYS={SUPPLIER:"supplier",TRANSLATION:"localization"}
TIMER_KEYS={"sexshop-vivelavita-sync.timer":"supplier","sexshop-google-localization-retry.timer":"retry"}
def iso(t):
    return datetime.datetime.fromtimestamp(t,datetime.timezone.utc).isoformat()
def lock_status():
    out={k:False for k in ("exists","regular_nonlink","parent_root_and_safe","owner_safe","mode_safe","ubuntu_readable","same_inode","unchanged_during_check")}
    fingerprint=None
    try:
        out["exists"]=os.path.lexists(LOCK)
        try:dirsafe(LOCK.parent,0);out["parent_root_and_safe"]=True
        except (OSError,Refused):pass
        require(out["exists"] and LOCK.resolve()==LOCK and not LOCK.is_symlink(),"LOCK_ABSENT_OR_LINK")
        s=LOCK.stat();out["regular_nonlink"]=stat.S_ISREG(s.st_mode) and s.st_nlink==1
        require(out["regular_nonlink"],"LOCK_NOT_REGULAR")
        uid=pwd.getpwnam("ubuntu").pw_uid
        out["owner_safe"]=s.st_uid in (0,uid);out["mode_safe"]=not bool(s.st_mode&0o022)
        fingerprint=(s.st_dev,s.st_ino,s.st_uid,s.st_gid,stat.S_IMODE(s.st_mode))
        try:
            run(["/usr/sbin/runuser","-u","ubuntu","--","/usr/bin/test","-r",str(LOCK)]);out["ubuntu_readable"]=True
            raw=run(["/usr/sbin/runuser","-u","ubuntu","--","/usr/bin/stat","-Lc","%d:%i","--",str(LOCK)])
            out["same_inode"]=bool(re.fullmatch(r"\d+:\d+",raw)) and tuple(map(int,raw.split(":")))==fingerprint[:2]
        except (OSError,subprocess.SubprocessError):pass
        ss=LOCK.stat();out["unchanged_during_check"]=(ss.st_dev,ss.st_ino,ss.st_uid,ss.st_gid,stat.S_IMODE(ss.st_mode))==fingerprint
    except (OSError,Refused,KeyError):pass
    return out,fingerprint
def collect():
    require(os.geteuid()==0,"ROOT_READONLY_REQUIRED")
    stamp=time.time(); lock,fingerprint=lock_status(); services={};timers={};svc_out={};timer_out={};jobs=()
    for u,original in COMMANDS.items():
        p=props(u,SERVICE_PROPERTIES);services[u]=p
        d={k:False for k in ("loaded","idle","last_result_success","exact_original_command","exact_wrapped_command","expected_user_sandbox","path_namespace_clear","expected_onsuccess","target_dropin_absent")}
        d["loaded"]=p.get("Id")==u and p.get("LoadState")=="loaded"
        d["idle"]=p.get("ActiveState")=="inactive" and p.get("SubState")=="dead" and p.get("MainPID")==p.get("ControlPID")=="0" and p.get("NeedDaemonReload")=="no"
        d["last_result_success"]=p.get("Result")=="success"
        try:
            args=argv(p.get("ExecStart",""));d["exact_original_command"]=args==original;d["exact_wrapped_command"]=args==WRAPPER+original
        except Refused:pass
        d["expected_user_sandbox"]=p.get("User")==p.get("Group")=="ubuntu" and p.get("DynamicUser")=="no" and p.get("Type")=="oneshot" and p.get("ProtectSystem")=="strict" and p.get("NoNewPrivileges")=="yes"
        d["path_namespace_clear"]=p.get("RootDirectory","") in ("","/") and not any(p.get(k) for k in ("RootImage","BindPaths","BindReadOnlyPaths","InaccessiblePaths","TemporaryFileSystem"))
        d["expected_onsuccess"]=u!=SUPPLIER or TRANSLATION in p.get("OnSuccess","").split()
        d["target_dropin_absent"]=not os.path.lexists(SYSTEMD/f"{u}.d"/NAME)
        p["LockUserIdentity"]=fingerprint[:2] if lock["same_inode"] and fingerprint else None
        svc_out[SERVICE_KEYS[u]]=d
    for t,u in TIMERS.items():
        p=props(t,TIMER_PROPERTIES);timers[t]=p
        d={"loaded":p.get("LoadState")=="loaded","active_enabled_waiting":p.get("ActiveState")=="active" and p.get("SubState")=="waiting" and p.get("UnitFileState")=="enabled","target_matches":p.get("Unit")==u,"persistent":p.get("Persistent")=="yes","calendar_matches":False,"next_utc":None,"window_at_least_5min":False}
        try:d["calendar_matches"]=calendar(p.get("TimersCalendar",""))==("*-*-* 00:00:00 Europe/Lisbon" if u==SUPPLIER else "*-*-* *:00:00")
        except Refused:pass
        try:
            raw=run(["/usr/bin/date","-d",p["NextElapseUSecRealtime"],"+%s"])
            if raw.isdecimal():
                p["NextEpoch"]=int(raw);d["next_utc"]=iso(p["NextEpoch"]);d["window_at_least_5min"]=p["NextEpoch"]>=time.time()+MIN_MARGIN
        except (OSError,subprocess.SubprocessError,KeyError,ValueError,OverflowError):pass
        try:p["JitterSeconds"]=duration(p["RandomizedDelayUSec"])+duration(p["AccuracyUSec"])
        except (Refused,KeyError):pass
        timer_out[TIMER_KEYS[t]]=d
    alljobs=run(["/usr/bin/systemctl","list-jobs","--no-legend","--no-pager",*COMMANDS,*TIMERS])
    jobs=tuple(u for u in (*COMMANDS,*TIMERS) if re.search(r"(?<!\S)"+re.escape(u)+r"(?!\S)",alljobs))
    reason="PASS"
    if not all(lock.values()):reason="LOCK_PRECONDITION_FAILED"
    elif any(not d["target_dropin_absent"] for d in svc_out.values()):reason="TARGET_DROPIN_PRESENT"
    else:
        try:plan({"services":services,"timers":timers,"jobs":jobs,"lock":fingerprint},time.time())
        except Refused as e:reason=str(e)
        except (KeyError,ValueError,TypeError):reason="OBSERVATION_INCOMPLETE"
    return {"observed_at_utc":iso(stamp),"lock":lock,"services":svc_out,"timers":timer_out,
            "no_relevant_jobs":not jobs,"bootstrap_ready_at_observation":reason=="PASS","reason":reason,
            "mutation":False,"lock_acquired":False}
if __name__=="__main__":
    try:print("SEVELORA_INTERLOCK_PREFLIGHT="+json.dumps(collect(),sort_keys=True))
    except BaseException:raise SystemExit("SEVELORA_INTERLOCK_READ_REFUSED")
