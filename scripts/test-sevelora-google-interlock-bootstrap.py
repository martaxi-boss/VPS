#!/usr/bin/env python3
"""Offline temporary filesystem/systemd model; actual flock, no service or network."""
import copy, importlib.util, pathlib, os, subprocess, tempfile, time, unittest
P=pathlib.Path(__file__).with_name("sevelora-google-interlock-bootstrap.py")
spec=importlib.util.spec_from_file_location("bootstrap",P);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
def represented(args):
    return "{ path="+args[0]+" ; argv[]="+" ".join(args)+" ; ignore_errors=no ; start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }"
class Fixture:
    def __init__(self,parent):
        self.root=parent/"systemd";self.root.mkdir(mode=0o755)
        self.lock=parent/"lock";self.lock.touch(mode=0o600);self.uid=os.geteuid()
        self.start=1700000000;self.reloads=0;self.cans=0;self.fail_reload=0;self.fail_canary=0;self.race=False
        self.snapshot={"services":{},"timers":{},"jobs":(),"lock":m.ident(self.lock)}
        for u,cmd in m.COMMANDS.items():
            s={k:"" for k in m.SERVICE_PROPERTIES}
            s.update(Id=u,LoadState="loaded",ActiveState="inactive",SubState="dead",Result="success",NeedDaemonReload="no",
                     MainPID="0",ControlPID="0",ExecMainPID="0",ExecMainStartTimestampMonotonic="9",
                     ExecMainExitTimestampMonotonic="10",InvocationID="a",ExecStart=represented(cmd),
                     User="ubuntu",Group="ubuntu",Type="oneshot",WorkingDirectory=str(m.ROOT),TimeoutStartUSec="2min",
                     FragmentPath=str(m.SYSTEMD/u),DynamicUser="no",UnitFileState="static",ProtectSystem="strict",NoNewPrivileges="yes",
                     OnSuccess=m.TRANSLATION if u==m.SUPPLIER else "",LockUserIdentity=self.snapshot["lock"][:2])
            self.snapshot["services"][u]=s
        for t,u in m.TIMERS.items():
            self.snapshot["timers"][t]={**{k:"" for k in m.TIMER_PROPERTIES},
                "Id":t,"LoadState":"loaded","ActiveState":"active","SubState":"waiting","UnitFileState":"enabled",
                "Unit":u,"TimersCalendar":"{ OnCalendar=*-*-* *:00:00 ; next_elapse=fixture }" if u==m.TRANSLATION else "{ OnCalendar=*-*-* 00:00:00 Europe/Lisbon ; next_elapse=fixture }",
                "Persistent":"yes","AccuracyUSec":"1min","RandomizedDelayUSec":"2min","NextEpoch":self.start+1200,
                "JitterSeconds":180,"NextElapseUSecRealtime":"test-next","LastTriggerUSec":"test-prev","LastTriggerUSecMonotonic":"42"}
    def now(self):return self.start
    def observe(self):return copy.deepcopy(self.snapshot)
    def reload(self):
        self.reloads+=1
        if self.reloads==self.fail_reload:raise RuntimeError("Injected daemon-reload failure")
        for u,orig in m.COMMANDS.items():
            exists=(self.root/f"{u}.d"/m.NAME).is_file()
            if exists:assert (self.root/f"{u}.d"/m.NAME).read_bytes()==m.dropin(u)
            x=self.snapshot["services"][u]
            x["ExecStart"]=represented(m.WRAPPER+orig if exists else orig)
            old=f"{m.SYSTEMD}/{u}.d/other.conf" if "other.conf" in x["DropInPaths"] else ""
            x["DropInPaths"]=" ".join(filter(None,[old,str(m.SYSTEMD/f"{u}.d"/m.NAME) if exists else ""]))
        if self.race and self.reloads==1:self.snapshot["services"][m.SUPPLIER]["ExecMainStartTimestampMonotonic"]="22"
    def canary(self,s):
        self.cans+=1
        if self.cans==self.fail_canary:raise RuntimeError("Injected failed shared canary")
        m.probe(self.lock,s["lock"],[[],[]])
class Tests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.fx=Fixture(pathlib.Path(self.tmp.name))
    def no_dropins(self):
        for u in m.COMMANDS:self.assertFalse((self.fx.root/f"{u}.d"/m.NAME).exists())
    def test_exact_wrappers_match_proposed_contract(self):
        self.assertIn(b"flock --shared --no-fork --wait 15 ",m.dropin(m.SUPPLIER))
        for u,cmd in m.COMMANDS.items():
            self.assertTrue(m.dropin(u).endswith((" ".join(cmd)+"\n").encode()))
    def test_success_preserves_commands_timers_existing_dropin(self):
        u=m.SUPPLIER;p=self.fx.root/f"{u}.d";p.mkdir(mode=0o755);(p/"other.conf").write_bytes(b"untouched")
        self.fx.snapshot["services"][u]["DropInPaths"]=f"{m.SYSTEMD}/{u}.d/other.conf"
        before=self.fx.observe()
        self.assertEqual(m.bootstrap(self.fx),"INTERLOCK_BOOTSTRAP_PASS")
        self.assertEqual(self.fx.reloads,1);self.assertEqual(self.fx.cans,2)
        self.assertEqual((p/"other.conf").read_bytes(),b"untouched")
        m.compare(before,self.fx.observe(),self.fx.now(),True)
        for u in m.COMMANDS:self.assertEqual((self.fx.root/f"{u}.d"/m.NAME).read_bytes(),m.dropin(u))
    def test_busy_or_unverified_refuses_before_write(self):
        for key,value in (("ActiveState","active"),("MainPID","123"),("User",""),("DynamicUser","yes"),
                          ("RootImage","/other"),("ExecStart",represented(("/usr/bin/other",)))):
            old=self.fx.snapshot["services"][m.SUPPLIER][key];self.fx.snapshot["services"][m.SUPPLIER][key]=value
            with self.assertRaises(m.Refused):m.bootstrap(self.fx)
            self.fx.snapshot["services"][m.SUPPLIER][key]=old;self.no_dropins()
        self.assertEqual(self.fx.reloads,0)
    def test_near_timer_and_inode_mismatch_refuse(self):
        timer=next(iter(m.TIMERS));t=self.fx.snapshot["timers"][timer];t["NextEpoch"]=self.fx.now()+299
        with self.assertRaisesRegex(m.Refused,"TIMER_WINDOW_TOO_CLOSE"):m.bootstrap(self.fx)
        t["NextEpoch"]=self.fx.now()+1200
        self.fx.snapshot["services"][m.TRANSLATION]["LockUserIdentity"]=(0,0)
        with self.assertRaisesRegex(m.Refused,"LOCK_USER_INODE_MISMATCH"):m.bootstrap(self.fx)
        self.no_dropins()
    def test_rollback_on_reload_and_postcanary_failures(self):
        for phase in ("reload","canary"):
            with tempfile.TemporaryDirectory() as tmp:
                f=Fixture(pathlib.Path(tmp));before=f.observe()
                if phase=="reload":f.fail_reload=1
                else:f.fail_canary=2
                with self.assertRaisesRegex(m.Refused,"BOOTSTRAP_ROLLBACK_PASS"):m.bootstrap(f)
                self.assertEqual(f.observe(),before);self.assertEqual(list(f.root.iterdir()),[])
    def test_partial_write_rollback_does_not_remove_other_artifact(self):
        p=self.fx.root/f"{m.TRANSLATION}.d";p.mkdir(mode=0o755)
        unrelated=p/("."+m.NAME+".part");unrelated.write_bytes(b"already here")
        with self.assertRaisesRegex(m.Refused,"BOOTSTRAP_ROLLBACK_PASS"):m.bootstrap(self.fx)
        self.assertEqual(unrelated.read_bytes(),b"already here");self.no_dropins()
    def test_invocation_change_never_claims_full_rollback(self):
        self.fx.race=True
        with self.assertRaisesRegex(m.Refused,"ROLLBACK_REQUIRES_OPERATOR_INSPECTION"):m.bootstrap(self.fx)
        self.no_dropins()
    def test_pending_job_refused(self):
        self.fx.snapshot["jobs"]=(m.SUPPLIER,)
        with self.assertRaisesRegex(m.Refused,"PENDING_JOB"):m.bootstrap(self.fx)
        self.no_dropins()
    def test_jitter_bounds_and_no_timer_changes(self):
        before=self.fx.observe();after=copy.deepcopy(before);t=next(iter(m.TIMERS))
        after["timers"][t]["NextEpoch"]+=180;m.compare(before,after,self.fx.now(),False)
        after["timers"][t]["NextEpoch"]+=1
        with self.assertRaisesRegex(m.Refused,"NEXT_TRIGGER_CHANGED"):m.compare(before,after,self.fx.now(),False)
        after=copy.deepcopy(before);after["timers"][t]["TimersCalendar"]="new"
        with self.assertRaisesRegex(m.Refused,"TIMER_CALENDAR_UNVERIFIED|TIMER_CALENDAR_CHANGED"):m.compare(before,after,self.fx.now(),False)
    def test_duration_and_multi_exec_fail_closed(self):
        self.assertEqual(m.duration("1min 30s"),90)
        self.assertEqual(m.duration("0"),0)
        for s in ("infinity","n/a","3foo","2min bogus"):
            with self.assertRaises(m.Refused):m.duration(s)
        a=represented(m.COMMANDS[m.SUPPLIER])
        with self.assertRaises(m.Refused):m.argv(a+" "+a)
    def test_systemd_analyze_verifies_exact_dropins_offline(self):
        with tempfile.TemporaryDirectory() as tmp:
            r=pathlib.Path(tmp);files=[]
            for u in m.COMMANDS:
                f=r/u;f.write_bytes(b"[Unit]\nDescription=Interlock offline fixture\n[Service]\nType=oneshot\nExecStart=/usr/bin/true\n")
                d=r/(u+".d");d.mkdir();(d/m.NAME).write_bytes(m.dropin(u));files.append(str(f))
            result=subprocess.run(["/usr/bin/systemd-analyze","verify","--man=no",*files],capture_output=True,timeout=15)
            self.assertEqual(result.returncode,0,result.stderr.decode())
    def test_real_native_lock_with_two_shared_canaries(self):
        m.probe(self.fx.lock,self.fx.snapshot["lock"],[[],[]])
        self.assertEqual(m.ident(self.fx.lock),self.fx.snapshot["lock"])
if __name__=="__main__":unittest.main()
