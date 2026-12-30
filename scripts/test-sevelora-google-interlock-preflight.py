#!/usr/bin/env python3
"""Read-only preflight with fixtures, no VPS or private data."""
import copy, importlib.util, json, pathlib, time, unittest
from unittest.mock import patch
spec=importlib.util.spec_from_file_location("preflight",pathlib.Path(__file__).with_name("sevelora-google-interlock-preflight.py"));m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
class Test(unittest.TestCase):
    def setUp(self):
        self.fingerprint=(11,22,0,0,0o644)
        self.lock={k:True for k in ("exists","regular_nonlink","parent_root_and_safe","owner_safe","mode_safe","ubuntu_readable","same_inode","unchanged_during_check")}
        self.metadata={}
        for u,cmd in m.COMMANDS.items():
            s={k:"" for k in m.SERVICE_PROPERTIES}
            s.update(Id=u,LoadState="loaded",ActiveState="inactive",SubState="dead",Result="success",NeedDaemonReload="no",
                     MainPID="0",ControlPID="0",ExecMainPID="0",ExecMainStartTimestampMonotonic="9",
                     ExecMainExitTimestampMonotonic="10",InvocationID="a",
                     ExecStart="{ path="+cmd[0]+" ; argv[]="+" ".join(cmd)+" ; ignore_errors=no ; status=0/0 }",
                     User="ubuntu",Group="ubuntu",Type="oneshot",TimeoutStartUSec="2min",FragmentPath="/run/not-output-secret",
                     DynamicUser="no",ProtectSystem="strict",NoNewPrivileges="yes",OnSuccess=m.TRANSLATION if u==m.SUPPLIER else "")
            self.metadata[u]=s
        for t,u in m.TIMERS.items():
            self.metadata[t]={**{k:"" for k in m.TIMER_PROPERTIES},"Id":t,"LoadState":"loaded","ActiveState":"active",
                "SubState":"waiting","UnitFileState":"enabled","Unit":u,"TimersCalendar":"{ OnCalendar=*-*-* *:00:00 ; next_elapse=fixture }" if u==m.TRANSLATION else "{ OnCalendar=*-*-* 00:00:00 Europe/Lisbon ; next_elapse=fixture }",
                "Persistent":"yes","AccuracyUSec":"1min","RandomizedDelayUSec":"2min","NextElapseUSecRealtime":"test-next"}
        self.next=int(time.time())+1200;self.jobs=""
    def props(self,u,fields):return copy.deepcopy(self.metadata[u])
    def fake_run(self,args,timeout=10):
        if args[:2]==["/usr/bin/date","-d"]:return str(self.next)
        if args[:2]==["/usr/bin/systemctl","list-jobs"]:return self.jobs
        raise AssertionError("Unexpected command")
    def collect(self):
        with patch.object(m.os,"geteuid",return_value=0),patch.object(m,"lock_status",return_value=(self.lock,self.fingerprint)),patch.object(m,"props",side_effect=self.props),patch.object(m,"run",side_effect=self.fake_run),patch.object(m.os.path,"lexists",return_value=False):
            return m.collect()
    def test_ready_and_no_raw_paths(self):
        d=self.collect();self.assertTrue(d["bootstrap_ready_at_observation"]); self.assertFalse(d["mutation"]);self.assertFalse(d["lock_acquired"])
        raw=json.dumps(d);self.assertNotIn("/srv/",raw);self.assertNotIn("not-output-secret",raw);self.assertNotIn(str(self.fingerprint),raw)
        self.assertIn("exact_original_command",raw)
    def test_missing_lock_keeps_service_timer_evidence(self):
        self.lock["exists"]=False;self.fingerprint=None
        d=self.collect();self.assertFalse(d["bootstrap_ready_at_observation"]);self.assertEqual(d["reason"],"LOCK_PRECONDITION_FAILED")
        self.assertTrue(d["services"]["supplier"]["exact_original_command"]);self.assertTrue(d["timers"]["retry"]["calendar_matches"])
    def test_near_timer_and_job(self):
        self.next=int(time.time())+40
        self.assertEqual(self.collect()["reason"],"TIMER_WINDOW_TOO_CLOSE")
        self.next=int(time.time())+1200;self.jobs="1 "+m.SUPPLIER+" start running"
        self.assertEqual(self.collect()["reason"],"UNEXPECTED_UNITS_OR_PENDING_JOB")
    def test_effective_execstart_mismatch(self):
        self.metadata[m.SUPPLIER]["ExecStart"]="{ path=/x ; argv[]=/x ; ignore_errors=no ; status=0/0 }"
        d=self.collect();self.assertEqual(d["reason"],"EXECSTART_MISMATCH");self.assertFalse(d["services"]["supplier"]["exact_original_command"])
if __name__=="__main__":unittest.main()
