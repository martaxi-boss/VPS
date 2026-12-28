"""Real filesystem rehearsal of the parked supplier release adapter (synthetic only)."""
import dataclasses, hashlib, importlib.util, json, os, pathlib, subprocess, sys, tempfile, unittest


def module(name):
    p=pathlib.Path(__file__).with_name(name+".py")
    spec=importlib.util.spec_from_file_location(name,p);m=importlib.util.module_from_spec(spec)
    sys.modules[spec.name]=m;spec.loader.exec_module(m);return m

tx=module("supplier_sync_transaction");fs=module("supplier_sync_files")
sha=lambda b:hashlib.sha256(b).hexdigest()


class TransactionFiles(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup);self.r=pathlib.Path(self.tmp.name).resolve()
        self.a,self.b,self.n=("1"*40,"2"*40,"3"*40);self.before=b"old synthetic";self.after=b"new synthetic"
        self.o=tx.Snapshot(self.a,self.b,sha(self.before),"same-app","same-timer","cat-a","overlay-a","same-service")
        self.target=dataclasses.replace(self.o,active=self.n,rollback=self.a,selector=sha(self.after))
        self.ticket=tx.Ticket("d"*64,self.o,self.target);self.gate=False;self.healthy=True
        st=self.r/".incoming"/("selector-"+self.ticket.digest)
        self.stage=st
        for d in (self.r/"infra",self.r/"scripts",self.r/"releases"/self.a,self.r/"releases"/self.b,st/"release"):
            d.mkdir(parents=True,exist_ok=True)
        for directory,data in ((self.r/"releases"/self.a,self.before),(self.r/"releases"/self.b,b"prev"),(st/"release",self.after)):
            (directory/"ops").mkdir();(directory/"ops"/fs.OPS).write_bytes(data)
            for name in ("parse-csv.mjs","vivelavita-selection.json","check-vivelavita-health.mjs","vivelavita-selection-policy.mjs","sexshop-vivelavita-sync.timer"):
                (directory/"ops"/name).write_text("unchanged")
            (directory/"app").mkdir();(directory/"app"/"app.bin").write_bytes(b"same-app")
        (self.r/"scripts"/fs.OPS).write_bytes(self.before)
        (self.r/"infra"/".supplier-alignment.lock").touch()
        (self.r/"infra"/"previous-release.txt").write_text("releases/"+self.b+"/app\n")
        (st/"approval.json").write_text("fixture only");(st/"approval.json").chmod(0o600)
        (self.r/"current").symlink_to("releases/"+self.a+"/app")
        self.o=dataclasses.replace(self.o,app=fs.tree_digest(self.r/"releases"/self.a/"app"))
        self.target=dataclasses.replace(self.target,app=self.o.app);self.ticket=tx.Ticket(self.ticket.digest,self.o,self.target)
        self.data=self.o.data()
        stagecheck=fs.identical_stage
        self.io=fs.Files(self.r,self.ticket,tx.Snapshot,approved=lambda m,t:m.read_text()=="fixture only" and self.gate,
                         shared_guard=lambda _:self.gate,health=lambda t,restored:self.healthy or restored,
                         operational=lambda a:self.data,verify_stage=stagecheck)
    def test_idle_without_shared_gate_cannot_modify_files(self):
        with self.assertRaisesRegex(tx.Blocked,"interlock"):tx.commit(self.io,self.ticket)
        self.assertEqual(self.io.state(),self.o)
    def test_staged_tamper_aborts_before_mutation(self):
        self.gate=True;(self.stage/"release"/"app"/"app.bin").write_bytes(b"changed")
        with self.assertRaisesRegex(ValueError,"application_bytes_changed"):tx.commit(self.io,self.ticket)
        self.assertEqual(self.io.state(),self.o);self.assertIsNone(self.io.journal())
    def test_refuse_new_external_symlink_even_if_baseline_matches(self):
        for d in (self.stage/"release",self.r/"releases"/self.a):
            (d/"app"/"untrusted").symlink_to("/etc")
        self.gate=True
        with self.assertRaisesRegex(ValueError,"external_link_in_release"):tx.commit(self.io,self.ticket)
        self.assertIsNone(self.io.journal())
    def test_refuse_modified_nonselector_ops_and_mode(self):
        self.gate=True
        f=self.stage/"release"/"ops"/"parse-csv.mjs";f.write_text("changed")
        with self.assertRaisesRegex(ValueError,"nonselector_operation_changed"):tx.commit(self.io,self.ticket)
        f.write_text("unchanged");f.chmod(0o600)
        with self.assertRaisesRegex(ValueError,"mode_changed"):tx.commit(self.io,self.ticket)
        self.assertEqual(self.io.state(),self.o)
    def test_proposed_daemon_wrapper_with_actual_util_linux(self):
        import shutil
        binary=shutil.which("flock");self.assertIsNotNone(binary)
        template=pathlib.Path(__file__).with_name("supplier_sync_shared_lock.conf.example").read_text()
        expected="/usr/bin/flock --shared --no-fork --wait 15 /srv/projects/Sexshop/infra/.supplier-alignment.lock /srv/projects/Sexshop/runtimes/node26/node /srv/projects/Sexshop/scripts/sync-vivelavita.mjs"
        rows=template.splitlines();self.assertEqual(rows[rows.index("ExecStart=")+1],"ExecStart="+expected)
        child="import sys; print('ready',flush=True); sys.stdin.readline()"
        self.gate=True
        with subprocess.Popen([binary,"--shared","--no-fork","--wait","15",str(self.io.lock),sys.executable,"-c",child],
                              stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True) as proc:
            try:
                self.assertEqual(proc.stdout.readline().strip(),"ready")
                with self.assertRaises(BlockingIOError):tx.preflight(self.io,self.ticket)
                self.assertIsNone(self.io.journal())
            finally:proc.stdin.close();proc.wait(timeout=3)
        with self.io.exclusive():
            result=subprocess.run([binary,"--shared","--no-fork","--nonblock","-E","73",str(self.io.lock),
                                   sys.executable,"-c","raise SystemExit(17)"],check=False)
            self.assertEqual(result.returncode,73)
    def test_localization_peer_prevents_release_even_after_supplier_exits(self):
        # The supplier's systemd OnSuccess starts a different process. Its
        # shared lease cannot cover the following job or the hourly retry.
        import contextlib
        import select
        import shlex
        files = pathlib.Path(__file__).parent
        names = ("supplier_sync_shared_lock.conf.example", "supplier_sync_localization_lock.conf.example")
        pair = []
        for name in names:
            lines = (files / name).read_text().splitlines()
            command = shlex.split(lines[lines.index("ExecStart=")+1].removeprefix("ExecStart="))
            self.assertEqual(command[:6],["/usr/bin/flock","--shared","--no-fork","--wait","15",
                                         "/srv/projects/Sexshop/infra/.supplier-alignment.lock"])
            pair.append(command)
        self.assertEqual(pair[1][6:],["/usr/bin/python3",
                                      "/srv/projects/Sexshop/.private/google-localization-runtime/sevelora-google-daily.py"])
        self.gate=True
        child="import sys; print('lease',flush=True); sys.stdin.readline()"
        with contextlib.ExitStack() as stack:
            holders=[]
            for cmd in pair:
                p=subprocess.Popen(cmd[:5]+[str(self.io.lock),sys.executable,"-c",child],
                                   stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True)
                def finish(proc=p):
                    if not proc.stdin.closed:proc.stdin.close()
                    try:proc.wait(timeout=3)
                    except subprocess.TimeoutExpired:proc.kill();proc.wait(timeout=3)
                    proc.stdout.close()
                stack.callback(finish)
                self.assertTrue(select.select([p.stdout],[],[],3)[0]);self.assertEqual(p.stdout.readline().strip(),"lease")
                holders.append(p)
            holders[0].stdin.close();holders[0].wait(timeout=3)
            with self.assertRaises(BlockingIOError):tx.preflight(self.io,self.ticket)
            self.assertEqual(self.io.state(),self.o);self.assertIsNone(self.io.journal())
        self.assertEqual(tx.preflight(self.io,self.ticket),"ready")
        with self.io.exclusive():
            for cmd in pair:
                # A child would return 17. On lease conflict it must never run.
                result=subprocess.run(cmd[:3]+["--nonblock","-E","73",str(self.io.lock),
                                      sys.executable,"-c","raise SystemExit(17)"],check=False)
                self.assertEqual(result.returncode,73)
    def test_native_shared_lease_blocks_separate_process(self):
        self.gate=True
        child="import fcntl,sys; f=open(sys.argv[1],'rb'); fcntl.flock(f,fcntl.LOCK_SH); print('ready',flush=True); sys.stdin.readline()"
        with subprocess.Popen([sys.executable,"-c",child,str(self.io.lock)],stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True) as proc:
            try:
                self.assertEqual(proc.stdout.readline().strip(),"ready")
                with self.assertRaises(BlockingIOError):tx.commit(self.io,self.ticket)
                self.assertIsNone(self.io.journal());self.assertEqual(self.io.state(),self.o)
            finally:proc.stdin.close();proc.wait(timeout=5)
        self.assertEqual(tx.preflight(self.io,self.ticket),"ready")
    def test_native_commit_and_readback(self):
        self.gate=True;self.assertEqual(tx.preflight(self.io,self.ticket),"ready")
        self.assertEqual(tx.commit(self.io,self.ticket),"committed");self.assertIsNone(self.io.journal())
        self.assertEqual(self.io.state(),self.target);self.assertTrue((self.stage/"held-rollback").is_dir())
        self.assertEqual((self.r/"releases"/self.a/"ops"/fs.OPS).read_bytes(),self.before)
    def test_rollback_restores_both_real_pointers_and_bytes(self):
        self.gate=True;self.healthy=False
        with self.assertRaisesRegex(ValueError,"health_refused"):tx.commit(self.io,self.ticket)
        self.assertEqual(self.io.state(),self.o);self.assertIsNone(self.io.journal())
        self.assertEqual({p.name for p in (self.r/"releases").iterdir()},{self.a,self.b})
        self.assertTrue((self.stage/"release").is_dir())
    def test_real_recovery_after_interruption(self):
        self.gate=True;apply=self.io.apply
        def crash(step,t):
            apply(step,t)
            if step=="activate_release":raise KeyboardInterrupt
        self.io.apply=crash
        with self.assertRaises(KeyboardInterrupt):tx.commit(self.io,self.ticket)
        self.assertIsNotNone(self.io.journal());self.io.apply=apply
        self.assertEqual(tx.recover(self.io,self.ticket),"restored")
        self.assertIsNone(self.io.journal());self.assertEqual(self.io.state(),self.o)
    def test_refuse_substituted_staging_link(self):
        self.gate=True
        f=self.stage/"release"/"ops"/fs.OPS;f.unlink();f.symlink_to(self.r/"scripts"/fs.OPS)
        with self.assertRaisesRegex(ValueError,"unsafe_regular_file"):tx.commit(self.io,self.ticket)
        self.assertEqual(self.io.state(),self.o)
    def test_unknown_release_rejected(self):
        self.gate=True;(self.r/"releases"/("4"*40)).mkdir()
        with self.assertRaisesRegex(ValueError,"unexpected_releases"):tx.commit(self.io,self.ticket)
        self.assertEqual(self.io.state(),self.o)
    def test_concurrent_operational_lease_fails(self):
        self.gate=True
        with self.io.exclusive():
            with self.assertRaisesRegex(ValueError,"recursive_lock"):tx.commit(self.io,self.ticket)
        self.assertEqual(self.io.state(),self.o)

if __name__=="__main__":unittest.main()
