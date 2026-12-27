"""Real filesystem rehearsal of the parked supplier release adapter (synthetic only)."""
import dataclasses, hashlib, importlib.util, json, os, pathlib, sys, tempfile, unittest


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
        self.ticket=tx.Ticket("d"*64,self.o,self.target);self.gate=False;self.healthy=True;self.fail=None
        st=self.r/".incoming"/("selector-"+self.ticket.digest)
        self.stage=st
        for d in (self.r/"infra",self.r/"scripts",self.r/"releases"/self.a,self.r/"releases"/self.b,st/"release"):
            d.mkdir(parents=True,exist_ok=True)
        for directory,data in ((self.r/"releases"/self.a,self.before),(self.r/"releases"/self.b,b"prev"),(st/"release",self.after)):
            (directory/"ops").mkdir();(directory/"ops"/fs.OPS).write_bytes(data)
            (directory/"app").mkdir();(directory/"app"/"app.bin").write_bytes(b"same-app")
        (self.r/"scripts"/fs.OPS).write_bytes(self.before)
        (self.r/"infra"/".supplier-alignment.lock").touch()
        (self.r/"infra"/"previous-release.txt").write_text("releases/"+self.b+"/app\n")
        (st/"approval.json").write_text("fixture only");(st/"approval.json").chmod(0o600)
        (self.r/"current").symlink_to("releases/"+self.a+"/app")
        self.data=self.o.data()
        def stagecheck(o,n,t):
            return fs.fingerprint(o/"app"/"app.bin")==fs.fingerprint(n/"app"/"app.bin")
        self.io=fs.Files(self.r,self.ticket,tx.Snapshot,approved=lambda m,t:m.read_text()=="fixture only" and self.gate,
                         shared_guard=lambda _:self.gate,health=lambda t,restored:self.healthy or restored,
                         operational=lambda a:self.data,verify_stage=stagecheck)
    def test_idle_without_shared_gate_cannot_modify_files(self):
        with self.assertRaisesRegex(tx.Blocked,"interlock"):tx.commit(self.io,self.ticket)
        self.assertEqual(self.io.state(),self.o)
    def test_staged_tamper_aborts_before_mutation(self):
        self.gate=True;(self.stage/"release"/"app"/"app.bin").write_bytes(b"changed")
        with self.assertRaisesRegex(ValueError,"staged_release"):tx.commit(self.io,self.ticket)
        self.assertEqual(self.io.state(),self.o);self.assertIsNone(self.io.journal())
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
