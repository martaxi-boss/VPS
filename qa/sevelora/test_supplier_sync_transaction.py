"""Independent synthetic failure and interruption rehearsal, no host access."""
import contextlib
import dataclasses
import importlib.util
import pathlib
import sys
import unittest

path=pathlib.Path(__file__).with_name("supplier_sync_transaction.py")
spec=importlib.util.spec_from_file_location("supplier_tx",path)
tx=importlib.util.module_from_spec(spec);sys.modules[spec.name]=tx;spec.loader.exec_module(tx)
old=tx.Snapshot("old","reserve","old-blob","app-bytes","timer","current-catalog","current-overlay","service")
new=dataclasses.replace(old,active="new",rollback="old",selector="new-blob")
ticket=tx.Ticket("a"*64,old,new)


class Estate:
    def __init__(self):
        self.live=old;self.log=None;self.guard=True;self.approved=True;self.owned=False
        self.fail=None;self.crash=None;self.bad_health=False;self.race=None;self.log_clear_crash=False
        self.actions=[];self.reviews=0
    @contextlib.contextmanager
    def exclusive(self):
        if self.owned:raise tx.Blocked("locked")
        self.owned=True
        try:yield
        finally:self.owned=False
    def holds_shared_sync_gate(self):return self.guard and self.owned
    def verify_receipts(self,t):return self.approved
    def journal(self):return self.log
    def state(self):return self.live
    def advance(self,d,p,i):
        if self.log is not None and self.log["digest"]!=d:raise tx.Blocked("foreign_journal")
        self.log=dict(digest=d,phase=p,index=i)
    def clear_journal(self,d):
        assert self.log["digest"]==d
        if self.log_clear_crash:raise KeyboardInterrupt
        self.log=None
    def check_staging(self,t):self.reviews+=1
    def apply(self,step,t):
        self.actions.append(step)
        if step=="install_selector":self.live=dataclasses.replace(self.live,selector=t.new.selector)
        if step=="activate_release":self.live=dataclasses.replace(self.live,active=t.new.active)
        if step=="record_previous":self.live=dataclasses.replace(self.live,rollback=t.new.rollback)
        if step==self.race:self.live=dataclasses.replace(self.live,catalog="new-nightly-catalog")
        if step==self.crash:raise KeyboardInterrupt
        if step==self.fail:raise ValueError("injected")
    def rollback_controls(self,t):
        self.live=dataclasses.replace(self.live,active=t.old.active,rollback=t.old.rollback,selector=t.old.selector)
    def verify_health(self,t,*,restored):
        if not restored and self.bad_health:raise ValueError("invalid postcheck")


class Rehearsal(unittest.TestCase):
    def test_preflight_has_no_side_effects_and_commit(self):
        a=Estate();self.assertEqual(tx.preflight(a,ticket),"ready");self.assertIsNone(a.log);self.assertEqual(a.actions,[])
        self.assertEqual(tx.commit(a,ticket),"committed");self.assertEqual(a.live,new);self.assertIsNone(a.log)
        self.assertEqual(tuple(a.actions),tx.STEPS)
    def test_approval_and_mutual_exclusion_fail_closed(self):
        for flag in ("guard","approved"):
            a=Estate();setattr(a,flag,False)
            with self.assertRaises(tx.Blocked):tx.commit(a,ticket)
            self.assertEqual(a.actions,[]);self.assertIsNone(a.log);self.assertEqual(a.live,old)
    def test_failure_after_every_boundary(self):
        for step in tx.STEPS:
            with self.subTest(step=step):
                a=Estate();a.fail=step
                with self.assertRaises(ValueError):tx.commit(a,ticket)
                self.assertEqual(a.live,old);self.assertIsNone(a.log)
    def test_interruption_after_every_boundary(self):
        for step in tx.STEPS:
            with self.subTest(step=step):
                a=Estate();a.crash=step
                with self.assertRaises(KeyboardInterrupt):tx.commit(a,ticket)
                with self.assertRaisesRegex(tx.Blocked,"recovery_required"):tx.commit(a,ticket)
                self.assertEqual(tx.recover(a,ticket),"restored")
                self.assertEqual(a.live,old);self.assertIsNone(a.log)
    def test_postcommit_interruption_does_not_revert(self):
        a=Estate();a.log_clear_crash=True
        with self.assertRaises(KeyboardInterrupt):tx.commit(a,ticket)
        self.assertEqual(a.live,new);a.log_clear_crash=False
        self.assertEqual(tx.recover(a,ticket),"committed");self.assertEqual(a.live,new)
    def test_failed_live_verification_reverts(self):
        a=Estate();a.bad_health=True
        with self.assertRaises(ValueError):tx.commit(a,ticket)
        self.assertEqual(a.live,old);self.assertIsNone(a.log)
    def test_never_rewind_new_catalogue(self):
        a=Estate();a.race="install_selector"
        with self.assertRaisesRegex(tx.Blocked,"operational_data_changed"):tx.commit(a,ticket)
        self.assertEqual(a.live,dataclasses.replace(old,catalog="new-nightly-catalog"))
    def test_reject_stale_baseline_or_foreign_journal(self):
        a=Estate();a.live=dataclasses.replace(old,overlay="newer")
        with self.assertRaisesRegex(tx.Blocked,"baseline_changed"):tx.commit(a,ticket)
        a=Estate();a.advance("b"*64,"apply",3)
        with self.assertRaisesRegex(tx.Blocked,"unknown_recovery_record"):tx.recover(a,ticket)
        self.assertEqual(a.live,old);self.assertEqual(a.actions,[])
    def test_never_overwrite_another_release_during_recovery(self):
        a=Estate();a.crash="install_selector"
        with self.assertRaises(KeyboardInterrupt):tx.commit(a,ticket)
        a.live=dataclasses.replace(a.live,active="unknown-release")
        with self.assertRaisesRegex(tx.Blocked,"foreign_control_identity"):tx.recover(a,ticket)
        self.assertIsNotNone(a.log);self.assertEqual(a.live.active,"unknown-release")
    def test_operational_mutation_not_a_supplier_release(self):
        a=Estate()
        with self.assertRaisesRegex(tx.Blocked,"non_selector_change"):
            tx.commit(a,dataclasses.replace(ticket,new=dataclasses.replace(new,timer="different")))
        self.assertEqual(a.actions,[])

if __name__=="__main__":unittest.main()
