"""Offline examples; fixtures only, never production approvals."""
import copy
import importlib.util
import pathlib
import unittest

path = pathlib.Path(__file__).with_name("supplier_sync_plan.py")
spec = importlib.util.spec_from_file_location("supplier_plan", path)
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)


class Contract(unittest.TestCase):
    def setUp(self):
        a,b,c,d,e,f=(str(i)*40 for i in range(1,7))
        self.p=dict(schema=1,kind="supplier-selector-only",repository="martaxi-boss/Sexshop",
                    baseline=a,previous_rollback=b,source_commit=c,pr_head=d,source_pr=15,
                    before_blob=e,after_blob=f,paths=list(m.PATHS),provider_requests_extra=0,
                    change_timer=False,change_overlay=False,change_selection_policy=False)
        def run(i,n):return dict(id=i,name=n,event="push",head_sha=c,branch="main",result="success")
        self.e=dict(source_main=c,source_pr=15,source_pr_head=d,source_pr_merge=c,source_pr_base="main",
                    source_main_protected=True,live=a,live_rollback=b,live_sync_blob=e,new_sync_blob=f,
                    changed_paths=list(m.PATHS),main_build=run(81,"Sevelora - verificacao da branch principal"),
                    main_browser=run(82,"Sevelora - QA browser ViveLaVita isolada"))

    def test_policy_requires_separate_explicit_scope(self):
        plan=dict(self.p,kind="supplier-policy-only",paths=list(m.POLICY_PATHS),change_selection_policy=True)
        proof=dict(self.e,changed_paths=list(m.POLICY_PATHS))
        self.assertTrue(m.validate_plan(plan,proof,policy_only=True))
        with self.assertRaises(ValueError):m.validate_plan(plan,proof)
        with self.assertRaises(ValueError):m.validate_plan(self.p,self.e,policy_only=True)
        with self.assertRaises(ValueError):m.validate_plan(plan,self.e,policy_only=True)
        for k in ("change_overlay","change_timer","provider_requests_extra"):
            with self.assertRaises(ValueError):m.validate_plan({**plan,k:True},proof,policy_only=True)

    def test_exact_receipts(self):
        self.assertTrue(m.validate_plan(self.p,self.e))

    def test_refuse_plan_changes(self):
        for k,v in (("provider_requests_extra",1),("provider_requests_extra",False),
                    ("change_overlay",True),("change_timer",1),("change_selection_policy",True),
                    ("paths",list(m.PATHS)+["scripts/vivelavita-selection-policy.mjs"]),
                    ("kind","seo-release"),("baseline",self.p["previous_rollback"]),
                    ("before_blob",self.p["after_blob"]),("schema",True)):
            with self.subTest(k=k,v=v),self.assertRaises(ValueError):m.validate_plan({**self.p,k:v},self.e)

    def test_refuse_evidence_mismatch(self):
        for k,v in (("live","9"*40),("live_rollback","7"*40),("source_pr",False),
                    ("source_main_protected",False),("changed_paths",["scripts/sync-vivelavita.mjs"]),
                    ("source_pr_base","staging"),("new_sync_blob","f"*40)):
            with self.subTest(k=k),self.assertRaises(ValueError):m.validate_plan(self.p,{**self.e,k:v})

    def test_refuse_unrelated_or_stale_ci(self):
        for k,v in (("id",81),("result","in_progress"),("head_sha",self.p["pr_head"]),("event","pull_request"),
                    ("branch","dev"),("name","arbitrary")):
            snapshot=copy.deepcopy(self.e);snapshot["main_browser"][k]=v
            with self.subTest(k=k),self.assertRaises(ValueError):m.validate_plan(self.p,snapshot)


if __name__=="__main__":
    unittest.main()
