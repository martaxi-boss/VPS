"""Offline tests of the exact small Python receipt embedded in the inspect job.

Only this local code is extracted; no SSH, systemd daemon, provider or real
catalogue is accessed. In particular a logged result must never echo raw
unit output, file contents, paths, or exception messages.
"""
import contextlib
import hashlib
import io
import json
from pathlib import Path
import re
import tempfile
import textwrap
import types
import unittest
from unittest.mock import patch

WORKFLOW = Path(__file__).resolve().parents[2] / ".github/workflows/sevelora-vivelavita-inspect.yml"
TEXT = WORKFLOW.read_text()
BLOCK = re.search(r'''(?ms)^ +python3 - "\$ROOT" <<'PYRETRY'\n(.*?)^ +PYRETRY$''', TEXT)
# Use an exact raw pattern; the terminal block appears only once.
assert BLOCK, "missing receipt"
PROBE = types.ModuleType("offline_retry_receipt")
exec(compile(textwrap.dedent(BLOCK.group(1)), "synthetic_retry_receipt", "exec"), PROBE.__dict__)
P = PROBE


def fixtures():
    timer = {"LoadState":"loaded","ActiveState":"active","UnitFileState":"enabled",
             "TimersCalendar":"{ OnCalendar=*-*-* *:00:00 ; next_elapse=Mon 2026-12-28 01:00:00 UTC }",
             "LastTriggerUSec":"Mon 2026-12-28 00:00:25 UTC",
             "NextElapseUSecRealtime":"Mon 2026-12-28 01:00:00 UTC"}
    service = {"LoadState":"loaded","ActiveState":"inactive","Result":"success",
               "ExecMainStartTimestamp":"Mon 2026-12-28 00:00:25 UTC",
               "ExecMainExitTimestamp":"Mon 2026-12-28 00:00:32 UTC"}
    return timer,service


class Receipt(unittest.TestCase):
    def collect(self,timer,service,counts=lambda root:{"state":"stored_queue_same_source"}):
        return P.collect(Path("/fictional-root"),probe=lambda unit,fields:timer if unit==P.TIMER_UNIT else service,
                         read_counts=counts)

    def test_real_completion_and_hourly_state(self):
        r=self.collect(*fixtures())
        self.assertEqual(r["timer"],{"loaded":"loaded","active_state":"active","enabled_state":"enabled",
                   "hourly_calendar_observed":True,"last_trigger_utc":"2026-12-28T00:00:25+00:00",
                   "next_elapse_utc":"2026-12-28T01:00:00+00:00"})
        self.assertTrue(r["service"]["last_completion_observed"])
        self.assertEqual(r["service"]["last_result"],"success")
        self.assertEqual(r["service"]["last_end_utc"],"2026-12-28T00:00:32+00:00")

    def test_running_never_claims_old_success(self):
        timer,service=fixtures();service["ActiveState"]="activating"
        out=self.collect(timer,service,lambda root:self.fail("must not read queue during update"))
        self.assertIsNone(out["service"]["last_result"])
        self.assertEqual(out["queue"],{"state":"inconclusive"})

    def test_no_invocation_or_local_time_not_confirmed(self):
        timer,service=fixtures();service["ExecMainStartTimestamp"]="n/a"
        timer["NextElapseUSecRealtime"]="Mon 2026-12-28 01:00:00 CET"
        out=self.collect(timer,service)
        self.assertIsNone(out["timer"]["next_elapse_utc"])
        self.assertFalse(out["service"]["last_completion_observed"])
        self.assertIsNone(out["service"]["last_result"])

    def test_disabled_failed_and_nonhourly_without_echo(self):
        timer,service=fixtures()
        timer["ActiveState"]="inactive";timer["UnitFileState"]="disabled";timer["TimersCalendar"]="OnCalendar=daily"
        service["ActiveState"]="failed";service["Result"]="exit-code"
        out=self.collect(timer,service)
        self.assertEqual(out["timer"]["enabled_state"],"disabled")
        self.assertFalse(out["timer"]["hourly_calendar_observed"])
        self.assertEqual(out["service"]["last_result"],"exit-code")
        timer["UnitFileState"]="/fictional-private-path"
        service["Result"]="confidential-raw-value"
        out=self.collect(timer,service)
        self.assertNotIn("fictional-private-path",json.dumps(out))
        self.assertNotIn("confidential-raw-value",json.dumps(out))
        self.assertEqual(out["timer"]["enabled_state"],"unknown")
        self.assertIsNone(out["service"]["last_result"])

    def test_unit_changes_inconclusive(self):
        t,s=fixtures()
        changed=dict(t,LastTriggerUSec="Mon 2026-12-28 01:00:25 UTC")
        values=iter([t,s,changed,s])
        r=P.collect(Path("/fictional-root"),probe=lambda *args:next(values),read_counts=lambda root:{})
        self.assertEqual(r,{"state":"inconclusive","reason":"unit_changed_during_read"})

    def test_selected_properties_only(self):
        t,_=fixtures()
        stdout="".join(k+"="+v+"\n" for k,v in t.items())
        with patch.object(P.subprocess,"run",return_value=types.SimpleNamespace(stdout=stdout)) as run:
            self.assertEqual(P.show(P.TIMER_UNIT,P.TIMER_FIELDS),t)
            args,kw=run.call_args
            self.assertEqual(args[0],["systemctl","--no-pager","show","--all",
                              *("--property="+p for p in P.TIMER_FIELDS),P.TIMER_UNIT])
            self.assertEqual(kw["env"]["TZ"],"UTC")
            self.assertTrue(kw["capture_output"])
            with self.assertRaises(ValueError):P.show(P.SERVICE_UNIT,("Environment",))
            self.assertEqual(run.call_count,1)

    def test_queue_counts_without_private_records(self):
        with tempfile.TemporaryDirectory() as path:
            root=Path(path).resolve();source=root/"data/vivelavita-catalog.json"
            queue=root/".private/google-localization/review-queue.json"
            source.parent.mkdir(parents=True);queue.parent.mkdir(parents=True)
            data={"merchantId":"vivelavita","feedId":"pt-top2000",
                  "products":[{"id":"fictional-id","name":"fictional-private-name"}]}
            raw=json.dumps(data).encode();source.write_bytes(raw)
            counts={l:{"approved":0,"missing":0,"structural_review":0,"structurally_clean":1} for l in P.LANGS}
            q={"schema":1,"production_authorized":False,"sourceCatalogSha256":hashlib.sha256(raw).hexdigest(),
               "counts":counts,"records":[{"proposedText":"fictional-private-text"} for _ in P.LANGS]}
            queue.write_text(json.dumps(q));before=(source.read_bytes(),queue.read_bytes())
            r=P.queue_counts(root)
            self.assertEqual(r,{"state":"stored_queue_same_source","products":1,"pending_pairs":4,"by_language":counts})
            self.assertEqual(before,(source.read_bytes(),queue.read_bytes()))
            self.assertNotIn("fictional",json.dumps(r))
            source.write_bytes(raw+b" ")
            with self.assertRaises(ValueError):P.queue_counts(root)
            source.write_bytes(raw)
            q["counts"]["es"]["structurally_clean"]=True
            queue.write_text(json.dumps(q))
            with self.assertRaises(ValueError):P.queue_counts(root)
            old=queue.with_name("old.json");queue.rename(old);queue.symlink_to(old)
            with self.assertRaises(ValueError):P.queue_counts(root)

    def test_queue_byte_changes_during_read_rejected(self):
        raw=json.dumps({"merchantId":"vivelavita","feedId":"pt-top2000","products":[{}]}).encode()
        qraw=json.dumps({"schema":1,"production_authorized":False,
            "sourceCatalogSha256":hashlib.sha256(raw).hexdigest(),
            "counts":{l:{"approved":1,"missing":0,"structural_review":0,"structurally_clean":0} for l in P.LANGS},
            "records":[]}).encode()
        with patch.object(P,"read_document",side_effect=[raw,qraw,raw,qraw+b" "]):
            with self.assertRaisesRegex(ValueError,"snapshot_changed"):
                P.queue_counts(Path("/fictional-root"))

    def test_no_privileged_job_on_pr(self):
        job=TEXT.split("  inspect:\n",1)[1].split("  public-completeness:\n",1)[0]
        self.assertIn("if: github.event_name != 'pull_request' &&",job)
        self.assertEqual(job.count("sshpass -e ssh -T"),1)

    def test_unavailable_queue_does_not_hide_timer(self):
        def unavailable(root):raise OSError("fictional-private-path")
        out=self.collect(*fixtures(),unavailable)
        self.assertEqual(out["queue"],{"state":"inconclusive"})
        self.assertTrue(out["timer"]["hourly_calendar_observed"])
        self.assertNotIn("fictional-private-path",json.dumps(out))

    def test_top_level_error_fixed_no_stderr_or_paths(self):
        output=io.StringIO()
        with patch.object(P.sys,"argv",["receipt","/fictional-root"]), \
             patch.object(P,"collect",side_effect=RuntimeError("fictional-private-path")), \
             contextlib.redirect_stdout(output):
            P.main()
        self.assertEqual(json.loads(output.getvalue().split("=",1)[1]),
                         {"state":"inconclusive","reason":"selected_unit_properties_unavailable_or_invalid"})


SYNC=types.ModuleType("offline_sync_history")
snippet=re.search(r"(?ms)^ +python3 - \"\$ROOT\" <<'PYSYNC'\n(.*?)^ +PYSYNC$",TEXT)
exec(compile(textwrap.dedent(snippet.group(1)), "synthetic_sync_history", "exec"),SYNC.__dict__)

class SyncHistory(unittest.TestCase):
    def setUp(self):
        self.row=dict(status="updated",added=8,removed=8,products=298,replacementCount=38,
                      sourceProducts=2000,missingSlots=2,missingByCategory={"casais":2},
                      updatedAt="2026-06-29T23:00:01.626Z",private="must-not-leak")
        self.doc={**self.row,"products":[{}]*298}
    def test_return_counts_do_not_sum_retries_or_log_unknown_fields(self):
        emit=lambda d:"SEVELORA_RETURNS="+json.dumps(d)
        record=emit({"retained":20,"seeded":16})
        lines=[record,record,emit({"retained":4,"seeded":0})]
        self.assertEqual(SYNC.return_counts(lines),dict(state="observed",checks=3,errors=0,
            peak_seeded_in_one_run=16,retained_pairs=4,seeded_pairs=0))
        self.assertEqual(SYNC.return_counts(lines+["SEVELORA_RETURNS=unavailable"])["state"],"unavailable")
        for bad in ({"retained":8,"seeded":9},{"retained":1201,"seeded":0},{"retained":2,"seeded":False},
                    {"retained":8,"seeded":1,"private":"secret"}):
            self.assertEqual(SYNC.return_counts(["private",emit(bad)]),{"state":"not_observed"})

    def test_receipt_separates_new_and_retained(self):
        row={**self.row,"allocation":{"filledByReturningOriginal":1,"private":"secret"}}
        result=SYNC.extract(["not a record",json.dumps(row)],self.doc)
        self.assertEqual(result["state"],"matches_catalogue")
        r=result["receipts"][0]
        self.assertEqual((r["added"],r["removed"],r["replacementCount"],r["filledByReturningOriginal"]),(8,8,38,1))
        self.assertEqual(r["lisbon"],"2026-06-30T00:00:01+01:00")
        self.assertNotIn("private",json.dumps(result))
    def test_reviewed_delta_uses_exact_receipt_and_digest(self):
        old={**self.row,"updatedAt":SYNC.ADD_AT,"added":0,"removed":0}
        posted={**old,"products":[{}]*300,"replacementCount":40,"missingSlots":0,"missingByCategory":{}}
        r=SYNC.extract([json.dumps(old)],posted,SYNC.ADD_SHA)
        self.assertEqual(r["receipts"][0]["added"],0)
        self.assertEqual(r["reviewed_additions"],{"casais":2})
        self.assertEqual(SYNC.extract([json.dumps(old)],posted,"wrong")["state"],"different_snapshot")
        later={**old,"updatedAt":"2026-12-31T00:00:03.123Z","added":3,"removed":5}
        rows=[json.dumps(old),json.dumps(later)]
        self.assertEqual(SYNC.extract(rows,{**later,"products":[{}]*298})["state"],"matches_catalogue")
        rows[-1]=json.dumps({**later,"added":4})
        self.assertEqual(SYNC.extract(rows,{**later,"products":[{}]*298})["state"],"history_gap")
    def test_reason_counts_only(self):
        for value,keep in (({"notInThisFeed":1,"outOfStock":1},True),({"onHold":1},False),
                           ({"secret":2},False),({"eligibleNotAllocated":True},False)):
            row={**self.row,"allocation":{"vacantOriginalsByCategory":{"casais":value}}}
            result=SYNC.extract([json.dumps(row)],self.doc)
            self.assertEqual("vacantOriginalsByCategory" in result["receipts"][0],keep)
            self.assertNotIn("secret",json.dumps(result))
    def test_different_snapshot_or_history_gap(self):
        raw=json.dumps(self.row)
        self.assertEqual(SYNC.extract([raw],{**self.doc,"replacementCount":5})["state"],"different_snapshot")
        old={**self.row,"products":299,"missingSlots":1,"missingByCategory":{"casais":1}}
        self.assertEqual(SYNC.extract([json.dumps(old),raw],self.doc)["state"],"history_gap")
    def test_unknown_text_never_reported(self):
        for changes in ({"added":True},{"added":"secret"},{"removed":-1},{"missingByCategory":{"secret":2}},
                        {"updatedAt":"secret"},{"sourceProducts":2001}):
            self.assertEqual(SYNC.extract([json.dumps({**self.row,**changes})],self.doc),{"state":"unavailable"})

if __name__=="__main__":
    unittest.main()
