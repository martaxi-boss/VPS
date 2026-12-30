#!/usr/bin/env python3
"""Offline verification of the December service-account adapter and closed inputs."""
import ast, io, json, os, stat, tempfile
from pathlib import Path
from unittest import mock
S = Path(__file__).resolve().parent
ns={"__name__":"offline_adapter"}
for name in ("sevelora-google-review-recovery-envelope.py", "sevelora-google-recovery-read-20261230.py"):
    raw=(S/name).read_text(encoding="utf-8")
    exec(compile(raw, name, "exec"), ns)
assert ns["sha"](ns["CERT"]) == ns["CERT_SHA"]
def fail(op):
    try: op()
    except Exception: return
    raise AssertionError("negativo não recusado")
with tempfile.TemporaryDirectory() as td:
    root=Path(td).resolve(); good=root/"good"; good.write_bytes(b"synthetic-only"); good.chmod(0o600)
    assert ns["bounded"](good,{os.getuid()},True) == b"synthetic-only"
    fail(lambda:ns["bounded"](good,{os.getuid()+1},True))
    good.chmod(0o640)
    fail(lambda:ns["bounded"](good,{os.getuid()},True))
    good.chmod(0o600); bad=root/"bad"; bad.symlink_to(good)
    fail(lambda:ns["bounded"](bad,{os.getuid()},True))
    fail(lambda:ns["bounded"](root,{os.getuid()}))
    fifo=root/"fifo"; os.mkfifo(fifo); fail(lambda:ns["bounded"](fifo,{os.getuid()}))
wf=(S.parent/".github/workflows/sevelora-private-recovery-20261230.yml").read_text()
for expected in ("workflow_dispatch:", "github.ref_protected", "inputs.reviewed_commit == github.sha",
                 "github.run_attempt == '1'", "retention-days: 1", "include-hidden-files: false",
                 "sevelora-exact-review/sealed.cms", "type: choice", ns["END"]): assert expected in wf
for absent in ("pull_request:", "pull_request_target:", "push:", "schedule:", "sudo -n python",
               "secrets: inherit","continue-on-error:", "overwrite: true"):
    assert absent not in wf
assert wf.count("secrets.VPS_SSH_PASSWORD") == 1
for f in ("sevelora-google-review-recovery-envelope.py","sevelora-google-recovery-read-20261230.py"):
    digest=ns["sha"]((S/f).read_bytes()); assert digest+"  scripts/"+f in wf
assert ns["instant"](ns["END"])-ns["instant"](ns["APPROVAL_AT"]) == ns["MAX_WINDOW"]
print("PASS: fixed protected dispatch only, read as service account, exactly one pinned recipient, private file/owner/symlink/FIFO refusals, one-day ciphertext only")
