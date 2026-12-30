"""Offline fixture for isolated recovery archive. No real catalogue or secrets."""
import copy, gzip, hashlib, importlib.util, pathlib, os, subprocess, tempfile
p=pathlib.Path(__file__).with_name("sevelora-google-recovery-stage.py")
spec=importlib.util.spec_from_file_location("stage",p)
m=importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
ids=[f"fixture-{i}" for i in range(14)]
h=lambda x: hashlib.sha256(x.encode()).hexdigest()
rawsource=h("raw"); source=h("edited")
rows=[]
for i in ids:
    for l in m.LANGS:
        t={"name":"Test","description":"Example"}
        rows.append({"id":i,"language":l,"rawSourceHash":rawsource,"sourceHash":source,"candidateHash":h(i+l),"targetHash":m.sha(m.encode([t[k] for k in m.FIELDS])),"decision":"approved","reviewedFields":list(m.FIELDS),"text":t})
m.IDS_SHA=m.sha(m.encode(sorted(ids)))
plan={"schema":1,"engine":"google-languageapp:pt-v1:guard-v1:core-c0c60bd0","production_authorized":False,"reviewedBy":"test reviewer","sourceDigest":m.FILE_SHA["source"],"fileSha256":m.FILE_SHA,"pendingIdsSha256":m.IDS_SHA,"excludedPendingPairs":32,"approvals":rows,"sourceCorrections":{ids[0]:{"rawSourceHash":rawsource,"proposedSourceHash":source,"source":{"name":"Fixture","description":"Example"}}}}
raw=m.encode(plan); m.PLAN_SHA=m.sha(raw)
assert m.validate(raw)==56
def refuse(fn):
    try: fn()
    except (m.Refused,OSError,subprocess.CalledProcessError): return
    raise AssertionError("Unexpected acceptance")
for mut in (lambda d:d.update(production_authorized=True),lambda d:d["approvals"][0].update(id="out-of-scope"),lambda d:d["approvals"][0].update(targetHash=h("changed")),lambda d:d["approvals"].append(d["approvals"][0]),lambda d:d["sourceCorrections"].update(extra={})):
    d=copy.deepcopy(plan); mut(d); changed=m.encode(d); prior=m.PLAN_SHA;m.PLAN_SHA=m.sha(changed)
    refuse(lambda:m.validate(changed));m.PLAN_SHA=prior
with tempfile.TemporaryDirectory() as tmp:
    parent=pathlib.Path(tmp); root=parent/"archive"; uid=os.geteuid()
    os.umask(0o077)
    cert=m.key(root,uid); cert_sha=m.sha(cert)
    assert root.stat().st_mode&0o777==0o700 and (root/"recipient.key").stat().st_mode&0o777==0o600
    refuse(lambda:m.key(root,uid))
    cipher=subprocess.run(["/usr/bin/openssl","cms","-encrypt","-binary","-aes-256-gcm","-outform","DER","-recip",str(root/"recipient.crt"),"-keyopt","rsa_padding_mode:oaep","-keyopt","rsa_oaep_md:sha256"],input=gzip.compress(raw,mtime=0),capture_output=True,check=True).stdout
    refuse(lambda:m.stage(root,uid,cert_sha,h("wrong"),cipher))
    refuse(lambda:m.stage(root,uid,h("wrong"),m.sha(cipher),cipher))
    changed=bytearray(cipher);changed[-1]^=1
    refuse(lambda:m.stage(root,uid,cert_sha,m.sha(changed),bytes(changed)))
    (root/"sealed.cms").symlink_to(parent/"outside")
    refuse(lambda:m.stage(root,uid,cert_sha,m.sha(cipher),cipher)); (root/"sealed.cms").unlink()
    assert m.stage(root,uid,cert_sha,m.sha(cipher),cipher)==56
    assert (root/"sealed.cms").stat().st_mode&0o777==0o600
    assert m.open_seal(root,uid,cert_sha,m.sha(cipher),m.read(root/"sealed.cms",uid,m.MAX_CIPHER))==56
    refuse(lambda:m.stage(root,uid,cert_sha,m.sha(cipher),cipher))
    assert set(x.name for x in root.iterdir())=={"recipient.key","recipient.crt","sealed.cms"}
    assert (root/"sealed.cms").read_bytes()==cipher
print("SEVELORA_ARCHIVE_OFFLINE=PASS authenticated recovery, exact scope, permissions, overwrite and tamper refused")
