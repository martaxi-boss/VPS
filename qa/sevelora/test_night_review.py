"""Synthetic tests for the protected consumer and its isolated client."""
import importlib.util, pathlib, os, copy, tempfile, sys, zipfile, time, subprocess
from unittest.mock import patch
ROOT=pathlib.Path(__file__).resolve().parents[2]
def module(name,p):
    spec=importlib.util.spec_from_file_location(name,p)
    mod=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod
b=module("night",ROOT/"qa/sevelora/night_review.py")
core=module("core_review",pathlib.Path(sys.argv[1])/"growth_engine/catalog_review.py")
sys.path.insert(0,str(ROOT/"scripts"))
d=module("worker",ROOT/"scripts/sevelora-google-daily.py")
m=d.m
os.umask(0o077)
def refuse(f):
    try:f()
    except (b.Refused,ValueError):return
    raise AssertionError('unsafe scope accepted')
ps=[dict(id=str(10000+i),inStock=True,brand="Marca",name="Marca artigo",description="Marca: medida 20 cm.") for i in range(300)]
cat={"products":ps}
cache,jobs,_=m.pilot.make_plan(cat,{})
for batch in m.pilot.batches(jobs):
    m.pilot.apply_result(cache,batch,{"results":[{"id":j["id"],"text":"Marca item" if j["field"]=="name" else "Marca: length 20 cm."} for j in batch]})
approvals=[]
for p in ps:
    for l in m.pilot.LANGS:
        raw=m.candidate(p,cache,l)
        approvals.append(dict(id=p["id"],language=l,sourceHash=m.guard.source_hash(p),rawSourceHash=m.guard.source_hash(p),
            candidateHash=m.pair_hash(raw),targetHash=m.pair_hash(raw),decision="approved",reviewedFields=list(m.pilot.FIELDS),text=raw))
review=dict(schema=1,engine=m.ENGINE,production_authorized=True,reviewedBy="synthetic",approvals=approvals[:1160])
prior=dict(schema=1,site=m.SITE,engine=m.ENGINE,profileHash=m.core.profile_hash(m.PROFILE),mode=m.MODE,
           production_authorized=True,initial_full_approval=True,entries={})
overlay,_=m.build(cat,cache,review,prior,require_complete=False)
queue=d.review_queue(cat,cache,overlay);queue["sourceCatalogSha256"]="fake"
doc=dict(source=cat,cache=cache,review=review,overlay=overlay,queue=queue,activation=dict(schema=1,engine=m.ENGINE,enabled=True))

cache["sourceCatalogSha256"]="fake"
groups,total=b.eligible(d,doc,0)
assert len(groups)==total==10
token="c"*64
answers=[]
for group in groups[:8]:
    for l,c in group["candidates"].items():
        fix=dict(group["source"],name="Marca artigo corrigido") if group==groups[0] else None
        answers.append(dict(id=group["id"],language=l,decision="approved",checks=["meaning","language","facts"],pt=fix,text=c["text"]))
bundle=dict(snapshot=token,groups=groups)
batch=b.make_batch(bundle,answers)
def check(test):
    return b.preview(d,core,doc,groups,test,token)
result=check(batch)
assert len(result["queue"]["records"])==8 and len(doc["queue"]["records"])==40
assert len(result["review"]["approvals"])==1192
assert result["overlay"]["entries"][groups[0]["id"]]["editorialSource"]["name"]=="Marca artigo corrigido"
assert len(check(b.make_batch(bundle,answers[-1:]))["queue"]["records"])==39
assert len(b.eligible(d,{**doc,**result},0)[0])==2
for field in ("rawSourceHash","sourceHash","targetHash","candidateHash","id","decision","checks","reviewedFields"):
    bad=copy.deepcopy(batch)
    bad["receipt"]["decisions"][1][field]="wrong"
    refuse(lambda:check(bad))
bad=copy.deepcopy(batch)
bad["receipt"]["snapshot"]="a"*64
refuse(lambda:check(bad))
refuse(lambda:b.make_batch(bundle,answers[1:]))
refuse(lambda:b.make_batch(bundle,[]))
refuse(lambda:b.make_batch(bundle,answers*2))
refuse(lambda:b.check_request(dict(action="probe",nonce="wrong")))
refuse(lambda:b.check_request(dict(action="read",nonce="e"*64,issued=int(time.time())-7200,offset=0)))
bad=copy.deepcopy(answers)
bad[-1]["text"]["description"]="Marca: length 23 cm."
refuse(lambda:check(b.make_batch(bundle,bad)))
bad=copy.deepcopy(answers)
for row in bad[:4]:row["pt"]["description"]="Marca: medida 12 cm."
refuse(lambda:check(b.make_batch(bundle,bad)))
refuse(lambda:b.preview(d,core,{**doc,**result},b.eligible(d,{**doc,**result},0)[0],batch,token))
# Regression: a clean queue status can refer to a formatting proposal,
# while the raw provider candidate does not pass the production gate.
case=copy.deepcopy(doc)
pid=groups[-1]["id"]
case["cache"]["entries"][pid]["translations"]["es"]["name"]["text"]="MARCA item"
case["queue"]=d.review_queue(cat,case["cache"],{**case["overlay"],"editorialReview":review})
case["queue"]["sourceCatalogSha256"]="fake"
selection,_=b.eligible(d,case,0)
item=next(g for g in selection if g["id"]==pid)
candidate=item["candidates"]["es"]
assert candidate["status"]=="structurally_clean"
assert candidate["text"]["name"]=="MARCA item" and candidate["reviewText"]["name"]=="Marca item"
assert candidate["rawPasses"] is False and candidate["reviewPasses"] is True
assert candidate["formatChanges"]=={"name":["existing_brand_case"]}
answer=dict(id=pid,language="es",checks=["meaning","language","facts"],decision="approved",
            text=candidate["text"],pt=None)
case_bundle=dict(snapshot=token,groups=selection)
refuse(lambda:b.make_batch(case_bundle,[answer]))
answer["text"]=candidate["reviewText"]
assert candidate["candidateHash"]!=m.pair_hash(answer["text"])
assert len(b.preview(d,core,case,selection,b.make_batch(case_bundle,[answer]),token)["queue"]["records"])==39
# The final-text gate still rejects edited text and reports only a fixed code.
answer["text"]=dict(candidate["reviewText"],description="Marca: length 23 cm.")
try:
    b.preview(d,core,case,selection,b.make_batch(case_bundle,[answer]),token)
except b.Refused as exc:
    assert str(exc)=="REVIEW_TEXT"
else:raise AssertionError("edited measure accepted")
print("SYNTHETIC_PROPOSAL_GATE_PASS")
# Complete round trip over the real client CLI, with no external calls.
with tempfile.TemporaryDirectory() as work,tempfile.TemporaryDirectory() as server:
    def cli(*args):
        return subprocess.run([sys.executable,"-I","-B",b.__file__,*args],cwd=work,check=True)
    cli("init")
    root=pathlib.Path(work)
    r=b.parse((root/"request.json").read_bytes())
    key,cert=b.keys(pathlib.Path(server))
    msg=b.seal(dict(bundle,recipient=cert.decode(),nonce=r["nonce"],pending=40,eligible=10),r["certificate"].encode())
    with zipfile.ZipFile(root/"review.zip","w") as z:z.writestr("sealed.cms",msg)
    cli("open","review.zip")
    (root/"answers.json").write_bytes(b.encode(answers))
    cli("seal")
    cipher=b.base64.b64decode((root/"reply.b64").read_bytes(),validate=True)
    pub=b.parse((root/"publish.json").read_bytes())
    assert b.sha(cipher)==pub["sha256"]
    assert subprocess.check_output(["git","hash-object","--stdin"],input=cipher).decode().strip()==pub["blob"]
    assert check(b.unseal(cipher,key))==result
    try:b.unseal(cipher[:-1]+bytes([cipher[-1]^1]),key)
    except (b.Refused,subprocess.CalledProcessError):pass
    else:raise AssertionError("Corruption accepted")
for phase in (0,1,2,3,4):
    with tempfile.TemporaryDirectory() as tmp:
        root=pathlib.Path(tmp);files={k:root/k for k in b.ORDER}
        before={k:b.encode(doc[k]) for k in files};after={k:b.encode(result[k]) for k in files}
        for k,p in files.items():p.write_bytes(before[k]);p.chmod(0o600)
        n=[];write=b.write_same
        def fail(p,data):
            write(p,data);n.append(p)
            if phase<=3 and len(n)==phase:raise ValueError("synthetic interrupt")
        def verify(new):
            if new and phase==4:raise ValueError("canary failed")
        with patch.object(b,"write_same",side_effect=fail):
            f=lambda:b.apply(files,before,after,root/"backup",verify,lambda:None)
            if phase:refuse(f)
            else:f()
        for k,p in files.items():
            assert p.read_bytes()==(before if phase else after)[k]
            assert (root/"backup"/k).read_bytes()==before[k]
            assert p.stat().st_mode&0o777==0o600
print("SYNTHETIC_NIGHT_PASS 1160+32, 8 held, PT guard, replay, CMS roundtrip, corruption, rollback")
# Full slots: 16 retired products, 16 new ones, then the originals return.
# Exercise metadata-only and explicitly edited approvals.
full=dict(review,approvals=copy.deepcopy(approvals))
del full["approvals"][0]["text"]
custom=full["approvals"][1]
custom["legacyNote"]="a private historical annotation"
custom["text"]=dict(name="Marca reviewed item",description="Marca: dimension 20 cm.")
custom["targetHash"]=m.pair_hash(custom["text"])
initial=m.build(cat,cache,full,require_complete=True)[0]
swapped=dict(products=[dict(p,id=str(30000+j)) if j<16 else p for j,p in enumerate(ps)])
stamp=int(time.time())
archive,old,_=m.returns.plan(m,swapped,cache,initial,full,m.returns.empty(m),stamp)
assert len(archive["entries"])==64
next_cache,work,_=m.pilot.make_plan(swapped,old)
for segment in m.pilot.batches(work):
    m.pilot.apply_result(next_cache,segment,{"results":[dict(id=j["id"],text="Marca item" if j["field"]=="name" else "Marca: length 20 cm.") for j in segment]})
next_cache["sourceCatalogSha256"]="fake"
partial,_=m.build(swapped,next_cache,full,initial,require_complete=False)
pending=d.review_queue(swapped,next_cache,partial)
pending["sourceCatalogSha256"]="fake"
stage=dict(doc,archive=archive,source=swapped,cache=next_cache,review=full,overlay=partial,queue=pending)
selection,n=b.eligible(d,stage,0)
assert len(selection)==n==16
fixture=[dict(id=g["id"],language=l,decision="approved",checks=["meaning","language","facts"],pt=None,text=t["text"])
         for g in selection for l,t in g["candidates"].items()]
published=b.preview(d,core,stage,selection,b.make_batch(dict(snapshot=token,groups=selection),fixture),token,now=stamp)
new_review=published["review"]
proofs=new_review["returnProofs"]
assert len(new_review["approvals"])==1200 and len(proofs)==64
assert "legacyNote" not in repr(proofs) and "historical annotation" not in repr(proofs)
assert all("text" not in p["metadata"] and "description" not in p["metadata"] for p in proofs)
assert not published["queue"]["records"]
assert not m.returns.valid_rows(m,archive,m.decisions(new_review),stamp+m.returns.TTL)
revoked=dict(new_review,returnProofs=[])
assert not m.returns.valid_rows(m,archive,m.decisions(revoked),stamp)
forged=copy.deepcopy(archive)
forged["entries"][0]["text"]["name"]="Marca other"
assert len(m.returns.valid_rows(m,forged,m.decisions(new_review),stamp))==63
bad=copy.deepcopy(new_review)
bad["returnProofs"][0]["metadata"]["text"]={"name":"bad"}
refuse(lambda:m.decisions(bad))
refuse(lambda:m.decisions(dict(new_review,returnProofs=proofs*2)))
_,seeded,count=m.returns.plan(m,cat,next_cache,published["overlay"],new_review,archive,stamp+86400)
assert count==64
restored,jobs,_=m.pilot.make_plan(cat,seeded)
assert not jobs
returned,_=m.build(cat,restored,new_review,published["overlay"],require_complete=False)
assert returned==initial
held,held_report=m.build(cat,restored,revoked,returned,require_complete=False)
assert held_report["pending_pairs"]==64
_,unreviewed=m.build(cat,cache,new_review,published["overlay"],require_complete=False)
assert unreviewed["pending_pairs"]==64
changed=copy.deepcopy(cat)
changed["products"][0]["brand"]="Outra"
_,_,count=m.returns.plan(m,changed,next_cache,published["overlay"],new_review,archive,stamp+86400)
assert count==60
print("SYNTHETIC_RETURN_PROOFS_PASS full=300 replaced=16 restored=64 provider_jobs=0 expiry=checked revocation=checked")
