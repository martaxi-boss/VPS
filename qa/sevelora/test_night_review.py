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
