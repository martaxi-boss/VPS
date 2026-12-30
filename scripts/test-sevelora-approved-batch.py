import importlib.util, pathlib, os, copy, tempfile
from unittest.mock import patch
def load(name):
    p=pathlib.Path(__file__).with_name(name+".py")
    s=importlib.util.spec_from_file_location(name,p);x=importlib.util.module_from_spec(s);s.loader.exec_module(x);return x
b=load('sevelora-approved-batch');d=load('sevelora-google-daily');m=d.m
def refuse(f):
    try:f()
    except (b.Refused,ValueError):return
    raise AssertionError('unsafe scope accepted')
ps=[dict(id=str(10000+i),brand="Marca",name="Marca artigo",description="Marca: medida 20 cm.") for i in range(298)]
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
review=dict(schema=1,engine=m.ENGINE,production_authorized=True,reviewedBy="synthetic",approvals=approvals[:1104])
prior=dict(schema=1,site=m.SITE,engine=m.ENGINE,profileHash=m.core.profile_hash(m.PROFILE),mode=m.MODE,
           production_authorized=True,initial_full_approval=True,entries={})
overlay,_=m.build(cat,cache,review,prior,require_complete=False)
queue=d.review_queue(cat,cache,overlay);queue["sourceCatalogSha256"]="fake"
doc=dict(source=cat,cache=cache,review=review,overlay=overlay,queue=queue,activation=dict(schema=1,engine=m.ENGINE,enabled=True))
batch=dict(approvals=approvals[1104:1160],engine=m.ENGINE,sourceCorrections={})
first=ps[276];corrected={**first,"name":"Marca artigo corrigido"}
batch["sourceCorrections"][first["id"]]=dict(rawSourceHash=m.guard.source_hash(first),proposedSourceHash=m.guard.source_hash(corrected),source=corrected)
for a in batch["approvals"][:4]:a["sourceHash"]=m.guard.source_hash(corrected)
result=b.preview(d,doc,batch)
assert len(result["queue"]["records"])==32 and len(doc["queue"]["records"])==88
for field in ("rawSourceHash","sourceHash","targetHash","candidateHash","id"):
    bad=copy.deepcopy(batch);bad["approvals"][1][field]="wrong";refuse(lambda:b.preview(d,doc,bad))
refuse(lambda:b.preview(d,doc,{**batch,"approvals":approvals[1104:]}))
refuse(lambda:b.validate(b.encode(batch)))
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
print("PASS 1104+56; 32 unapproved retained; source correction; digest refusals; rollback after all writes and canary")
