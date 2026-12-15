#!/usr/bin/env python3
"""Private Google LanguageApp pilot. No website writes, no automatic approval."""
import argparse
import fcntl
import contextlib
import hashlib
import hmac
import json
import os
import re
import sys
import tempfile
import time
from collections import Counter
from pathlib import Path
from urllib.parse import urlsplit
from urllib.request import Request, HTTPRedirectHandler, build_opener

LANGS = ('es','en','fr','de')
FIELDS = ('name','description')
MODE = 'google-languageapp-candidates-v1'

def encode(data):
    return json.dumps(data, ensure_ascii=False, separators=(',',':')).encode('utf-8')

def digest(data):
    return hashlib.sha256(encode(data)).hexdigest()

def units(s):
    return len(s.encode('utf-16-le'))//2

def load_catalog(path):
    if path.is_symlink() or path.stat().st_size>32*1024*1024:raise ValueError('unsafe_catalogue')
    raw=path.read_bytes()
    c=json.loads(raw)
    if c.get('version')!=1 or c.get('merchantId')!='vivelavita' or c.get('feedId')!='pt-top2000' or c.get('stale') is True:
        raise ValueError('invalid_catalogue')
    ps=c['products']
    if not isinstance(ps,list) or not 1<=len(ps)<=300: raise ValueError('invalid_count')
    ids=set()
    for p in ps:
        pid=p.get('id')
        if not isinstance(pid,str) or not re.fullmatch(r'[0-9]+(?:-[0-9]+)?',pid) or pid in ids: raise ValueError('invalid_id')
        ids.add(pid)
        for f in (*FIELDS,'brand'):
            if not isinstance(p.get(f),str) or not p[f].strip(): raise ValueError('empty_source')
    return c,hashlib.sha256(raw).hexdigest()

def split_field(text,brand):
    """Split only at sentence boundaries, preserving the complete source."""
    if units(text)<=5000:return [text]
    spans=[m.span() for m in re.finditer(re.escape(brand),text,re.I)] if brand else []
    cuts=[0]+[m.end() for m in re.finditer(r"(?<=[.!?;])\s+",text)
                 if not any(a<m.end()<b for a,b in spans)]+[len(text)]
    chunks=[];start=cuts[0];end=start
    for cut in cuts[1:]:
        if units(text[end:cut])>5000:raise ValueError("oversized_sentence_requires_review")
        if units(text[start:cut])>5000:
            chunks.append(text[start:end]);start=end
        end=cut
    if end>start:chunks.append(text[start:end])
    if not chunks or "".join(chunks)!=text or any(not x.strip() or units(x)>5000 for x in chunks):
        raise ValueError("unsafe_segmentation")
    return chunks

def make_plan(c, prior):
    if prior and (prior.get("schema")!=1 or prior.get("mode")!=MODE or prior.get("production_authorized") is not False
                  or not isinstance(prior.get("entries"),dict)):
        raise ValueError("invalid_candidate_cache")
    old=prior.get('entries',{})
    entries={}; jobs=[]; reused=0
    for p in c['products']:
        pid=p['id']; entry={'sourceHash':digest([p['name'],p['description'],p['brand']]),'translations':{}}
        entries[pid]=entry
        for lang in LANGS:
            dest={};entry['translations'][lang]=dest
            for field in FIELDS:
                source=digest([p['brand'],p[field]])
                prev=old.get(pid,{}).get('translations',{}).get(lang,{}).get(field,{})
                if prev.get('sourceHash')==source and isinstance(prev.get('text'),str) and prev['text'].strip():
                    dest[field]=prev;reused+=1
                    continue
                try:parts=split_field(p[field],p["brand"])
                except ValueError:
                    dest[field]={"sourceHash":source,"status":"segmentation_review_required"}
                    continue
                if len(parts)==1:
                    jobs.append({'id':digest([pid,lang,field,source]),'lang':lang,'text':p[field],
                                 'pid':pid,'field':field,'sourceHash':source,'brand':p['brand']})
                    continue
                segments={}
                oldparts=prev.get("segments",{}) if prev.get("sourceHash")==source else {}
                for i,chunk in enumerate(parts):
                    idx=str(i);chunk_hash=digest(chunk);prior_part=oldparts.get(idx,{})
                    if prior_part.get("hash")==chunk_hash and isinstance(prior_part.get("text"),str) and prior_part["text"].strip():
                        segments[idx]=prior_part
                    else:
                        jobs.append({"id":digest([pid,lang,field,source,i,chunk_hash]),"lang":lang,"text":chunk,
                                     "pid":pid,"field":field,"sourceHash":source,"brand":p["brand"],
                                     "segment":idx,"segmentHash":chunk_hash,"segmentsTotal":len(parts)})
                dest[field]={"sourceHash":source,"segments":segments,"segmentsTotal":len(parts),"status":"partial_segments"}
                if len(segments)==len(parts):
                    translated=" ".join(segments[str(i)]["text"].strip() for i in range(len(parts)))
                    dest[field]={"sourceHash":source,"text":translated,"status":"review_required"};reused+=1
    return {'schema':1,'mode':MODE,'sourceLanguage':'pt-PT','production_authorized':False,
            'semantic_review':'not_performed','entries':entries},jobs,reused

def batches(jobs):
    batch=[];size=0
    for job in jobs:
        n=units(job['text'])
        if batch and (len(batch)==12 or size+n>20000):
            yield batch;batch=[];size=0
        batch.append(job);size+=n
    if batch:yield batch

@contextlib.contextmanager
def exclusive_cache(path):
    if path.is_symlink():raise ValueError("unsafe_candidate_path")
    path.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
    if path.parent.resolve()!=path.parent.absolute():raise ValueError("unsafe_candidate_parent")
    fd=os.open(str(path)+".lock",os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
    try:
        fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        yield
    finally:
        os.close(fd)

def save(path,data):
    if path.is_symlink():raise ValueError('unsafe_candidate_path')
    path.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
    fd,tmp=tempfile.mkstemp(prefix='.google-candidates-',dir=path.parent)
    try:
        with os.fdopen(fd,'wb') as f:
            os.fchmod(f.fileno(),0o600);f.write(encode(data));f.flush();os.fsync(f.fileno())
        os.replace(tmp,path)
        dfd=os.open(path.parent,os.O_RDONLY|os.O_DIRECTORY)
        try:os.fsync(dfd)
        finally:os.close(dfd)
    finally:
        if os.path.exists(tmp):os.unlink(tmp)

class GoogleRedirects(HTTPRedirectHandler):
    def redirect_request(self,req,fp,code,msg,headers,newurl):
        u=urlsplit(newurl)
        # ContentService returns a one-time response URL at this host. Never
        # forward signed POST bodies to arbitrary hosts or a login redirect.
        if code not in (302,303) or u.scheme!='https' or u.netloc!='script.googleusercontent.com':
            raise ValueError('unexpected_google_redirect')
        return super().redirect_request(req,fp,code,msg,headers,newurl)

def call_google(url,secret,items):
    u=urlsplit(url)
    if u.scheme!='https' or u.netloc!='script.google.com' or not re.fullmatch(r'/macros/s/[A-Za-z0-9_-]+/exec',u.path) or u.query or u.fragment:
        raise ValueError('invalid_google_deployment_url')
    if not re.fullmatch('[0-9a-f]{64}',secret):raise ValueError('invalid_shared_secret')
    payload=encode({'timestamp':int(time.time()*1000),'items':[{k:j[k] for k in ('id','lang','text')} for j in items]})
    envelope=encode({'payload':payload.decode('utf-8'),'signature':hmac.new(secret.encode(),payload,hashlib.sha256).hexdigest()})
    req=Request(url,data=envelope,headers={'Content-Type':'application/json'},method='POST')
    with build_opener(GoogleRedirects()).open(req,timeout=240) as r:
        content=r.read(1000001)
    if len(content)>1000000:raise ValueError('response_too_large')
    result=json.loads(content)
    if result.get('ok') is not True:raise RuntimeError('translation_service_rejected_request')
    if not isinstance(result.get('results'),list) or type(result.get('interrupted')) is not bool:raise ValueError('invalid_response_schema')
    return result

def review_status(job,text):
    # Conservative preliminary flags, not the existing full integrity/semantic gate.
    # Preserve all raw candidates; never label a translation approved here.
    source=job['text'];brand=job['brand']
    if not text.strip() or len(text)>12000 or re.search(r'[\x00-\x1f\x7f<>]',text):return 'review_required'
    tokens=lambda s:Counter(re.findall(r'\d+',s))
    if tokens(source)!=tokens(text):return 'review_required'
    term=re.compile(r'(?<!\w)'+re.escape(brand)+r'(?!\w)',re.I)
    if len(term.findall(source))!=len(term.findall(text)):return 'review_required'
    if job['field']=='description' and source.casefold().strip()==text.casefold().strip():return 'review_required'
    return 'candidate_unreviewed'

def apply_result(cache, batch, result):
    records=result.get('results')
    if not isinstance(records,list):raise ValueError('invalid_results')
    expected={j['id']:j for j in batch};seen=set();staged=[]
    for row in records:
        jid=row.get('id');text=row.get('text')
        if jid not in expected or jid in seen or not isinstance(text,str) or not text.strip() or len(text)>15000:
            raise ValueError('invalid_result_item')
        seen.add(jid);j=expected[jid]
        staged.append((j,{'sourceHash':j['sourceHash'],'text':text,'status':review_status(j,text)}))
    for j,value in staged:
        dest=cache["entries"][j["pid"]]["translations"][j["lang"]]
        if "segment" not in j:dest[j["field"]]=value;continue
        field=dest[j["field"]]
        field["segments"][j["segment"]]={"hash":j["segmentHash"],"text":value["text"]}
        if len(field["segments"])==j["segmentsTotal"]:
            text=" ".join(field["segments"][str(i)]["text"].strip() for i in range(j["segmentsTotal"]))
            dest[j["field"]]={"sourceHash":j["sourceHash"],"text":text,"status":"review_required"}
    return len(seen)

def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('catalogue',type=Path);ap.add_argument('--cache',type=Path,default=Path('google-candidates.json'))
    ap.add_argument('--translate',action='store_true',help='Opt in to sending only text fields to Google')
    ap.add_argument('--max-calls',type=int,default=24,help='Maximum calls per invocation (default 24 for pilot)')
    args=ap.parse_args()
    if args.catalogue.resolve()==args.cache.resolve():raise ValueError('source_and_cache_must_differ')
    if not 1<=args.max_calls<=2400:raise ValueError('invalid_call_limit')
    with exclusive_cache(args.cache):
        run(args)

def run(args):
    c,sha=load_catalog(args.catalogue)
    if args.cache.exists() and args.cache.stat().st_size>32*1024*1024:raise ValueError("cache_too_large")
    prior=json.loads(args.cache.read_bytes()) if args.cache.exists() else {}
    cache,jobs,reused=make_plan(c,prior);cache['sourceCatalogSha256']=sha
    print(json.dumps({'products':len(c['products']),'reused_fields':reused,'pending_fields':len(jobs),
                      'pending_characters':sum(len(j['text']) for j in jobs),'mode':'pilot' if args.translate else 'plan'}),flush=True)
    if not args.translate:return
    if hashlib.sha256(args.catalogue.read_bytes()).hexdigest()!=sha:raise ValueError('source_changed_restart')
    save(args.cache,cache)
    url=os.environ.get('SEVELORA_GOOGLE_URL','');secret=os.environ.get('SEVELORA_SECRET','')
    done=0
    for batch in batches(jobs[:args.max_calls]):
        if hashlib.sha256(args.catalogue.read_bytes()).hexdigest()!=sha:raise ValueError('source_changed_restart')
        response=call_google(url,secret,batch)
        if hashlib.sha256(args.catalogue.read_bytes()).hexdigest()!=sha:raise ValueError('source_changed_restart')
        accepted=apply_result(cache,batch,response);save(args.cache,cache);done+=accepted
        print(json.dumps({'saved_candidate_fields':done,'interrupted':response.get('interrupted') is True or accepted!=len(batch),'production_authorized':False}),flush=True)
        if accepted!=len(batch) or response.get('interrupted') is True:raise RuntimeError('partial_response_checkpointed')
        time.sleep(0.5)
    if not jobs:save(args.cache,cache)
if __name__=='__main__':
    try:main()
    except Exception:
        # No catalogue text, URLs, credentials or provider response bodies in logs.
        print('PILOT_STOPPED: verify configuration, quota, source integrity and connection.',file=sys.stderr)
        sys.exit(1)
