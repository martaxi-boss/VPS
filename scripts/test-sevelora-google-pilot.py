#!/usr/bin/env python3
"""Offline behavior checks for the candidate-only Google worker."""
import copy
import importlib.util
from pathlib import Path

module_path = Path(__file__).with_name('sevelora-google-pilot.py')
spec = importlib.util.spec_from_file_location('sevelora_google_pilot', module_path)
pilot = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pilot)

catalog = {'version': 1, 'merchantId': 'vivelavita', 'feedId': 'pt-top2000',
           'products': [{'id': str(900000 + i), 'brand': 'Marca',
                         'name': f'Produto {i}', 'description': f'Descrição completa {i} com 10 cm.',
                         'price': 9.99} for i in range(300)]}
cache, jobs, reused = pilot.make_plan(catalog, {})
assert len(jobs) == 2400 and reused == 0
assert sum(len(batch) for batch in pilot.batches(jobs)) == 2400
assert all(len(batch) <= 12 and sum(pilot.units(j['text']) for j in batch) <= 20000
           for batch in pilot.batches(jobs))
for batch in pilot.batches(jobs):
    n = pilot.apply_result(cache, batch, {'results': [
        {'id': j['id'], 'text': 'Tradução de teste ' + j['text']} for j in batch]})
    assert n == len(batch)
assert cache['production_authorized'] is False
assert all(v['status'] != 'approved' for e in cache['entries'].values()
           for t in e['translations'].values() for v in t.values())
_, jobs, reused = pilot.make_plan(catalog, cache)
assert not jobs and reused == 2400
changed = copy.deepcopy(catalog)
changed['products'][0]['price'] = 10.99
_, jobs, reused = pilot.make_plan(changed, cache)
assert not jobs and reused == 2400
changed['products'][0]['name'] += ' atualizado'
_, jobs, reused = pilot.make_plan(changed, cache)
assert len(jobs) == 4 and reused == 2396
changed['products'].pop(1)
next_cache, jobs, reused = pilot.make_plan(changed, cache)
assert len(next_cache['entries']) == 299 and len(jobs) == 4 and reused == 2388
print('PASS 300 products, 2400 candidate fields, no-change, price-only, title change, removal, no publication')

long=copy.deepcopy(catalog)
long["products"]=long["products"][:1]
long["products"][0]["description"]=("Frase completa sobre Marca e 10 cm. "*320).strip()
parts=pilot.split_field(long["products"][0]["description"],"Marca")
assert len(parts)>1 and "".join(parts)==long["products"][0]["description"]
assert all(pilot.units(p)<=5000 for p in parts)
cc,jj,_=pilot.make_plan(long,{})
j=next(j for j in jj if "segment" in j)
pilot.apply_result(cc,[j],{"results":[{"id":j["id"],"text":"Translated "+j["text"]}]})
cc,remaining,_=pilot.make_plan(long,cc)
assert len(remaining)==len(jj)-1
for batch in pilot.batches(remaining):
    pilot.apply_result(cc,batch,{"results":[{"id":j["id"],"text":"Translated "+j["text"]} for j in batch]})
assert all("text" in v for e in cc["entries"].values() for t in e["translations"].values() for v in t.values())
_,remaining,reused=pilot.make_plan(long,cc)
assert not remaining and reused==8
long["products"][0]["description"]="x"*6000
cc,jj,_=pilot.make_plan(long,{})
assert len(jj)==4 and all(e["translations"][l]["description"]["status"]=="segmentation_review_required" for e in cc["entries"].values() for l in pilot.LANGS)
import tempfile
with tempfile.TemporaryDirectory() as d:
    p=Path(d)/"cache.json"
    with pilot.exclusive_cache(p):
        try:
            with pilot.exclusive_cache(p):raise AssertionError("second lock acquired")
        except BlockingIOError:pass
        pilot.save(p,cache)
    assert p.stat().st_mode & 0o777==0o600
spec=importlib.util.spec_from_file_location("audit",Path(__file__).with_name("sevelora-google-cache-audit.py"))
audit=importlib.util.module_from_spec(spec);spec.loader.exec_module(audit)
summary,issues=audit.audit(catalog,cache)
assert sum(x["present_fields"] for x in summary["languages"].values())==2400
assert summary["production_authorized"] is False
bad=copy.deepcopy(cache);bad["entries"][catalog["products"][0]["id"]]["translations"]["fr"]["description"]["text"]="Incorrect 99"
summary,issues=audit.audit(catalog,bad)
assert summary["languages"]["fr"]["reason_numeric"]>=1
assert summary["languages"]["fr"]["review_pairs"]>=1
print("PASS segmentation, partial resume, cache lock, atomic save, full structural audit; no semantic approval")

# Verify the read-only inline SSH payload is identical to the reviewed modules.
import ast
wf=(Path(__file__).resolve().parents[1]/".github/workflows/sevelora-google-cache-audit.yml").read_text()
line=next(x.strip() for x in wf.splitlines() if x.strip().startswith("SOURCES="))
assert ast.literal_eval(line.split("=",1)[1])=={n:Path(__file__).with_name(n).read_text() for n in ("sevelora-google-pilot.py","sevelora-google-cache-audit.py","sevelora-translation-integrity.py")}
print("PASS remote read-only audit payload mirrors exact reviewed source")

# The historical bulk translation workflow has been retired. Keep this CI
# path free of live credentials, provider requests and remote writes.
offline=(Path(__file__).resolve().parents[1]/".github/workflows/sevelora-google-pilot.yml").read_text()
assert "\n  pilot:\n" not in offline
for forbidden in ("secrets.", "sshpass", "SEVELORA_SECRET", "--translate"):
    assert forbidden not in offline, forbidden
assert "scripts/test-sevelora-google-daily.py" in offline
assert "'scripts/sevelora-google-*.py'" in offline
assert "'scripts/sevelora_google_core/**'" in offline
print("PASS retired initial bulk job, offline CI only, no credentials or provider requests")
