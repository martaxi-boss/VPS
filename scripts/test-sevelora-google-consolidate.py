#!/usr/bin/env python3
import importlib.util
from pathlib import Path
spec=importlib.util.spec_from_file_location("consolidate",Path(__file__).with_name("sevelora-google-consolidate.py"))
c=importlib.util.module_from_spec(spec);spec.loader.exec_module(c)
m=c.m
p={"id":"10001","name":"MARCA artigo 20 cm","description":"Marca: medida 20 cm.","brand":"Marca"}
catalog={"products":[p]}
cache,jobs,_=m.pilot.make_plan(catalog,{})
for batch in m.pilot.batches(jobs):
    m.pilot.apply_result(cache,batch,{"results":[{"id":j["id"],"text":"MARCA item 20 cm" if j["field"]=="name" else "Marca: length 20 cm."} for j in batch]})
value=cache["entries"][p["id"]]["translations"]["en"]["description"]
value["text"]="Other: length 40 cm."
repair={"schema":1,"mode":"google-protected-repair-pilot-v1","semantic_review":"not_performed","production_authorized":False,
        "results":[{"id":p["id"],"language":"en","field":"description","sourceHash":value["sourceHash"],
          "originalTargetHash":m.pilot.digest(value["text"]),"after_structural":True,"candidate":"Marca: length 20 cm."}]}
r=c.consolidate(catalog,cache,repair)
assert r["summary"]["en"]["recovered_by_existing_alternative"]==1
assert r["summary"]["en"]["consolidated_structural_pass"]==1
assert r["production_authorized"] is False
assert all(x["decision"]=="review_pending" for x in r["records"])
assert value["text"]=="Other: length 40 cm."
repair["results"][0]["originalTargetHash"]="0"*64
r=c.consolidate(catalog,cache,repair)
assert r["summary"]["en"]["structural_review"]==1
assert "numeric_values" in next(x for x in r["records"] if x["language"]=="en")["reasons"]
p["description"]="Marca: medida 50 cm."
r=c.consolidate(catalog,cache,repair)
assert all(x["missing_or_stale_pairs"]==1 for x in r["summary"].values())
print("PASS existing alternatives only, exact candidate binding, combined guards, stale rejection, zero approval and no provider calls")
