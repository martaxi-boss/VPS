#!/usr/bin/env python3
"""Independent source hashes survive price and timestamp changes."""
import importlib.util
from pathlib import Path
path=Path(__file__).with_name("sevelora-google-cache-audit.py")
spec=importlib.util.spec_from_file_location("cache_audit",path)
audit=importlib.util.module_from_spec(spec);spec.loader.exec_module(audit)
pilot=audit.pilot
product={"id":"10001","name":"Marca artigo","description":"Marca: 20 cm.","brand":"Marca","price":20}
catalog={"products":[product]}
cache,_,_=pilot.make_plan(catalog,{})
for lang in pilot.LANGS:
    for field in pilot.FIELDS:
        cache["entries"][product["id"]]["translations"][lang][field]={
            "sourceHash":pilot.digest([product["brand"],product[field]]),
            "text":"Marca item" if field=="name" else "Marca: 20 cm."
        }
summary,_=audit.audit(catalog,cache)
assert summary["source_field_hash_comparison"]=={"matched":8,"mismatched":0,"missing":0}
product["price"]=30
catalog["updatedAt"]="later"
summary,_=audit.audit(catalog,cache)
assert summary["source_field_hash_comparison"]=={"matched":8,"mismatched":0,"missing":0}
assert audit.classify_snapshot(False,summary["source_field_hash_comparison"],8)=="non_text_or_metadata_change"
product["name"]="Marca novo artigo"
summary,_=audit.audit(catalog,cache)
assert summary["source_field_hash_comparison"]=={"matched":4,"mismatched":4,"missing":0}
assert audit.classify_snapshot(False,summary["source_field_hash_comparison"],8)=="source_text_changed_or_missing"
print("PASS individual hash comparison: metadata/price reuse and selective text invalidation")
