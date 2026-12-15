#!/usr/bin/env python3
import importlib.util
from pathlib import Path
s=importlib.util.spec_from_file_location("proposal",Path(__file__).with_name("sevelora-google-review-proposals.py"));p=importlib.util.module_from_spec(s);s.loader.exec_module(p)
product={"id":"10001","brand":"Marca","name":"MARCA artigo","description":"Marca: ruído < 60 dB."}
value,edits=p.format_only(product,"name","en","Marca article")
assert value=="MARCA article" and edits==["existing_brand_case"]
value,edits=p.format_only(product,"description","en","Marca: noise < 60 dB.")
assert value=="Marca: noise less than 60 dB." and edits==["literal_comparison"]
assert p.format_only(product,"description","en","Marca: noise > 60 dB.")[1]==[]
assert p.format_only(product,"name","en","Article")[1]==[]
print("PASS case-only and literal comparison proposals, never insert a missing brand or approve")
