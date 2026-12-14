#!/usr/bin/env python3
import importlib.util
from pathlib import Path
spec=importlib.util.spec_from_file_location("repair",Path(__file__).with_name("sevelora-google-protected-repair.py"))
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
source="Marca BI-040077. Comprimento: 20 cm. Versão 2.0; Marca."
masked,tokens=m.mask(source,"Marca")
assert m.restore(masked,tokens)==source
assert "Marca" not in masked and "040077" not in masked and "20" not in masked
for wrong in (masked.replace("[[ZXQAA]]","",1),masked+" [[ZXQAA]]",masked+" ZXQZZ"):
    try:m.restore(wrong,tokens);raise AssertionError("invalid marker roundtrip accepted")
    except ValueError:pass
assert m.strict_field("Marca 20 cm.","Marca 20 cm.","Marca","name")
assert not m.strict_field("Marca 20 cm.","Marca 21 cm.","Marca","name")
print("PASS protected literals, exact marker roundtrip, fail-closed recovery")
