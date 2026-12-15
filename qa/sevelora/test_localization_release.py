import importlib.util
import json
import pathlib
import unittest
from unittest.mock import patch

spec=importlib.util.spec_from_file_location("release",pathlib.Path(__file__).with_name("deploy-seo-geo.py"))
release=importlib.util.module_from_spec(spec);spec.loader.exec_module(release)

class TestLocalizedRelease(unittest.TestCase):
    def setUp(self):
        self.catalog={"products":[{"id":str(i),"name":"source","description":"source text","brand":"brand","price":20,"affiliateUrl":"https://example.test/"} for i in range(300)]}
        self.overlay={"entries":{p["id"]:{"translations":{l:{"name":l+" name","description":l+" text"} for l in ("es","en","fr","de")}} for p in self.catalog["products"]}}
        self.overlay["entries"]["0"]["editorialSource"]={"name":"corrected","description":"corrected text"}
    def response(self,port,path,public=False):
        lang=path.split("=")[-1]
        rows=[]
        for p in self.catalog["products"]:
            entry=self.overlay["entries"][p["id"]]
            text=entry.get("editorialSource",p) if lang=="pt-PT" else entry["translations"][lang]
            rows.append({**p,"name":text["name"],"description":text["description"],"contentLanguage":lang})
        return {"content-language":lang,"cache-control":"private, no-store"},json.dumps({"products":rows})
    def test_complete_real_shape(self):
        with patch.object(release,"fetch",side_effect=self.response):
            release.validate_localized_api(3419,self.catalog,self.overlay)
    def test_changed_offer_rejected(self):
        def bad(*args,**kw):
            headers,body=self.response(*args,**kw);data=json.loads(body);data["products"][99]["price"]=1
            return headers,json.dumps(data)
        with patch.object(release,"fetch",side_effect=bad),self.assertRaisesRegex(RuntimeError,"localized_api_offer"):
            release.validate_localized_api(3419,self.catalog,self.overlay)
    def test_untranslated_pair_rejected(self):
        def bad(*args,**kw):
            headers,body=self.response(*args,**kw);data=json.loads(body)
            if args[1].endswith("fr"):data["products"][99]["description"]="source text"
            return headers,json.dumps(data)
        with patch.object(release,"fetch",side_effect=bad),self.assertRaisesRegex(RuntimeError,"localized_api_text"):
            release.validate_localized_api(3419,self.catalog,self.overlay)

if __name__=="__main__":unittest.main()
