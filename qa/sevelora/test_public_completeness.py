from datetime import datetime, timezone
import unittest
from xml.etree import ElementTree as ET
import public_completeness as c

NOW=datetime(2026,12,28,12,tzinfo=timezone.utc)

def fixture(n=300,pending=0,stamp="2026-12-28T00:00:01Z"):
    ns="{http://www.sitemaps.org/schemas/sitemap/0.9}"
    tree=ET.Element(ns+"urlset")
    def add(path):ET.SubElement(ET.SubElement(tree,ns+"url"),ns+"loc").text="https://sevelora.eu"+path
    ids=[str(i+10000) for i in range(n)]
    meta={"merchantId":"vivelavita","feedId":"pt-top2000","stale":False,"updatedAt":stamp,
          "missingByCategory":{"casais":300-n} if n!=300 else {},"missingSlots":300-n}
    meta["replacementCount"]=0
    categories=[cname for cname,quota in c.QUOTAS.items() for _ in range(quota)]
    result={}
    for path in ("/guias","/guias/primeira-compra","/guias/materiais","/guias/privacidade"):add(path)
    for lang in ("pt",*c.LANGS):
        for path in ("inicio","catalogo","sobre","afiliacao"):add("/"+lang+"/"+path)
        for slug in sorted(set(categories[:n])):add("/"+lang+"/categoria/"+slug)
        out=[]
        for i,pid in enumerate(ids):
            p={"id":pid,"selectionSlot":pid,"categories":[categories[i]],"price":12,"currency":"EUR","inStock":True}
            if lang!="pt" and i<n-pending:p["contentLanguage"]=lang
            if lang=="pt" or "contentLanguage" in p:add("/"+lang+"/produto/"+pid)
            out.append(p)
        result[lang]={**meta,"products":out}
    result["sitemap"]=ET.tostring(tree,encoding="utf-8");return result


class Coverage(unittest.TestCase):
    def test_complete(self):
        r=c.assess(fixture(),NOW);self.assertEqual((r["state"],r["pending_pairs"]),("complete",0))
        self.assertEqual(r["sitemap_urls"],1569)
    def test_same_size_alias_or_missing_guide_fails(self):
        for path in (b"/guias/materiais",b"/pt/catalogo",b"/en/categoria/aneis",b"/pt/produto/10000"):
            d=fixture()
            d["sitemap"]=d["sitemap"].replace(path+b"<",b"/produto/10000<")
            with self.assertRaises(ValueError):c.assess(d,NOW)
    def test_actual_category_quota_and_slot_identity(self):
        d=fixture(298)
        for l in ("pt",*c.LANGS):d[l]["products"][0]["categories"]=["casais"]
        with self.assertRaises(ValueError):c.assess(d,NOW)
        d=fixture()
        for l in ("pt",*c.LANGS):d[l]["products"][0]["selectionSlot"]="10001"
        with self.assertRaises(ValueError):c.assess(d,NOW)
    def test_replacement_and_offer_parity(self):
        d=fixture()
        for l in ("pt",*c.LANGS):
            d[l]["products"][-1]["selectionSlot"]="80000"
            d[l]["replacementCount"]=1
        self.assertEqual(c.assess(d,NOW)["replacements_by_category"],{"casais":1})
        d["es"]["products"][0]["price"]+=1
        with self.assertRaises(ValueError):c.assess(d,NOW)
        d=fixture()
        for l in ("pt",*c.LANGS):d[l]["products"][0]["inStock"]=False
        with self.assertRaises(ValueError):c.assess(d,NOW)
    def test_mixed_totals_and_duplicates_outside_products(self):
        d=fixture()
        d["fr"]["replacementCount"]=1
        with self.assertRaises(ValueError):c.assess(d,NOW)
        d=fixture()
        tree=ET.fromstring(d["sitemap"])
        ns="{http://www.sitemaps.org/schemas/sitemap/0.9}"
        for _ in range(2):
            ET.SubElement(ET.SubElement(tree,ns+"url"),ns+"loc").text="https://sevelora.eu/pt/"
        d["sitemap"]=ET.tostring(tree,encoding="utf-8")
        with self.assertRaises(ValueError):c.assess(d,NOW)
    def test_fallback_not_counted(self):
        r=c.assess(fixture(299,14),NOW)
        self.assertEqual((r["state"],r["products"],r["pending_pairs"]),("incomplete",299,56))
        self.assertEqual(r["localized"],{l:285 for l in c.LANGS});self.assertTrue(r["public_sitemap_matches"])
    def test_full_pt_with_missing_translation(self):
        self.assertEqual(c.assess(fixture(300,1),NOW)["state"],"incomplete")
    def test_lisbon_summer_midnight_not_utc_date(self):
        r=c.assess(fixture(stamp="2026-06-14T23:00:01Z"),datetime(2026,6,15,12,tzinfo=timezone.utc))
        self.assertEqual(r["state"],"complete")
    def test_previous_day_or_stale_never_pass(self):
        self.assertFalse(c.assess(fixture(stamp="2026-12-27T23:59:59Z"),NOW)["todays_snapshot"])
        d=fixture()
        for l in ("pt",*c.LANGS):d[l]["stale"]=True
        self.assertEqual(c.assess(d,NOW)["state"],"incomplete")
    def test_mixed_generation_or_duplicate_id_inconclusive(self):
        d=fixture();d["es"]["updatedAt"]="2026-12-27T00:00:01Z"
        with self.assertRaises(ValueError):c.assess(d,NOW)
        d=fixture();d["es"]["products"][0]=d["es"]["products"][1]
        with self.assertRaises(ValueError):c.assess(d,NOW)
    def test_wrong_sitemap_set_same_count_and_misleading_portuguese_card(self):
        d=fixture(299,14);d["sitemap"]=d["sitemap"].replace(b"/fr/produto/10000<",b"/fr/produto/10298<")
        with self.assertRaises(ValueError):c.assess(d,NOW)
        d=fixture();d["de"]["products"][0]["contentLanguage"]="en"
        with self.assertRaises(ValueError):c.assess(d,NOW)
    def test_wrong_scope_future_or_malformed_category(self):
        d=fixture();d["en"]["feedId"]="something-else"
        with self.assertRaises(ValueError):c.assess(d,NOW)
        with self.assertRaises(ValueError):c.assess(fixture(stamp="2026-12-29T00:00:01Z"),NOW)
        d=fixture(299,14);d["pt"]["missingByCategory"]={"bad":1}
        with self.assertRaises(ValueError):c.assess(d,NOW)

if __name__=="__main__":unittest.main()
