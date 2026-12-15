import importlib.util
import json
import pathlib
import copy
import tempfile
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


class TestInternationalSEO(unittest.TestCase):
    def sample(self):
        rows=[{"id":str(i),"name":"source","description":"source text","categories":[release.CATEGORIES[i%9]],"price":12}
              for i in range(300)]
        return {lang:[{**p,"contentLanguage":lang} for p in rows] for _,lang,_ in release.INTERNATIONAL_LOCALES}
    def test_exact_fully_approved_count(self):
        urls,groups=release.international_paths(self.sample())
        self.assertEqual(len(urls),1879)
        self.assertEqual(len(groups["/produto/0"]),6)
        self.assertNotIn(release.BASE+"/fr/guias",urls)
    def test_missing_approval_excludes_only_affected_language(self):
        snapshot=self.sample()
        snapshot["fr"][0]["contentLanguage"]="pt-PT"
        urls,groups=release.international_paths(snapshot)
        self.assertEqual(len(urls),1878)
        self.assertNotIn(release.BASE+"/fr/produto/0",urls)
        self.assertNotIn("fr",groups["/produto/0"])
        self.assertIn(release.BASE+"/en/produto/0",urls)
        self.assertIn(release.BASE+"/pt/produto/0",urls)
    def test_api_change_rejected_before_publication(self):
        original=self.sample()
        changed=self.sample()
        changed["en"][0]["price"]=1
        with patch.object(release,"language_api_snapshot",return_value=changed),self.assertRaisesRegex(RuntimeError,"international_translation_or_offer_changed"):
            release.validate_international(3419,original)

class TestReusableReleaseManifest(unittest.TestCase):
    def manifest(self):
        return {"schema":3,"geo_mode":"preserve","source_repository":"martaxi-boss/Sexshop",
                "source_commit":"a"*40,"source_pr_head":"b"*40,"previous_active":"c"*40,
                "previous_rollback":"d"*40,"source_pr":987,"source_ci_run":1001,
                "browser_ci_run":1002,"benchmark_ci_run":1003,"international_seo":True,
                "paths":["apps/ecommerce-shop-demo/src/app/page.tsx"]}
    def test_future_revisions_not_hardcoded(self):
        a=self.manifest()
        self.assertEqual(release.validate_release_manifest(a),a)
        a.update(source_commit="1"*40,source_pr_head="2"*40,previous_active="3"*40,previous_rollback="4"*40,source_pr=1004)
        self.assertEqual(release.validate_release_manifest(a),a)
    def test_historical_only_for_unchanged_inspection(self):
        a=json.loads(pathlib.Path(__file__).with_name("release-approval.json").read_text())
        self.assertEqual(a["schema"],2)
        self.assertEqual(release.validate_release_manifest(a,allow_historical=True),a)
        with self.assertRaisesRegex(RuntimeError,"historical_approval_not_deployable"):
            release.validate_release_manifest(a)
    def test_old_localization_and_supplier_modes_rejected(self):
        for changed in ({"localization":{}},{"international_seo":False},{"paths":["infra/sexshop-vivelavita-sync.timer"]},
                        {"paths":["scripts/check-vivelavita-health.mjs"]},{"paths":["scripts/vivelavita-selection.json"]},
                        {"paths":["../anything"]},{"paths":["/etc/passwd"]},{"paths":["apps/a","apps/a"]},
                        {"source_pr":True},{"previous_active":"a"*40},{"source_repository":"other/repo"}):
            with self.subTest(changed=changed),self.assertRaises(RuntimeError):
                release.validate_release_manifest({**self.manifest(),**changed})
    def test_historical_manifest_cannot_execute_deploy(self):
        a=json.loads(pathlib.Path(__file__).with_name("release-approval.json").read_text())
        with tempfile.TemporaryDirectory() as d:
            root=pathlib.Path(d);stage=root/".incoming/seo-geo-1";stage.mkdir(parents=True)
            (stage/"manifest.json").write_text(json.dumps(a))
            with patch.object(release,"ROOT",root),patch.object(release,"run") as run:
                with self.assertRaisesRegex(RuntimeError,"historical_approval_not_deployable"):
                    release.deploy(stage)
                run.assert_not_called()


class TestInternationalBaseline(unittest.TestCase):
    def test_current_baseline_validates_backend_and_tls(self):
        identity=("source","overlay")
        snapshot=TestInternationalSEO().sample()
        with patch.object(release,"international_source_identity",return_value=identity),\
             patch.object(release,"language_api_snapshot",return_value=snapshot),\
             patch.object(release,"validate_geo_routes") as geo,\
             patch.object(release,"validate_international") as intl,\
             patch.object(release,"validate_titles") as titles:
            self.assertEqual(release.validate_existing_international(),(identity,snapshot))
            self.assertEqual([x.kwargs["public"] for x in intl.call_args_list],[False,True])
            self.assertTrue(all(x.args==(3418,snapshot) for x in intl.call_args_list))
            self.assertEqual(geo.call_count,2);self.assertEqual(titles.call_count,2)
    def test_concurrent_refresh_refuses_snapshot(self):
        with patch.object(release,"international_source_identity",side_effect=[("a","b"),("c","d")]),\
             patch.object(release,"language_api_snapshot",return_value=TestInternationalSEO().sample()),\
             patch.object(release,"validate_geo_routes"),patch.object(release,"validate_international"),\
             patch.object(release,"validate_titles"),self.assertRaisesRegex(RuntimeError,"changed_during_baseline"):
            release.validate_existing_international()
    def test_read_release_pointers_dynamic_and_exact(self):
        with tempfile.TemporaryDirectory() as d:
            root=pathlib.Path(d);(root/"infra").mkdir()
            revisions=("a"*40,"b"*40)
            for sha in revisions:(root/"releases"/sha/"app").mkdir(parents=True)
            (root/"current").symlink_to("releases/"+revisions[0]+"/app")
            (root/"infra/previous-release.txt").write_text("releases/"+revisions[1]+"/app\n")
            with patch.object(release,"ROOT",root):
                self.assertEqual(release.read_release_pointers(),revisions)
                (root/"releases"/("c"*40)).mkdir()
                with self.assertRaisesRegex(RuntimeError,"unexpected_releases"):release.read_release_pointers()


if __name__=="__main__":unittest.main()
