import importlib.util
import json
import pathlib
import tempfile
import contextlib
import hashlib
import shutil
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
    def read_mixed(self,header,cache="private, no-store",change_text=False):
        snapshot=self.sample()
        snapshot["fr"][0].pop("contentLanguage")
        if change_text:snapshot["fr"][0]["name"]="unreviewed"
        def get(port,path,public=False):
            lang=path.split("=")[-1]
            return {"content-language":header if lang=="fr" else lang,
                    "cache-control":cache},json.dumps({"products":snapshot[lang]})
        with patch.object(release,"fetch",side_effect=get):
            return release.language_api_snapshot(3418)
    def test_mixed_api_matches_rendered_languages(self):
        for header in ("pt-PT, fr","fr, pt-PT"):
            actual=self.read_mixed(header)
            self.assertEqual(len(release.international_paths(actual)[0]),1568)
    def test_misdeclared_languages_or_cache_rejected(self):
        for header in ("","fr","pt-PT","fr, pt-PT, de","fr, fr, pt-PT","pt-PT,fr,"):
            with self.assertRaisesRegex(RuntimeError,"international_api_headers"):self.read_mixed(header)
        for cache in ("private","no-store","public, private, no-store","private, x-no-store"):
            with self.assertRaisesRegex(RuntimeError,"international_api_headers"):self.read_mixed("fr, pt-PT",cache)
    def test_false_fallback_rejected(self):
        with self.assertRaisesRegex(RuntimeError,"international_api_fallback_text"):
            self.read_mixed("pt-PT, fr",change_text=True)
    def test_exact_fully_approved_count(self):
        urls,groups=release.international_paths(self.sample())
        self.assertEqual(len(urls),1569)
        self.assertNotIn(release.BASE+"/produto/0",urls)
        self.assertIn(release.BASE+"/guias/materiais",urls)
        self.assertTrue(all(g["x-default"]==g["pt-pt"] for g in groups.values()))
        old,clusters=release.international_paths(self.sample(),legacy=True)
        self.assertEqual(len(old),1879)
        self.assertEqual(clusters["/"]["x-default"],"/")
        self.assertEqual(len(groups["/produto/0"]),6)
        self.assertNotIn(release.BASE+"/fr/guias",urls)
    def test_missing_approval_excludes_only_affected_language(self):
        snapshot=self.sample()
        snapshot["fr"][0]["contentLanguage"]="pt-PT"
        urls,groups=release.international_paths(snapshot)
        self.assertEqual(len(urls),1568)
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

class TestInertProvisioningRetirement(unittest.TestCase):
    def manifest(self):
        return json.loads(pathlib.Path(__file__).with_name("release-approval.json").read_text())

    def test_requires_exact_manifest_and_both_deletions(self):
        a=self.manifest()
        for name in release.RETIRED_PROVISIONING:
            with self.assertRaises(RuntimeError):
                release.validate_release_manifest({**a,"paths":[name]})
        if not set(a["paths"]).intersection(release.RETIRED_PROVISIONING):return
        self.assertEqual(release.validate_release_manifest(a),a)
        for changes in ({"source_pr":a["source_pr"]+1},{"source_commit":"b"*40},
                        {"paths":sorted(a["paths"]+["infra/sexshop-vivelavita-sync.timer"])}):
            with self.assertRaises(RuntimeError):
                release.validate_release_manifest({**a,**changes})

    def test_deletion_must_match_old_objects_and_leave_no_replacement(self):
        a=self.manifest()
        proof=release.retirement_proof(a)
        if not proof:return
        entries=["100644 blob "+oid+"\t"+name+"\n" for name,oid in proof.items()]
        deleted="".join("D\t"+name+"\n" for name in proof)
        with patch.object(release.subprocess,"check_output",side_effect=["",*entries,deleted]):
            release.validate_provisioning_delta(a,"source")
        for inputs in ([entries[0]],["","unknown"],["",*entries,deleted.replace("D","M")],
                       ["",*entries,deleted+"M\tinfra/sexshop-vivelavita-sync.timer\n"]):
            with patch.object(release.subprocess,"check_output",side_effect=inputs),self.assertRaises(RuntimeError):
                release.validate_provisioning_delta(a,"source")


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
        a={**self.manifest(),"schema":2}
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
        a={**self.manifest(),"schema":2}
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
        with patch.object(release.os,"readlink",return_value="releases/"+"a"*40+"/app"),patch.object(release,"international_source_identity",return_value=identity),\
             patch.object(release,"language_api_snapshot",return_value=snapshot),\
             patch.object(release,"validate_geo_routes") as geo,\
             patch.object(release,"validate_international") as intl,\
             patch.object(release,"validate_titles") as titles:
            self.assertEqual(release.validate_existing_international(),(identity,snapshot))
            self.assertEqual([x.kwargs["public"] for x in intl.call_args_list],[False,True])
            self.assertTrue(all(x.args==(3418,snapshot) for x in intl.call_args_list))
            self.assertEqual(geo.call_count,2);self.assertEqual(titles.call_count,2)
    def test_concurrent_refresh_refuses_snapshot(self):
        with patch.object(release.os,"readlink",return_value="releases/"+"a"*40+"/app"),patch.object(release,"international_source_identity",side_effect=[("a","b"),("c","d")]),\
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


class TestApplicationReleaseTransaction(TestReusableReleaseManifest):
    def exercise(self,mode):
        a=self.manifest()
        with tempfile.TemporaryDirectory() as d:
            root=pathlib.Path(d);(root/"infra").mkdir();(root/".private").mkdir()
            (root/".private/vivelavita-feed-url").touch()
            (root/"data").mkdir()
            (root/"data/vivelavita-catalog.json").write_text("current synthetic source")
            source=root/"data/vivelavita-catalog.json"
            target,old,retired=(a[k] for k in ("source_commit","previous_active","previous_rollback"))
            for sha in (old,retired):(root/"releases"/sha/"app").mkdir(parents=True)
            (root/"current").symlink_to("releases/"+old+"/app")
            previous=root/"infra/previous-release.txt"
            previous.write_text("releases/"+retired+"/app\n")
            stage=root/".incoming/seo-geo-1";stage.mkdir(parents=True)
            (root/".incoming/metrics").mkdir()
            (stage/"manifest.json").write_text(json.dumps(a))
            payload=b"synthetic release archive"
            (stage/"release.tgz").write_bytes(payload)
            (stage/"release.sha256").write_text(hashlib.sha256(payload).hexdigest()+" release.tgz\n")
            def cmd(*args,**kw):
                if args[0]=="runuser":return target.encode()
                if args[0]=="tar":
                    (root/"releases"/target/"app").mkdir()
                return b""
            def cleanup(path):
                self.assertTrue(path.is_relative_to(root))
                shutil.rmtree(path)
            def identity():
                return (source.read_text(),"approved synthetic overlay")
            calls=[]
            def baseline():
                calls.append(identity())
                return identity(),{"snapshot":"synthetic"}
            def validate(port,snapshot,public=False):
                if mode=="rollback" and port==3418 and (root/"current").readlink().parts[1]==target:
                    source.write_text("refreshed synthetic source")
                    raise RuntimeError("simulated_candidate_failure")
                if mode=="concurrent" and port==3419:
                    source.write_text("refreshed synthetic source")
            with contextlib.ExitStack() as stack:
                def mock(name,**kwargs):return stack.enter_context(patch.object(release,name,**kwargs))
                mock("ROOT",new=root);run=mock("run",side_effect=cmd)
                for name in ("active","direct_listener","geo_environment","ready","verify_release_ops",
                             "validate_geo_routes","validate_titles","stop_preview"):mock(name)
                mock("lowcost_identity",return_value=("unchanged",))
                mock("geo_identity",return_value=("unchanged",))
                mock("validate_existing_international",side_effect=baseline)
                mock("international_source_identity",side_effect=identity)
                mock("validate_international",side_effect=validate)
                mock("no_consumers",return_value=True)
                mock("clean_exact",side_effect=cleanup)
                stack.enter_context(patch.object(release.subprocess,"Popen"))
                if mode in ("rollback","concurrent"):
                    error="simulated_candidate_failure" if mode=="rollback" else "international_source_changed_during_preview"
                    with self.assertRaisesRegex(RuntimeError,error):release.deploy(stage)
                    self.assertEqual(release.read_release_pointers(),(old,retired))
                    self.assertEqual(source.read_text(),"refreshed synthetic source")
                    self.assertEqual(calls[-1][0],"refreshed synthetic source")
                elif mode=="preview":
                    release.deploy(stage,preview_only=True)
                    self.assertEqual(release.read_release_pointers(),(old,retired))
                    self.assertFalse(stage.exists())
                else:
                    release.deploy(stage)
                    self.assertEqual(release.read_release_pointers(),(target,old))
                    self.assertFalse(stage.exists())
                restarts=[x for x in run.call_args_list if x.args[:2]==("systemctl","restart")]
                self.assertEqual(len(restarts),{"preview":0,"publish":1,"rollback":2,"concurrent":0}[mode])
                self.assertFalse((root/"releases"/target).exists() if mode!="publish" else (root/"releases"/retired).exists())
    def test_isolated_preview_never_switches_production(self):self.exercise("preview")
    def test_successful_application_release_keeps_prior_active(self):self.exercise("publish")
    def test_failed_candidate_restores_app_not_new_catalogue(self):self.exercise("rollback")
    def test_changed_source_refuses_switch(self):self.exercise("concurrent")


if __name__=="__main__":unittest.main()

class TestMidnightReserve(unittest.TestCase):
    def test_move_only_designated_unused_revision_and_refuse_collision(self):
        import pathlib,tempfile
        with tempfile.TemporaryDirectory() as tmp,patch.object(release,"ROOT",pathlib.Path(tmp)):
            root=release.ROOT
            (root/"infra").mkdir()
            sha=release.SELECTOR_PREDECESSOR
            src=root/"releases"/sha
            src.mkdir(parents=True)
            (src/"marker").write_text("held")
            release.retire_release(sha,preflight=True)
            self.assertTrue(src.exists())
            with patch.object(release,"no_consumers",return_value=False),self.assertRaises(RuntimeError):
                release.retire_release(sha)
            with patch.object(release,"no_consumers",return_value=True):
                release.retire_release(sha)
            dest=root/"infra"/".pre-midnight-rollback-20261230"
            self.assertEqual((dest/sha/"marker").read_text(),"held")
            self.assertFalse(src.exists())
            self.assertEqual(dest.stat().st_mode & 0o777,0o700)
            src.mkdir()
            with self.assertRaises(RuntimeError):release.retire_release(sha)
