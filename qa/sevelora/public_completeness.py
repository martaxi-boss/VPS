#!/usr/bin/env python3
"""Public Sevelora completeness only. Never fetch the feed, write, or restart."""
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from http.client import HTTPException
import json
import re
import sys
import time
from urllib.parse import urlsplit
from urllib.request import build_opener, HTTPRedirectHandler, Request
from xml.etree import ElementTree
from zoneinfo import ZoneInfo

ROOT = "https://sevelora.eu"
LANGS = ("es", "en", "fr", "de")
URLS = {"pt": ROOT + "/api/catalogo?lang=pt-PT",
        **{l: ROOT + "/api/catalogo?lang=" + l for l in LANGS},
        "sitemap": ROOT + "/sitemap-search.xml"}
ROUTE = re.compile(r"/(?:(pt|es|en|fr|de)/)?produto/([0-9]+(?:-[0-9]+)?)/?\Z")
PID = re.compile(r"[0-9]+(?:-[0-9]+)?\Z")
CATEGORIES = {"casais", "anal", "estimuladores", "aneis", "lingerie", "masturbadores",
              "feromonas", "bem-estar", "massagem"}
MAX_BYTES = 16 * 1024 * 1024
LISBON = ZoneInfo("Europe/Lisbon")


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def require(condition):
    if not condition:
        raise ValueError("inconsistent_public_evidence")


def read(key):
    request = Request(URLS[key], headers={"User-Agent":"Sevelora-completeness/1.0"})
    with build_opener(NoRedirect()).open(request, timeout=16) as response:
        require(response.status == 200 and response.geturl() == URLS[key])
        raw=response.read(MAX_BYTES+1)
        require(len(raw)<=MAX_BYTES)
        return raw if key == "sitemap" else json.loads(raw)


def assess(docs, now):
    pt = docs["pt"]
    stamp = pt["updatedAt"];require(isinstance(stamp,str))
    observed = datetime.fromisoformat(stamp.replace("Z","+00:00"))
    require(observed.tzinfo is not None and observed <= now+timedelta(minutes=5))
    sets={};actual={}
    for lang in ("pt", *LANGS):
        d=docs[lang]
        require(d["merchantId"]=="vivelavita" and d["feedId"]=="pt-top2000" and d["updatedAt"]==stamp)
        require(isinstance(d["stale"],bool) and d["stale"] == pt["stale"])
        rows=d["products"];require(isinstance(rows,list) and 0<len(rows)<=300)
        ids=[p["id"] for p in rows];require(all(isinstance(i,str) and PID.fullmatch(i) for i in ids))
        require(len(ids)==len(set(ids)))
        sets[lang]=set(ids)
        actual[lang]=sets[lang] if lang=="pt" else {p["id"] for p in rows if p.get("contentLanguage")==lang}
    require(all(v==sets["pt"] for v in sets.values()))
    vacancies=300-len(sets["pt"])
    cats=pt["missingByCategory"]
    require(isinstance(cats,dict) and set(cats)<=CATEGORIES and all(type(n) is int and n>=0 for n in cats.values()))
    require(type(pt["missingSlots"]) is int and pt["missingSlots"]==vacancies==sum(cats.values()))
    ns="{http://www.sitemaps.org/schemas/sitemap/0.9}"
    raw=docs["sitemap"];require(len(raw)<=MAX_BYTES and b"<!DOCTYPE" not in raw.upper())
    tree=ElementTree.fromstring(raw);require(tree.tag==ns+"urlset")
    routes={l:set() for l in ("base","pt",*LANGS)}
    for loc in tree.findall(ns+"url/"+ns+"loc"):
        u=urlsplit(loc.text or "")
        require(u.scheme=="https" and u.netloc=="sevelora.eu" and not u.query and not u.fragment)
        match=ROUTE.fullmatch(u.path)
        if not match:
            require("/produto/" not in u.path)
            continue
        lang=match[1] or "base";pid=match[2];require(pid not in routes[lang]);routes[lang].add(pid)
    require(routes["base"]==sets["pt"] and all(routes[l]==actual[l] for l in ("pt",*LANGS)))
    fresh=not pt["stale"] and observed.astimezone(LISBON).date()==now.astimezone(LISBON).date()
    gaps={l:len(sets["pt"]-actual[l]) for l in LANGS}
    full=fresh and not vacancies and not any(gaps.values())
    return {"state":"complete" if full else "incomplete","snapshot_utc":observed.astimezone(timezone.utc).isoformat(),
            "todays_snapshot":fresh,"products":len(sets["pt"]),"target":300,
            "vacancies_by_category":cats,"localized":{l:len(actual[l]) for l in LANGS},
            "pending_pairs":sum(gaps.values()),"missing_by_language":gaps,"public_sitemap_matches":True}


def collect(fetch=read, now=None):
    with ThreadPoolExecutor(max_workers=3) as pool:
        docs=dict(zip(URLS,pool.map(fetch,URLS)))
    return assess(docs, now or datetime.now(timezone.utc))


def main():
    for attempt in range(2):
        try:
            result=collect();break
        except (OSError,HTTPException,ValueError,TypeError,KeyError,AttributeError,ElementTree.ParseError):
            if attempt==1:
                print("SEVELORA_PUBLIC_COMPLETENESS=inconclusive (transport, snapshot, response or sitemap mismatch)")
                return 2
            time.sleep(3)
    print("SEVELORA_PUBLIC_COMPLETENESS="+json.dumps(result,ensure_ascii=True,sort_keys=True))
    return 0 if result["state"]=="complete" else 1


if __name__=="__main__":
    sys.exit(main())
