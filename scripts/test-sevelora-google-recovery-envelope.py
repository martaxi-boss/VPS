#!/usr/bin/env python3
"""Synthetic-only review receipt tests; no VPS access or network."""
import copy
import contextlib
import io
import gzip
import importlib.util
import json
import os
import subprocess
from datetime import datetime, timedelta, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent


def load(name, filename):
    spec = importlib.util.spec_from_file_location(name, HERE / filename)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


d = load("daily", "sevelora-google-daily.py")
e = load("envelope", "sevelora-google-review-recovery-envelope.py")
m = d.m


def fixture():
    # Build exactly the same shape as the production review queue with fake text.
    now = datetime.now(timezone.utc)
    products = [{"id": str(7100000 + i), "name": "Marca artigo privado",
                 "description": "Marca: medida 20 cm.", "brand": "Marca", "price": 13}
                for i in range(300)]
    cat = {"version": 1, "merchantId": "vivelavita", "feedId": "pt-top2000",
           "updatedAt": (now - timedelta(minutes=5)).isoformat(), "products": products}
    cache, jobs, _ = m.pilot.make_plan(cat, {})
    for batch in m.pilot.batches(jobs):
        m.pilot.apply_result(cache, batch, {"results": [
            {"id": j["id"], "text": "Marca item" if j["field"] == "name"
             else "Marca: length 20 cm."} for j in batch]})
    approvals = []
    for p in products:
        for lang in m.pilot.LANGS:
            pair = m.candidate(p, cache, lang)
            approvals.append({"id": p["id"], "language": lang, "sourceHash": m.guard.source_hash(p),
                              "candidateHash": m.pair_hash(pair), "targetHash": m.pair_hash(pair),
                              "decision": "approved", "reviewedFields": ["name", "description"]})
    review = {"schema": 1, "engine": m.ENGINE, "production_authorized": True,
              "reviewedBy": "synthetic fixture only", "approvals": approvals}
    full, _ = m.build(cat, cache, review, require_complete=True)
    ids = {p["id"] for p in products[:14]}
    full_ids={p["id"] for p in products[:22]}
    e.TOKENS=frozenset(e.scope_token(i) for i in ids)
    e.FULL_PENDING_IDS_SHA=e.sha(e.canonical(sorted(full_ids)))
    absent={products.pop()["id"],products.pop()["id"]}
    cat["products"] = products
    review["approvals"] = [r for r in approvals if r["id"] not in full_ids | absent]
    for pid in absent:cache["entries"].pop(pid)
    # A missing unauthorised extra candidate must not broaden/refuse the
    # exact original scope; the other 32 never leave the VPS.
    cache["entries"][products[14]["id"]]["translations"]["es"].pop("description")
    for p in products[:3]:
        for lang in e.LANGS:
            cache["entries"][p["id"]]["translations"][lang]["description"]["text"] = "Marca: length 40 cm."
    full["reviewRequired"] = [[i, lang] for i in sorted(full_ids) for lang in e.LANGS]
    source = e.canonical(cat)
    cache["sourceCatalogSha256"] = e.sha(source)
    overlay, report = m.build(cat, cache, review, full, require_complete=False)
    assert report["approved_pairs"] == 1104 and report["pending_pairs"] == 88
    queue = d.review_queue(cat, cache, {**overlay, "editorialReview": review})
    queue["sourceCatalogSha256"] = e.sha(source)
    activation = {"schema": 1, "engine": m.ENGINE, "enabled": True}
    snapshot = {"source": source, **{k: e.canonical(v) for k, v in
                                   (("cache", cache), ("review", review), ("overlay", overlay),
                                    ("queue", queue), ("activation", activation))}}
    return snapshot, ids, cat["updatedAt"]


def keypair():
    # The synthetic test's ephemeral private key never touches the filesystem.
    key = os.memfd_create("synthetic-test-private-key", flags=os.MFD_CLOEXEC)
    try:
        result = subprocess.run(
            ["/usr/bin/openssl", "req", "-x509", "-newkey", "rsa:3072", "-nodes", "-days", "1",
             "-subj", "/CN=synthetic-review", "-keyout", f"/proc/self/fd/{key}", "-out", "/dev/stdout"],
            pass_fds=(key,), stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, check=True, timeout=30)
        os.lseek(key, 0, os.SEEK_SET)
        return key, result.stdout
    except Exception:
        os.close(key)
        raise


def decrypt(ciphertext, key, certificate):
    cert = os.memfd_create("synthetic-test-certificate", flags=os.MFD_CLOEXEC)
    try:
        os.write(cert, certificate)
        os.lseek(cert, 0, os.SEEK_SET)
        os.lseek(key, 0, os.SEEK_SET)
        return subprocess.run(
            ["/usr/bin/openssl", "cms", "-decrypt", "-binary", "-inform", "DER",
             "-recip", f"/proc/self/fd/{cert}", "-inkey", f"/proc/self/fd/{key}"],
            pass_fds=(cert, key), input=ciphertext, stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL, timeout=15)
    finally:
        os.close(cert)


def refused(snapshot, scope, certificate, reader=None):
    try:
        e.seal_review_batch(d, reader or (lambda: snapshot), scope, certificate)
    except e.EnvelopeError as exc:
        assert str(exc) == "SEVELORA_REVIEW_ENVELOPE_REFUSED"
    else:
        raise AssertionError("guard accepted a disallowed envelope")


snapshot, ids, stamp = fixture()
unchanged = snapshot.copy()
issued = datetime.now(timezone.utc)
key, cert = keypair()
other_key, other_cert = keypair()
try:
    scope = {"scope": e.SCOPE, "issued_at": issued.isoformat(),
             "expires_at": (issued + timedelta(minutes=30)).isoformat(),
             "catalogue_updated_at": stamp, "file_sha256": e.document_hashes(snapshot),
             "pending_ids_sha256": e.id_digest(ids), "recipient_certificate_sha256": e.sha(cert)}
    stdout, stderr = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
        cipher = e.seal_review_batch(d, lambda: snapshot, scope, cert)
        refused(snapshot, scope, other_cert)
    assert stdout.getvalue() == stderr.getvalue() == ""
    assert b"Marca" not in cipher and b"private-key" not in cipher
    opened = decrypt(cipher, key, cert)
    assert opened.returncode == 0
    body = json.loads(gzip.decompress(opened.stdout))
    assert {p["source"]["id"] for p in body["products"]} == ids
    assert len(body["products"]) == 14 and all(set(p["pairs"]) == set(e.LANGS)
                                               for p in body["products"])
    pair_rows = [v for p in body["products"] for v in p["pairs"].values()]
    assert len(pair_rows) == 56
    assert sum(r["status"] == "structural_review" for r in pair_rows) == 12
    assert sum(r["status"] == "structurally_clean" for r in pair_rows) == 44
    assert body["fileSha256"] == e.document_hashes(snapshot)
    assert body["excludedPendingPairs"]==32 and body["allPendingIdsSha256"]==e.FULL_PENDING_IDS_SHA
    assert all(set(p["source"]) == set(e.FIELDS) for p in body["products"])
    assert decrypt(cipher, other_key, other_cert).returncode != 0
    damaged = bytearray(cipher)
    damaged[-12] ^= 0x80
    assert decrypt(bytes(damaged), key, cert).returncode != 0
    assert snapshot == unchanged and e.document_hashes(snapshot) == scope["file_sha256"]
    print("PASS only original 14/56 among 22/88, excluded 32 untouched, authenticated recipient, tamper rejection, no input changes")

    refused(snapshot, scope, other_cert)
    refused(snapshot, {**scope, "recipient_certificate_sha256": e.sha(cert + other_cert)}, cert + other_cert)
    refused(snapshot, {**scope, "pending_ids_sha256": e.id_digest(set(sorted(ids)[1:]) | {"9999999"})}, cert)
    refused(snapshot, {**scope, "expires_at": (issued - timedelta(seconds=1)).isoformat()}, cert)
    refused(snapshot, {**scope, "expires_at": (issued + timedelta(hours=2)).isoformat()}, cert)
    refused(snapshot, {**scope, "catalogue_updated_at": (issued - timedelta(minutes=6)).isoformat()}, cert)
    changed = snapshot.copy()
    changed["source"] += b" "
    refused(changed, scope, cert)
    readbacks = iter((snapshot, changed))
    refused(snapshot, scope, cert, lambda: next(readbacks))

    # Reauthorize the synthetic mutated bytes, so each structural/manifest guard
    # is tested independently rather than succeeding only because the SHA did not match.
    def mutate(name, fn):
        copy_docs = snapshot.copy()
        value = json.loads(copy_docs[name])
        fn(value)
        copy_docs[name] = e.canonical(value)
        refused(copy_docs, {**scope, "file_sha256": e.document_hashes(copy_docs)}, cert)

    mutate("review", lambda r: r["approvals"].extend(copy.deepcopy(r["approvals"][:97])))
    mutate("review", lambda r: r["approvals"].append(copy.deepcopy(r["approvals"][0])))
    mutate("queue", lambda q: q["records"].append(copy.deepcopy(q["records"][0])))
    mutate("queue", lambda q: q["records"][0].update({"candidateHash": "0"*64}))
    mutate("cache", lambda c: c.update({"sourceCatalogSha256": "0"*64}))
    mutate("cache", lambda c: c["entries"][sorted(ids)[0]]["translations"]["es"].pop("description"))
    mutate("activation", lambda a: a.update({"enabled": False}))
    assert snapshot == unchanged
    print("PASS wrong/combined recipient, wrong exact IDs, stale/expired scope, concurrent change, duplicate/oversized manifest, changed queue/cache, disabled activation refused")
finally:
    os.close(key)
    os.close(other_key)
