#!/usr/bin/env python3
"""Unwired, read-only cryptographic receipt for one explicitly approved review lot.

There is deliberately no command-line entrypoint, provider call or publisher.
A separately authorized, protected VPS adapter supplies the verified snapshot.
"""
import gzip
import hashlib
import json
import os
import re
import subprocess
from datetime import datetime, timedelta, timezone

LANGS = ("es", "en", "fr", "de")
DOCUMENTS = ("source", "cache", "review", "overlay", "queue", "activation")
FIELDS = ("id", "name", "description", "brand")
SCOPE = "sevelora-incremental-review-recovery-20261230"
# Exact original 14-product commitment; no clear product identifiers in code or logs.
TOKENS = frozenset(["15b22ef90f0237752007ed40520586d899d97a5fa7a5d186515c42a66c3e2dc9","15eec8dd21e85a9574e5310130ae1a26c776e49e368a6e558e3217ab7228ce7d","23912d8fbb3c64c9e17de7ec166a4c433941353b83ac1111253bf6232809ad09","4b411585eea4fb728b00e7b4783fa54bfdfbaf44477206cd6cf5066a4cf6b66a","7947c1a62181f7f2b3f467315f6d8266f6d004e7c8291c4e67ae465324a2704f","90ebc210e4ff402e2ffa67a9451d85aba5943c469a61f77be5c58fd45e139b91","a48d3698d5775d74db75ffe681e7708e407b151331bda95e2b2bab1b96871415","bca61467f82d9efe8da9d7c039a12ec291e5eafc697fb4ac76eaf90b11a5e88f","d7e1d5da1df8a3e5310d43e0efc5770ee69cb777fdfa08e2cb958f2ce11d3340","dd489a16aeb81f491a0f0591d02b693b484549c2af22a9f2b2523bebfe386c8e","ddda949c63dac9eb3e639aba9d0c7ff5b63643dc6ea1bd3abff739ef737a1035","e66a8a2e2f1c624ef56eceb63f5682bf5d89b8fd17c1c80770d81bae640a802a","ee90d8f6c5b5a4423ab36cad0037b82eb127bd43a97c86da1da8ba9da256b477","fb1c686e52d394924d829a475234564c2389efd1cda8d510c28f322cfce8f97e"])
FULL_PENDING_IDS_SHA = "630821e2669e2ea0498fb66a19fa2716ebfd62ce390607800bcc05595d6f8680"

def scope_token(pid):
    return sha(("sevelora-recovery-20261230\0"+pid).encode("utf-8"))
MAX_DOCUMENT = 32 * 1024 * 1024
MAX_RECEIPT = 4 * 1024 * 1024
MAX_WINDOW = timedelta(hours=1)


class EnvelopeError(ValueError):
    """Fixed refusal code; never contains any source text or identifiers."""


def require(condition):
    if not condition:
        raise EnvelopeError("SEVELORA_REVIEW_ENVELOPE_REFUSED")


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def canonical(obj):
    return json.dumps(obj, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":"), allow_nan=False).encode("utf-8")


def id_digest(ids):
    # A commitment to the exact set, not just its cardinality. The independent
    # authorized scope supplies this commitment; it is not minted by the exporter.
    require(len(ids) == len(set(ids)) == 14)
    require(all(isinstance(x, str) and re.fullmatch(r"[0-9]+(?:-[0-9]+)?", x)
                for x in ids))
    return sha(canonical(sorted(ids)))


def instant(value):
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    require(parsed.utcoffset() == timedelta(0))
    return parsed


def document_hashes(snapshot):
    require(type(snapshot) is dict and set(snapshot) == set(DOCUMENTS))
    require(all(type(x) is bytes and 0 < len(x) <= MAX_DOCUMENT
                for x in snapshot.values()))
    return {k: sha(snapshot[k]) for k in DOCUMENTS}


def openssl(args, *, data=None, pass_fds=()):
    # No inherited service secrets, output echo, or user-supplied executable.
    result = subprocess.run(
        ["/usr/bin/openssl", *args], input=data, stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL, env={"LC_ALL": "C", "PATH": "/usr/bin:/bin"},
        pass_fds=pass_fds, timeout=20, check=True,
    )
    return result.stdout


def encrypt(payload, certificate, scope, issued, expiry, now):
    require(isinstance(certificate, bytes) and len(certificate) <= 8192)
    require(re.fullmatch(
        rb"-----BEGIN CERTIFICATE-----\r?\n[A-Za-z0-9+/=\r\n]+-----END CERTIFICATE-----\r?\n?",
        certificate))
    require(sha(certificate) == scope["recipient_certificate_sha256"])
    cert_fd = os.memfd_create("sevelora-review-recipient", flags=os.MFD_CLOEXEC)
    try:
        require(os.write(cert_fd, certificate) == len(certificate))
        path = f"/proc/self/fd/{cert_fd}"
        os.lseek(cert_fd, 0, os.SEEK_SET)
        meta = openssl(["x509", "-in", path, "-noout", "-startdate", "-enddate", "-text"],
                       pass_fds=(cert_fd,)).decode("ascii")
        dates = dict(line.split("=", 1) for line in meta.splitlines()
                     if line.startswith(("notBefore=", "notAfter=")))
        start = datetime.strptime(dates["notBefore"], "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
        end = datetime.strptime(dates["notAfter"], "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
        require(issued - timedelta(minutes=5) <= start <= now < expiry <= end)
        require(timedelta(0) < end - start <= timedelta(days=1, seconds=1))
        require("Public Key Algorithm: rsaEncryption" in meta)
        bits = re.search(r"Public-Key: \((\d+) bit\)", meta)
        require(bits is not None and 3072 <= int(bits.group(1)) <= 4096)
        os.lseek(cert_fd, 0, os.SEEK_SET)
        ciphertext = openssl(
            ["cms", "-encrypt", "-binary", "-outform", "DER", "-aes-256-gcm",
             "-recip", path, "-keyopt", "rsa_padding_mode:oaep",
             "-keyopt", "rsa_oaep_md:sha256"], data=gzip.compress(payload),
            pass_fds=(cert_fd,),
        )
        require(bool(ciphertext))
        return ciphertext
    finally:
        os.close(cert_fd)


def assemble(daily, snapshot, scope, now):
    """Use only the existing installed validators and the authorized six-file snapshot."""
    hashes = document_hashes(snapshot)
    require(set(scope) == {"scope", "issued_at", "expires_at", "catalogue_updated_at",
                           "file_sha256", "pending_ids_sha256", "recipient_certificate_sha256"})
    require(scope["scope"] == SCOPE and scope["file_sha256"] == hashes)
    issued, expiry = instant(scope["issued_at"]), instant(scope["expires_at"])
    require(issued <= now < expiry <= issued + MAX_WINDOW)
    catalog, cache, review, overlay, queue, activation = (
        json.loads(snapshot[k]) for k in DOCUMENTS)
    updated = instant(catalog["updatedAt"])
    require(catalog["updatedAt"] == scope["catalogue_updated_at"]
            and updated <= issued and timedelta(0) <= now - updated <= timedelta(hours=36))
    require(catalog.get("version") == 1 and catalog.get("merchantId") == "vivelavita"
            and catalog.get("feedId") == "pt-top2000" and catalog.get("stale") is not True)
    source, m = hashes["source"], daily.m
    require(m.pilot.LANGS == LANGS)
    require(activation == {"schema": 1, "engine": m.ENGINE, "enabled": True})
    require(daily.validated_previous(overlay)
            and cache.get("sourceCatalogSha256") == source
            and cache.get("schema") == 1 and cache.get("mode") == m.pilot.MODE
            and cache.get("production_authorized") is False
            and isinstance(cache.get("entries"), dict))
    # decisions() enforces the existing 1,200-decision bound and forbids duplicates.
    m.decisions(review)
    require(len(review["approvals"]) <= 1200)
    expected, report = m.build(catalog, cache, review, overlay, require_complete=False)
    require(expected == overlay and report["products"] == 298
            and report["approved_pairs"] == 1104 and report["pending_pairs"] == 88)
    computed = daily.review_queue(catalog, cache, {**overlay, "editorialReview": review})
    require(queue == {**computed, "sourceCatalogSha256": source})
    records = computed["records"]
    all_pairs = {(r["id"], r["language"]): r for r in records}
    all_ids = {x[0] for x in all_pairs}
    require(len(records) == len(all_pairs) == 88 and len(all_ids)==22
            and sha(canonical(sorted(all_ids))) == FULL_PENDING_IDS_SHA
            and set(all_pairs) == {(pid, lang) for pid in all_ids for lang in LANGS}
            and set(all_pairs) == {tuple(row) for row in overlay["reviewRequired"]})
    ids = {pid for pid in all_ids if scope_token(pid) in TOKENS}
    require(len(ids)==len(TOKENS)==14 and id_digest(ids)==scope["pending_ids_sha256"]
            and {scope_token(pid) for pid in ids}==TOKENS)
    pairs = {k:r for k,r in all_pairs.items() if k[0] in ids}
    require(len(pairs)==56 and set(pairs)=={(pid,lang) for pid in ids for lang in LANGS}
            and all(r.get("status") in ("structural_review","structurally_clean") for r in pairs.values()))
    products = {p["id"]: p for p in catalog["products"]}
    require(len(products) == len(catalog["products"]) == 298 and all_ids <= products.keys())
    receipt = {"scope": SCOPE, "catalogueUpdatedAt": catalog["updatedAt"],
               "sourceDigest": source, "fileSha256": hashes,
               "pendingIdsSha256": scope["pending_ids_sha256"],
               "recipientCertificateSha256": scope["recipient_certificate_sha256"],
               "expiresAt": scope["expires_at"], "excludedPendingPairs":32,
               "allPendingIdsSha256":FULL_PENDING_IDS_SHA, "products": []}
    for pid in sorted(ids):
        p = products[pid]
        q = m.editorial_source(p, review)
        raw_hash = m.guard.source_hash(p)
        item = {"source": {k: p[k] for k in FIELDS}, "rawSourceHash": raw_hash,
                "reviewSourceHash": m.guard.source_hash(q), "pairs": {}}
        if q is not p:
            item["editorialSource"] = {k: q[k] for k in FIELDS}
        for lang in LANGS:
            row = pairs[(pid, lang)]
            candidate = m.candidate(p, cache, lang)
            require(candidate is not None and m.pair_hash(candidate) == row["candidateHash"]
                    and row["sourceHash"] == raw_hash)
            item["pairs"][lang] = {
                "status": row["status"], "candidate": candidate,
                "candidateHash": row["candidateHash"],
                "proposedTargetHash": row["proposedTargetHash"],
            }
            if "proposedText" in row:
                require(m.pair_hash(row["proposedText"]) == row["proposedTargetHash"])
                item["pairs"][lang]["proposedText"] = row["proposedText"]
        receipt["products"].append(item)
    payload = canonical(receipt)
    require(len(payload) <= MAX_RECEIPT)
    return payload, hashes, issued, expiry


def seal_review_batch(daily, read_snapshot, scope, recipient_certificate, *, now=None):
    """Return ciphertext only; refuse any change while reading or encrypting.

    read_snapshot() must be the already-authorized adapter's guarded read of
    source, cache, review, overlay, queue and activation, returning raw bytes.
    It must not read credentials or extra catalogue data. The scope must come
    from independent authorization, never from that adapter's own snapshot.
    """
    try:
        now = now or datetime.now(timezone.utc)
        payload, hashes, issued, expiry = assemble(daily, read_snapshot(), scope, now)
        encrypted = encrypt(payload, recipient_certificate, scope, issued, expiry, now)
        require(document_hashes(read_snapshot()) == hashes)
        require(datetime.now(timezone.utc) < expiry)
        return encrypted
    except Exception:
        raise EnvelopeError("SEVELORA_REVIEW_ENVELOPE_REFUSED") from None
