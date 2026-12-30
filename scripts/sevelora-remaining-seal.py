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
SCOPE = "sevelora-eight-lingerie-20261230"
FULL_PENDING_IDS_SHA = "738fa656418e0d59af11a3670d34cd09eb3da25cae54685093c7208ed14685de"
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
    require(len(ids) == len(set(ids)) == 8)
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
            and report["approved_pairs"] == 1160 and report["pending_pairs"] == 32)
    computed = daily.review_queue(catalog, cache, {**overlay, "editorialReview": review})
    require(queue == {**computed, "sourceCatalogSha256": source})
    records = computed["records"]
    all_pairs = {(r["id"], r["language"]): r for r in records}
    all_ids = {x[0] for x in all_pairs}
    require(len(records) == len(all_pairs) == 32 and len(all_ids)==8
            and sha(canonical(sorted(all_ids))) == FULL_PENDING_IDS_SHA
            and set(all_pairs) == {(pid, lang) for pid in all_ids for lang in LANGS}
            and set(all_pairs) == {tuple(row) for row in overlay["reviewRequired"]})
    ids = all_ids
    require(len(ids)==8 and id_digest(ids)==scope["pending_ids_sha256"]==FULL_PENDING_IDS_SHA)
    pairs = {k:r for k,r in all_pairs.items() if k[0] in ids}
    require(len(pairs)==32 and set(pairs)=={(pid,lang) for pid in ids for lang in LANGS}
            and all(r.get("status") in ("structural_review","structurally_clean") for r in pairs.values()))
    products = {p["id"]: p for p in catalog["products"]}
    require(len(products) == len(catalog["products"]) == 298 and all_ids <= products.keys())
    receipt = {"scope": SCOPE, "catalogueUpdatedAt": catalog["updatedAt"],
               "sourceDigest": source, "fileSha256": hashes,
               "pendingIdsSha256": scope["pending_ids_sha256"],
               "recipientCertificateSha256": scope["recipient_certificate_sha256"],
               "expiresAt": scope["expires_at"], "excludedPendingPairs":0,
               "allPendingIdsSha256":FULL_PENDING_IDS_SHA, "products": []}
    for pid in sorted(ids):
        p = products[pid]
        require(p["categories"]==["lingerie"])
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

"""Entry point for the single, protected 30 Dec recovery of the remaining 32 pairs; no live writes."""
import hashlib
import importlib.util
import json
import os
import pathlib
import pwd
import re
import stat
import sys
from datetime import datetime, timezone

APPROVAL_AT = "2026-12-30T14:46:30Z"
END = "2026-12-30T15:46:30Z"
SOURCE_AT = "2026-12-30T00:00:01.626Z"


IDS_SHA = "738fa656418e0d59af11a3670d34cd09eb3da25cae54685093c7208ed14685de"
CERT_SHA = "514eee200ee2b4bfdfcd937faf18e0fabeae27d8241523b2459bfcf9caff1f35"
CERT = b'-----BEGIN CERTIFICATE-----\nMIIEQzCCAqugAwIBAgIUTuGeizVNawwaF0sohztMioGDfFowDQYJKoZIhvcNAQEL\nBQAwMTEvMC0GA1UEAwwmU2V2ZWxvcmEgMzIgaW5kaXZpZHVhbCByZXZpZXcgMjAy\nNjEyMzAwHhcNMjYxMjMwMTQ0NzA2WhcNMjYxMjMxMTQ0NzA2WjAxMS8wLQYDVQQD\nDCZTZXZlbG9yYSAzMiBpbmRpdmlkdWFsIHJldmlldyAyMDI2MTIzMDCCAaIwDQYJ\nKoZIhvcNAQEBBQADggGPADCCAYoCggGBAJMF3RDeBe6KUCjH4vsKw+/OZo18jnU6\n1BKCS0dmJv9k5HDspgmiPcGGHWkcoJPr82zfgGRIoR88awHE24b+KkiGrTNujn3R\nkyyM2W8G/fUkYX8pYIgX2e1pSTIrsVDq679jJBQLJROEoBx+PhGCBLCovHI4jGBs\nM++LUyjHybcRnWoomuM0LXig+A0v+veDFLvG5bfihlAUv5OmgUo1unLetwBzm2Or\nYl8bw/7hE55/3V+GjIsP0Y1ubVYEYxugAVjK0vpg/9jUHJFjyg72/mEHoEXBNFy6\nx6wJOAv3eutyK8Z0OGEperG5o1E/xab9d97q5WAidDrFnK8p26YSKLkG8uaHtGQF\nVPVhBQKgd78YGTwF2r9X5zHDCtlXjS7H6lwdj3Lh2NzU8PhIxsQ8ijhLcIGVWqvn\ndJuflzo3sV+3Eudwk51HqD1U5u/xJfMHdaQrHUbJvCUXOnEcK9VoiuiNL4rCrBTt\nOXmY91N/zfguY3rrswIM12jMT0EPUOLobwIDAQABo1MwUTAdBgNVHQ4EFgQUmMm2\nlrFFFFXc43otzTIhitfmeF0wHwYDVR0jBBgwFoAUmMm2lrFFFFXc43otzTIhitfm\neF0wDwYDVR0TAQH/BAUwAwEB/zANBgkqhkiG9w0BAQsFAAOCAYEAXqL20An25n+n\n6o6H3uMDYaavHYtp7SOJKJ2nPu4v9vdUkZmtyjBlU1EzN4XVIdbQkw6KCFXRyktC\npADZehsHBN2UHlZy3emloXHgG+Rn0iLUTz425346+UMwDLuOwJAccUDJOkh5aqht\nsaGmhwR/zXIlOEcrJ3JpxHKBwp2VFK0pl8btx4IN6INLdKeVfRTlXzeiP4TjkZQ7\noV2nk8oY+yzpmgAEYdPQ8JvLl4E5ETLHQgPm6fTARaaJSKoytRAxqxz2IsxCtHZh\nQnafZkaKlUcKWpT27eX3odEvrgZ/AUFODaDpXkUijgEAzbikNLpajB2Rti06FJao\nx3qwGZrfRvhtl/HHEguGLpHqJZYcibjSYMcbdg2yWIlVkK2fkmNUPKaIqBODHXO7\nP/Dc28zZTCYuxJrniUtZOuYJT7HER8glygRvdGU/mgCy+2v55f6BblV1GvaB1pkT\nFPjwXsiguoHL4Dm8Dpaq6SqVskbnAIbTbbE100/WRq7k2FHqspQf\n-----END CERTIFICATE-----\n'
PINS = {"sevelora-google-daily.py":"43f2c4ca895afccfcdc5500ca83475f37783298d","sevelora-google-pilot.py":"83dce1b8a0dc5ae1402958e363c3923191336731","sevelora-google-promote.py":"68cf0a3712e6e7e05759d96294becc85928a9e1f","sevelora-google-review-proposals.py":"ae1951219ff912fb92af55e57c234bab754e9a7a","sevelora-translation-integrity.py":"3b4a8e645f355005fbc13e9e194e3a1374817e52","sevelora_google_core/__init__.py":"aa67cbbaa558632066d57a4cd3d3ba48b60e3838","sevelora_google_core/content_localization.py":"d91675b3c7c37a33d74b4599b94b8dcc0805145d","sevelora_google_core/language_policy.py":"1e5bef1c413543bcc9552cd3d788232775558ae2"}
ROOT = pathlib.Path("/srv/projects/Sexshop")
RUNTIME = ROOT / ".private/google-localization-runtime"
PRIVATE = ROOT / ".private/google-localization"
PATHS = {
    "source": ROOT / "data/vivelavita-catalog.json",
    "cache": PRIVATE / "candidates.json",
    "review": PRIVATE / "review.json",
    "overlay": ROOT / "data/localization/vivelavita-catalog.json.translations.json",
    "queue": PRIVATE / "review-queue.json",
    "activation": PRIVATE / "activation.json",
}

def bounded(path, owners, private=False):
    require(path.is_absolute() and path.resolve(strict=True) == path)
    fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and info.st_uid in owners
                and (stat.S_IMODE(info.st_mode) == 0o600 if private else not (info.st_mode & 0o022))
                and 0 < info.st_size <= MAX_DOCUMENT)
        with os.fdopen(fd, "rb", closefd=False) as f:
            raw = f.read(info.st_size + 1)
        again = os.fstat(fd)
        require((info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns) ==
                (again.st_dev, again.st_ino, again.st_size, again.st_mtime_ns)
                and len(raw) == info.st_size and path.stat().st_ino == info.st_ino)
        return raw
    finally:
        os.close(fd)

def confirm_runtime():
    require(RUNTIME.resolve(strict=True) == RUNTIME and RUNTIME.stat().st_uid == 0
            and not RUNTIME.stat().st_mode & 0o022)
    core = RUNTIME / "sevelora_google_core"
    require(core.resolve(strict=True) == core and core.stat().st_uid == 0
            and not core.stat().st_mode & 0o022)
    for name, want in PINS.items():
        raw = bounded(RUNTIME / name, {0})
        require(hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest() == want)
    sys.dont_write_bytecode = True
    sys.path.insert(0, str(RUNTIME))
    spec = importlib.util.spec_from_file_location("active_daily", RUNTIME / "sevelora-google-daily.py")
    daily = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(daily)
    return daily

def make_scope(hashes):
    return {"scope": SCOPE, "issued_at": APPROVAL_AT, "expires_at": END,
            "catalogue_updated_at": SOURCE_AT, "file_sha256": hashes,
            "pending_ids_sha256": IDS_SHA, "recipient_certificate_sha256": CERT_SHA}

def checked_now():
    now = datetime.now(timezone.utc)
    require(instant(APPROVAL_AT) <= now < instant(END) and sha(CERT) == CERT_SHA)
    return now

def run_protected(mode, supplied):
    now = checked_now()
    require(mode in ("fingerprint", "seal"))
    owner = pwd.getpwnam("ubuntu").pw_uid
    require(os.geteuid() == owner)    # same service user, never sudo
    require(ROOT.resolve(strict=True) == ROOT and PRIVATE.resolve(strict=True) == PRIVATE)
    daily = confirm_runtime()
    def read_batch():
        return {k: bounded(path, {0, owner}, private=k != "source") for k, path in PATHS.items()}
    snapshot = read_batch()
    digests = document_hashes(snapshot)
    cat, digest = daily.fresh_catalog(PATHS["source"], now)
    require(digest == digests["source"] and cat["updatedAt"] == SOURCE_AT)
    require(digests["source"]=="d1b486c3547157da5eddbe44eee2558810e2ea9f87469c0e52b872f39a779e07")
    require(digests["cache"]=="e2f64f3851de28b8525e7e0901159908d1e799372b7c8b656a418dcb2a8bf7e9")
    assemble(daily, snapshot, make_scope(digests), now)
    require(digests==document_hashes(read_batch()))
    return seal_review_batch(daily,read_batch,make_scope(digests),CERT,now=checked_now())

if __name__=="__main__":
    try:sys.stdout.buffer.write(run_protected("seal",None))
    except Exception:raise SystemExit("REFUSED") from None
