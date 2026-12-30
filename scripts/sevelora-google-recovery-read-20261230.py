"""Entry point for the single, protected 30 Dec recovery of the original 56 pairs; no live writes."""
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

APPROVAL_AT = "2026-12-30T02:09:43Z"
END = "2026-12-30T03:09:43Z"
SOURCE_AT = "2026-12-30T00:00:01.626Z"


IDS_SHA = "208ece65b1d5670002032d92891a5762d7558945580f9be6a7898d463725b48f"
CERT_SHA = "b8c4a858ee849d4e15a50669c1b90f528f8e11c7138f8f4a9488dd9174af2f6e"
CERT = "-----BEGIN CERTIFICATE-----\nMIIEOzCCAqOgAwIBAgIUeSUW3DvVDeUbI9sYPT3pKo9CJz4wDQYJKoZIhvcNAQEL\nBQAwLTErMCkGA1UEAwwiU2V2ZWxvcmEtUHJpdmF0ZS1SZWNvdmVyeS0yMDI2MTIz\nMDAeFw0yNjEyMzAwMjExNDJaFw0yNjEyMzEwMjExNDJaMC0xKzApBgNVBAMMIlNl\ndmVsb3JhLVByaXZhdGUtUmVjb3ZlcnktMjAyNjEyMzAwggGiMA0GCSqGSIb3DQEB\nAQUAA4IBjwAwggGKAoIBgQCl7D6FZaMAZpuOS05YAW8oLaVhqvUauPTAOA0nKJjc\nJiqZCytxdveb4CPS9TQGHIps+GebqRmM3ce5PA9/8UsBz93r20YvqPbMV+E5vXFO\nlPHHc5KOmNwOFEZSkhd2RVtmJPuZh5F/rww2RMc6zcomaO8WZgfSF5HYmZJfAb8F\n0O1er1PCUv/bjUlRpJcRdIFUIeW4ANyguwD/hd0R4gbiM3qPNHy9hqEVZtmqXiso\n09MYmOiQK45cWe87eg4Kz0hhBe93Br/Fpn8iriqrSROh8pMkU3FJfCKiqlOgi/bS\n43yFEE4wwREXT4UjikpUmgYdluQdSrzeSnhH/OrdreqLL9zUmXRYG6URi032o9oQ\n/9sDC5qP0Ahajv/PuMC4wlqbYagGcBSbalhtFiKxVVCmu+nSfGqM5M6l1VD50Suz\nkd/yj2W/F8rhw3bofBq/Q6N30OjtT/5SJcbI38R/FGZpBlRJa4GUybiQAXMdMQAR\nt97Pv4YmeohzkahXV/qrDV8CAwEAAaNTMFEwHQYDVR0OBBYEFPub+DOpkr9dQsyn\n1n+iOqWpkAsmMB8GA1UdIwQYMBaAFPub+DOpkr9dQsyn1n+iOqWpkAsmMA8GA1Ud\nEwEB/wQFMAMBAf8wDQYJKoZIhvcNAQELBQADggGBAHZLKrFYo47bXCxpQDnmjGPr\n8Yzm+HzAb2f9y5NH5GMK7dSMNx+WvhrECJXvSFJVu2VtB1uAYp4zY3368LsOvt5t\n2Qss15FHA8zsaPJzyX3YNcnM9uXPkH4d9uF1yxGndo3YTOsGUwV+5eUEYMRLWSz3\ndrzk8otrFDYdMyFEtgygfWmPNNQ8OJxYeNRAYsY/CtJNciw3xahqyLOXeAsb78sj\nIKBn64Ocq8vkOp7KOmP8IRgN4t/Zds6v+ZDTR+KD1a5ipWllSLLKCra20n1fxtVW\nw2mHpzWIIZQBPraynrcnO9kW97xeIaTSpTqxH7rTfgvwHptiSKp01A1Dqg1zE24z\nJJuK0I7vAdx4g8PvZnCulKIa7EQNa5ifeck9NKYw9LFfbipx/UUwPzENeDEZeQaK\nfwa6n7XKKIc3vumsB28LS3aT5iavNEC6wzymkHecWQF0qSqypmLH+7ZYK3gNl/f6\nhvoW58c7pBLRFOuBuruid9AE97SWDzO9HRLhIXuqsw==\n-----END CERTIFICATE-----\n".encode("ascii")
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

def wrapper_observed():
    # Selected unit metadata only. Presence is NOT proof of a functioning lock.
    # No state change, no sudo, no paths/commands in public results.
    result={}
    for key,unit in (("supplier","sexshop-vivelavita-sync.service"),("localization","sexshop-google-localization.service")):
        try:
            r=subprocess.run(["/usr/bin/systemctl","--no-pager","show","--property=ExecStart","--value",unit],
                stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,check=True,timeout=5,
                env={"LC_ALL":"C","PATH":"/usr/bin:/bin"})
            text=r.stdout.decode("utf-8")
            result[key]=bool("/usr/bin/flock" in text and "--shared" in text and
                "/srv/projects/Sexshop/infra/.supplier-alignment.lock" in text)
        except Exception:
            result[key]=None
    return result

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
    if mode == "fingerprint":
        require(supplied == "none")
        # No text is output: recompute and verify scope/queue locally.
        assemble(daily, snapshot, make_scope(digests), now)
        require(digests == document_hashes(read_batch()))
        checked_now()
        return canonical({"hashes":{k:digests[k] for k in DOCUMENTS}, "wrapper_observed":wrapper_observed()})
    require(isinstance(supplied, str) and re.fullmatch(r"[a-f0-9]{64}(?:,[a-f0-9]{64}){5}", supplied))
    independently_supplied = dict(zip(DOCUMENTS, supplied.split(",")))
    require(independently_supplied == digests)
    return seal_review_batch(daily, read_batch, make_scope(independently_supplied), CERT, now=now)

if __name__ == "__main__":
    try:
        # MODE and HASH_CSV are generated literal constants by the constrained runner.
        result = run_protected(MODE, HASH_CSV)
        sys.stdout.buffer.write(result)
    except Exception:
        raise SystemExit("SEVELORA_REVIEW_PREFLIGHT_OR_SEAL_REFUSED") from None
