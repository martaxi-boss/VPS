"""Entry point for the single, protected 27 Dec private review; no live writes."""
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

APPROVAL_AT = "2026-12-27T13:34:15Z"
END = "2026-12-27T14:34:15Z"
SOURCE_AT = "2026-12-27T00:00:01.925Z"
SOURCE_SHA = "c18319cee5aff4ae590f43e63434c0bdb165c94cce3cde7f05fcb0763b1e9f10"
OVERLAY_SHA = "7df10d74e06e74db2421bed4a76a05221280fe2e923459a52c50935ad3bd9b18"
IDS_SHA = "208ece65b1d5670002032d92891a5762d7558945580f9be6a7898d463725b48f"
CERT_SHA = "a86f44f0598e2251c35f8998ef656e95f9bfcb4861639fb56e1316bb2a919c65"
CERT = "-----BEGIN CERTIFICATE-----\nMIIERDCCAqygAwIBAgIUGuf0fXPX2MrxXjQV6dQTsLPo2EkwDQYJKoZIhvcNAQEL\nBQAwKzEpMCcGA1UEAwwgU2V2ZWxvcmEtUHJpdmF0ZS1SZXZpZXctMjAyNjEyMjcw\nHhcNMjYxMjI3MTMzODAzWhcNMjYxMjI4MTMzODAzWjArMSkwJwYDVQQDDCBTZXZl\nbG9yYS1Qcml2YXRlLVJldmlldy0yMDI2MTIyNzCCAaIwDQYJKoZIhvcNAQEBBQAD\nggGPADCCAYoCggGBAI2/wYJQ2LOFYW1/36lUqzAx94u/IT3v26+Nj93Tu0XzHW3/\nUZTXVaCOsFtlo1DmbjR/1ZP4313GhIfILGwmHC3c648cy7UQdCrviEoUTl8MW34E\nZfqUf39f1NB2XWahes+Iv7De9nMLmZ9YLCBKom1YuO6vCRBSX8ThVzhi2seMblab\nDykZA7gU4ygmu/Rx36kZb4k2KbFJMev0XEBWTp8hP3PnaePWh1N1SUirlpNzSU8H\nZaHGKqZ3PXKNaJLKHDA2+OWGb6cGo2xaVDnoG0YXCgzsx71+htKUARQGksiG2/Tt\nb30Y2HrbpKCF5XFmtMIgfIHEgpJ3Zdp9G6yhHacmlpfFiR2lcPyCP3/HfVqMzuVU\nTuGNwZs3K1BNuzi0R9gPzZ2x6Jdh6ATXd/QUGEU9a9C192wev7WVuPMSGT3JPvrZ\nrgLE6coPKQedm96C/BTlz+cR0a9yqMHEhoK2glOCfs89VHbX71kJ2CugRCgANK63\n2tlJiqCDEzTeCRdEYQIDAQABo2AwXjAdBgNVHQ4EFgQUxaSrceZBDYRuwu4fMI2A\nXkc8jsgwHwYDVR0jBBgwFoAUxaSrceZBDYRuwu4fMI2AXkc8jsgwDAYDVR0TAQH/\nBAIwADAOBgNVHQ8BAf8EBAMCBSAwDQYJKoZIhvcNAQELBQADggGBABEyvWacLFRo\nDxIOBy0OPgLms8LDlwGELofl8on1Rxd13B0LBLYn6T9GQqtkfX3UVFPn5rTjah3x\noVuV0DHAy7EfimDtZjUD/Vndvi+N2GFjVTEJf2zU4wkYUjuuZ6lCP7XgU6geG3jU\n+bvyUVEbxEJ/3H05tdwgGYsaJl7NFU7jk5Wh22mo1Saj0s71iySeTEvr9GpuHcML\ngF7brWfrOtXpmk6G/GJ3s8X8XvEKYmLDkf/lMbhd3yJrFKactmiRGq7rbxBt1t6y\nXTQ+cuomkoLOOFOrCcGm0qHhWbigTOyhCwr8+i8yXz38T6S3tK73eWPDHw9N1gbb\na8tU1lucKZ2e1FlEu4qlMjTgpOPPqp1hoKu7rt8w6EMTYpy58y+6R/zmYtxHCjx5\nIIQDm1IYejB4Om6H/n5ruRUEsUUw5cAJg0YDP9tHTn8kZu195ycG770cpMEtLBT0\n84eDpLEIapUZG6uWBohCs09nr0w760ZJoPMwSDWacCC5Q+n6yRregQ==\n-----END CERTIFICATE-----\n".encode("ascii")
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
    require(digests["source"] == SOURCE_SHA and digests["overlay"] == OVERLAY_SHA)
    cat, digest = daily.fresh_catalog(PATHS["source"], now)
    require(digest == SOURCE_SHA and cat["updatedAt"] == SOURCE_AT)
    if mode == "fingerprint":
        require(supplied == "none")
        # No text is output: recompute and verify scope/queue locally.
        assemble(daily, snapshot, make_scope(digests), now)
        require(digests == document_hashes(read_batch()))
        checked_now()
        return canonical({k: digests[k] for k in DOCUMENTS})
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
