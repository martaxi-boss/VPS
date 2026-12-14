"""Opt-in local text views, independent of site, commerce, framework and engine.

A consumer projects ONLY approved plain text, a stable ID and protected terms.
This module is pure: no network, model loading, supplier data or deployment.
An externally approved offline adapter returns a candidate and review flag.
Structural checks do not prove semantic quality or a licence to publish.
"""
from __future__ import annotations

import copy
import hashlib
import json
import re

from .language_policy import LANGUAGE

SCHEMA = 1
MAX_BYTES = 32 * 1024 * 1024
SITE = re.compile(r"[a-z0-9][a-z0-9-]{0,39}")
ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}")
ENGINE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,199}")
NUMBER = re.compile(r"\d+(?:[.,]\d+)*")
FIELD = re.compile(r"[a-z][a-z0-9_]{0,39}")
# Only an explicitly text-only projection enters the module. Refuse common
# commerce/security field names as additional defence, not a DLP guarantee.
FORBIDDEN = frozenset({
    "id", "url", "uri", "href", "link", "affiliate", "tracking", "image",
    "price", "currency", "stock", "sku", "brand", "supplier", "seller",
    "inventory", "availability", "secret", "token", "password", "credential",
    "checkout", "payment", "email", "ip", "phone", "prototype", "constructor",
})
KEYS = {"mode", "source_language", "target_languages", "fields", "max_items"}


def _match(pattern, value):
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def _tag(value):
    return _match(LANGUAGE, value) and len(value) <= 40


def _field(value):
    return _match(FIELD, value) and not set(value.split("_")) & FORBIDDEN


def _text(value, limit):
    if (not isinstance(value, str) or not value.strip()
            or re.search(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f<>\ud800-\udfff]", value)):
        return False
    return len(value.encode("utf-16-le")) // 2 <= limit


def validate_content_localization(profile):
    if (not isinstance(profile, dict) or set(profile) != KEYS
            or profile["mode"] not in ("preserve_source", "translated_overlay")
            or not _tag(profile["source_language"])):
        raise ValueError("Invalid content localization policy")
    targets = profile["target_languages"]
    if (not isinstance(targets, list) or not 1 <= len(targets) <= 20
            or not all(_tag(v) for v in targets)
            or len({v.lower() for v in targets}) != len(targets)
            or profile["source_language"].lower() in {v.lower() for v in targets}):
        raise ValueError("Invalid target languages")
    fields = profile["fields"]
    if (not isinstance(fields, dict) or not 1 <= len(fields) <= 12
            or not all(_field(k) and type(v) is int and 1 <= v <= 20000
                       for k, v in fields.items())):
        raise ValueError("Invalid public text field allowlist")
    if type(profile["max_items"]) is not int or not 1 <= profile["max_items"] <= 2000:
        raise ValueError("Invalid localization item cap")
    if profile["max_items"] * len(targets) > 12000:
        raise ValueError("Invalid localization work cap")
    return profile


def _digest(value):
    data = json.dumps(value, ensure_ascii=False, separators=(",", ":"), allow_nan=False)
    return hashlib.sha256(data.encode("utf-8")).hexdigest()


def profile_hash(profile):
    validate_content_localization(profile)
    return _digest([profile["mode"], profile["source_language"],
                    sorted(profile["target_languages"]), sorted(profile["fields"].items()),
                    profile["max_items"]])


def _validate_record(profile, record):
    if (not isinstance(record, dict) or set(record) != {"id", "text", "protected"}
            or not _match(ID, record["id"]) or record["id"] in {"constructor", "prototype"}
            or not isinstance(record["text"], dict)
            or set(record["text"]) != set(profile["fields"])
            or not all(_text(record["text"][key], limit) for key, limit in profile["fields"].items())):
        raise ValueError("Invalid projected text record")
    protected = record["protected"]
    if (not isinstance(protected, list) or len(protected) > 32
            or not all(_text(v, 300) for v in protected)
            or len(set(protected)) != len(protected)):
        raise ValueError("Invalid protected text terms")
    return record


def source_hash(profile, record):
    _validate_record(profile, record)
    return _digest([record["id"], sorted(record["text"].items()), record["protected"]])


def snapshot_hash(profile, records):
    validate_content_localization(profile)
    if not isinstance(records, list) or len(records) > profile["max_items"]:
        raise ValueError("Invalid projected snapshot size")
    keys = [(r["id"], source_hash(profile, r)) if isinstance(r, dict) and "id" in r
            else _bad_record() for r in records]
    if len({key for key, _ in keys}) != len(keys):
        raise ValueError("Duplicate projected record ID")
    return _digest(sorted(keys))


def _bad_record():
    raise ValueError("Invalid projected text record")


def _numbers(value):
    return tuple(n.replace(",", ".") for n in NUMBER.findall(value))


def valid_pair(profile, record, pair):
    if not isinstance(pair, dict) or set(pair) != set(profile["fields"]):
        return False
    for field, limit in profile["fields"].items():
        source, result = record["text"][field], pair[field]
        if (not _text(result, limit) or _numbers(source) != _numbers(result)
                or any(term in source and term not in result for term in record["protected"])):
            return False
    return True


def _review_keys(profile, overlay):
    values = overlay.get("reviewRequired")
    if not isinstance(values, list) or len(values) > 12000:
        return None
    result = set()
    for item in values:
        if (not isinstance(item, list) or len(item) != 2 or not _match(ID, item[0])
                or item[1] not in profile["target_languages"]):
            return None
        result.add(tuple(item))
    return result if len(result) == len(values) else None


def _compatible(profile, site, engine, overlay):
    return (isinstance(overlay, dict) and type(overlay.get("schema")) is int
            and overlay["schema"] == SCHEMA and overlay.get("site") == site
            and overlay.get("engine") == engine and overlay.get("profileHash") == profile_hash(profile)
            and isinstance(overlay.get("entries"), dict)
            and _review_keys(profile, overlay) is not None)


def _validate_context(profile, site, engine):
    validate_content_localization(profile)
    if not _match(SITE, site) or not _match(ENGINE, engine):
        raise ValueError("Invalid localization namespace or engine revision")


def _accepted_pair(profile, record, pair, language, accept_pair):
    """Optional consumer checks can only narrow the built-in acceptance."""
    if not valid_pair(profile, record, pair):
        return False
    if accept_pair is None:
        return True
    try:
        # Never let a consumer callback mutate a source or cached record.
        return accept_pair(copy.deepcopy(record), dict(pair), language) is True
    except Exception:
        return False


def reconcile(profile, site, engine, records, previous, translate, *,
              max_attempts=24, can_continue=lambda: True,
              translate_record=None, accept_pair=None):
    """Reuse unchanged pairs and rotate incomplete work without blocking source.

    An empty snapshot is accepted only when the consumer has independently
    certified it as authoritative (the file helper requires complete=true).
    translate(text, source_language, target_language) -> exactly
    {"text": str, "review_required": bool}. Alternatively supply translate=None
    and translate_record(projected_record, source_language, target_language)
    returning {"text": {field: str}, "review_required": bool}. This gives an
    approved local adapter the protected terms and field context without
    exposing commercial data or forcing ambiguous text-to-record lookups.
    accept_pair(projected_record, pair, target_language) -> bool can only
    narrow built-in validation, including cache reuse. Use an immutable
    engine revision that also identifies the adapter and acceptance policy.
    """
    _validate_context(profile, site, engine)
    if ((translate_record is None and not callable(translate))
            or (translate_record is not None and
                (translate is not None or not callable(translate_record)))
            or (accept_pair is not None and not callable(accept_pair))):
        raise ValueError("Invalid local translation adapter")
    snapshot_hash(profile, records)
    if type(max_attempts) is not int or not 1 <= max_attempts <= 12000:
        raise ValueError("Invalid localization attempt limit")
    if profile["mode"] != "translated_overlay":
        raise ValueError("Dynamic translation is disabled for this site")

    compatible = _compatible(profile, site, engine, previous)
    old = previous["entries"] if compatible else {}
    flagged = _review_keys(profile, previous) if compatible else set()
    entries, pending = {}, []
    reused = 0
    for record in records:
        rid = record["id"]
        digest = source_hash(profile, record)
        prior = old.get(rid, {})
        cached = prior.get("translations", {}) if isinstance(prior, dict) and prior.get("sourceHash") == digest else {}
        if not isinstance(cached, dict):
            cached = {}
        translations = {}
        for lang in profile["target_languages"]:
            pair = cached.get(lang)
            if (rid, lang) not in flagged and _accepted_pair(profile, record, pair, lang, accept_pair):
                translations[lang] = dict(pair)
                reused += 1
            else:
                pending.append(((rid, lang), record))
        entries[rid] = {"sourceHash": digest, "translations": translations}

    pending.sort(key=lambda item: item[0])
    cursor = previous.get("retryAfterKey") if compatible else None
    cursor = tuple(cursor) if (isinstance(cursor, list) and len(cursor) == 2
             and _match(ID, cursor[0]) and cursor[1] in profile["target_languages"]) else None
    if cursor:
        split = next((i for i, item in enumerate(pending) if item[0] > cursor), len(pending))
        pending = pending[split:] + pending[:split]

    reviews = set()
    if compatible:
        missing = {key for key, _ in pending}
        old_reviews = previous.get("reviewRequired", [])
        if isinstance(old_reviews, list):
            for item in old_reviews[:12000]:
                if (isinstance(item, list) and len(item) == 2
                        and isinstance(item[0], str) and isinstance(item[1], str)
                        and tuple(item) in missing and isinstance(old.get(item[0]), dict)
                        and old[item[0]].get("sourceHash") == entries[item[0]]["sourceHash"]):
                    reviews.add(tuple(item))

    attempted = rejected = 0
    last = cursor
    for key, record in pending:
        if attempted >= max_attempts or not can_continue():
            break
        attempted += 1
        last = key
        rid, lang = key
        try:
            pair = {}
            needs_review = False
            if translate_record is not None:
                result = translate_record(copy.deepcopy(record), profile["source_language"], lang)
                if (not isinstance(result, dict) or set(result) != {"text", "review_required"}
                        or type(result["review_required"]) is not bool):
                    raise ValueError("Invalid adapter result")
                pair = result["text"]
                needs_review = result["review_required"]
            else:
                for field in sorted(profile["fields"]):
                    result = translate(record["text"][field], profile["source_language"], lang)
                    if (not isinstance(result, dict) or set(result) != {"text", "review_required"}
                            or type(result["review_required"]) is not bool):
                        raise ValueError("Invalid adapter result")
                    pair[field] = result["text"]
                    needs_review |= result["review_required"]
            if needs_review:
                reviews.add(key)
            if needs_review or not _accepted_pair(profile, record, pair, lang, accept_pair):
                raise ValueError("Rejected translation")
            entries[rid]["translations"][lang] = dict(pair)
            reviews.discard(key)
        except Exception:
            # Individual failure never mutates the source or discards other
            # accepted translations. No exception text or catalogue in reports.
            rejected += 1
    total = len(records) * len(profile["target_languages"])
    available = sum(len(row["translations"]) for row in entries.values())
    overlay = {
        "schema": SCHEMA, "site": site, "engine": engine,
        "profileHash": profile_hash(profile), "entries": entries,
        "pending": total - available,
        "retryAfterKey": list(last) if available != total and last else None,
        "reviewRequired": [list(key) for key in sorted(reviews)],
    }
    return overlay, {"total": total, "available": available, "pending": total-available,
                     "reused": reused, "attempted": attempted, "rejected": rejected,
                     "review_required": len(reviews)}


def localize_content(profile, site, engine, record, language, overlay, *, accept_pair=None):
    """Return text view + actual language; never overwrite the source."""
    _validate_context(profile, site, engine)
    if accept_pair is not None and not callable(accept_pair):
        raise ValueError("Invalid local acceptance adapter")
    _validate_record(profile, record)
    original = {"text": dict(record["text"]), "language": profile["source_language"]}
    if (profile["mode"] != "translated_overlay" or language not in profile["target_languages"]
            or not _compatible(profile, site, engine, overlay)):
        return original
    if (record["id"], language) in _review_keys(profile, overlay):
        return original
    row = overlay["entries"].get(record["id"])
    if not isinstance(row, dict) or row.get("sourceHash") != source_hash(profile, record):
        return original
    translations = row.get("translations")
    pair = translations.get(language) if isinstance(translations, dict) else None
    if not _accepted_pair(profile, record, pair, language, accept_pair):
        return original
    return {"text": dict(pair), "language": language}


def translate_label(source, language, dictionary):
    """Exact reviewed UI labels only; unknown/invalid entries keep the source."""
    if not isinstance(source, str) or not isinstance(dictionary, dict):
        return source
    entry = dictionary.get(source)
    result = entry.get(language) if isinstance(entry, dict) else None
    return result if _text(result, 20000) else source
