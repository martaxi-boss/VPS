#!/usr/bin/env python3
"""Read the current Sevelora translation state; output aggregate counts only."""
import argparse
import json
import sys
from pathlib import Path

# Importing the installed validators must not create bytecode files on the VPS.
sys.dont_write_bytecode = True


def resolution(catalog, cache, review, overlay, source_digest):
    daily = load_daily()
    promote = daily.m
    if not daily.validated_previous(overlay):
        raise AuditError("INVALID_APPROVED_OVERLAY")
    if (cache.get("schema") != 1 or cache.get("mode") != promote.pilot.MODE
            or cache.get("production_authorized") is not False
            or not isinstance(cache.get("entries"), dict)):
        raise AuditError("INVALID_CANDIDATE_CACHE")
    if cache.get("sourceCatalogSha256") != source_digest:
        # The source refresh and localization service are not one transaction.
        raise AuditError("LOCALIZATION_SNAPSHOT_NOT_CURRENT")
    promote.decisions(review)
    queue = daily.review_queue(catalog, cache, {**overlay, "editorialReview": review})
    products = len(catalog["products"])
    statuses = {
        "approved": "approved",
        "missing_candidate": "missing",
        "needs_structural_review": "structural_review",
        "awaiting_semantic_review": "structurally_clean",
    }
    by_language = {
        lang: {label: counts[key] for label, key in statuses.items()}
        for lang, counts in queue["counts"].items()
    }
    if any(sum(row.values()) != products for row in by_language.values()):
        raise AuditError("INVALID_REVIEW_COUNTS")
    totals = {label: sum(row[label] for row in by_language.values()) for label in statuses}
    return {
        "status": "pending" if queue["records"] else "complete",
        "catalogue_updated_at": catalog["updatedAt"],
        "products": products,
        "pending_pairs": len(queue["records"]),
        "totals": totals,
        "by_language": by_language,
    }


class AuditError(ValueError):
    """Fixed diagnostic codes only; no input text or identifiers."""


def load_daily():
    import importlib.util
    spec = importlib.util.spec_from_file_location(
        "sevelora_google_daily_translation_status",
        Path(__file__).with_name("sevelora-google-daily.py"),
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def inspect(root, *, now=None):
    daily = load_daily()
    promote = daily.m
    source = root / "data/vivelavita-catalog.json"
    private = root / ".private/google-localization"
    overlay_file = root / "data/localization/vivelavita-catalog.json.translations.json"
    cache_file = private / "candidates.json"
    review_file = private / "review.json"

    catalog, source_digest = daily.fresh_catalog(source, now)
    files = (cache_file, review_file, overlay_file)
    documents = tuple(promote.read(path, optional=(path == review_file)) for path in files)
    report = resolution(catalog, *documents, source_digest)
    _, latest_digest = daily.fresh_catalog(source, now)
    if latest_digest != source_digest or any(
        before != promote.read(path, optional=(path == review_file))
        for path, before in zip(files, documents)
    ):
        raise AuditError("SNAPSHOT_CHANGED_DURING_READ")
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path, help="Local Sevelora installation root")
    args = parser.parse_args()
    try:
        report = inspect(args.root)
    except AuditError as exc:
        print("SEVELORA_TRANSLATION_STATUS=" + str(exc), file=sys.stderr)
        return 2
    except Exception:
        print("SEVELORA_TRANSLATION_STATUS=INPUT_UNAVAILABLE_OR_INVALID", file=sys.stderr)
        return 2
    print("SEVELORA_TRANSLATION_STATUS=" + json.dumps(report, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
