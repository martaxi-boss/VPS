"""Offline contract for review of a Sevelora supplier-selector release.

No deployment, filesystem access, locks, network, secret, feed or PR actions.
This validates the shape/linkage of independently collected receipts; it cannot
authenticate evidence or grant an approval. Do not treat True as permission.
"""
import re

SHA = re.compile(r"[a-f0-9]{40}\Z")
PATHS = ("scripts/sync-vivelavita.mjs", "scripts/vivelavita-catalog-test.mjs")


POLICY_PATHS = ("scripts/vivelavita-catalog-test.mjs", "scripts/vivelavita-selection-policy.mjs")


def validate_plan(plan, evidence, *, policy_only=False):
    if type(policy_only) is not bool:raise ValueError("invalid_scope")
    paths = POLICY_PATHS if policy_only else PATHS
    kind = "supplier-policy-only" if policy_only else "supplier-selector-only"
    def require(ok, code):
        if not ok:
            raise ValueError(code)

    require(isinstance(plan, dict) and set(plan) == {
        "schema", "kind", "repository", "baseline", "previous_rollback",
        "source_commit", "pr_head", "source_pr", "before_blob", "after_blob",
        "paths", "provider_requests_extra", "change_timer", "change_overlay",
        "change_selection_policy",
    }, "unexpected_manifest_fields")
    require(type(plan["schema"]) is int and plan["schema"] == 1
            and plan["kind"] == kind
            and plan["repository"] == "martaxi-boss/Sexshop", "invalid_scope")
    keys = ("baseline", "previous_rollback", "source_commit", "pr_head",
            "before_blob", "after_blob")
    require(all(isinstance(plan[k], str) and SHA.fullmatch(plan[k]) for k in keys)
            and len({plan[k] for k in keys}) == len(keys), "invalid_or_repeated_revision")
    require(isinstance(plan["paths"], list) and plan["paths"] == list(paths), "unexpected_changed_paths")
    require(type(plan["source_pr"]) is int and plan["source_pr"] > 0, "invalid_pr")
    require(type(plan["provider_requests_extra"]) is int and plan["provider_requests_extra"] == 0
            and plan["change_selection_policy"] is policy_only
            and all(plan[k] is False for k in ("change_timer", "change_overlay")),
            "unauthorized_effect")
    require(isinstance(evidence, dict) and set(evidence) == {
        "source_main", "source_pr", "source_pr_head", "source_pr_merge", "source_pr_base",
        "source_main_protected", "live", "live_rollback", "live_sync_blob", "new_sync_blob",
        "changed_paths", "main_build", "main_browser",
    }, "unexpected_evidence_fields")
    require(evidence["source_main_protected"] is True
            and evidence["source_main"] == evidence["source_pr_merge"] == plan["source_commit"]
            and evidence["source_pr_head"] == plan["pr_head"] and evidence["source_pr_base"] == "main"
            and type(evidence["source_pr"]) is int and evidence["source_pr"] == plan["source_pr"],
            "unverified_source_release")
    require(isinstance(evidence["changed_paths"], list) and evidence["changed_paths"] == list(paths)
            and evidence["live_sync_blob"] == plan["before_blob"] and evidence["new_sync_blob"] == plan["after_blob"]
            and evidence["live"] == plan["baseline"] and evidence["live_rollback"] == plan["previous_rollback"],
            "baseline_or_delta_changed")
    job_ids = set()
    for label, name in (("main_build", "Sevelora - verificacao da branch principal"),
                        ("main_browser", "Sevelora - QA browser ViveLaVita isolada")):
        row = evidence[label]
        require(isinstance(row, dict) and set(row) == {"id", "name", "event", "head_sha", "branch", "result"}
                and type(row["id"]) is int and row["id"] > 0 and row["id"] not in job_ids
                and row["name"] == name and row["event"] == "push" and row["branch"] == "main"
                and row["head_sha"] == plan["source_commit"] and row["result"] == "success", "missing_exact_ci")
        job_ids.add(row["id"])
    return True
