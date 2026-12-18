# Copyright 2026 Google LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     https://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""Completion bookkeeping, independent of finding verdicts and exit codes."""

from collections import Counter

from core.database import CLOSED_STATUSES, CONFIRMED_LIVE_STATUSES, is_untriaged

REVIEWED_COVERAGE = frozenset({"reviewed_candidate", "reviewed_no_candidate"})
COVERAGE_STATUSES = REVIEWED_COVERAGE | {"not_started", "unresolved", "unknown"}


def coverage_progress(counts: dict[str, int]) -> dict:
    total = sum(counts.values())
    reviewed = sum(counts.get(key, 0) for key in REVIEWED_COVERAGE)
    return {
        "status": "unknown" if total == 0 else ("complete" if reviewed == total else "partial"),
        "scope": "recorded_units",
        "unit_count": total,
        "reviewed_count": reviewed,
        "pending_count": total - reviewed,
        "reviewed_fraction": reviewed / total if total else None,
        "status_counts": dict(counts),
    }


def completion_summary(
    findings: list[dict],
    coverage: dict,
    execution_status: str = "unknown",
    *,
    evidence_by_finding: dict[int, dict] | None = None,
) -> dict:
    # Keep large per-unit notes in the coverage artifact, outside spend reports.
    coverage = {key: coverage[key] for key in (
        "status", "scope", "unit_count", "reviewed_count", "pending_count",
        "reviewed_fraction", "status_counts", "resource_count", "duplicate_units", "conflicting_units",
    ) if key in coverage}
    counts = Counter(str(row.get("status") or "unknown").strip().lower() for row in findings)
    pending = sum(n for status, n in counts.items() if is_untriaged(status))
    known = set(CLOSED_STATUSES) | set(CONFIRMED_LIVE_STATUSES) | {"reported"}
    unknown = sum(n for status, n in counts.items() if status not in known)
    review_status = "partial" if pending or unknown else "complete"
    if execution_status not in {"completed", "failed", "paused", "running", "unknown"}:
        execution_status = "unknown"
    coverage_status = coverage.get("status", "unknown")
    audit_status = "unknown"
    if execution_status in {"failed", "paused"} or coverage_status == "partial" or review_status == "partial":
        audit_status = "partial"
    elif execution_status == "completed" and coverage_status == "complete":
        audit_status = "complete"

    dynamic_verification = None
    if isinstance(evidence_by_finding, dict) and any(bool(v) for v in evidence_by_finding.values()):
        state_counts: Counter[str] = Counter()
        dynamic_confirmed = 0
        target_behavior_observed = 0
        for row in findings:
            st = str(row.get("status") or "").strip().lower()
            if st == "dynamic_confirmed":
                dynamic_confirmed += 1
            try:
                fid = int(row.get("id"))
            except (TypeError, ValueError):
                fid = None
            ev = evidence_by_finding.get(fid, {}) if fid is not None else {}
            state_counts[str(ev.get("evidence_state") or "not_attempted")] += 1
            if ev.get("target_behavior_observed"):
                target_behavior_observed += 1
        dynamic_verification = {
            "total_findings": len(findings),
            "dynamic_confirmed": dynamic_confirmed,
            "target_behavior_observed": target_behavior_observed,
            "evidence_state_counts": dict(state_counts),
        }
        if (
            coverage_status == "unknown"
            and int(coverage.get("unit_count", 0) or 0) == 0
            and execution_status == "completed"
            and review_status == "complete"
        ):
            if len(findings) > 0 and dynamic_confirmed == len(findings):
                audit_status = "verified"
            elif dynamic_confirmed > 0:
                audit_status = "partial_verified"
            else:
                audit_status = "unconfirmed"

    result = {
        "schema_version": 1,
        "execution_status": execution_status,
        "audit_status": audit_status,
        "coverage": coverage,
        "finding_review": {
            "status": review_status,
            "finding_count": len(findings),
            "pending_count": pending,
            "unknown_status_count": unknown,
            "status_counts": dict(counts),
        },
        "interpretation_boundary": "Completion describes recorded work, not proof that the target is secure.",
    }
    if dynamic_verification is not None:
        result["dynamic_verification"] = dynamic_verification
    return result
