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

"""Deterministic lookup against WP-Mantis's positive-AXP precedent library.

Matches are research context only. They never alter the Patchstack eligibility
gate, vulnerability status, or a recommendation to submit.
"""

from __future__ import annotations

import hashlib
import json
from functools import lru_cache
from pathlib import Path
from typing import Any

from core.schemas import WordPressPolicyCandidateInput


_LIBRARY_DIR = Path(__file__).resolve().parents[1] / "data" / "patchstack_points_library"
_MANIFEST_PATH = _LIBRARY_DIR / "manifest.json"
_CASES_PATH = _LIBRARY_DIR / "cases.jsonl"
_MATCHABLE_ROLES = {"unauthenticated", "subscriber", "customer", "contributor"}
_MATCHABLE_CLASSES = {
    "rce_code_execution", "arbitrary_upload", "arbitrary_delete", "arbitrary_download",
    "privilege_escalation", "sqli", "insecure_deserialization", "php_object_injection",
    "lfi_rfi", "xss", "ssrf", "shortcode_execution", "arbitrary_settings_change",
    "bac_idor", "csrf", "race_condition", "dos",
}
_CANDIDATE_VDP_TO_BADGE = {"yes": "active_vdp", "no": "no_vdp"}


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


@lru_cache(maxsize=1)
def _load_library() -> tuple[dict[str, Any] | None, list[dict[str, Any]], str]:
    if not _MANIFEST_PATH.is_file() or not _CASES_PATH.is_file():
        return None, [], "library_unavailable"
    try:
        manifest = json.loads(_MANIFEST_PATH.read_text(encoding="utf-8"))
        expected_hash = str(manifest.get("cases_sha256") or "")
        if not expected_hash or _sha256(_CASES_PATH) != expected_hash:
            return manifest, [], "library_integrity_error"
        cases: list[dict[str, Any]] = []
        with _CASES_PATH.open(encoding="utf-8") as handle:
            for line_number, line in enumerate(handle, 1):
                if not line.strip():
                    continue
                item = json.loads(line)
                if not isinstance(item, dict) or not item.get("case_id"):
                    return manifest, [], f"invalid_record_at_line_{line_number}"
                cases.append(item)
        if not cases:
            return manifest, [], "library_empty"
        return manifest, cases, "loaded"
    except (OSError, ValueError, TypeError, json.JSONDecodeError):
        return None, [], "library_read_error"


def library_summary() -> dict[str, Any]:
    manifest, cases, status = _load_library()
    if status != "loaded" or manifest is None:
        return {
            "name": "Patchstack 积分漏洞库",
            "status": status,
            "case_count": 0,
            "lookup_role": "historical_precedent_only",
        }
    return {
        "name": manifest.get("library_name", "Patchstack 积分漏洞库"),
        "status": "loaded",
        "schema_version": manifest.get("schema_version"),
        "library_revision": manifest.get("library_revision"),
        "case_count": len(cases),
        "snapshot_count": len(manifest.get("snapshots", [])),
        "cases_sha256": manifest.get("cases_sha256"),
        "snapshots": [
            {
                "snapshot_id": item.get("snapshot_id"),
                "leaderboard_snapshot_date": item.get("leaderboard_snapshot_date"),
                "details_observed_at": item.get("details_observed_at"),
                "positive_axp_unique_reports": item.get("positive_axp_unique_reports"),
            }
            for item in manifest.get("snapshots", [])
        ],
        "lookup_role": "historical_precedent_only",
        "limitations": list(manifest.get("limitations", [])),
    }


def _observed_vdp_match(
    candidate_status: str,
    case_status: str,
    candidate_observed_at: str,
    case_observed_at: str,
) -> bool | None:
    expected = _CANDIDATE_VDP_TO_BADGE.get(candidate_status)
    if (
        expected is None
        or case_status not in {"active_vdp", "no_vdp"}
        or not candidate_observed_at
        or not case_observed_at
    ):
        return None
    return expected == case_status


def _example(
    case: dict[str, Any],
    observation: dict[str, Any],
    tier: str,
    dimensions: list[str],
    *,
    target_vdp_status: str,
    target_vdp_observed_at: str,
    target_vdp_source_ref: str,
) -> dict[str, Any]:
    return {
        "case_id": case.get("case_id"),
        "plugin": case.get("plugin", ""),
        "url": case.get("url", ""),
        "report_month": observation.get("report_month", ""),
        "report_axp": observation.get("report_axp"),
        "vulnerability_type": observation.get("raw_vulnerability_type", ""),
        "normalized_vulnerability_class": observation.get("normalized_vulnerability_class", "unmapped"),
        "required_privilege": observation.get("required_privilege", "unknown"),
        "observed_vdp_status": observation.get("observed_vdp_status", "unknown"),
        "vdp_status_observed_at": observation.get("observed_at", ""),
        "target_vdp_status": target_vdp_status,
        "target_vdp_status_observed_at": target_vdp_observed_at,
        "target_vdp_status_source_ref": target_vdp_source_ref,
        "submission_time_vdp_status": "unknown",
        "cvss_base_score": observation.get("cvss_base_score"),
        "priority_badge": observation.get("priority_badge", ""),
        "vulnerability_published_date": observation.get("vulnerability_published_date", ""),
        "public_poc_visible": observation.get("public_poc_available", False),
        "case_specific_detail_available": observation.get("case_specific_detail_available", False),
        "match_tier": tier,
        "matching_dimensions": dimensions,
        "limitation": "公开案例页未提供完整 PoC 或私有 triage 理由；相似性不能证明当前 finding 可提交。",
    }


def lookup_positive_axp_precedents(
    candidate: WordPressPolicyCandidateInput,
    *,
    target_vdp_observed_at: str = "",
) -> dict[str, Any]:
    """Return deterministic type/role matches and keep VDP badge as a dated side signal."""
    manifest, cases, status = _load_library()
    base = {
        "library": library_summary(),
        "lookup_status": status,
        "finding_vulnerability_class": candidate.vulnerability_class,
        "finding_attacker_role": candidate.attacker_role,
        "finding_mvd_program_covered": candidate.mvd_program_covered,
        "finding_mvd_program_status_source_ref": candidate.mvd_program_status_source_ref,
        "finding_mvd_program_status_observed_at": (
            target_vdp_observed_at
            if candidate.mvd_program_covered in {"yes", "no"} and candidate.mvd_program_status_source_ref
            else ""
        ),
        "vdp_badge_comparison_status": (
            "comparable_observation_snapshots"
            if candidate.mvd_program_covered in {"yes", "no"} and candidate.mvd_program_status_source_ref
            else "withheld_missing_target_status_source_or_value"
        ),
        "type_role_precedent_count": 0,
        "type_only_precedent_count": 0,
        "same_vdp_badge_with_type_and_role_count": 0,
        "different_vdp_badge_with_type_and_role_count": 0,
        "unknown_vdp_badge_with_type_and_role_count": 0,
        "examples": [],
        "gate_effect": "none",
        "decision": "historical_precedent_only",
        "interpretation": (
            "历史正 AXP 案例只提供相似案例参照；不改变 Patchstack 当前规则判定、finding 状态、动态复现资格或提交建议。"
        ),
        "vdp_time_boundary": (
            "案例 VDP 徽标是详情页采集时快照，不证明报告提交时的项目状态或处理通道。"
        ),
    }
    if status != "loaded" or manifest is None:
        return base

    vulnerability_class = candidate.vulnerability_class
    if vulnerability_class not in _MATCHABLE_CLASSES:
        base["lookup_status"] = "finding_type_unmapped"
        base["type_mapping_note"] = "finding 类型未知或没有精确类别映射；不猜测相似类别。"
        return base

    role = candidate.attacker_role
    role_is_comparable = role in _MATCHABLE_ROLES
    target_vdp_status = (
        candidate.mvd_program_covered
        if candidate.mvd_program_covered in {"yes", "no"} and candidate.mvd_program_status_source_ref
        else "unknown"
    )
    target_vdp_status_observed_at = target_vdp_observed_at if target_vdp_status != "unknown" else ""
    matches: list[tuple[int, float, str, dict[str, Any]]] = []
    type_role_count = 0
    type_only_count = 0
    same_badge_count = 0
    different_badge_count = 0
    unknown_badge_count = 0

    for case in cases:
        best: tuple[int, float, str, dict[str, Any]] | None = None
        for observation in case.get("observations", []):
            try:
                axp = float(observation.get("report_axp"))
            except (TypeError, ValueError):
                continue
            if axp <= 0 or observation.get("normalized_vulnerability_class") != vulnerability_class:
                continue

            case_role = observation.get("required_privilege", "unknown")
            role_match = role_is_comparable and case_role == role
            badge_status = observation.get("observed_vdp_status", "unknown")
            badge_match = None
            if candidate.mvd_program_status_source_ref:
                badge_match = _observed_vdp_match(
                    target_vdp_status,
                    badge_status,
                    target_vdp_status_observed_at,
                    str(observation.get("observed_at", "")),
                )
            if role_match:
                if badge_match is True:
                    tier, rank = "same_type_role_and_vdp_badge_snapshot", 3
                    dimensions = ["vulnerability_type", "required_privilege", "vdp_badge_snapshot"]
                elif badge_match is False:
                    tier, rank = "same_type_and_role_vdp_badge_differs", 2
                    dimensions = ["vulnerability_type", "required_privilege"]
                else:
                    tier, rank = "same_type_and_role_vdp_unavailable_or_unknown", 2
                    dimensions = ["vulnerability_type", "required_privilege"]
            else:
                tier, rank = "same_type_only", 1
                dimensions = ["vulnerability_type"]

            example = _example(
                case,
                observation,
                tier,
                dimensions,
                target_vdp_status=target_vdp_status,
                target_vdp_observed_at=target_vdp_status_observed_at,
                target_vdp_source_ref=candidate.mvd_program_status_source_ref,
            )
            ranked = (rank, axp, str(observation.get("observed_at", "")), example)
            if best is None or ranked[:3] > best[:3]:
                best = ranked
        if best is not None:
            matches.append(best)
            tier = str(best[3].get("match_tier", ""))
            if tier == "same_type_role_and_vdp_badge_snapshot":
                type_role_count += 1
                same_badge_count += 1
            elif tier.startswith("same_type_and_role_"):
                type_role_count += 1
                if "differs" in tier:
                    different_badge_count += 1
                else:
                    unknown_badge_count += 1
            else:
                type_only_count += 1

    matches.sort(key=lambda item: (-item[0], -item[1], item[2], str(item[3].get("case_id", ""))))
    base.update({
        "lookup_status": "matches_found" if matches else "no_comparable_case_found",
        "type_role_precedent_count": type_role_count,
        "type_only_precedent_count": type_only_count,
        "same_vdp_badge_with_type_and_role_count": same_badge_count,
        "different_vdp_badge_with_type_and_role_count": different_badge_count,
        "unknown_vdp_badge_with_type_and_role_count": unknown_badge_count,
        "examples": [item[3] for item in matches[:5]],
        "count_semantics": "Counts are unique report URLs; exact type+role is primary. VDP badge equality is reported separately as an observation-time comparison.",
        "source_snapshot_ids": [
            str(item.get("snapshot_id", "")) for item in (manifest.get("snapshots", []) or [])
        ],
    })
    if not role_is_comparable:
        base["role_mapping_note"] = "finding 权限不是可精确对照的标准角色；结果仅按精确漏洞类型显示，不提供同权限强匹配。"
    return base
