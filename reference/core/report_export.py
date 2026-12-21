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

"""Deterministic, human-readable exports for one Mantis run.

The model-written report remains useful context, but it is not the source of
truth for runtime evidence.  This module joins findings, the evidence ledger,
tool traces, and the transcript after the graph has stopped.  It therefore
cannot turn a missing response into a confirmed finding.
"""

from __future__ import annotations

import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from tempfile import NamedTemporaryFile
from typing import Any, Iterable

from core.database import (
    read_artifact,
    read_artifacts_like,
    read_finding_evidence,
    read_findings,
    record_artifact,
)
from core.patchstack_submission import (
    build_patchstack_submission_packet,
    render_patchstack_english_draft,
    render_patchstack_submission_markdown,
)
from core.transcript import has_clipped_text, is_tool_error_response, load_transcript, validate_full_text
from core.run_status import COVERAGE_STATUSES, completion_summary, coverage_progress


def _clip(value: Any, limit: int = 5000) -> str:
    text = str(value or "")
    if len(text) > limit:
        return text[:limit] + f"... [clipped {len(text) - limit} chars]"
    return text


def _json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True, default=str)


def _json_line(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, default=str)


def _md_cell(value: Any) -> str:
    return str(value if value is not None else "").replace("|", "\\|").replace("\n", " ")[:500]


def _plugin_snapshot_line(payload: dict) -> str:
    """Show public package metadata as of collection, preserving zero and unknown."""
    wporg = payload.get("wordpress_org")
    installs = wporg.get("active_installs") if isinstance(wporg, dict) else None
    value = str(installs) if type(installs) is int and installs >= 0 else "未知"
    collected = _md_cell(payload.get("collected_at") or "未知")
    return f"  WordPress.org 快照中的活跃安装量为 `{value}`，采集时间为 `{collected}`。"


def _artifact_text(db_path: str, run_id: str, filepath: str, target: str) -> str:
    return read_artifact(db_path, filepath=filepath, run_id=run_id, resource=target) or ""


def _load_tool_traces(db_path: str, run_id: str) -> list[dict[str, Any]]:
    traces: list[dict[str, Any]] = []
    for row in read_artifacts_like(
        db_path, run_id, "workspace/.structured/tool_trace/%.json", artifact_type="tool_trace"
    ):
        try:
            payload = json.loads(row.get("content") or "{}")
            if isinstance(payload, dict):
                traces.append(payload)
        except (TypeError, ValueError, json.JSONDecodeError):
            continue
    return sorted(
        traces,
        key=lambda item: (
            float(item.get("timestamp", 0.0) or 0.0),
            int(item.get("finding_id") or 0),
            int(item.get("sequence", 0) or 0),
        ),
    )


def _load_wordpress_histories(db_path: str, run_id: str) -> list[dict[str, Any]]:
    histories: list[dict[str, Any]] = []
    for row in read_artifacts_like(
        db_path,
        run_id,
        "workspace/kb/wordpress/plugin-history/%.json",
        artifact_type="wordpress_history",
    ):
        try:
            payload = json.loads(row.get("content") or "{}")
        except (TypeError, ValueError, json.JSONDecodeError):
            continue
        if isinstance(payload, dict):
            try:
                metadata = json.loads(row.get("metadata_json") or "{}")
            except (TypeError, ValueError, json.JSONDecodeError):
                metadata = {}
            histories.append({"payload": payload, "resource": metadata.get("resource", "")})
    return histories


def _load_wordpress_entrypoint_matrices(db_path: str, run_id: str) -> list[dict[str, Any]]:
    matrices: list[dict[str, Any]] = []
    for row in read_artifacts_like(
        db_path,
        run_id,
        "workspace/kb/wordpress/entrypoint-matrix-%.json",
        artifact_type="wordpress_entrypoint_matrix",
    ):
        try:
            payload = json.loads(row.get("content") or "{}")
            metadata = json.loads(row.get("metadata_json") or "{}")
        except (TypeError, ValueError, json.JSONDecodeError):
            continue
        if isinstance(payload, dict) and isinstance(metadata, dict):
            matrices.append({"payload": payload, "resource": str(metadata.get("resource") or "")})
    return matrices


def _load_wordpress_audit_artifacts(
    db_path: str, run_id: str, artifact_type: str, path_pattern: str
) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for row in read_artifacts_like(db_path, run_id, path_pattern, artifact_type=artifact_type):
        try:
            payload = json.loads(row.get("content") or "{}")
            metadata = json.loads(row.get("metadata_json") or "{}")
        except (TypeError, ValueError, json.JSONDecodeError):
            continue
        if isinstance(payload, dict) and isinstance(metadata, dict):
            rows.append({"payload": payload, "resource": str(metadata.get("resource") or "")})
    return rows


def _wordpress_coverage_summary(coverage_rows: list[dict[str, Any]]) -> dict[str, Any]:
    # The same canonical unit may occur in repeated snapshots. Count it once
    # within its resource. Conflicting snapshots remain pending.
    grouped: dict[str, dict] = {}
    duplicate_units = conflicting_units = 0
    for item_index, item in enumerate(coverage_rows):
        payload = item.get("payload", {})
        resource = str(item.get("resource") or "")
        group = grouped.setdefault(resource, {"units": {}, "campaign_scope": payload.get("campaign_scope", {})})
        raw_units = payload.get("units", [])
        if not isinstance(raw_units, list):
            raw_units = [{}]
        for index, raw in enumerate(raw_units):
            unit = dict(raw) if isinstance(raw, dict) else {}
            if not isinstance(unit.get("status"), str) or unit["status"] not in COVERAGE_STATUSES:
                unit["status"] = "unknown"
            identity = unit.get("unit_id")
            if not identity and all(isinstance(unit.get(key), str) and unit[key] for key in ("entrypoint_id", "attacker_role", "perspective")):
                identity = (unit["entrypoint_id"], unit["attacker_role"], unit["perspective"])
            if not isinstance(identity, (str, tuple)) or not identity:
                identity = ("unidentified", item_index, index)
            if identity in group["units"]:
                duplicate_units += 1
                previous = group["units"][identity]
                if any(previous.get(key) != unit.get(key) for key in (
                    "status", "entrypoint_id", "attacker_role", "perspective",
                )):
                    conflicting_units += 1
                    group["units"][identity]["status"] = "unknown"
            else:
                group["units"][identity] = unit
    coverage_rows = [
        {"resource": resource, "payload": {"units": list(group["units"].values()), "campaign_scope": group["campaign_scope"]}}
        for resource, group in grouped.items()
    ]
    by_resource: list[dict[str, Any]] = []
    counts: dict[str, int] = {}
    total_pending_tiers: dict[str, int] = {}
    for item in coverage_rows:
        payload = item.get("payload", {})
        units = [row for row in payload.get("units", []) if isinstance(row, dict)]
        local: dict[str, int] = {}
        local_pending_tiers: dict[str, int] = {}
        pending_units: list[dict[str, Any]] = []
        for unit in units:
            status = str(unit.get("status") or "unknown")
            local[status] = local.get(status, 0) + 1
            counts[status] = counts.get(status, 0) + 1
            if status not in ("reviewed_candidate", "reviewed_no_candidate"):
                pending_units.append(unit)
                tier = str(unit.get("priority_tier") or unit.get("risk_tier") or "unknown")
                local_pending_tiers[tier] = local_pending_tiers.get(tier, 0) + 1
                total_pending_tiers[tier] = total_pending_tiers.get(tier, 0) + 1
        by_resource.append({
            "resource": item.get("resource", ""),
            "unit_count": len(units),
            "status_counts": local,
            **coverage_progress(local),
            "pending_risk_tier_counts": local_pending_tiers,
            "campaign_scope": payload.get("campaign_scope", {}),
            "pending": pending_units,
        })
    return {
        "schema_version": 1,
        "resource_count": len(by_resource),
        "unit_count": sum(row["unit_count"] for row in by_resource),
        "status_counts": counts,
        "pending_risk_tier_counts": total_pending_tiers,
        "resources": by_resource,
        **coverage_progress(counts),
        "duplicate_units": duplicate_units,
        "conflicting_units": conflicting_units,
        "interpretation_boundary": (
            "Coverage is workflow bookkeeping. Agent-reported review does not prove safety; "
            "reviewed_no_candidate is not a secure verdict. not_started and unresolved are incomplete. "
            "Each resource reports only its Mantis-assigned campaign slice; entries outside that slice are not counted as reviewed. "
            "Dynamic confirmation is determined by the per-finding evidence ledger."
        ),
    }


def _wordpress_coverage_summary_markdown(summary: dict[str, Any]) -> str:
    lines = [
        "# WordPress 审计覆盖总结",
        "",
        f"- 资源数：{summary.get('resource_count', 0)}",
        f"- 审计单元：{summary.get('unit_count', 0)}",
        f"- 覆盖完成状态为 {summary.get('status', 'unknown')}（仅限已记录单元）",
        f"- 已审查 {summary.get('reviewed_count', 0)} 个单元，待处理 {summary.get('pending_count', 0)} 个",
        "- 状态统计：" + ("；".join(f"{key}={value}" for key, value in sorted(summary.get("status_counts", {}).items())) or "无记录"),
        "",
        "> 覆盖记录是审计进度，不是安全结论。`reviewed_no_candidate` 表示该视角没有报告候选；`not_started` / `unresolved` 表示仍未完成。",
        "",
        "| 目标 | 本批入口 / 全矩阵入口 | 入口×角色×视角单元 | 未开始 | 未解析 |",
        "|---|---:|---:|---:|---:|",
    ]
    for resource in summary.get("resources", []):
        counts = resource.get("status_counts", {})
        scope = resource.get("campaign_scope", {})
        scope_size = (
            f"{scope.get('in_scope_entrypoints', 0)} / {scope.get('total_entrypoints', 0)}"
            if scope else "unknown"
        )
        lines.append(
            f"| {_md_cell(resource.get('resource') or 'run')} | {scope_size} | {resource.get('unit_count', 0)} | "
            f"{counts.get('not_started', 0)} | {counts.get('unresolved', 0)} |"
        )
        if scope.get("target_paths"):
            lines.append(
                f"| ↳ 本批范围：{_md_cell(', '.join(scope.get('target_paths') or []))} | — | — | — | — |"
            )
        for unit in resource.get("pending", [])[:200]:
            lines.append(
                f"| ↳ `{_md_cell(unit.get('entrypoint_id'))}` / {_md_cell(unit.get('attacker_role'))} / "
                f"{_md_cell(unit.get('perspective'))} | — | — | — | `{_md_cell(unit.get('status'))}` |"
            )
    lines.append("")
    return "\n".join(lines)


def _load_wordpress_release_diffs(db_path: str, run_id: str) -> list[dict[str, Any]]:
    diffs: list[dict[str, Any]] = []
    for row in read_artifacts_like(
        db_path,
        run_id,
        "workspace/kb/wordpress/release-diffs/%.json",
        artifact_type="wordpress_release_diff",
    ):
        try:
            payload = json.loads(row.get("content") or "{}")
        except (TypeError, ValueError, json.JSONDecodeError):
            continue
        if isinstance(payload, dict):
            try:
                metadata = json.loads(row.get("metadata_json") or "{}")
            except (TypeError, ValueError, json.JSONDecodeError):
                metadata = {}
            diffs.append({"payload": payload, "resource": metadata.get("resource", "")})
    return diffs


def _load_wordpress_history_reviews(db_path: str, run_id: str) -> list[dict[str, Any]]:
    reviews: list[dict[str, Any]] = []
    for row in read_artifacts_like(
        db_path,
        run_id,
        "workspace/kb/wordpress/history-diff-review-%.json",
        artifact_type="wordpress_history_review",
    ):
        try:
            payload = json.loads(row.get("content") or "{}")
            metadata = json.loads(row.get("metadata_json") or "{}")
        except (TypeError, ValueError, json.JSONDecodeError):
            continue
        if isinstance(payload, dict) and isinstance(metadata, dict):
            reviews.append({"payload": payload, "resource": str(metadata.get("resource") or "")})
    return reviews


def _load_wordpress_policy_focuses(db_path: str, run_id: str) -> list[dict[str, Any]]:
    focuses: list[dict[str, Any]] = []
    for row in read_artifacts_like(
        db_path,
        run_id,
        "workspace/kb/wordpress/patchstack-focus-pass-%.json",
        artifact_type="wordpress_policy_focus",
    ):
        try:
            payload = json.loads(row.get("content") or "{}")
            metadata = json.loads(row.get("metadata_json") or "{}")
        except (TypeError, ValueError, json.JSONDecodeError):
            continue
        if isinstance(payload, dict) and isinstance(metadata, dict):
            resource = str(metadata.get("resource") or "")
            focuses.append({
                "payload": payload,
                "resource": resource,
                "json_text": row.get("content") or "",
            })
    return focuses


def _load_wordpress_patchstack_triages(
    db_path: str, run_id: str, resources: set[str]
) -> list[dict[str, Any]]:
    triages: list[dict[str, Any]] = []
    for resource in sorted(resources):
        json_text = _artifact_text(
            db_path, run_id, "workspace/kb/wordpress/reportability.json", resource
        )
        markdown = _artifact_text(
            db_path, run_id, "workspace/kb/wordpress/patchstack-triage.md", resource
        )
        payload = None
        if json_text:
            try:
                parsed = json.loads(json_text)
                payload = parsed if isinstance(parsed, dict) else None
            except (TypeError, ValueError, json.JSONDecodeError):
                pass
        if json_text or markdown:
            triages.append({
                "resource": resource,
                "payload": payload,
                "json_text": json_text,
                "markdown": markdown,
            })
    return triages


def _load_agent_review_notes(db_path: str, run_id: str, resources: set[str]) -> list[dict[str, str]]:
    notes: list[dict[str, str]] = []
    seen: set[str] = set()
    for resource in sorted(resources):
        content = read_artifact(
            db_path,
            filepath="workspace/review_packet-latest.md",
            artifact_type="workspace_file",
            run_id=run_id,
            resource=resource,
        )
        digest = hashlib.sha256(content.encode("utf-8", "replace")).hexdigest() if content else ""
        if content and digest not in seen:
            notes.append({"resource": resource, "content": content})
            seen.add(digest)
    return notes


def _triage_reconciliation(
    triages: list[dict[str, Any]],
    histories: list[dict[str, Any]],
    findings: list[dict[str, Any]],
    evidence_by_finding: dict[int, dict[str, Any]],
    entrypoint_matrices: list[dict[str, Any]],
    history_reviews: list[dict[str, Any]],
    all_resources: set[str],
) -> list[dict[str, Any]]:
    """Compare model-authored reportability claims with saved run facts."""
    history_by_resource = {str(row.get("resource") or ""): row.get("payload", {}) for row in histories}
    findings_by_id: dict[int, dict[str, Any]] = {}
    for finding in findings:
        try:
            findings_by_id[int(finding.get("id"))] = finding
        except (TypeError, ValueError):
            continue

    triage_resources = {str(item.get("resource") or "") for item in triages}
    resources = all_resources or triage_resources

    def _resource_reference_ids(
        rows: list[dict[str, Any]], resource: str, collection: str
    ) -> set[str]:
        result: set[str] = set()
        for row in rows:
            if str(row.get("resource") or "") != resource:
                continue
            payload = row.get("payload", {})
            for item in payload.get(collection, []):
                if isinstance(item, dict):
                    ref = item.get("entrypoint_id") if collection == "entrypoints" else item.get("lead_id")
                    if ref:
                        result.add(str(ref))
        return result

    def _belongs_to_resource(
        finding: dict[str, Any], resource: str, entrypoint_ids: set[str], history_ids: set[str]
    ) -> bool:
        if len(resources) == 1:
            return True
        if str(finding.get("campaign") or "") == resource:
            return True
        if set(_string_list(finding.get("entrypoint_ids"))) & entrypoint_ids:
            return True
        if set(_string_list(finding.get("history_lead_ids"))) & history_ids:
            return True
        filepath = str(finding.get("filepath") or "").replace("\\", "/")
        root = resource.replace("\\", "/").rstrip("/")
        if root.startswith("/") and filepath.startswith(root + "/"):
            return True
        return False

    conflicts: list[dict[str, Any]] = []
    for triage in triages:
        resource = str(triage.get("resource") or "")
        resource_entrypoint_ids = _resource_reference_ids(
            entrypoint_matrices, resource, "entrypoints"
        )
        resource_history_ids = _resource_reference_ids(
            history_reviews, resource, "assessments"
        )
        resource_findings = {
            finding_id: finding
            for finding_id, finding in findings_by_id.items()
            if _belongs_to_resource(
                finding, resource, resource_entrypoint_ids, resource_history_ids
            )
        }
        payload = triage.get("payload")
        if not isinstance(payload, dict):
            if triage.get("markdown"):
                # The workflow's triage stage currently produces a human
                # review packet, not a validated machine-readable verdict.
                # Keep that limitation visible without inventing a JSON error.
                continue
            conflicts.append({
                "resource": resource,
                "kind": "invalid_reportability_json",
                "item": "reportability.json",
                "claimed": "missing or invalid JSON",
                "observed": "no machine-readable Patchstack decision available",
            })
            continue

        history = history_by_resource.get(resource, {})
        wporg = history.get("wordpress_org", {}) if isinstance(history, dict) else {}
        snapshot_installs = wporg.get("active_installs") if isinstance(wporg, dict) else None
        facts = {
            str(item.get("id")): item
            for item in payload.get("global_facts", [])
            if isinstance(item, dict) and item.get("id")
        }
        install_fact = facts.get("G5_active_installs")
        if type(snapshot_installs) is int and snapshot_installs >= 0 and install_fact:
            claimed_state = str(install_fact.get("state") or "").upper()
            if claimed_state in {"UNKNOWN", "NOT_RECORDED", "NOT_OBSERVED"}:
                conflicts.append({
                    "resource": resource,
                    "kind": "wordpress_org_install_snapshot_ignored",
                    "item": "G5_active_installs",
                    "claimed": f"{claimed_state}: {install_fact.get('basis', '')}",
                    "observed": (
                        f"WordPress.org artifact active_installs={snapshot_installs}; "
                        f"collected_at={history.get('collected_at') or 'unknown'}"
                    ),
                })
        elif type(snapshot_installs) is not int and install_fact:
            claimed_state = str(install_fact.get("state") or "").upper()
            if claimed_state in {"OBSERVED", "OBSERVED_IN_ARTIFACT", "CONFIRMED"}:
                conflicts.append({
                    "resource": resource,
                    "kind": "install_claim_without_snapshot",
                    "item": "G5_active_installs",
                    "claimed": f"{claimed_state}: {install_fact.get('basis', '')}",
                    "observed": "no numeric WordPress.org active_installs value in the saved history artifact",
                })

        plugin = payload.get("plugin", {})
        history_version = str(history.get("local_version") or "") if isinstance(history, dict) else ""
        triage_version = str(plugin.get("audited_version") or "") if isinstance(plugin, dict) else ""
        if history_version and triage_version and history_version != triage_version:
            conflicts.append({
                "resource": resource,
                "kind": "audited_version_mismatch",
                "item": "plugin.audited_version",
                "claimed": triage_version,
                "observed": history_version,
            })

        reported: set[int] = set()
        triage_rows = [
            item for item in payload.get("findings", []) if isinstance(item, dict)
        ]
        verdict_counts = {"eligible": 0, "needs_review": 0, "out_of_scope": 0}
        for item in triage_rows:
            verdict = str(item.get("verdict") or "").strip().lower()
            if verdict in verdict_counts:
                verdict_counts[verdict] += 1
        summary = payload.get("summary") if isinstance(payload.get("summary"), dict) else {}
        if "total_findings" in summary and summary.get("total_findings") != len(triage_rows):
            conflicts.append({
                "resource": resource,
                "kind": "triage_summary_count_mismatch",
                "item": "summary.total_findings",
                "claimed": summary.get("total_findings"),
                "observed": len(triage_rows),
            })
        for verdict, count in verdict_counts.items():
            if verdict in summary and summary.get(verdict) != count:
                conflicts.append({
                    "resource": resource,
                    "kind": "triage_verdict_count_mismatch",
                    "item": f"summary.{verdict}",
                    "claimed": summary.get(verdict),
                    "observed": count,
                })

        for item in triage_rows:
            try:
                finding_id = int(item.get("finding_id"))
            except (TypeError, ValueError):
                conflicts.append({
                    "resource": resource,
                    "kind": "invalid_finding_reference",
                    "item": str(item.get("title") or "unnamed triage row"),
                    "claimed": item.get("finding_id"),
                    "observed": "finding_id must identify a saved finding",
                })
                continue
            reported.add(finding_id)
            finding = findings_by_id.get(finding_id)
            if finding is None:
                conflicts.append({
                    "resource": resource,
                    "kind": "unknown_finding_reference",
                    "item": f"finding #{finding_id}",
                    "claimed": item.get("verdict", ""),
                    "observed": "no finding with this ID in the run database",
                })
                continue
            if finding_id not in resource_findings:
                conflicts.append({
                    "resource": resource,
                    "kind": "cross_campaign_finding_reference",
                    "item": f"finding #{finding_id}",
                    "claimed": item.get("verdict", ""),
                    "observed": "finding is not linked to this campaign's entrypoints/history or target path",
                })
                continue
            model_ledger = item.get("ledger")
            if not isinstance(model_ledger, dict):
                continue
            evidence = evidence_by_finding.get(finding_id, {})
            authoritative = {
                "status": finding.get("status") or "unknown",
                "evidence_state": evidence.get("evidence_state") or "not_attempted",
                "evidence_present": bool(evidence.get("evidence_present", evidence.get("reproduced", False))),
                "exit_code": evidence.get("exit_code"),
            }
            for field, observed in authoritative.items():
                if field not in model_ledger:
                    continue
                claimed = model_ledger[field]
                if claimed != observed:
                    conflicts.append({
                        "resource": resource,
                        "kind": "evidence_ledger_mismatch",
                        "item": f"finding #{finding_id}.{field}",
                        "claimed": claimed,
                        "observed": observed,
                    })

        for finding_id in sorted(set(resource_findings) - reported):
            conflicts.append({
                "resource": resource,
                "kind": "finding_missing_from_reportability",
                "item": f"finding #{finding_id}",
                "claimed": "no Patchstack triage row",
                "observed": "finding exists in the run database",
            })
    for resource in sorted(resources - triage_resources):
        conflicts.append({
            "resource": resource,
            "kind": "patchstack_triage_missing",
            "item": "reportability.json",
            "claimed": "no campaign triage artifact",
            "observed": "WordPress history or entrypoint artifacts exist for this campaign",
        })
    return conflicts


def _load_campaign_plans(db_path: str, run_id: str, resources: set[str]) -> list[dict[str, Any]]:
    plans: list[dict[str, Any]] = []
    for resource in sorted(resources):
        try:
            content = read_artifact(
                db_path, artifact_type="plan", run_id=run_id, resource=resource
            )
            payload = json.loads(content or "{}")
        except (TypeError, ValueError, json.JSONDecodeError):
            continue
        if isinstance(payload, dict):
            plans.append({"payload": payload, "resource": resource})
    return plans


def _history_audit_trace(
    run_id: str,
    reviews: list[dict[str, Any]],
    plans: list[dict[str, Any]],
    findings: list[dict[str, Any]],
    evidence_by_finding: dict[int, dict[str, Any]],
) -> dict[str, Any]:
    trace_rows: list[dict[str, Any]] = []
    deferred_rows: list[dict[str, Any]] = []
    known_lead_ids = {
        str(lead.get("lead_id"))
        for review in reviews
        for lead in review.get("payload", {}).get("assessments", [])
        if isinstance(lead, dict) and lead.get("lead_id")
    }
    for review in reviews:
        payload = review.get("payload", {})
        resource = str(review.get("resource") or "")
        for pair in payload.get("deferred_pairs", []):
            if isinstance(pair, dict):
                deferred_rows.append({
                    "plugin_slug": payload.get("plugin_slug", "unknown"),
                    "resource": resource,
                    **pair,
                })
        campaign_plans = [item["payload"] for item in plans if item.get("resource") == resource]
        investigations = [
            investigation
            for plan in campaign_plans
            for investigation in plan.get("investigations", [])
            if isinstance(investigation, dict)
        ]
        for lead in payload.get("assessments", []):
            if not isinstance(lead, dict):
                continue
            lead_id = str(lead.get("lead_id") or "")
            planned = [
                str(item.get("title") or "未命名调查")
                for item in investigations
                if lead_id in _string_list(item.get("history_lead_ids"))
            ]
            linked_findings = []
            for finding in findings:
                refs = _string_list(finding.get("history_lead_ids"))
                if lead_id not in refs:
                    continue
                try:
                    finding_id = int(finding.get("id"))
                except (TypeError, ValueError):
                    finding_id = 0
                evidence = evidence_by_finding.get(finding_id, {})
                linked_findings.append({
                    "finding_id": finding.get("id"),
                    "title": finding.get("title", "未命名 finding"),
                    "status": finding.get("status", "unknown"),
                    "evidence_state": evidence.get("evidence_state") or "not_attempted",
                    "evidence_present": bool(evidence.get("reproduced")),
                    "evidence_exit_code": evidence.get("exit_code"),
                    "evidence_reason": _clip(evidence.get("reason", ""), 1200),
                })
            if linked_findings:
                followup_status = "finding_linked"
                followup_note = "已关联 finding；漏洞状态仍以独立源码与运行证据为准。"
            elif planned:
                followup_status = "planned_no_linked_finding"
                followup_note = "计划中有该线索，但没有 finding 引用；这不等于已证明安全。"
            else:
                followup_status = "not_planned"
                followup_note = "没有调查计划引用该线索；当前属于未跟进，不代表安全。"
            trace_rows.append({
                "lead_id": lead_id,
                "plugin_slug": payload.get("plugin_slug", "unknown"),
                "resource": resource,
                "advisory_ids": lead.get("advisory_ids", []),
                "from_version": lead.get("from_version", ""),
                "to_version": lead.get("to_version", ""),
                "pair_confidence": lead.get("pair_confidence", "unknown"),
                "changed_paths": lead.get("changed_paths", []),
                "security_relevance": lead.get("security_relevance", "unknown"),
                "historical_change_summary": lead.get("historical_change_summary", ""),
                "current_code_relation": lead.get("current_code_relation", "unknown"),
                "current_source_refs": lead.get("current_source_refs", []),
                "diff_artifact_path": lead.get("diff_artifact_path", ""),
                "from_revision": lead.get("from_revision", ""),
                "to_revision": lead.get("to_revision", ""),
                "from_tree_sha256": lead.get("from_tree_sha256", ""),
                "to_tree_sha256": lead.get("to_tree_sha256", ""),
                "audit_question": lead.get("audit_question", ""),
                "planned_investigations": planned,
                "linked_findings": linked_findings,
                "followup_status": followup_status,
                "followup_note": followup_note,
            })
    unmatched_references: list[dict[str, Any]] = []
    for plan in plans:
        for investigation in plan.get("payload", {}).get("investigations", []):
            if not isinstance(investigation, dict):
                continue
            for lead_id in _string_list(investigation.get("history_lead_ids")):
                if lead_id not in known_lead_ids:
                    unmatched_references.append({
                        "kind": "plan",
                        "item": str(investigation.get("title") or "未命名调查"),
                        "lead_id": lead_id,
                    })
    for finding in findings:
        for lead_id in _string_list(finding.get("history_lead_ids")):
            if lead_id not in known_lead_ids:
                unmatched_references.append({
                    "kind": "finding",
                    "item": str(finding.get("title") or finding.get("id") or "未命名 finding"),
                    "lead_id": lead_id,
                })
    return {
        "schema_version": 1,
        "run_scope": run_id,
        "lead_count": len(trace_rows),
        "leads": trace_rows,
        "deferred_pair_count": len(deferred_rows),
        "deferred_pairs": deferred_rows,
        "unmatched_references": unmatched_references,
        "interpretation_boundary": (
            "No linked finding is not evidence that a lead is safe. Historical version diffs are prioritization context, "
            "not vulnerability confirmation or proof of remediation."
        ),
    }


def _string_list(value: Any) -> list[str]:
    if isinstance(value, str):
        return [value] if value else []
    if isinstance(value, list):
        return [str(item) for item in value if item is not None]
    return []


def _wordpress_entrypoint_trace(
    matrices: list[dict[str, Any]],
    plans: list[dict[str, Any]],
    findings: list[dict[str, Any]],
    evidence_by_finding: dict[int, dict[str, Any]],
) -> dict[str, Any]:
    rows: list[dict[str, Any]] = []
    known_ids: set[str] = set()
    for matrix in matrices:
        payload = matrix.get("payload", {})
        resource = str(matrix.get("resource") or "")
        campaign_plans = [item.get("payload", {}) for item in plans if item.get("resource") == resource]
        investigations = [
            item
            for plan in campaign_plans
            for item in plan.get("investigations", [])
            if isinstance(item, dict)
        ]
        for entry in payload.get("entrypoints", []):
            if not isinstance(entry, dict):
                continue
            entry_id = str(entry.get("entrypoint_id") or "")
            if not entry_id:
                continue
            known_ids.add(entry_id)
            planned = [
                str(item.get("title") or "未命名调查")
                for item in investigations
                if entry_id in _string_list(item.get("entrypoint_ids"))
            ]
            linked: list[dict[str, Any]] = []
            for finding in findings:
                if entry_id not in _string_list(finding.get("entrypoint_ids")):
                    continue
                try:
                    finding_id = int(finding.get("id"))
                except (TypeError, ValueError):
                    finding_id = 0
                evidence = evidence_by_finding.get(finding_id, {})
                state = str(evidence.get("evidence_state") or "not_attempted")
                linked.append({
                    "finding_id": finding.get("id"),
                    "title": finding.get("title", "未命名 finding"),
                    "status": finding.get("status", "unknown"),
                    "evidence_state": state,
                    "evidence_present": bool(evidence.get("evidence_present", evidence.get("reproduced", False))),
                    "exit_code": evidence.get("exit_code"),
                    "evidence_reason": _clip(evidence.get("reason", ""), 1200),
                })
            if linked:
                followup_status = "finding_linked"
                note = "存在关联 finding；动态确认仍以该 finding 自身的独立证据账本为准。"
            elif planned:
                followup_status = "planned_no_linked_finding"
                note = "计划引用了入口但没有关联 finding；不能据此推断入口安全或已完成动态测试。"
            else:
                followup_status = "not_planned"
                note = "没有调查计划引用该入口；属于未覆盖，不能据此推断安全。"
            rows.append({
                "entrypoint_id": entry_id,
                "resource": resource,
                "entrypoint_type": entry.get("entrypoint_type", "unknown"),
                "trigger": entry.get("trigger", ""),
                "callback": entry.get("callback", ""),
                "source_refs": entry.get("source_refs", []),
                "authentication": entry.get("authentication", "unknown"),
                "minimum_role": entry.get("minimum_role", "unknown"),
                "capability_check": entry.get("capability_check", "unknown"),
                "nonce_check": entry.get("nonce_check", "unknown"),
                "object_scope": entry.get("object_scope", "unknown"),
                "planned_investigations": planned,
                "linked_findings": linked,
                "followup_status": followup_status,
                "followup_note": note,
            })

    unmatched: list[dict[str, Any]] = []
    for plan in plans:
        for investigation in plan.get("payload", {}).get("investigations", []):
            if isinstance(investigation, dict):
                for entry_id in _string_list(investigation.get("entrypoint_ids")):
                    if entry_id not in known_ids:
                        unmatched.append({"kind": "plan", "item": investigation.get("title", ""), "entrypoint_id": entry_id})
    for finding in findings:
        for entry_id in _string_list(finding.get("entrypoint_ids")):
            if entry_id not in known_ids:
                unmatched.append({"kind": "finding", "item": finding.get("title", ""), "entrypoint_id": entry_id})
    return {
        "schema_version": 1,
        "entrypoint_count": len(rows),
        "entrypoints": rows,
        "unmatched_references": unmatched,
        "interpretation_boundary": "A planned entrypoint without a linked finding is not proof of safety; an unattempted or evidence-absent finding is not dynamically confirmed.",
    }


def _wordpress_entrypoint_trace_markdown(trace: dict[str, Any]) -> str:
    lines = [
        "# WordPress 入口覆盖追踪",
        "",
        f"- 入口数：{trace.get('entrypoint_count', 0)}",
        "- 追踪关系：入口 → 调查计划 → finding → 独立运行证据账本。",
        "- 没有关联 finding 不代表安全；没有动态证据不代表复现成功。",
        "",
        "| 入口 ID | 类型 / 触发 | 回调 | 最低角色 | 计划调查 | finding / 证据状态 | 跟进状态 |",
        "|---|---|---|---|---|---|---|",
    ]
    for row in trace.get("entrypoints", []):
        findings_text = ", ".join(
            f"#{item.get('finding_id')} `{item.get('status')}` / `{item.get('evidence_state')}`"
            for item in row.get("linked_findings", [])
        ) or "无关联 finding"
        status = f"{row.get('followup_status', 'unknown')}：{row.get('followup_note', '')}"
        cells = (
            row.get("entrypoint_id", ""),
            f"{row.get('entrypoint_type', '')}: {row.get('trigger', '')}",
            row.get("callback", ""),
            row.get("minimum_role", "unknown"),
            ", ".join(row.get("planned_investigations", [])) or "未计划",
            findings_text,
            status,
        )
        lines.append("| " + " | ".join(_md_cell(value) for value in cells) + " |")
    if trace.get("unmatched_references"):
        lines.extend(["", "## 无法匹配的入口 ID", ""])
        lines.extend(
            f"- {item.get('kind')}: `{item.get('entrypoint_id')}`（{_md_cell(item.get('item', ''))}）"
            for item in trace["unmatched_references"]
        )
    lines.append("")
    return "\n".join(lines)


def _history_trace_markdown(trace: dict[str, Any]) -> str:
    lines = [
        "# 歷史線索审计跟踪",
        "",
        f"- 历史线索：{trace.get('lead_count', 0)} 条",
        "- 说明：未关联 finding 不代表已证明安全；版本差异和公告不能单独确认漏洞或修复。",
        "",
        "| 线索 | 公告 | 版本对 | 改动文件 | 当前代码对照 | 审计问题 | 计划调查 | 关联 finding / 证据状态 | 跟进状态 |",
        "|---|---|---|---|---|---|---|---|---|",
    ]
    for lead in trace.get("leads", []):
        plan = ", ".join(lead.get("planned_investigations", [])) or "未计划"
        finding_text = ", ".join(
            f"#{item.get('finding_id')} {item.get('status')} / {item.get('evidence_state')}"
            for item in lead.get("linked_findings", [])
        ) or "无关联 finding"
        followup = lead.get("followup_status", "unknown")
        if lead.get("followup_note"):
            followup += "：" + str(lead["followup_note"])
        cells = (
            lead.get("lead_id", ""), ", ".join(lead.get("advisory_ids", [])),
            f"{lead.get('from_version', '?')} → {lead.get('to_version', '?')} [{lead.get('pair_confidence', 'unknown')} ]",
            ", ".join(lead.get("changed_paths", [])) or "无代码路径",
            lead.get("current_code_relation", "unknown"),
            lead.get("audit_question", ""), plan, finding_text, followup,
        )
        lines.append("| " + " | ".join(_md_cell(value) for value in cells) + " |")
        lines.append("")
        lines.extend([
            f"- 历史改动摘要（Agent 分析）：{_md_cell(lead.get('historical_change_summary', '未提供'))}",
            f"- 当前源码对照：`{_md_cell(lead.get('current_code_relation', 'unknown'))}`；引用：{_md_cell(', '.join(lead.get('current_source_refs', [])) or '无')}",
        ])
        for finding in lead.get("linked_findings", []):
            lines.append(
                f"- Finding #{finding.get('finding_id')}：{_md_cell(finding.get('title'))}；"
                f"状态 `{finding.get('status')}`；证据 `{finding.get('evidence_state')}`；"
                f"exit={finding.get('evidence_exit_code')}；{_md_cell(finding.get('evidence_reason', ''))}"
            )
        if not lead.get("linked_findings"):
            lines.append("- 没有关联 finding；不能据此推断代码安全或历史修复已覆盖。")
    if trace.get("unmatched_references"):
        lines.extend(["", "## 未识别的线索引用", ""])
        lines.extend(
            f"- `{item.get('kind')}`「{_md_cell(item.get('item'))}」引用了未知线索 ID `{_md_cell(item.get('lead_id'))}`。"
            for item in trace["unmatched_references"]
        )
    if trace.get("deferred_pairs"):
        lines.extend(["", "## 未分析的候选版本对", ""])
        lines.extend(
            f"- `{item.get('from_version', '?')} → {item.get('to_version', '?')}`；"
            f"公告：{_md_cell(', '.join(item.get('advisory_ids', [])))}；"
            f"原因：{_md_cell(item.get('reason', '未分析'))}。"
            for item in trace["deferred_pairs"]
        )
    if not trace.get("leads"):
        lines.append("| 本次没有登记历史差异线索 |  |  |  |  |  |  |  |  |")
    return "\n".join(lines) + "\n"


def _write_sidecar(path: Path, content: str) -> str:
    temporary = None
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        with NamedTemporaryFile("w", encoding="utf-8", dir=path.parent, delete=False) as stream:
            temporary = Path(stream.name)
            stream.write(content)
        temporary.replace(path)
        return str(path)
    except OSError:
        return ""
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def _run_timeline(path: str, run_id: str, *, require_run_id: bool = False) -> tuple[list[dict], dict]:
    """Select a single run. Old, wholly unlabelled files can be read explicitly."""
    if not path:
        return [], {"scope": "disabled", "events": 0}
    source = load_transcript(path)
    tagged = require_run_id or any(row.get("run_id") for row in source.rows)
    scoped = [row for row in source.rows if row.get("run_id") == run_id] if tagged else source.rows
    seen = set()
    missing_sequence = duplicates = missing_time = 0
    for index, row in enumerate(scoped, 1):
        seq = row.get("sequence")
        if type(seq) is not int or seq < 1:
            missing_sequence += 1
            row["sequence"] = index
            row["sequence_source"] = "file_order"
        if row["sequence"] in seen:
            duplicates += 1
        seen.add(row["sequence"])
        if not row.get("timestamp"):
            row["timestamp"] = row.get("recorded_at") or ""
        if not row["timestamp"]:
            missing_time += 1
    visits: dict[tuple[str, str], dict[str, int]] = {}
    missing_stage_id = 0
    broken_stage_links = 0
    closed_stages: set[tuple[str, str]] = set()
    for row in scoped:
        stage_id = row.get("stage_id")
        campaign = str(row.get("campaign") or "")
        if row.get("type") in ("stage_enter", "stage_exit") and not (
            isinstance(stage_id, str) and stage_id
        ):
            missing_stage_id += 1
            continue
        if not isinstance(stage_id, str) or not stage_id:
            continue
        key = (campaign, stage_id)
        visit = visits.setdefault(key, {"enter": 0, "exit": 0})
        if row.get("type") == "stage_enter":
            visit["enter"] += 1
            previous_id = row.get("previous_stage_id")
            if previous_id and (campaign, str(previous_id)) not in closed_stages:
                broken_stage_links += 1
        elif row.get("type") == "stage_exit":
            visit["exit"] += 1
            closed_stages.add(key)
    # File order survives clock skew, same-time entries, and resumed writes.
    clipped = [row for row in scoped if has_clipped_text(row)]
    recovered = sum(validate_full_text(row, path) for row in clipped)
    return scoped, {
        "scope": "run_id" if tagged else "legacy_file",
        "events": len(scoped),
        "excluded": len(source.rows) - len(scoped),
        "malformed": source.malformed,
        "read_error": source.error,
        "missing_sequence": missing_sequence,
        "duplicate_sequence": duplicates,
        "missing_time": missing_time,
        "clipped": len(clipped),
        "recovered_clipped": recovered,
        "unrecoverable_clipped": len(clipped) - recovered,
        "missing_campaign": sum(not row.get("campaign") for row in scoped if row.get("type") in ("stage_enter", "stage_exit")),
        "missing_pass_index": sum(
            type(row.get("pass_index")) is not int or row["pass_index"] < 1
            for row in scoped if row.get("type") in ("stage_enter", "stage_exit")
        ),
        "missing_stage_id": missing_stage_id,
        "unpaired_stage_visits": sum(
            visit["enter"] != 1 or visit["exit"] != 1 for visit in visits.values()
        ),
        "broken_stage_links": broken_stage_links,
    }


def _timeline_summary(timeline: list[dict], info: dict) -> list[str]:
    lines = ["## 记录完整性", ""]
    if info["scope"] == "disabled":
        return lines + ["本轮没有指定事件日志，阶段顺序未知。", ""]
    if info["scope"] == "legacy_file":
        lines.append("旧日志缺少运行编号，以下统计覆盖整份文件，运行归属未经核实。")
    if info["read_error"]:
        lines.append(f"日志读取异常 `{info['read_error']}`，记录可能不完整。")
    lines.extend([
        f"纳入 {info['events']} 条事件，排除其他运行或归属不明的 {info['excluded']} 条，"
        f"文件中有 {info['malformed']} 行无法解析。带截断标记或预览截断的事件有 {info['clipped']} 条。",
        f"其中 {info.get('recovered_clipped', 0)} 条有校验通过的完整正文，"
        f"{info.get('unrecoverable_clipped', info['clipped'])} 条正文不完整或不可读取。",
        f"缺失时间 {info['missing_time']} 条，按文件顺序补序号 {info['missing_sequence']} 条，"
        f"重复序号 {info['duplicate_sequence']} 条。",
        f"阶段事件缺少访问 ID {info['missing_stage_id']} 条；可识别访问中进出不成对 "
        f"{info['unpaired_stage_visits']} 次，前序阶段关联错误 {info['broken_stage_links']} 次。",
        f"阶段事件缺少任务归属 {info.get('missing_campaign', 0)} 条，轮次未知 {info.get('missing_pass_index', 0)} 条。",
        "",
        "阶段顺序只说明程序经过了哪些步骤。后续模型是否采纳前序信息、采纳后是否提高准确率，"
        "需要独立的评估记录。阶段退出也可能由中断触发。",
        "",
    ])
    visits = {}
    for row in timeline:
        stage = row.get("stage_id")
        if not isinstance(stage, str) or not stage:
            continue
        campaign = str(row.get("campaign") or "")
        pass_index = row.get("pass_index")
        visit = visits.setdefault((campaign, stage), {
            "node": row.get("node"), "count": 0, "campaign": campaign,
            "pass_index": pass_index if type(pass_index) is int and pass_index > 0 else "unknown",
        })
        visit["count"] += 1
        if row.get("type") in ("stage_enter", "stage_exit"):
            visit[row["type"]] = row["sequence"]
        if row.get("type") == "stage_exit":
            completion = row.get("completion")
            visit["completion"] = completion if completion in ("completed", "incomplete") else "unknown"
    if visits:
        lines.extend([
            "| 任务 | 轮次 | 阶段 | 本次访问编号 | 进入序号 | 退出序号 | 事件数（含进出） | 完成状态 |",
            "|---|---:|---|---|---:|---:|---:|---|",
        ])
        for (_campaign, stage), visit in visits.items():
            lines.append(
                f"| {_md_cell(visit['campaign'] or 'unknown')} | {_md_cell(visit['pass_index'])} | "
                f"{_md_cell(visit['node'])} | `{_md_cell(stage)}` | "
                f"{visit.get('stage_enter', '缺失')} | {visit.get('stage_exit', '缺失')} | {visit['count']} | "
                f"{visit.get('completion', 'unknown')} |"
            )
        lines.append("")
    return lines


def _recovery_lines(rows: Iterable[dict[str, Any]]) -> list[str]:
    lines: list[str] = []
    for row in rows:
        if row.get("type") == "error":
            lines.append(
                f"- transcript #{row.get('sequence')}: `{row.get('name', 'error')}` "
                f"{_clip(row.get('text', ''), 500)}"
            )
        elif row.get("type") == "tool_response" and (
            row.get("is_error") or is_tool_error_response(row.get("response", ""))
        ):
            lines.append(
                f"- transcript #{row.get('sequence')}: 工具 `{row.get('name', 'unknown')}` 返回错误："
                f"{_clip(row.get('response', ''), 500)}"
            )
    return lines


def _error_jsonl(rows: Iterable[dict[str, Any]]) -> str:
    """Export model/runtime errors and tool-returned errors, including old transcripts."""
    output = []
    for row in rows:
        kind = str(row.get("type") or "")
        if kind == "error":
            output.append({
                "sequence": row.get("sequence"),
                "node": row.get("node", ""),
                "campaign": row.get("campaign", ""),
                "pass_index": row.get("pass_index"),
                "stage_id": row.get("stage_id", ""),
                "source": "model_or_runtime",
                "name": row.get("name", "error"),
                "message": _clip(row.get("text", ""), 5000),
            })
        elif kind == "tool_response" and (
            row.get("is_error") or is_tool_error_response(row.get("response", ""))
        ):
            output.append({
                "sequence": row.get("sequence"),
                "node": row.get("node", ""),
                "campaign": row.get("campaign", ""),
                "pass_index": row.get("pass_index"),
                "stage_id": row.get("stage_id", ""),
                "source": "tool_response",
                "name": row.get("name", "unknown"),
                "message": _clip(row.get("response", ""), 5000),
            })
    return "".join(_json_line(row) + "\n" for row in output)


def export_run_artifacts(
    db_path: str,
    run_id: str,
    target: str,
    transcript_path: str = "",
    *,
    require_run_id: bool = False,
    execution_status: str = "unknown",
    include_wp_verification_manifest: bool = False,
) -> dict[str, Any]:
    """Export a deterministic report, timeline, and cleanup report.

    The report is recorded as run-level artifacts and, when a transcript path
    was supplied, also written next to it as ordinary files.  All writes are
    best effort: a report failure must not change the audit result.
    """
    findings = read_findings(db_path, run_id=run_id)
    evidence = {int(row["finding_id"]): row for row in read_finding_evidence(db_path, run_id)}
    traces = _load_tool_traces(db_path, run_id)
    wordpress_histories = _load_wordpress_histories(db_path, run_id)
    wordpress_entrypoint_matrices = _load_wordpress_entrypoint_matrices(db_path, run_id)
    wordpress_path_candidates = _load_wordpress_audit_artifacts(
        db_path, run_id, "wordpress_path_candidates",
        "workspace/kb/wordpress/entry-to-sink-candidates-%.json",
    )
    wordpress_audit_coverages = _load_wordpress_audit_artifacts(
        db_path, run_id, "wordpress_audit_coverage",
        "workspace/kb/wordpress/audit-coverage-%.json",
    )
    wordpress_release_diffs = _load_wordpress_release_diffs(db_path, run_id)
    wordpress_history_reviews = _load_wordpress_history_reviews(db_path, run_id)
    wordpress_policy_focuses = _load_wordpress_policy_focuses(db_path, run_id)
    campaign_resources = (
        {str(item.get("resource") or "") for item in wordpress_histories}
        | {str(item.get("resource") or "") for item in wordpress_history_reviews}
        | {str(item.get("resource") or "") for item in wordpress_entrypoint_matrices}
        | {str(item.get("resource") or "") for item in wordpress_path_candidates}
        | {str(item.get("resource") or "") for item in wordpress_audit_coverages}
        | {str(item.get("resource") or "") for item in wordpress_policy_focuses}
    )
    wordpress_patchstack_triages = _load_wordpress_patchstack_triages(
        db_path, run_id, campaign_resources
    )
    agent_review_notes = _load_agent_review_notes(db_path, run_id, campaign_resources)
    campaign_plans = _load_campaign_plans(
        db_path,
        run_id,
        campaign_resources,
    )
    timeline, timeline_info = _run_timeline(transcript_path, run_id, require_run_id=require_run_id)

    evidence_by_finding: dict[int, dict[str, Any]] = {}
    findings_by_id: dict[int, dict[str, Any]] = {}
    for finding in findings:
        try:
            fid = int(finding.get("id"))
        except (TypeError, ValueError):
            continue
        findings_by_id[fid] = finding
        evidence_by_finding[fid] = evidence.get(fid, {})

    lock_records = [
        item.get("execution_lock")
        for item in evidence_by_finding.values()
        if isinstance(item.get("execution_lock"), dict)
    ]
    lock_contention_count = sum(1 for item in lock_records if item.get("contended"))
    lock_wait_ms = round(sum(float(item.get("wait_ms") or 0.0) for item in lock_records), 3)

    history_trace = _history_audit_trace(
        run_id, wordpress_history_reviews, campaign_plans, findings, evidence_by_finding
    )
    triage_conflicts = _triage_reconciliation(
        wordpress_patchstack_triages,
        wordpress_histories,
        findings,
        evidence_by_finding,
        wordpress_entrypoint_matrices,
        wordpress_history_reviews,
        campaign_resources,
    )
    submission_packet = build_patchstack_submission_packet(
        run_id=run_id,
        target=target,
        findings=findings,
        evidence_by_finding=evidence_by_finding,
        wordpress_policy_focuses=wordpress_policy_focuses,
        wordpress_histories=wordpress_histories,
        triage_conflicts=triage_conflicts,
    )
    submission_packet_json = _json(submission_packet)
    submission_packet_md = render_patchstack_submission_markdown(submission_packet)
    submission_draft_en_md = (
        render_patchstack_english_draft(submission_packet)
        if int((submission_packet.get("summary") or {}).get("ready_to_submit", 0)) > 0
        else ""
    )
    if findings or wordpress_policy_focuses:
        record_artifact(
            db_path,
            run_id,
            "wordpress_patchstack_submission",
            "workspace/kb/wordpress/patchstack-submission-packet.json",
            submission_packet_json,
            metadata={"resource": "", "generated_by": "deterministic_export"},
        )
        record_artifact(
            db_path,
            run_id,
            "wordpress_patchstack_submission",
            "workspace/kb/wordpress/patchstack-submission-packet.md",
            submission_packet_md,
            metadata={"resource": "", "generated_by": "deterministic_export"},
        )
        if submission_draft_en_md:
            record_artifact(
                db_path,
                run_id,
                "wordpress_patchstack_submission",
                "workspace/kb/wordpress/patchstack-submission-draft-en.md",
                submission_draft_en_md,
                metadata={"resource": "", "generated_by": "deterministic_export"},
            )
    history_trace_json = _json(history_trace)
    history_trace_markdown = _history_trace_markdown(history_trace)
    if wordpress_history_reviews:
        record_artifact(
            db_path,
            run_id,
            "wordpress_history_trace",
            "workspace/kb/wordpress/history-audit-trace.json",
            history_trace_json,
            metadata={"resource": "", "generated_by": "deterministic_export"},
        )
        record_artifact(
            db_path,
            run_id,
            "wordpress_history_trace",
            "workspace/kb/wordpress/history-audit-trace.md",
            history_trace_markdown,
            metadata={"resource": "", "generated_by": "deterministic_export"},
        )

    entrypoint_trace = _wordpress_entrypoint_trace(
        wordpress_entrypoint_matrices, campaign_plans, findings, evidence_by_finding
    )
    coverage_summary = _wordpress_coverage_summary(wordpress_audit_coverages)
    completion = completion_summary(
        findings, coverage_summary, execution_status, evidence_by_finding=evidence_by_finding
    )
    coverage_summary_json = _json(coverage_summary)
    coverage_summary_markdown = _wordpress_coverage_summary_markdown(coverage_summary)
    path_candidate_summary = {
        "schema_version": 1,
        "resource_count": len(wordpress_path_candidates),
        "entrypoint_count": sum(int(row.get("payload", {}).get("entrypoint_count") or 0) for row in wordpress_path_candidates),
        "candidate_path_count": sum(int(row.get("payload", {}).get("candidate_path_count") or 0) for row in wordpress_path_candidates),
        "sink_callsite_count": sum(int(row.get("payload", {}).get("sink_callsite_count") or 0) for row in wordpress_path_candidates),
        "resources": [
            {
                "resource": row.get("resource", ""),
                "entrypoint_count": row.get("payload", {}).get("entrypoint_count", 0),
                "candidate_path_count": row.get("payload", {}).get("candidate_path_count", 0),
                "sink_callsite_count": row.get("payload", {}).get("sink_callsite_count", 0),
                "limitations": row.get("payload", {}).get("limitations", []),
                "coverage_boundary": row.get("payload", {}).get("coverage_boundary", ""),
            }
            for row in wordpress_path_candidates
        ],
        "interpretation_boundary": "Candidate paths are call-reachability hints, not dataflow proof. Empty or unavailable maps do not prove safety.",
    }
    path_candidate_summary_json = _json(path_candidate_summary)
    if wordpress_audit_coverages:
        record_artifact(
            db_path, run_id, "wordpress_audit_coverage_summary",
            "workspace/kb/wordpress/audit-coverage-summary.json",
            coverage_summary_json,
            metadata={"resource": "", "generated_by": "deterministic_export"},
        )
        record_artifact(
            db_path, run_id, "wordpress_audit_coverage_summary",
            "workspace/kb/wordpress/audit-coverage-summary.md",
            coverage_summary_markdown,
            metadata={"resource": "", "generated_by": "deterministic_export"},
        )
    if wordpress_path_candidates:
        record_artifact(
            db_path, run_id, "wordpress_path_candidate_summary",
            "workspace/kb/wordpress/path-candidate-summary.json",
            path_candidate_summary_json,
            metadata={"resource": "", "generated_by": "deterministic_export"},
        )
    entrypoint_trace_json = _json(entrypoint_trace)
    entrypoint_trace_markdown = _wordpress_entrypoint_trace_markdown(entrypoint_trace)
    if wordpress_entrypoint_matrices:
        record_artifact(
            db_path,
            run_id,
            "wordpress_entrypoint_trace",
            "workspace/kb/wordpress/entrypoint-audit-trace.json",
            entrypoint_trace_json,
            metadata={"resource": "", "generated_by": "deterministic_export"},
        )
        record_artifact(
            db_path,
            run_id,
            "wordpress_entrypoint_trace",
            "workspace/kb/wordpress/entrypoint-audit-trace.md",
            entrypoint_trace_markdown,
            metadata={"resource": "", "generated_by": "deterministic_export"},
        )

    timeline_jsonl = "\n".join(_json_line(row) for row in timeline)
    if timeline_jsonl:
        timeline_jsonl += "\n"
    errors_jsonl = _error_jsonl(timeline)
    cleanup_rows: list[dict[str, Any]] = []
    for trace in traces:
        before = trace.get("before") if isinstance(trace.get("before"), dict) else {}
        reset = before.get("reset") if isinstance(before.get("reset"), dict) else {}
        cleanup_rows.append({
            "sequence": trace.get("sequence"),
            "finding_id": trace.get("finding_id"),
            "tool": trace.get("tool"),
            "reset_mode": reset.get("mode", "not-recorded"),
            "reset_scope": reset.get("scope", ""),
            "reset_warning": reset.get("warning", ""),
            "before": before.get("state", {}),
            "after": trace.get("after", {}),
        })

    cleanup_md = [
        "# 环境清理与回滚报告",
        "",
        f"- Run ID: `{run_id}`",
        f"- Target: `{target}`",
        "- 说明：每次 finding 的复现前都会记录 reset 模式；只有配置了项目级 `reset_cmd`/`reset_argv` 才代表真正恢复了数据库和应用快照。",
        "",
    ]
    if not cleanup_rows:
        cleanup_md.append("本次没有记录到动态工具调用；不能宣称发生过清理或回滚。")
    for row in cleanup_rows:
        cleanup_md.extend([
            f"## 工具追踪 #{row.get('sequence')}（finding {row.get('finding_id') or 'unknown'}）",
            f"- 工具：`{row.get('tool')}`",
            f"- reset：`{row.get('reset_mode')}`",
        ])
        if row.get("reset_warning"):
            cleanup_md.append(f"- 警告：{row['reset_warning']}")
        if row.get("reset_scope"):
            cleanup_md.append(f"- 复位范围：{row['reset_scope']}")
        cleanup_md.append(f"- before：`{_clip(_json(row.get('before', {})), 1200)}`")
        cleanup_md.append(f"- after：`{_clip(_json(row.get('after', {})), 1200)}`")
        cleanup_md.append("")
    cleanup_text = "\n".join(cleanup_md)

    report: list[str] = [
        "# WP-Mantis 审计复盘报告",
        "",
        f"- 生成时间（UTC）：`{datetime.now(timezone.utc).isoformat()}`",
        f"- Run ID：`{run_id}`",
        f"- Target：`{target}`",
        "",
        "## 运行与审计完成状态",
        "",
        f"- 程序执行为 `{completion['execution_status']}`，审计完成状态为 `{completion['audit_status']}`。",
        f"- 已记录范围覆盖为 `{coverage_summary['status']}`，已审查 {coverage_summary['reviewed_count']} / {coverage_summary['unit_count']} 个单元，待处理 {coverage_summary['pending_count']} 个。",
        f"- 候选技术处置为 `{completion['finding_review']['status']}`，待审查 {completion['finding_review']['pending_count']} 条，未知状态 {completion['finding_review']['unknown_status_count']} 条。",
        *(
            [
                f"- 动态验证汇总：已动态确认 {completion['dynamic_verification']['dynamic_confirmed']} / "
                f"{completion['dynamic_verification']['total_findings']} 条，"
                f"观察到目标行为 {completion['dynamic_verification']['target_behavior_observed']} 条，"
                f"证据分布："
                + (
                    "；".join(
                        f"{k}={v}"
                        for k, v in sorted(
                            completion['dynamic_verification'].get('evidence_state_counts', {}).items()
                        )
                    )
                    or "无"
                )
                + "。"
            ]
            if completion.get("dynamic_verification")
            else []
        ),
        f"- 动态事务串行化记录：{len(lock_records)} 条 finding 账本；发生锁竞争 {lock_contention_count} 条，累计等待约 {lock_wait_ms} ms。",
        "- 运行结束不代表覆盖完成或目标安全；没有覆盖记录时显示 unknown。",
        "",
        *_timeline_summary(timeline, timeline_info),
        "## 状态来源与复核范围",
        "",
        "表中状态来自本轮数据库，`reproduced` 来自对应的原始记录。"
        "导出程序仅汇总这些字段，独立复核情况未知。"
        "没有独立运行账本记录时显示 `not_attempted`；`evidence_absent` 表示已尝试但未观察到结构化状态变化或到达证据；"
        "`effect_observed` 表示数据库/应用状态探针观察到变化；`output_observed` 表示命令产生了输出。二者都不是到达 sink 的证明，不会单独确认漏洞。"
        "`target_behavior_observed` 只表示看到目标形状的响应或状态变化，仍不等于 `dynamic_confirmed`；后者只由独立到达证据门控。",
        "",
        "## Finding 与证据账本",
        "",
        "| ID | 严重性 | 原系统状态 | 原始记录状态 | 目标行为观察 | dynamic_confirmed | 退出码 | 原因 |",
        "|---:|---|---|---|---|---|---:|---|",
    ]
    for finding in findings:
        try:
            fid = int(finding.get("id"))
        except (TypeError, ValueError):
            fid = 0
        ev = evidence_by_finding.get(fid, {})
        state = ev.get("evidence_state") or "not_attempted"
        present = _md_cell(ev.get("dynamic_confirmed", ev.get("reproduced"))) if type(ev.get("reproduced", ev.get("dynamic_confirmed"))) is bool else "未记录"
        observed = _md_cell(ev.get("target_behavior_observed")) if type(ev.get("target_behavior_observed")) is bool else "未记录"
        report.append(
            f"| {fid or ''} | {_md_cell(finding.get('severity'))} | "
            f"`{_md_cell(finding.get('status'))}` | `{_md_cell(state)}` | {observed} | {present} | "
            f"{_md_cell(ev.get('exit_code', ''))} | {_md_cell(ev.get('reason', ''))} |"
        )

    report.extend(["", "## 每个 finding 的运行证据", ""])
    for finding in findings:
        try:
            fid = int(finding.get("id"))
        except (TypeError, ValueError):
            continue
        ev = evidence_by_finding.get(fid, {})
        report.extend([
            f"### Finding {fid}：{finding.get('title') or '未命名'}",
            f"- 状态：`{finding.get('status') or 'unknown'}`",
            f"- evidence_state：`{ev.get('evidence_state') or 'not_attempted'}`",
            f"- 目标行为观察：`{ev.get('target_behavior_observed', '未记录')}`；"
            f"观察依据：`{_md_cell(', '.join(map(str, ev.get('observation_basis') or [])) or '未记录')}`",
            f"- dynamic_confirmed：`{ev.get('dynamic_confirmed', ev.get('reproduced', '未记录'))}`；"
            f"独立证据：`{ev.get('evidence_present', ev.get('reproduced', '未记录'))}`",
            f"- 动态事务串行化：`{_json(ev.get('execution_lock') or {'scope': '未记录'})}`",
            f"- sink：`{ev.get('sink_symbol', '')}`",
            f"- command：`{_clip(ev.get('command', ''), 2000)}`",
            f"- 输出采集：`{'是' if ev.get('output_observed', bool(ev.get('output'))) else '否'}`；SHA-256：`{ev.get('output_sha256', '')}`",
            "- 原因/限制：",
            f"  {_clip(ev.get('reason', '没有该 finding 的独立运行证据。'), 3000)}",
        ])
        state_changes = ev.get("observed_state_changes") or []
        if state_changes:
            report.append("- 结构化状态变化（哈希摘要；不是漏洞确认）：")
            for change in state_changes[:10]:
                if isinstance(change, dict):
                    fields = change.get("changed_fields")
                    field_suffix = (
                        f"（变化字段：`{_md_cell(', '.join(map(str, fields)))}`）"
                        if isinstance(fields, list) and fields
                        else ""
                    )
                    report.append(
                        f"  - `{_md_cell(change.get('section'))}`："
                        f"`{_md_cell(change.get('before_sha256'))}` → "
                        f"`{_md_cell(change.get('after_sha256'))}`{field_suffix}"
                    )
        if ev.get("output"):
            report.extend(["- 原始工具输出：", "```text", _clip(ev["output"], 4000), "```"])
        report.append("")

    report.extend(["## 时间线与阶段复盘", ""])
    if timeline:
        for row in timeline:
            label = row.get("name") or row.get("type") or "event"
            if row.get("type") in ("stage_enter", "stage_exit"):
                detail = (
                    f"transition={_clip(row.get('transition', ''), 300)}; "
                    f"latest_output_preview={_clip(row.get('output_preview', ''), 500)}; "
                    f"tool_calls={row.get('tool_calls', 0)}; "
                    f"errors={row.get('errors', [])}; recovered={row.get('recovered', False)}; "
                    f"completion={row.get('completion', 'unknown')}; "
                    f"incomplete_reasons={row.get('incomplete_reasons', [])}"
                )
            else:
                detail = row.get("text") or row.get("response") or row.get("args") or ""
            report.append(f"{row.get('sequence')}. `{row.get('node', '')}` **{label}**：{_clip(detail, 700)}")
    else:
        report.append("没有读取到 transcript；不能凭 console.log 推断完整阶段顺序。")

    payload_entries = []
    for row in timeline:
        refs = row.get("full_text")
        if not isinstance(refs, dict):
            continue
        verified = validate_full_text(row, transcript_path)
        for field, ref in refs.items():
            if not isinstance(ref, dict):
                continue
            payload_entries.append({**ref, "sequence": row.get("sequence"), "node": row.get("node"),
                                    "field": field, "verified": verified})
    if payload_entries:
        report.extend(["", "## 完整长文本", "", "下列文件位于 transcript 旁的正文目录中。校验失败的引用不会被计为完整记录。", ""])
        for entry in payload_entries:
            label = f"事件 {entry['sequence']} / {_md_cell(entry['node'])} / {_md_cell(entry['field'])}"
            if entry["verified"]:
                report.append(f"- {label}，{entry['chars']} 字符，[完整正文]({entry['path']})，SHA-256 `{entry['sha256']}`。")
            else:
                report.append(f"- {label}，正文缺失、校验失败或仍含上游截断标记。")

    report.extend(["", "## 工具调用前后变化", ""])
    if traces:
        report.append("| 序号 | 节点 | 工具 | finding | reset | HTTP/文件/数据库快照 |")
        report.append("|---:|---|---|---:|---|---|")
        for trace in traces:
            before = trace.get("before", {})
            reset = before.get("reset", {}) if isinstance(before, dict) else {}
            report.append(
                f"| {trace.get('sequence')} | {_md_cell(trace.get('node'))} | `{_md_cell(trace.get('tool'))}` | "
                f"{trace.get('finding_id') or ''} | `{_md_cell(reset.get('mode', ''))}` | "
                f"before/after 已写入 `workspace/environment-cleanup.md` |"
            )
    else:
        report.append("没有动态工具追踪；本次不能证明发生了 HTTP、文件或数据库变化采集。")

    report.extend(["", "## WordPress 插件版本与安全历史", ""])
    if wordpress_histories:
        for history in wordpress_histories:
            payload = history["payload"]
            slug = payload.get("plugin_slug") or "unknown"
            wporg = payload.get("wordpress_org")
            if not isinstance(wporg, dict):
                wporg = {}
            source_status = []
            for name, label in (("wordfence", "Wordfence"), ("patchstack", "Patchstack"), ("wpscan", "WPScan")):
                source = payload.get(name, {})
                status = source.get("status", "unknown")
                if status in ("checked", "checked_empty"):
                    source_status.append(f"{label}={source.get('advisory_count', 0)} 条")
                else:
                    source_status.append(f"{label}={status}")
            report.append(
                f"- `{slug}`：本地版本 `{payload.get('local_version') or '未知'}`；"
                f"WordPress.org `{wporg.get('status', 'unknown')}`，公开最新版本 "
                f"`{wporg.get('latest_version') or '未知'}`；情报查询：{', '.join(source_status)}。"
            )
            report.append(_plugin_snapshot_line(payload))
            report.append(
                f"  详情保存在 `{payload.get('artifact_paths', {}).get('markdown', 'workspace/kb/wordpress/plugin-history/')}` "
                f"（target `{history.get('resource') or 'run'}`）。"
            )
        report.append("外部公告仅作为历史线索；是否影响当前源码仍由源码路径和动态证据决定。")
    else:
        report.append("本轮报告未读取到 WordPress 插件历史快照。")
    report.extend(["", "### 历史发行版源码差异", ""])
    if wordpress_release_diffs:
        for index, item in enumerate(wordpress_release_diffs, 1):
            payload = item["payload"]
            report.append(
                f"- `{payload.get('plugin_slug', 'unknown')}`："
                f"`{payload.get('from_version', '?')}` → `{payload.get('to_version', '?')}`，"
                f"状态 `{payload.get('status', 'unknown')}`，"
                f"变化代码文件 {payload.get('diff_path_count', 0)} 个，"
                f"advisory `{payload.get('advisory_id', 'unknown')}`。"
            )
            report.append(
                f"  Diff 详情：`{payload.get('artifact_paths', {}).get('markdown', 'workspace/kb/wordpress/release-diffs/')}`。"
            )
    else:
        report.append("本次没有生成历史发行版源码 diff；来源不可用或没有可比较的公告版本对时会保留为覆盖缺口。")

    report.extend(["", "### 历史线索 → 审计计划 → finding 跟踪", ""])
    if history_trace["leads"]:
        report.extend([
            "| 线索 ID | 公告/版本对 | 改动文件 | 当前代码对照 | 审计问题 | 计划调查 | 关联 finding / 证据状态 | 跟进状态 |",
            "|---|---|---|---|---|---|---|---|",
        ])
        for lead in history_trace["leads"]:
            planned = ", ".join(lead["planned_investigations"]) or "未计划"
            finding_text = ", ".join(
                f"#{item['finding_id']} {item['status']} / {item['evidence_state']}"
                for item in lead["linked_findings"]
            ) or "无关联 finding"
            reference = (
                f"{', '.join(lead['advisory_ids'])}; {lead['from_version']} → {lead['to_version']} "
                f"({lead['pair_confidence']})"
            )
            report.append(
                f"| `{_md_cell(lead['lead_id'])}` | {_md_cell(reference)} | "
                f"{_md_cell(', '.join(lead['changed_paths']) or '无代码路径')} | "
                f"{_md_cell(lead['current_code_relation'])} | {_md_cell(lead['audit_question'])} | "
                f"{_md_cell(planned)} | {_md_cell(finding_text)} | "
                f"{_md_cell(lead['followup_status'] + '：' + lead['followup_note'])} |"
            )
        report.append(
            "未关联 finding 只表示没有形成可追溯关联；除非审计阶段明确检查并记录结论，否则不能据此认为相关代码安全。"
        )
        if history_trace["deferred_pairs"]:
            report.append(
                f"另有 {len(history_trace['deferred_pairs'])} 组候选版本对未被分析，原因见 history-audit-trace.md。"
            )
        if history_trace["unmatched_references"]:
            report.append(
                f"另有 {len(history_trace['unmatched_references'])} 个计划/finding 引用了本轮不存在的 history_lead_id，详见 history-audit-trace.json。"
            )
        report.append("机器可读跟踪表：`workspace/kb/wordpress/history-audit-trace.json`。")
    else:
        report.append(
            "本次没有结构化历史审计线索；这可能表示无候选、来源不可用或历史审查未登记，不能解释为代码安全。"
        )
        if history_trace["deferred_pairs"]:
            report.append(
                f"另有 {len(history_trace['deferred_pairs'])} 组候选版本对未被分析，原因见 history-audit-trace.md。"
            )

    report.extend(["", "## Patchstack 政策分诊与账本一致性", ""])
    if wordpress_patchstack_triages:
        for triage in wordpress_patchstack_triages:
            payload = triage.get("payload")
            reportability_path = "workspace/kb/wordpress/reportability.json"
            markdown_path = "workspace/kb/wordpress/patchstack-triage.md"
            report.append(f"### Campaign：`{_md_cell(triage.get('resource') or 'run')}`")
            if not isinstance(payload, dict):
                report.append("没有可读取的机器可读 `reportability.json`；不能用 Markdown 单独完成字段校验。")
                report.append("")
                continue

            summary = payload.get("summary") if isinstance(payload.get("summary"), dict) else {}
            policy = payload.get("policy") if isinstance(payload.get("policy"), dict) else {}
            report.append(
                f"- Agent triage：eligible={summary.get('eligible', '未记录')}，"
                f"needs_review={summary.get('needs_review', '未记录')}，"
                f"out_of_scope={summary.get('out_of_scope', '未记录')}。"
            )
            report.append(
                f"- 政策来源：`{_md_cell(policy.get('source') or '未记录')}`；"
                f"核对日期：`{_md_cell(policy.get('checked_on') or '未记录')}`。"
            )
            report.append(
                f"- 完整分诊：`{reportability_path}`；中文说明：`{markdown_path}`。"
            )
            triage_findings = [
                item for item in payload.get("findings", []) if isinstance(item, dict)
            ]
            if triage_findings:
                report.extend([
                    "",
                    "| Finding | Agent 判定 | Agent 账本状态 | 数据库/证据账本状态 | 缺失事实 |",
                    "|---:|---|---|---|---|",
                ])
                for item in triage_findings:
                    try:
                        finding_id = int(item.get("finding_id"))
                    except (TypeError, ValueError):
                        finding_id = 0
                    model_ledger = item.get("ledger") if isinstance(item.get("ledger"), dict) else {}
                    db_finding = findings_by_id.get(finding_id, {})
                    evidence = evidence_by_finding.get(finding_id, {})
                    observed = (
                        f"{db_finding.get('status') or 'unknown'} / "
                        f"{evidence.get('evidence_state') or 'not_attempted'} / "
                        f"evidence_present={bool(evidence.get('evidence_present', evidence.get('reproduced', False)))}"
                    )
                    missing = item.get("missing_evidence", [])
                    report.append(
                        f"| #{finding_id or '?'} | `{_md_cell(item.get('verdict') or '未记录')}` | "
                        f"{_md_cell(model_ledger.get('status') or '未记录')} / "
                        f"{_md_cell(model_ledger.get('evidence_state') or '未记录')} / "
                        f"evidence_present={_md_cell(model_ledger.get('evidence_present', '未记录'))} | "
                        f"{_md_cell(observed)} | {_md_cell('; '.join(map(str, missing)) or '无记录')} |"
                    )
            report.append("")
        report.append(
            "Agent 的 eligible / needs_review / out_of_scope 是政策分析结果；本节只做字段一致性核对，不替代 Patchstack 的最终受理判断。"
        )
    else:
        report.append("本次没有找到 Patchstack `reportability.json`；策略判定未知。")

    report.extend(["", "### 确定性一致性检查", ""])
    if triage_conflicts:
        report.append(f"发现 {len(triage_conflicts)} 项 Agent triage 与本轮保存事实不一致或无法匹配：")
        report.extend([
            "",
            "| Campaign | 项目 | Agent 记录 | 已保存事实 |",
            "|---|---|---|---|",
        ])
        for conflict in triage_conflicts:
            report.append(
                f"| {_md_cell(conflict.get('resource') or 'run')} | "
                f"`{_md_cell(conflict.get('item'))}` ({_md_cell(conflict.get('kind'))}) | "
                f"{_md_cell(_json(conflict.get('claimed')))} | "
                f"{_md_cell(_json(conflict.get('observed')))} |"
            )
    elif any(isinstance(item.get("payload"), dict) for item in wordpress_patchstack_triages):
        report.append("已检查 Agent triage 与 finding/evidence ledger、WordPress.org 安装量快照；没有发现字段冲突。")
    elif wordpress_patchstack_triages:
        report.append("仅找到 Patchstack triage Markdown；未生成机器可读 JSON，因此没有执行字段一致性核对。")
    else:
        report.append("没有可供核对的 Patchstack 机器可读分诊记录。")

    report.extend(["", "## Patchstack 报告资格评估与审计结果", ""])
    if wordpress_policy_focuses:
        for index, focus in enumerate(wordpress_policy_focuses, 1):
            payload = focus.get("payload") if isinstance(focus.get("payload"), dict) else {}
            summary = payload.get("summary") if isinstance(payload.get("summary"), dict) else {}
            report.append(
                f"- Campaign `{_md_cell(focus.get('resource') or 'run')}`："
                f"deep_dive={summary.get('deep_dive', 0)}，"
                f"needs_evidence={summary.get('needs_evidence', 0)}，"
                f"notes_only={summary.get('notes_only', 0)}，"
                f"有正 AXP 历史参照={summary.get('with_positive_axp_precedent', 0)}。"
            )
            library = payload.get("positive_axp_case_library") or {}
            if library:
                report.append(
                    f"- 案例库 `{_md_cell(library.get('name') or 'Patchstack 积分漏洞库')}`："
                    f"status={_md_cell(library.get('status') or 'unknown')}，"
                    f"version/revision={_md_cell(library.get('library_revision') or 'unknown')}，"
                    f"cases={_md_cell(library.get('case_count') or 0)}。匹配只作历史参照，不改变资格门槛。"
                )
            decisions = [item for item in payload.get("decisions", []) if isinstance(item, dict)]
            if decisions:
                report.extend([
                    "",
                    "| Finding | 研究优先级标签 | Patchstack 范围 | 角色 / 前提 | 正 AXP 案例（类型+权限 / 徽标同值/不同/未知） | 官方 XP 乘数因子 | 理由 |",
                    "|---:|---|---|---|---|---|---|",
                ])
                for item in decisions:
                    reasons = "; ".join(str(value) for value in item.get("reasons", []))
                    factors = item.get("patchstack_xp_factor_components") or {}
                    precedent = item.get("positive_axp_precedent_lookup") or {}
                    factor_text = " / ".join(str(factors.get(key) if factors.get(key) is not None else "未知") for key in (
                        "vulnerability_type", "privilege", "active_installs"
                    ))
                    if factors.get("xp_penalty") is not None:
                        factor_text += f" (penalty x{factors['xp_penalty']})"
                    precedent_text = (
                        f"{precedent.get('type_role_precedent_count', 0)} / "
                        f"{precedent.get('same_vdp_badge_with_type_and_role_count', 0)} / "
                        f"{precedent.get('different_vdp_badge_with_type_and_role_count', 0)} / "
                        f"{precedent.get('unknown_vdp_badge_with_type_and_role_count', 0)}"
                    )
                    report.append(
                        f"| #{item.get('finding_id', '?')} | `{_md_cell(item.get('focus_decision') or 'unknown')}` | "
                        f"`{_md_cell(item.get('program_eligibility') or 'unknown')}` | "
                        f"{_md_cell(item.get('attacker_role') or 'unknown')} / "
                        f"{_md_cell(item.get('prerequisite_access') or 'unknown')} | "
                        f"{_md_cell(precedent_text)} | {_md_cell(factor_text)} | {_md_cell(reasons)} |"
                    )
                    for example in precedent.get("examples", []):
                        report.append(
                            f"| ↳ | 历史正 AXP 参照（非提交结论） |  | "
                            f"{_md_cell(example.get('vulnerability_type') or 'unknown')} / "
                            f"{_md_cell(example.get('required_privilege') or 'unknown')} | "
                            f"AXP={_md_cell(example.get('report_axp') or 'unknown')}；"
                            f"VDP 徽标={_md_cell(example.get('observed_vdp_status') or 'unknown')} "
                            f"（{_md_cell(example.get('vdp_status_observed_at') or '时间未知')}）；"
                            f"目标徽标={_md_cell(example.get('target_vdp_status') or 'unknown')} "
                            f"（{_md_cell(example.get('target_vdp_status_observed_at') or '时间未知')}）；"
                            f"提交时状态未知；[Patchstack 详情页]({_md_cell(example.get('url') or '')}) |  |"
                        )
                    eligibility_reasons = item.get("program_eligibility_reasons") or []
                    if eligibility_reasons:
                        report.append(
                            f"| ↳ | 范围缺项/排除 |  |  |  | "
                            f"{_md_cell(item.get('patchstack_xp_factor_note') or '')} | "
                            f"{_md_cell('; '.join(map(str, eligibility_reasons)))} |"
                        )
                report.append("")
            report.append(
                "本评估只影响 Patchstack 报告资格建议和研究优先级标签，不过滤 finding、不改技术状态，也不授权或阻止动态复现。"
            )
    else:
        report.append("本轮没有保存 Patchstack 报告资格评估；技术 finding、审查状态与动态证据仍按各自记录呈现。")

    sub_summary = submission_packet.get("summary") or {}
    report.extend([
        "",
        "## Patchstack 2026 提交就绪度与拒稿风险预检",
        "",
        f"- 候选总数：{sub_summary.get('total_findings', 0)} 条｜"
        f"可直接准备提交 (`ready_to_submit`)：{sub_summary.get('ready_to_submit', 0)} 条｜"
        f"待补证据/事实 (`needs_verification_or_facts`)：{sub_summary.get('needs_verification_or_facts', 0)} 条｜"
        f"建议不提交 (`do_not_submit`)：{sub_summary.get('do_not_submit', 0)} 条。",
        f"- 命中规则 14.1 XP 折减：{sub_summary.get('with_xp_penalty', 0)} 条；"
        f"疑似同根因分组：{sub_summary.get('potential_duplicate_groups', 0)} 组。",
        "- 完整逐条提交草案与拒稿风险预检清单见 `workspace/kb/wordpress/patchstack-submission-packet.md`（JSON：`patchstack-submission-packet.json`）。",
    ])

    report.extend(["", "## WordPress 入口 → 计划 → finding → 运行证据", ""])
    if wordpress_entrypoint_matrices:
        report.append(f"本轮登记 {entrypoint_trace['entrypoint_count']} 个入口。确定性追踪表：`workspace/kb/wordpress/entrypoint-audit-trace.md`。")
        report.append("关联来自归档中的引用字段。字段缺失时，空列表只能说明报告无法还原关联。")
        if entrypoint_trace["unmatched_references"]:
            report.append(f"有 {len(entrypoint_trace['unmatched_references'])} 个无法匹配的入口 ID，见 JSON 追踪表。")
    else:
        report.append("本轮没有结构化入口矩阵；无法从入口层面核对计划、finding 和动态证据覆盖。")

    report.extend(["", "## PHP 调用图候选与覆盖调度", ""])
    if wordpress_path_candidates:
        report.append(
            f"候选图覆盖 {path_candidate_summary['resource_count']} 个目标、"
            f"{path_candidate_summary['entrypoint_count']} 个入口，生成 "
            f"{path_candidate_summary['candidate_path_count']} 条调用可达候选，发现 "
            f"{path_candidate_summary['sink_callsite_count']} 个敏感操作调用点。"
        )
        report.append("候选图只表示 Tree-sitter 调用关系与源码标记，不证明参数污点传播、保护缺失或漏洞；未解析调用和无路径入口均保留为待审。")
        for index, item in enumerate(wordpress_path_candidates, 1):
            report.append(f"- 目标 `{_md_cell(item.get('resource') or 'run')}`：`entry-to-sink-candidates-{index}.md`。")
            for limitation in item.get("payload", {}).get("limitations", [])[:8]:
                report.append(f"  - 限制：{_md_cell(limitation)}")
    else:
        report.append("没有生成调用图候选；这表示路径图缺失或索引不可用，不代表安全。")
    if wordpress_audit_coverages:
        counts_text = "；".join(f"{key}={value}" for key, value in sorted(coverage_summary.get("status_counts", {}).items()))
        report.append(f"覆盖调度单元 {coverage_summary.get('unit_count', 0)} 个：{counts_text or '状态未知'}。详情见 `workspace/kb/wordpress/audit-coverage-summary.md`。")
        pending_count = sum(len(row.get("pending", [])) for row in coverage_summary.get("resources", []))
        if pending_count:
            report.append(f"仍有 {pending_count} 个未开始或未解析单元；本轮审计覆盖不完整。")
    else:
        report.append("未找到审计覆盖台账；本轮无法证明入口/角色/视角均已检查。")

    recovery = _recovery_lines(timeline)
    report.extend(["", "## 错误事件与可恢复错误", ""])
    report.extend(recovery or ["可用记录中没有错误事件。" if timeline else "缺少可用事件，错误情况未知。"])
    report.extend([
        "",
        "## 机器可读产物",
        "",
        "- `workspace/timeline.jsonl`：按 transcript 顺序排列的事件。",
        "- `workspace/environment-cleanup.md`：每次动态工具调用的 reset、before/after 快照和警告。",
        "- `workspace/.structured/tool_trace/`：逐次工具调用的原始结构化追踪。",
        "- `workspace/.structured/evidence_<id>.json`：每个 finding 的证据账本条目。",
        "- `workspace/kb/wordpress/entrypoint-audit-trace.json/.md`：入口与计划、finding、证据账本的确定性连接。",
        "- `workspace/kb/wordpress/path-candidate-summary.json`：Tree-sitter PHP 调用可达候选汇总；不代表完整污点路径。",
        "- `workspace/kb/wordpress/audit-coverage-summary.json/.md`：入口 × 角色 × 审计视角进度及未完成单元。",
        "- `workspace/kb/wordpress/patchstack-focus.json/.md`：每个 finding 的 Patchstack 资格与研究优先级评估、正 AXP 历史案例匹配及原因；这些结果不控制技术审查或动态沙箱。",
        "- `workspace/kb/wordpress/patchstack-submission-packet.json/.md`：Patchstack 2026 提交就绪报告包与拒稿风险预检清单（fail-closed 阻塞项、规则 14.1 XP 折减与同根因查重提示）。",
    ])
    if agent_review_notes:
        report.extend([
            "",
            "## Agent Reporter 阶段原文",
            "",
            "以下内容保留 Reporter 阶段的模型撰写结果。它是分析记录，不覆盖上文确定性 finding、证据账本及一致性检查。",
            "",
        ])
        for index, note in enumerate(agent_review_notes, 1):
            resource_label = note.get("resource") or "run"
            content = _clip(note.get("content", ""), 30000)
            report.extend([
                f"### Reporter 原文 {index}：`{_md_cell(resource_label)}`",
                "",
                f"原始全文另存为 `agent-review-notes-{index}.md`。",
                "",
            ])
            report.extend("> " + line if line else ">" for line in content.splitlines())
            report.append("")
    report_text = "\n".join(report) + "\n"

    resource = ""  # run-level export; it must be visible to reporter and triage.
    record_artifact(db_path, run_id, "run_completion", "workspace/run-completion.json", _json(completion),
                    metadata={"resource": resource, "generated_by": "deterministic_export"})
    record_artifact(db_path, run_id, "report", "workspace/review_packet-latest.md", report_text,
                    metadata={"resource": resource, "generated_by": "deterministic_export", "target": target})
    record_artifact(db_path, run_id, "timeline", "workspace/timeline.jsonl", timeline_jsonl,
                    metadata={"resource": resource, "generated_by": "deterministic_export", "target": target})
    record_artifact(db_path, run_id, "cleanup_report", "workspace/environment-cleanup.md", cleanup_text,
                    metadata={"resource": resource, "generated_by": "deterministic_export", "target": target})
    record_artifact(db_path, run_id, "run_errors", "workspace/errors.jsonl", errors_jsonl,
                    metadata={"resource": resource, "generated_by": "deterministic_export", "target": target})

    sidecars: dict[str, str] = {}
    if transcript_path:
        transcript = Path(transcript_path)
        sidecars["report"] = _write_sidecar(transcript.with_name("review-packet.md"), report_text)
        sidecars["timeline"] = _write_sidecar(transcript.with_name("timeline.jsonl"), timeline_jsonl)
        sidecars["cleanup"] = _write_sidecar(transcript.with_name("environment-cleanup.md"), cleanup_text)
        sidecars["errors"] = _write_sidecar(transcript.with_name("errors.jsonl"), errors_jsonl)
        sidecars["completion"] = _write_sidecar(transcript.with_name("run-completion.json"), _json(completion))
        if payload_entries:
            sidecars["text_payloads"] = _write_sidecar(transcript.with_name("transcript-payloads.json"), _json(payload_entries))
        for index, matrix in enumerate(wordpress_entrypoint_matrices, 1):
            resource = str(matrix.get("resource") or "")
            resource_id = hashlib.sha256(resource.encode("utf-8", "replace")).hexdigest()[:12]
            base = f"workspace/kb/wordpress/entrypoint-matrix-{resource_id}"
            for ext in ("json", "md"):
                content = _artifact_text(db_path, run_id, f"{base}.{ext}", resource)
                if content:
                    sidecars[f"wordpress_entrypoint_matrix_{index}_{ext}"] = _write_sidecar(
                        transcript.with_name(f"entrypoint-matrix-{index}.{ext}"), content
                    )
        if wordpress_entrypoint_matrices:
            sidecars["wordpress_entrypoint_audit_trace_json"] = _write_sidecar(
                transcript.with_name("entrypoint-audit-trace.json"), entrypoint_trace_json
            )
            sidecars["wordpress_entrypoint_audit_trace_md"] = _write_sidecar(
                transcript.with_name("entrypoint-audit-trace.md"), entrypoint_trace_markdown
            )
        for index, item in enumerate(wordpress_path_candidates, 1):
            resource = str(item.get("resource") or "")
            resource_id = hashlib.sha256(resource.encode("utf-8", "replace")).hexdigest()[:12]
            base = f"workspace/kb/wordpress/entry-to-sink-candidates-{resource_id}"
            for ext in ("json", "md"):
                content = _artifact_text(db_path, run_id, f"{base}.{ext}", resource)
                if content:
                    sidecars[f"wordpress_path_candidates_{index}_{ext}"] = _write_sidecar(
                        transcript.with_name(f"entry-to-sink-candidates-{index}.{ext}"), content
                    )
        for index, item in enumerate(wordpress_audit_coverages, 1):
            resource = str(item.get("resource") or "")
            resource_id = hashlib.sha256(resource.encode("utf-8", "replace")).hexdigest()[:12]
            coverage_path = f"workspace/kb/wordpress/audit-coverage-{resource_id}.json"
            content = _artifact_text(db_path, run_id, coverage_path, resource)
            if content:
                sidecars[f"wordpress_audit_coverage_{index}_json"] = _write_sidecar(
                    transcript.with_name(f"audit-coverage-{index}.json"), content
                )
        if wordpress_audit_coverages:
            sidecars["wordpress_audit_coverage_summary_json"] = _write_sidecar(
                transcript.with_name("audit-coverage-summary.json"), coverage_summary_json
            )
            sidecars["wordpress_audit_coverage_summary_md"] = _write_sidecar(
                transcript.with_name("audit-coverage-summary.md"), coverage_summary_markdown
            )
        if wordpress_path_candidates:
            sidecars["wordpress_path_candidate_summary_json"] = _write_sidecar(
                transcript.with_name("path-candidate-summary.json"), path_candidate_summary_json
            )
        for index, history in enumerate(wordpress_histories, 1):
            payload = history["payload"]
            slug = str(payload.get("plugin_slug") or f"plugin-{index}")
            safe_slug = "".join(char for char in slug if char.isalnum() or char == "-")[:80] or f"plugin-{index}"
            artifact_paths = payload.get("artifact_paths", {})
            resource = str(history.get("resource") or "")
            markdown_path = artifact_paths.get("markdown", "")
            markdown = _artifact_text(db_path, run_id, markdown_path, resource) if markdown_path else ""
            if markdown:
                sidecars[f"wordpress_history_{index}"] = _write_sidecar(
                    transcript.with_name(f"plugin-history-{safe_slug}-{index}.md"), markdown
                )
            json_path = artifact_paths.get("json", "")
            json_content = _artifact_text(db_path, run_id, json_path, resource) if json_path else ""
            if json_content:
                sidecars[f"wordpress_history_{index}_json"] = _write_sidecar(
                    transcript.with_name(f"plugin-history-{safe_slug}-{index}.json"), json_content
                )
        for index, item in enumerate(wordpress_release_diffs, 1):
            payload = item["payload"]
            slug = str(payload.get("plugin_slug") or f"plugin-{index}")
            safe_slug = "".join(char for char in slug if char.isalnum() or char == "-")[:80] or f"plugin-{index}"
            pair = f"{payload.get('from_version', 'from')}-to-{payload.get('to_version', 'to')}"
            safe_pair = "".join(char for char in pair if char.isalnum() or char in ".-_ ")[:100].strip().replace(" ", "-")
            resource = str(item.get("resource") or "")
            artifact_paths = payload.get("artifact_paths", {})
            markdown_path = artifact_paths.get("markdown", "")
            markdown = _artifact_text(db_path, run_id, markdown_path, resource) if markdown_path else ""
            if markdown:
                sidecars[f"wordpress_release_diff_{index}"] = _write_sidecar(
                    transcript.with_name(f"plugin-release-diff-{safe_slug}-{safe_pair}-{index}.md"), markdown
                )
            json_path = artifact_paths.get("json", "")
            json_content = _artifact_text(db_path, run_id, json_path, resource) if json_path else ""
            if json_content:
                sidecars[f"wordpress_release_diff_{index}_json"] = _write_sidecar(
                    transcript.with_name(f"plugin-release-diff-{safe_slug}-{safe_pair}-{index}.json"), json_content
                )
        for index, item in enumerate(wordpress_history_reviews, 1):
            payload = item["payload"]
            slug = str(payload.get("plugin_slug") or f"plugin-{index}")
            safe_slug = "".join(char for char in slug if char.isalnum() or char == "-")[:80] or f"plugin-{index}"
            resource = str(item.get("resource") or "")
            resource_id = hashlib.sha256(resource.encode("utf-8", "replace")).hexdigest()[:12]
            base = f"workspace/kb/wordpress/history-diff-review-{safe_slug}-{resource_id}"
            for ext in ("md", "json"):
                artifact_content = _artifact_text(db_path, run_id, f"{base}.{ext}", resource)
                if artifact_content:
                    sidecars[f"wordpress_history_review_{index}_{ext}"] = _write_sidecar(
                        transcript.with_name(f"history-diff-review-{safe_slug}-{index}.{ext}"), artifact_content
                    )
        for index, focus in enumerate(wordpress_policy_focuses, 1):
            resource = str(focus.get("resource") or "")
            pass_index = max(1, int((focus.get("payload") or {}).get("pass_index", 1) or 1))
            markdown = _artifact_text(
                db_path, run_id, f"workspace/kb/wordpress/patchstack-focus-pass-{pass_index}.md", resource
            )
            if markdown:
                sidecars[f"wordpress_patchstack_focus_{index}_md"] = _write_sidecar(
                    transcript.with_name(f"patchstack-focus-{index}.md"), markdown
                )
            if focus.get("json_text"):
                sidecars[f"wordpress_patchstack_focus_{index}_json"] = _write_sidecar(
                    transcript.with_name(f"patchstack-focus-{index}.json"), focus["json_text"]
                )
        if wordpress_history_reviews:
            sidecars["wordpress_history_audit_trace_json"] = _write_sidecar(
                transcript.with_name("history-audit-trace.json"), history_trace_json
            )
            sidecars["wordpress_history_audit_trace_md"] = _write_sidecar(
                transcript.with_name("history-audit-trace.md"), history_trace_markdown
            )
        for index, triage in enumerate(wordpress_patchstack_triages, 1):
            resource = str(triage.get("resource") or "")
            if triage.get("markdown"):
                sidecars[f"wordpress_patchstack_triage_{index}_md"] = _write_sidecar(
                    transcript.with_name(f"patchstack-triage-{index}.md"), triage["markdown"]
                )
            if triage.get("json_text"):
                sidecars[f"wordpress_patchstack_triage_{index}_json"] = _write_sidecar(
                    transcript.with_name(f"reportability-{index}.json"), triage["json_text"]
                )
        if findings or wordpress_policy_focuses:
            sidecars["wordpress_patchstack_submission_json"] = _write_sidecar(
                transcript.with_name("patchstack-submission-packet.json"), submission_packet_json
            )
            sidecars["wordpress_patchstack_submission_md"] = _write_sidecar(
                transcript.with_name("patchstack-submission-packet.md"), submission_packet_md
            )
            if submission_draft_en_md:
                sidecars["wordpress_patchstack_draft_en_md"] = _write_sidecar(
                    transcript.with_name("patchstack-submission-draft-en.md"), submission_draft_en_md
                )
        for index, note in enumerate(agent_review_notes, 1):
            sidecars[f"agent_review_notes_{index}"] = _write_sidecar(
                transcript.with_name(f"agent-review-notes-{index}.md"), note["content"]
            )
    verification_manifest_path = ""
    verification_manifest_error = ""
    if include_wp_verification_manifest:
        try:
            from core.wp_verification import write_candidate_manifest

            manifest, verification_manifest_path = write_candidate_manifest(
                db_path, run_id, target, transcript_path, execution_status
            )
            if transcript_path:
                sidecars["wp_verification_candidates"] = verification_manifest_path
            elif not verification_manifest_path:
                verification_manifest_error = "candidate manifest path was empty"
            if not manifest.get("candidates"):
                # Empty is a valid static result; the verifier will explain
                # that there is no dynamic work, while the report still says so.
                record_artifact(
                    db_path, run_id, "wp_verification_candidates_empty",
                    "workspace/kb/wordpress/verification-candidates-empty.md",
                    "静态审计没有产生 static_confirmed 候选，因此没有动态验证任务。",
                    metadata={"generated_by": "deterministic_export"},
                )
            handoff = (
                "\n\n## 静态审计到动态验证的交接\n\n"
                f"静态确认候选：**{len(manifest.get('candidates') or [])}** 条。\n\n"
                f"机器可读清单：`{Path(verification_manifest_path).name}`。\n\n"
                "动态验证必须使用独立的 `--verify-manifest` 运行；运行器会校验源码快照，"
                "逐条复位环境，并在所有候选完成后统一执行 Patchstack 评估。\n"
            )
            report_text = report_text.rstrip() + handoff
            record_artifact(
                db_path, run_id, "report", "workspace/review_packet-latest.md", report_text,
                metadata={"resource": "", "generated_by": "deterministic_export", "target": target},
            )
            if transcript_path:
                sidecars["report"] = _write_sidecar(
                    Path(transcript_path).with_name("review-packet.md"), report_text
                )
        except Exception as exc:
            verification_manifest_error = str(exc)
            print(f"[WP VERIFICATION MANIFEST WARNING] {exc}", file=sys.stderr)
    return {
        "report_artifact": "workspace/review_packet-latest.md",
        "timeline_artifact": "workspace/timeline.jsonl",
        "cleanup_artifact": "workspace/environment-cleanup.md",
        "timeline_info": timeline_info,
        "completion": completion,
        "patchstack_submission_summary": submission_packet["summary"],
        "failed_sidecars": sorted(key for key, value in sidecars.items() if not value),
        "wp_verification_manifest": verification_manifest_path,
        "wp_verification_manifest_error": verification_manifest_error,
        **{f"sidecar_{key}": value for key, value in sidecars.items() if value},
    }
