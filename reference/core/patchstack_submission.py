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

"""Deterministic Patchstack 2026 submission-ready packet and rejection-risk preflight.

This module joins saved findings, the per-finding dynamic evidence ledger,
Patchstack policy focus decisions, WordPress history snapshots, and triage
reconciliation conflicts into a single submission-readiness packet.

Design boundaries:
- Read-only / deterministic post-processing: never alters technical finding
  statuses, coverage progress, or dynamic confirmation gates.
- Fail-closed readiness: a finding is marked ``ready_to_submit`` ONLY when it
  has independent dynamic confirmation (``evidence_present`` / ``dynamic_confirmed``),
  a passing Patchstack policy scope preflight (``eligible`` or
  ``candidate_for_manual_triage``), and zero triage reconciliation
  conflicts for that finding.
- Never fabricates payloads, versions, or external verification results; items
  that require live human confirmation (latest WP/plugin release, duplicate
  advisory check on Patchstack DB) remain explicitly marked as manual checks.
"""

from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from typing import Any

SUBMISSION_PACKET_SCHEMA = "wp-mantis-patchstack-submission/v1"
_ELIGIBLE_PROGRAM_STATUSES = frozenset({"eligible", "candidate_for_manual_triage"})
_FUNC_SYMBOL_RE = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]*(?:::[A-Za-z_][A-Za-z0-9_]*)?)\s*\(\)")
_HOOK_SYMBOL_RE = re.compile(r"\b((?:wp_ajax|admin_post)(?:_nopriv)?_[A-Za-z0-9_-]+)\b")
_GENERIC_SYMBOLS = frozenset({"echo", "print", "eval", "exec", "system", "include", "require", "unlink"})
_SERVER_SIDE_ONLY_CHANNELS = frozenset({"wp_cli_only", "server_side_only", "direct_php_call"})
_REMOTE_HTTP_BASIS_MARKERS = frozenset({"http_response", "remote_http", "browser_execution", "http_request"})
_ANTI_BAN_CONFIRMATION_ITEMS = (
    "The report is valid and has been manually tested against the actual plugin or theme.",
    "The report targets the latest stable version of the component.",
    "The report meets Patchstack Bug Bounty scope (low-privilege role, accepted type & conditions, or mVDP).",
    "The report contains zero unverified AI assumptions; every claim and HTTP step has been verified.",
    "The vulnerability has not been previously reported, publicly disclosed, or known to the vendor.",
)


def _md_cell(value: Any) -> str:
    return str(value if value is not None else "").replace("|", "\\|").replace("\n", " ")[:400]


def _latest_policy_decisions(
    wordpress_policy_focuses: list[dict[str, Any]],
) -> dict[int, dict[str, Any]]:
    """Return the latest policy decision per finding_id (highest pass_index wins)."""
    latest: dict[int, tuple[int, dict[str, Any]]] = {}
    for focus in wordpress_policy_focuses or []:
        payload = focus.get("payload") if isinstance(focus, dict) else None
        if not isinstance(payload, dict):
            continue
        try:
            pass_index = int(payload.get("pass_index", 1) or 1)
        except (TypeError, ValueError):
            pass_index = 1
        for item in payload.get("decisions", []) or []:
            if not isinstance(item, dict):
                continue
            try:
                fid = int(item.get("finding_id"))
            except (TypeError, ValueError):
                continue
            prev = latest.get(fid)
            if prev is None or pass_index >= prev[0]:
                latest[fid] = (pass_index, item)
    return {fid: pair[1] for fid, pair in latest.items()}


def _conflicts_by_finding(
    triage_conflicts: list[dict[str, Any]],
) -> tuple[dict[int, list[dict[str, Any]]], list[dict[str, Any]]]:
    """Partition triage reconciliation conflicts into per-finding and global buckets."""
    by_finding: dict[int, list[dict[str, Any]]] = {}
    global_conflicts: list[dict[str, Any]] = []
    for conflict in triage_conflicts or []:
        if not isinstance(conflict, dict):
            continue
        item = str(conflict.get("item") or "")
        if item.startswith("finding #"):
            tail = item[len("finding #"):].split(".", 1)[0].strip()
            try:
                fid = int(tail)
                by_finding.setdefault(fid, []).append(conflict)
                continue
            except ValueError:
                pass
        global_conflicts.append(conflict)
    return by_finding, global_conflicts


def _extract_root_cause_keys(
    finding: dict[str, Any],
    decision: dict[str, Any],
    evidence: dict[str, Any],
) -> set[str]:
    """Extract normalized cross-file root-cause symbols or shared source refs."""
    keys: set[str] = set()
    sink_sym = str(evidence.get("sink_symbol") or "").strip().lower()
    if sink_sym and sink_sym not in _GENERIC_SYMBOLS and len(sink_sym) >= 4:
        keys.add(f"symbol:{sink_sym}")
    title = str(finding.get("title") or "")
    for m in _FUNC_SYMBOL_RE.finditer(title):
        sym = m.group(1).lower()
        if sym not in _GENERIC_SYMBOLS and len(sym) >= 4:
            keys.add(f"symbol:{sym}")
    for m in _HOOK_SYMBOL_RE.finditer(title):
        keys.add(f"hook:{m.group(1).lower()}")
    primary_file = str(finding.get("filepath") or "").strip().lower()
    for ref in decision.get("source_refs") or []:
        ref_norm = str(ref or "").strip().lower()
        if not ref_norm:
            continue
        ref_file = ref_norm.split(":", 1)[0]
        if ref_file and ref_file != primary_file:
            keys.add(f"shared_ref:{ref_norm}")
    return keys


def _find_duplicate_groups(
    findings: list[dict[str, Any]],
    decisions_by_finding: dict[int, dict[str, Any]],
    evidence_by_finding: dict[int, dict[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    """Flag findings sharing the same file OR cross-file root-cause symbol/ref + vulnerability class."""
    ev_map = evidence_by_finding or {}
    file_buckets: dict[tuple[str, str], list[int]] = {}
    root_buckets: dict[tuple[str, str], list[int]] = {}
    file_by_fid: dict[int, str] = {}

    for finding in findings:
        try:
            fid = int(finding.get("id"))
        except (TypeError, ValueError):
            continue
        filepath = str(finding.get("filepath") or "").strip().lower()
        file_by_fid[fid] = filepath
        decision = decisions_by_finding.get(fid, {})
        vclass = str(
            decision.get("vulnerability_class")
            or finding.get("cwe")
            or ""
        ).strip().lower()
        if not vclass:
            continue
        if filepath:
            file_buckets.setdefault((filepath, vclass), []).append(fid)
        for rkey in _extract_root_cause_keys(finding, decision, ev_map.get(fid, {})):
            root_buckets.setdefault((rkey, vclass), []).append(fid)

    groups: list[dict[str, Any]] = []
    seen_sets: set[tuple[tuple[int, ...], str]] = set()
    for (filepath, vclass), fids in sorted(file_buckets.items()):
        uniq = tuple(sorted(set(fids)))
        if len(uniq) >= 2:
            seen_sets.add((uniq, vclass))
            groups.append({
                "filepath": filepath,
                "vulnerability_class_or_cwe": vclass,
                "match_basis": "same_file_and_class",
                "finding_ids": list(uniq),
                "reason": (
                    "Multiple findings share the same source file and vulnerability class/CWE; "
                    "verify whether they stem from one root cause and merge before submitting "
                    "to avoid Patchstack duplicate rejections."
                ),
            })

    for (rkey, vclass), fids in sorted(root_buckets.items()):
        uniq = tuple(sorted(set(fids)))
        if len(uniq) < 2 or (uniq, vclass) in seen_sets:
            continue
        distinct_files = {file_by_fid.get(fid, "") for fid in uniq if file_by_fid.get(fid, "")}
        if len(distinct_files) < 2:
            continue
        seen_sets.add((uniq, vclass))
        groups.append({
            "filepath": ", ".join(sorted(distinct_files)[:5]),
            "shared_root_cause_key": rkey,
            "vulnerability_class_or_cwe": vclass,
            "match_basis": "cross_file_shared_root_cause",
            "finding_ids": list(uniq),
            "reason": (
                f"Multiple findings across different files share `{rkey}` and vulnerability class `{vclass}`; "
                "Patchstack requires consolidating same-root-cause variants into a single report."
            ),
        })
    return groups


def evaluate_rejection_preflight(
    finding: dict[str, Any],
    evidence: dict[str, Any],
    decision: dict[str, Any] | None,
    finding_conflicts: list[dict[str, Any]],
    *,
    has_history_snapshot: bool,
    duplicate_peer_ids: list[int],
) -> dict[str, Any]:
    """Deterministically evaluate Patchstack 2026 submission readiness and rejection risks."""
    blockers: list[dict[str, str]] = []
    warnings: list[dict[str, str]] = []

    ev = evidence if isinstance(evidence, dict) else {}
    dec = decision if isinstance(decision, dict) else {}

    dynamic_confirmed = bool(
        ev.get("dynamic_confirmed", ev.get("evidence_present", ev.get("reproduced", False)))
    )
    evidence_state = str(ev.get("evidence_state") or "not_attempted")
    program_eligibility = str(dec.get("program_eligibility") or "unknown")
    focus_decision = str(dec.get("focus_decision") or "unknown")

    if not dec:
        blockers.append({
            "code": "policy_decision_missing",
            "message": "缺少 Patchstack 策略评估（wp_patchstack_focus），无法确认范围、角色与前提门槛。",
        })
    elif program_eligibility == "out_of_scope":
        raw_blockers = dec.get("program_eligibility_blockers") or dec.get("program_eligibility_reasons") or []
        reasons = "; ".join(str(r) for r in raw_blockers)
        blockers.append({
            "code": "out_of_scope",
            "message": f"Patchstack 2026 规则判定为 out_of_scope（高拒稿风险）：{reasons or '命中排除项'}",
        })
    elif program_eligibility not in _ELIGIBLE_PROGRAM_STATUSES:
        raw_missing = dec.get("program_eligibility_missing") or dec.get("program_eligibility_reasons") or []
        reasons = "; ".join(str(r) for r in raw_missing)
        blockers.append({
            "code": "program_eligibility_not_eligible",
            "message": (
                f"Patchstack 资格为 `{program_eligibility}`（尚未通过范围预检）："
                f"{reasons or '缺少版本、安装量/mVDP 或唯一性事实'}"
            ),
        })

    if not dynamic_confirmed:
        blockers.append({
            "code": "not_dynamically_confirmed",
            "message": (
                f"缺少独立动态确认证据（当前 evidence_state=`{evidence_state}`）；"
                "Patchstack 要求可复现步骤与运行证据，不能仅凭静态推测提交（否则有自动封号一周风险）。"
            ),
        })

    exec_channel = str(ev.get("execution_channel") or "").strip().lower()
    obs_basis = {str(x).strip().lower() for x in (ev.get("observation_basis") or []) if str(x).strip()}
    is_server_side_only = (
        exec_channel in _SERVER_SIDE_ONLY_CHANNELS
        or (bool(obs_basis & _SERVER_SIDE_ONLY_CHANNELS) and not bool(obs_basis & _REMOTE_HTTP_BASIS_MARKERS))
    )
    if dynamic_confirmed and is_server_side_only:
        blockers.append({
            "code": "server_side_only_poc",
            "message": (
                "当前动态证据仅来自 WP-CLI 或服务端内部函数调用；"
                "Patchstack 2026-06-01 明确拒收非远程攻击者视角的 PoC，必须改用真实远程 HTTP 请求复现。"
            ),
        })

    if finding_conflicts:
        kinds = ", ".join(sorted({str(c.get("kind") or "conflict") for c in finding_conflicts}))
        blockers.append({
            "code": "triage_reconciliation_conflict",
            "message": f"与数据库/证据账本存在确定性一致冲突（{kinds}），提交前须修正。",
        })

    # Non-blocking warnings & manual preflight reminders
    xp_factors = dec.get("patchstack_xp_factor_components") or {}
    xp_penalty = xp_factors.get("xp_penalty")
    xp_penalty_conditions = list(xp_factors.get("xp_penalty_conditions") or [])
    if isinstance(xp_penalty, (int, float)) and xp_penalty < 1.0:
        warnings.append({
            "code": "rule_14_1_xp_penalty",
            "message": (
                f"命中 Patchstack 规则 14.1 XP 惩罚系数 x{xp_penalty}"
                + (f"（条件：{', '.join(map(str, xp_penalty_conditions))}）" if xp_penalty_conditions else "")
                + "；仍可提交但预期 XP 会折减。"
            ),
        })

    if duplicate_peer_ids:
        peers = ", ".join(f"#{pid}" for pid in duplicate_peer_ids)
        warnings.append({
            "code": "root_cause_dedup_check",
            "message": f"与同运行候选 {peers} 共享源码文件或同根因符号/引用及漏洞类型，提交前请核对是否为同一根因并合并。",
        })

    if not has_history_snapshot:
        warnings.append({
            "code": "history_snapshot_absent",
            "message": "本轮未采集 WordPress.org/历史漏洞快照，提交前请人工核对最新稳定版、3 年维护窗口、活跃安装量/mVDP 及 Patchstack 数据库查重。",
        })

    observed_changes = ev.get("observed_state_changes") or []
    if dynamic_confirmed and not observed_changes:
        warnings.append({
            "code": "no_structured_state_delta",
            "message": "已获动态确认但未记录数据库/应用状态哈希变化，请在报告中补充可观测安全影响说明。",
        })

    blocker_codes = {b["code"] for b in blockers}
    if "out_of_scope" in blocker_codes:
        readiness_status = "do_not_submit"
    elif not blockers:
        readiness_status = "ready_to_submit"
    else:
        readiness_status = "needs_verification_or_facts"

    source_refs = list(dec.get("source_refs") or [])
    if not source_refs and finding.get("filepath"):
        lines = finding.get("line_numbers") or []
        line_hint = f":{lines[0]}" if isinstance(lines, list) and lines else ""
        source_refs = [f"{finding['filepath']}{line_hint}"]

    checklist = {
        "dynamic_evidence_confirmed": dynamic_confirmed,
        "remote_http_perspective_only": not is_server_side_only,
        "patchstack_scope_eligible": program_eligibility in _ELIGIBLE_PROGRAM_STATUSES,
        "no_triage_conflicts": not bool(finding_conflicts),
        "source_refs_present": bool(source_refs),
        "evidence_output_captured": bool(ev.get("output_observed", bool(str(ev.get("output") or "").strip()))),
        "xp_penalty_reviewed": not (isinstance(xp_penalty, (int, float)) and xp_penalty < 1.0),
        "manual_latest_wp_and_plugin_check": "verified_in_snapshot" if has_history_snapshot else "manual_check_required",
        "manual_duplicate_advisory_check": "manual_check_required",
        "anti_ban_confirmation_items": list(_ANTI_BAN_CONFIRMATION_ITEMS),
    }

    return {
        "readiness_status": readiness_status,
        "dynamic_confirmed": dynamic_confirmed,
        "evidence_state": evidence_state,
        "program_eligibility": program_eligibility,
        "focus_decision": focus_decision,
        "blockers": blockers,
        "warnings": warnings,
        "checklist": checklist,
        "source_refs": source_refs,
    }


def build_patchstack_submission_packet(
    run_id: str,
    target: str,
    findings: list[dict[str, Any]],
    evidence_by_finding: dict[int, dict[str, Any]],
    wordpress_policy_focuses: list[dict[str, Any]],
    wordpress_histories: list[dict[str, Any]] | None = None,
    triage_conflicts: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Build the deterministic Patchstack 2026 submission-ready packet."""
    decisions_by_finding = _latest_policy_decisions(wordpress_policy_focuses)
    conflicts_map, global_conflicts = _conflicts_by_finding(triage_conflicts or [])
    duplicate_groups = _find_duplicate_groups(findings, decisions_by_finding, evidence_by_finding)
    peer_map: dict[int, list[int]] = {}
    for group in duplicate_groups:
        ids = list(group["finding_ids"])
        for fid in ids:
            peer_map[fid] = sorted(set(peer_map.get(fid, []) + [p for p in ids if p != fid]))

    histories = wordpress_histories or []
    has_history_snapshot = bool(histories)
    plugin_meta: dict[str, Any] = {}
    if histories:
        first_payload = histories[0].get("payload") if isinstance(histories[0], dict) else {}
        if isinstance(first_payload, dict):
            wporg = first_payload.get("wordpress_org") if isinstance(first_payload.get("wordpress_org"), dict) else {}
            plugin_meta = {
                "plugin_slug": first_payload.get("plugin_slug") or "unknown",
                "local_version": first_payload.get("local_version") or "unknown",
                "latest_public_version": wporg.get("latest_version") or "unknown",
                "active_installs": wporg.get("active_installs"),
                "collected_at": first_payload.get("collected_at") or "unknown",
            }

    submissions: list[dict[str, Any]] = []
    counts = {
        "total_findings": 0,
        "ready_to_submit": 0,
        "needs_verification_or_facts": 0,
        "do_not_submit": 0,
        "with_xp_penalty": 0,
        "potential_duplicate_groups": len(duplicate_groups),
    }

    for finding in findings:
        try:
            fid = int(finding.get("id"))
        except (TypeError, ValueError):
            continue
        counts["total_findings"] += 1
        ev = evidence_by_finding.get(fid, {})
        dec = decisions_by_finding.get(fid)
        preflight = evaluate_rejection_preflight(
            finding,
            ev,
            dec,
            conflicts_map.get(fid, []),
            has_history_snapshot=has_history_snapshot,
            duplicate_peer_ids=peer_map.get(fid, []),
        )
        status = preflight["readiness_status"]
        counts[status] = counts.get(status, 0) + 1

        dec_dict = dec if isinstance(dec, dict) else {}
        xp_factors = dict(dec_dict.get("patchstack_xp_factor_components") or {})
        xp_penalty = xp_factors.get("xp_penalty")
        if isinstance(xp_penalty, (int, float)) and xp_penalty < 1.0:
            counts["with_xp_penalty"] += 1

        precedent = dec_dict.get("positive_axp_precedent_lookup") or {}
        precedent_summary = {
            "type_role_precedent_count": precedent.get("type_role_precedent_count", 0),
            "same_vdp_badge_count": precedent.get("same_vdp_badge_with_type_and_role_count", 0),
            "gate_effect": "none",
        }

        submissions.append({
            "finding_id": fid,
            "title": str(finding.get("title") or "Untitled Finding"),
            "severity": str(finding.get("severity") or "UNKNOWN"),
            "finding_status": str(finding.get("status") or "unknown"),
            "cwe": str(finding.get("cwe") or ""),
            "vulnerability_class": str(dec_dict.get("vulnerability_class") or "unknown"),
            "attacker_role": str(dec_dict.get("attacker_role") or "unknown"),
            "prerequisite_access": str(dec_dict.get("prerequisite_access") or "unknown"),
            "affected_file": str(finding.get("filepath") or ""),
            "line_numbers": list(finding.get("line_numbers") or []),
            "source_refs": preflight["source_refs"],
            "impact_statement": str(dec_dict.get("impact_statement") or finding.get("description") or ""),
            "readiness_status": status,
            "dynamic_confirmed": preflight["dynamic_confirmed"],
            "evidence_state": preflight["evidence_state"],
            "program_eligibility": preflight["program_eligibility"],
            "focus_decision": preflight["focus_decision"],
            "priority_weight": dec_dict.get("priority_weight"),
            "xp_factors": xp_factors,
            "positive_axp_precedent_summary": precedent_summary,
            "evidence_summary": {
                "sink_symbol": str(ev.get("sink_symbol") or ""),
                "exit_code": ev.get("exit_code"),
                "target_behavior_observed": bool(ev.get("target_behavior_observed", False)),
                "observation_basis": list(ev.get("observation_basis") or []),
                "observed_state_changes": list(ev.get("observed_state_changes") or []),
                "output_sha256": str(ev.get("output_sha256") or ""),
                "reason": str(ev.get("reason") or ""),
            },
            "blockers": preflight["blockers"],
            "warnings": preflight["warnings"],
            "checklist": preflight["checklist"],
        })

    # Order ready_to_submit first, then needs_verification_or_facts, then do_not_submit
    rank = {"ready_to_submit": 0, "needs_verification_or_facts": 1, "do_not_submit": 2}
    submissions.sort(
        key=lambda item: (
            rank.get(item["readiness_status"], 3),
            -(float(item["priority_weight"]) if isinstance(item.get("priority_weight"), (int, float)) else -1.0),
            int(item["finding_id"]),
        )
    )

    return {
        "schema": SUBMISSION_PACKET_SCHEMA,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "run_id": str(run_id),
        "target": str(target),
        "plugin_snapshot": plugin_meta,
        "summary": counts,
        "potential_duplicate_groups": duplicate_groups,
        "global_triage_conflicts": global_conflicts,
        "submissions": submissions,
        "interpretation_boundary": (
            "Readiness status is a deterministic preflight aid against Patchstack 2026 rules "
            "and local evidence ledgers. Final acceptance, CVSS, and XP are determined solely by Patchstack."
        ),
    }


def render_patchstack_submission_markdown(packet: dict[str, Any]) -> str:
    """Render a human-readable Patchstack 2026 submission-ready packet & preflight checklist."""
    summary = packet.get("summary") or {}
    lines: list[str] = [
        "# Patchstack 2026 提交就绪报告包与拒稿风险预检清单",
        "",
        f"- 生成时间（UTC）：`{packet.get('generated_at', '')}`",
        f"- Run ID：`{packet.get('run_id', '')}`",
        f"- Target：`{packet.get('target', '')}`",
        f"- 候选总数：**{summary.get('total_findings', 0)}** 条｜"
        f"可直接准备提交 (`ready_to_submit`)：**{summary.get('ready_to_submit', 0)}** 条｜"
        f"待补证据/事实 (`needs_verification_or_facts`)：**{summary.get('needs_verification_or_facts', 0)}** 条｜"
        f"建议不提交 (`do_not_submit`)：**{summary.get('do_not_submit', 0)}** 条",
        f"- 命中规则 14.1 XP 折减：{summary.get('with_xp_penalty', 0)} 条；"
        f"疑似同根因分组：{summary.get('potential_duplicate_groups', 0)} 组",
        "",
        "> 本清单由程序依据数据库 finding、独立动态证据账本及 Patchstack 2026 规则确定性生成，用于降低拒稿率；最终受理与积分判定以 Patchstack 审核团队为准。",
        "",
    ]

    plugin = packet.get("plugin_snapshot") or {}
    if plugin:
        lines.extend([
            "## 插件快照（来自本轮历史采集）",
            "",
            f"- Slug：`{_md_cell(plugin.get('plugin_slug'))}`｜本地版本：`{_md_cell(plugin.get('local_version'))}`｜"
            f"公开最新版：`{_md_cell(plugin.get('latest_public_version'))}`｜活跃安装量：`{_md_cell(plugin.get('active_installs'))}`"
            f"（采集时间：`{_md_cell(plugin.get('collected_at'))}`）",
            "",
        ])

    dup_groups = packet.get("potential_duplicate_groups") or []
    if dup_groups:
        lines.extend(["## 疑似同根因分组（提交前请核对合并）", ""])
        for group in dup_groups:
            ids = ", ".join(f"#{fid}" for fid in group.get("finding_ids") or [])
            lines.append(
                f"- `{_md_cell(group.get('filepath'))}` / `{_md_cell(group.get('vulnerability_class_or_cwe'))}`：{ids} — {_md_cell(group.get('reason'))}"
            )
        lines.append("")

    submissions = packet.get("submissions") or []
    lines.extend([
        "## 提交就绪度总览",
        "",
        "| Finding | 标题 | 就绪状态 | 动态确认 | Patchstack 范围 | 最低角色 | 规则 14.1 XP 系数 | 阻塞项 / 提示项 |",
        "|---:|---|---|---|---|---|---:|---|",
    ])
    if not submissions:
        lines.append("| — | 本轮无候选 finding | — | — | — | — | — | — |")
    for item in submissions:
        xp_penalty = (item.get("xp_factors") or {}).get("xp_penalty")
        xp_text = f"x{xp_penalty}" if xp_penalty is not None else "未知"
        lines.append(
            f"| #{item.get('finding_id')} | {_md_cell(item.get('title'))} | "
            f"`{_md_cell(item.get('readiness_status'))}` | `{item.get('dynamic_confirmed')}` | "
            f"`{_md_cell(item.get('program_eligibility'))}` | {_md_cell(item.get('attacker_role'))} | "
            f"{_md_cell(xp_text)} | {len(item.get('blockers') or [])} 阻塞 / {len(item.get('warnings') or [])} 提示 |"
        )
    lines.append("")

    for item in submissions:
        fid = item.get("finding_id")
        ev = item.get("evidence_summary") or {}
        checklist = item.get("checklist") or {}
        lines.extend([
            f"## Finding #{fid}：{_md_cell(item.get('title'))}",
            "",
            f"- **就绪状态**：`{item.get('readiness_status')}`（finding 状态：`{item.get('finding_status')}`，证据状态：`{item.get('evidence_state')}`）",
            f"- **漏洞类型 / CWE / 严重性**：`{item.get('vulnerability_class')}` / `{item.get('cwe') or '未标注'}` / `{item.get('severity')}`",
            f"- **最低角色 / 前提条件**：`{item.get('attacker_role')}` / `{item.get('prerequisite_access')}`",
            f"- **源码定位**：`{', '.join(item.get('source_refs') or []) or item.get('affected_file') or '未记录'}`",
            f"- **影响说明**：{_md_cell(item.get('impact_statement') or '待补充')}",
        ])
        state_changes = ev.get("observed_state_changes") or []
        if state_changes:
            parts = []
            for change in state_changes:
                if not isinstance(change, dict):
                    continue
                sec = str(change.get("section") or "unknown")
                fields = change.get("changed_fields")
                if isinstance(fields, list) and fields:
                    parts.append(f"{sec}({', '.join(map(str, fields))})")
                else:
                    parts.append(sec)
            if parts:
                lines.append(f"- **结构化状态变化**：`{', '.join(parts)}`")
        if ev.get("reason"):
            lines.append(f"- **证据账本结论**：{_md_cell(ev.get('reason'))}")

        if item.get("blockers"):
            lines.append("- **拒稿风险 / 阻塞项（必须解决后才可提交）**：")
            for b in item["blockers"]:
                lines.append(f"  - `[BLOCKER:{b.get('code')}]` {b.get('message')}")
        if item.get("warnings"):
            lines.append("- **预检提示**：")
            for w in item["warnings"]:
                lines.append(f"  - `[WARN:{w.get('code')}]` {w.get('message')}")

        lines.extend([
            "- **提交前核对清单**：",
            f"  - [{'x' if checklist.get('dynamic_evidence_confirmed') else ' '}] 独立动态复现证据已确认",
            f"  - [{'x' if checklist.get('remote_http_perspective_only', True) else ' '}] 复现视角为远程 HTTP 攻击者（非 WP-CLI/纯服务端调用）",
            f"  - [{'x' if checklist.get('patchstack_scope_eligible') else ' '}] Patchstack 2026 范围预检通过（`eligible` / `candidate_for_manual_triage`）",
            f"  - [{'x' if checklist.get('no_triage_conflicts') else ' '}] 与数据库/证据账本无一致性冲突",
            f"  - [{'x' if checklist.get('source_refs_present') else ' '}] 已附源码文件与行号引用",
            f"  - [{'x' if checklist.get('evidence_output_captured') else ' '}] 已留存运行输出与 SHA-256 摘要",
            f"  - [ ] 人工核对最新稳定版 WordPress 核心与插件版本（当前：`{checklist.get('manual_latest_wp_and_plugin_check')}`）",
            f"  - [ ] 人工在 Patchstack Vulnerability Database 查重（当前：`{checklist.get('manual_duplicate_advisory_check')}`）",
            "- **Patchstack 提交弹窗 5 项防封号人工确认（须全部亲测属实后再勾）**：",
            *[f"  - [ ] {stmt}" for stmt in checklist.get("anti_ban_confirmation_items") or _ANTI_BAN_CONFIRMATION_ITEMS],
            "",
        ])

    return "\n".join(lines)


def render_patchstack_english_draft(packet: dict[str, Any]) -> str:
    """Render an English Patchstack form draft ONLY for ready_to_submit findings (fail-closed)."""
    ready = [
        item for item in (packet.get("submissions") or [])
        if item.get("readiness_status") == "ready_to_submit" and item.get("dynamic_confirmed")
    ]
    plugin = packet.get("plugin_snapshot") or {}
    slug = str(plugin.get("plugin_slug") or "<plugin-slug>")
    ver = str(plugin.get("latest_public_version") or plugin.get("local_version") or "<latest-version>")
    if not ready:
        return (
            "# Patchstack Submission Draft (Blocked — Fail-Closed)\n\n"
            "No findings in this run currently meet `ready_to_submit` with independent remote "
            "dynamic confirmation. Complete live verification on the latest stable WordPress core "
            "and plugin release before drafting a submission to avoid an automatic one-week ban.\n"
        )

    lines: list[str] = [
        "# Patchstack Submission Form Draft (English — Verified Facts Only)",
        "",
        f"- **Component slug**: `{slug}`",
        f"- **Component link**: `https://wordpress.org/plugins/{slug}/`",
        f"- **Affected version(s)**: `<= {ver}`",
        "",
        "> Review every field manually and attach raw HTTP requests/responses and screenshots or video before submitting.",
        "",
    ]
    for item in ready:
        refs = ", ".join(item.get("source_refs") or []) or str(item.get("affected_file") or "")
        lines.extend([
            f"## Finding #{item.get('finding_id')}: {item.get('title')}",
            "",
            f"- **Pre-requisite (lowest role)**: `{item.get('attacker_role')}`",
            f"- **Vulnerability class / CWE**: `{item.get('vulnerability_class')}` / `{item.get('cwe') or 'TBD'}`",
            "",
            "### Vulnerability description",
            "",
            str(item.get("impact_statement") or "Describe the verified root cause and measurable security impact."),
            "",
            f"Affected source locations: `{refs}`",
            "",
            "### How to reproduce",
            "",
            "1. Install the latest stable WordPress core and unmodified `"
            f"{slug}` version `{ver}` with default settings.",
            "2. Insert the exact remote HTTP requests/responses captured during your verified run "
            "(WP-CLI or server-side-only steps are not accepted).",
            "3. Attach screenshots or screen recording demonstrating immediate impact without post-page-open user interaction.",
            "",
            "### Pre-submission anti-ban confirmation",
            "",
            *[f"- [ ] {stmt}" for stmt in _ANTI_BAN_CONFIRMATION_ITEMS],
            "",
        ])
    return "\n".join(lines)
