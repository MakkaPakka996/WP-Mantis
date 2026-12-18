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

"""Record provenance-checked historical diff leads for downstream WP audits."""

from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime, timezone
from typing import Any

from core.context import current_run_context
from core.database import read_artifact, read_artifacts_like, record_artifact
from core.llm_gateway import safe_markdown_span, wrap_untrusted_content
from core.paths import resolve_db_path
from core.schemas import WordPressHistoryReviewInput

_SLUG_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,98}[a-z0-9])?$")
_SOURCE_REF_RE = re.compile(r"^[^\r\n]{1,240}:\d+(?:-\d+)?(?:\s+\([^\r\n]{1,120}\))?$")


def _resource(ctx: Any) -> str:
    return str(getattr(ctx, "artifact_resource", "") or getattr(ctx, "target_file", "") or "")


def _resource_id(resource: str) -> str:
    return hashlib.sha256(resource.encode("utf-8", "replace")).hexdigest()[:12]


def _history_path(slug: str, resource: str) -> str:
    return f"workspace/kb/wordpress/plugin-history/{slug}-{_resource_id(resource)}.json"


def _lead_id(slug: str, resource: str, advisory_ids: list[str], from_version: str, to_version: str) -> str:
    identity = "\0".join((resource, slug, from_version, to_version, *sorted(advisory_ids)))
    return "hld-" + hashlib.sha256(identity.encode("utf-8", "replace")).hexdigest()[:12]


def _json_artifact(content: str) -> dict[str, Any] | None:
    try:
        value = json.loads(content)
    except (TypeError, ValueError, json.JSONDecodeError):
        return None
    return value if isinstance(value, dict) else None


def _safe_source_reference(value: str) -> bool:
    if not _SOURCE_REF_RE.fullmatch(value):
        return False
    path = value.split(":", 1)[0].replace("\\", "/")
    return (
        not path.startswith("/")
        and not re.match(r"^[A-Za-z]:", value)
        and all(part != ".." for part in path.split("/"))
    )


def _assessment_markdown(payload: dict[str, Any]) -> str:
    lines = [
        "# WordPress 历史差异审计线索",
        "",
        f"- 插件：`{payload.get('plugin_slug', 'unknown')}`",
        f"- 当前版本：`{payload.get('local_version') or '未知'}`",
        f"- 候选版本对：{payload.get('candidate_pair_count', 0)}；已审查：{payload.get('reviewed_pair_count', 0)}；未覆盖：{payload.get('deferred_pair_count', 0)}",
        "",
        "这些条目是后续源码审计的导航线索。历史公告和版本 diff 本身不是当前漏洞证据，也不能单独确认修复状态。",
        "",
    ]
    assessments = payload.get("assessments", [])
    if assessments:
        lines.extend([
            "| 线索 ID | 公告 | 版本对/边界 | 关联改动文件 | 安全相关性 | 当前代码对照 | 后续审计问题 |",
            "|---|---|---|---|---|---|---|",
        ])
        for item in assessments:
            paths = ", ".join(item.get("changed_paths", [])) or "无文本代码路径"
            ids = ", ".join(item.get("advisory_ids", []))
            pair = f"{item.get('from_version')} → {item.get('to_version')} ({item.get('pair_confidence')})"
            fields = (
                item.get("lead_id", ""), ids, pair, paths,
                item.get("security_relevance", "unknown"),
                item.get("current_code_relation", "unknown"),
                item.get("audit_question", ""),
            )
            lines.append("| " + " | ".join(_md_cell(value) for value in fields) + " |")
        for item in assessments:
            lines.extend([
                "",
                f"### {item.get('lead_id', 'unknown')}：变更解释",
                "",
                f"- 历史改动摘要（Agent 分析）：{_md_cell(item.get('historical_change_summary', '未提供'))}",
                f"- 当前源码引用（Agent 引用，需由审计阶段独立复核）：{_md_cell(', '.join(item.get('current_source_refs', [])) or '无')}",
                f"- 来源 diff：`{item.get('diff_artifact_path', '')}`；边界说明：{_md_cell(item.get('pair_note', '未知'))}",
                f"- SVN 固定修订：`{item.get('from_revision') or '未知'}` → `{item.get('to_revision') or '未知'}`；diff SHA-256：`{item.get('diff_artifact_sha256', '')}`",
            ])
            if item.get("limitations"):
                lines.append(f"- 限制：{_md_cell('; '.join(item['limitations']))}")
    else:
        lines.append("本轮没有可登记的历史源码差异线索。")

    deferred = payload.get("deferred_pairs", [])
    if deferred:
        lines.extend(["", "## 未覆盖版本对", ""])
        for pair in deferred:
            lines.append(
                f"- `{pair.get('from_version', '?')} → {pair.get('to_version', '?')}`："
                f"{_md_cell(pair.get('reason', '未审查'))}；公告："
                f"{_md_cell(', '.join(pair.get('advisory_ids', [])))}。"
            )
    limitations = payload.get("limitations", [])
    if limitations:
        lines.extend(["", "## 本轮限制", ""])
        lines.extend(f"- {_md_cell(item)}" for item in limitations)
    lines.extend([
        "",
        "## 下游引用约定",
        "",
        "Planner 应在对应调查中填写 `history_lead_ids`；Researcher 只有在当前代码路径与线索直接相关时才可把 ID 附到 finding。无关联 finding 不代表已证明安全。",
        "",
    ])
    return "\n".join(lines)


def record_wordpress_history_review(review: WordPressHistoryReviewInput) -> str:
    """Persist diff interpretations only when their advisory, pair and paths exist in source artifacts."""
    ctx = current_run_context.get()
    if ctx is None or not getattr(ctx, "run_id", ""):
        return "ERROR: No active Mantis run context."
    try:
        data = review if isinstance(review, WordPressHistoryReviewInput) else WordPressHistoryReviewInput.model_validate(review)
    except Exception as exc:
        return f"ERROR: Invalid history review structure ({type(exc).__name__})."

    slug = str(data.plugin_slug or "").strip().lower()
    if not _SLUG_RE.fullmatch(slug):
        return "ERROR: plugin_slug must be a lowercase WordPress.org plugin slug."
    resource = _resource(ctx)
    db_path = resolve_db_path(ctx.db_path)
    history = _json_artifact(read_artifact(
        db_path, filepath=_history_path(slug, resource), run_id=ctx.run_id, resource=resource
    ) or "")
    if not isinstance(history, dict) or history.get("plugin_slug") != slug:
        return "ERROR: Campaign history artifact is missing; collect WordPress plugin history first."
    saved_version = str(history.get("local_version") or "")
    if data.local_version and saved_version and data.local_version != saved_version:
        return "ERROR: local_version does not match the saved history artifact."

    wpscan = history.get("wpscan", {})
    candidates = wpscan.get("release_diff_candidates", []) if isinstance(wpscan, dict) else []
    candidate_by_pair: dict[tuple[str, str], dict[str, Any]] = {}
    for candidate in candidates if isinstance(candidates, list) else []:
        if isinstance(candidate, dict):
            key = (str(candidate.get("from_version") or ""), str(candidate.get("to_version") or ""))
            candidate_by_pair[key] = candidate

    diff_rows = read_artifacts_like(
        db_path, ctx.run_id, "workspace/kb/wordpress/release-diffs/%.json", artifact_type="wordpress_release_diff"
    )
    diffs_by_pair: dict[tuple[str, str], tuple[str, dict[str, Any]]] = {}
    for row in diff_rows:
        try:
            metadata = json.loads(row.get("metadata_json") or "{}")
        except (TypeError, ValueError, json.JSONDecodeError):
            metadata = {}
        if str(metadata.get("resource") or "") != resource:
            continue
        artifact = _json_artifact(row.get("content") or "")
        if not isinstance(artifact, dict) or artifact.get("plugin_slug") != slug:
            continue
        key = (str(artifact.get("from_version") or ""), str(artifact.get("to_version") or ""))
        diffs_by_pair[key] = (str(row.get("filepath") or ""), artifact)

    assessments: list[dict[str, Any]] = []
    seen_pairs: set[tuple[str, str]] = set()
    for item in data.assessments:
        pair = (item.from_version, item.to_version)
        if pair in seen_pairs:
            return "ERROR: Each release pair must have exactly one assessment."
        seen_pairs.add(pair)
        candidate = candidate_by_pair.get(pair)
        if not isinstance(candidate, dict):
            return f"ERROR: Release pair {pair[0]} -> {pair[1]} is not present in the saved advisory history."
        allowed_ids = {str(value) for value in candidate.get("advisory_ids", [])}
        advisory_ids = sorted(set(str(value).strip() for value in item.advisory_ids))
        if not advisory_ids or set(advisory_ids) != allowed_ids:
            return f"ERROR: Advisory IDs must exactly match saved candidate pair {pair[0]} -> {pair[1]}."
        diff_record = diffs_by_pair.get(pair)
        if not diff_record:
            return f"ERROR: No saved release diff exists for {pair[0]} -> {pair[1]}."
        diff_path, diff = diff_record
        if diff.get("status") not in ("diff_ready", "no_changes", "no_text_code_diff"):
            return f"ERROR: Diff status {diff.get('status', 'unknown')} cannot be assessed as source evidence."
        available_paths = {str(value) for value in diff.get("diff_paths", [])}
        chosen_paths = sorted(set(str(value) for value in item.changed_paths))
        if not set(chosen_paths).issubset(available_paths):
            return f"ERROR: Assessment names changed paths absent from the saved diff for {pair[0]} -> {pair[1]}."
        if any(path.startswith("/") or ".." in path.split("/") for path in chosen_paths):
            return "ERROR: changed_paths must be safe repository-relative paths."
        refs = [str(value).strip() for value in item.current_source_refs]
        if any(not _safe_source_reference(value) for value in refs):
            return "ERROR: current_source_refs must use relative path:line citations."
        lead_id = _lead_id(slug, resource, advisory_ids, *pair)
        assessments.append({
            **item.model_dump(),
            "lead_id": lead_id,
            "advisory_ids": advisory_ids,
            "pair_confidence": str(diff.get("pair_confidence") or candidate.get("confidence") or "unknown"),
            "pair_note": str(diff.get("pair_note") or candidate.get("note") or ""),
            "diff_status": str(diff.get("status") or "unknown"),
            "diff_artifact_path": diff_path,
            "diff_artifact_sha256": hashlib.sha256(
                str(diff.get("diff") or "").encode("utf-8", "replace")
            ).hexdigest(),
            "from_revision": diff.get("from_revision", ""),
            "to_revision": diff.get("to_revision", ""),
            "from_tree_sha256": diff.get("from_tree_sha256", ""),
            "to_tree_sha256": diff.get("to_tree_sha256", ""),
            "available_changed_paths": sorted(available_paths),
            "changed_paths": chosen_paths,
        })

    deferred_pairs = []
    for pair, candidate in sorted(candidate_by_pair.items()):
        if pair in seen_pairs:
            continue
        diff_record = diffs_by_pair.get(pair)
        if not diff_record:
            reason = "diff artifact unavailable"
        elif diff_record[1].get("status") not in ("diff_ready", "no_changes", "no_text_code_diff"):
            reason = f"diff collection status: {diff_record[1].get('status', 'unknown')}"
        else:
            reason = "not reviewed within this run's five-pair limit"
        deferred_pairs.append({
            "from_version": pair[0],
            "to_version": pair[1],
            "advisory_ids": sorted(str(value) for value in candidate.get("advisory_ids", [])),
            "confidence": str(candidate.get("confidence") or "unknown"),
            "reason": reason,
        })

    payload = {
        "schema_version": 1,
        "plugin_slug": slug,
        "local_version": saved_version or data.local_version,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "candidate_pair_count": len(candidate_by_pair),
        "reviewed_pair_count": len(assessments),
        "deferred_pair_count": len(deferred_pairs),
        "assessments": assessments,
        "deferred_pairs": deferred_pairs,
        "limitations": [str(value)[:1000] for value in data.limitations],
        "evidence_boundary": (
            "Agent interpretation is a navigation hypothesis. Pair provenance and changed paths are checked against saved WPScan and SVN artifacts; "
            "current-code interpretation is not independently verified by this recorder and cannot confirm vulnerability or fix status."
        ),
    }
    resource_id = _resource_id(resource)
    json_path = f"workspace/kb/wordpress/history-diff-review-{slug}-{resource_id}.json"
    markdown_path = f"workspace/kb/wordpress/history-diff-review-{slug}-{resource_id}.md"
    metadata = {"resource": resource, "snapshot_id": getattr(ctx, "snapshot_id", ""), "plugin_slug": slug}
    try:
        record_artifact(db_path, ctx.run_id, "wordpress_history_review", json_path,
                        json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True), metadata=metadata)
        record_artifact(db_path, ctx.run_id, "wordpress_history_review", markdown_path,
                        _assessment_markdown(payload), metadata=metadata)
    except Exception as exc:
        return f"ERROR: Could not save history review ({type(exc).__name__})."
    ids = ", ".join(item["lead_id"] for item in assessments) or "无"
    return (
        f"SUCCESS: Saved {len(assessments)} provenance-checked history lead(s); "
        f"{len(deferred_pairs)} candidate pair(s) remain unreviewed. Lead IDs: {ids}. "
        f"Artifacts: {json_path}, {markdown_path}."
    )


def get_wordpress_history_review(plugin_slug: str) -> str:
    """Return this campaign's saved history leads for architecture and audit stages."""
    ctx = current_run_context.get()
    if ctx is None or not getattr(ctx, "run_id", ""):
        return "ERROR: No active Mantis run context."
    slug = str(plugin_slug or "").strip().lower()
    if not _SLUG_RE.fullmatch(slug):
        return "ERROR: plugin_slug must be a lowercase WordPress.org plugin slug."
    resource = _resource(ctx)
    filepath = f"workspace/kb/wordpress/history-diff-review-{slug}-{_resource_id(resource)}.json"
    content = read_artifact(
        resolve_db_path(ctx.db_path), filepath=filepath, run_id=ctx.run_id, resource=resource
    )
    if not content:
        return "INFO: No structured WordPress history review is available for this campaign. Treat history as unavailable, not as an empty vulnerability result."
    return wrap_untrusted_content(content, filename="wordpress_history_diff_review")


def _md_cell(value: Any) -> str:
    return safe_markdown_span(str(value or "").replace("\n", " ").replace("\r", " ")[:1000]).replace("|", "\\|")
