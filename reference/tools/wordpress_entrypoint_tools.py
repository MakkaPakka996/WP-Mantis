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

"""Structured, campaign-scoped WordPress entrypoint inventory tools."""

from __future__ import annotations

import hashlib
import json
import os
import re
from typing import Any

from core.context import current_run_context
from core.database import read_artifact, record_artifact
from core.llm_gateway import wrap_untrusted_content
from core.paths import resolve_db_path
from core.schemas import WordPressEntrypointMatrixInput

_SOURCE_REF_RE = re.compile(
    r"^`?([^:\r\n`]+?):L?(\d+)(?:-L?(\d+))?`?(?:$|[\s—–,;(\[].*)$",
    re.DOTALL,
)


def _resource(ctx: Any) -> str:
    return str(getattr(ctx, "artifact_resource", "") or getattr(ctx, "target_file", "") or "")


def _matrix_path(resource: str) -> str:
    suffix = hashlib.sha256(resource.encode("utf-8", "replace")).hexdigest()[:12]
    return f"workspace/kb/wordpress/entrypoint-matrix-{suffix}.json"


def _is_safe_rel_path(raw_path: str) -> bool:
    path = str(raw_path or "").strip().replace("\\", "/")
    if not path or "\r" in path or "\n" in path or "\x00" in path:
        return False
    return (
        not path.startswith(("/", "~"))
        and not re.match(r"^[A-Za-z]:", path)
        and all(part not in ("", ".", "..") for part in path.split("/"))
    )


def _has_valid_line_ref(value: str) -> bool:
    match = _SOURCE_REF_RE.match(str(value or "").strip())
    if not match:
        return False
    start = int(match.group(2))
    end = int(match.group(3)) if match.group(3) is not None else None
    if start < 1 or (end is not None and end < start):
        return False
    return _is_safe_rel_path(match.group(1))


def _ref_path_only(value: str) -> str:
    text = str(value or "").strip()
    match = _SOURCE_REF_RE.match(text)
    if match and _is_safe_rel_path(match.group(1)):
        return match.group(1).strip().replace("\\", "/").removeprefix("./")
    cleaned = text.strip("`").strip()
    if _is_safe_rel_path(cleaned):
        return cleaned.replace("\\", "/").removeprefix("./")
    head = cleaned.split(None, 1)[0].strip("`") if cleaned else ""
    return head.replace("\\", "/").removeprefix("./")


def _safe_ref(value: str) -> bool:
    text = str(value or "").strip()
    if _has_valid_line_ref(text):
        return True
    cleaned = text.strip("`").strip()
    if _is_safe_rel_path(cleaned):
        return True
    head = cleaned.split(None, 1)[0].strip("`") if cleaned else ""
    return bool(head) and ":" not in head and _is_safe_rel_path(head)


def _validation_details(exc: Exception) -> str:
    """Return actionable Pydantic field errors without echoing model payloads."""
    errors = []
    if hasattr(exc, "errors"):
        try:
            for item in exc.errors(include_url=False, include_input=False)[:10]:
                loc = ".".join(map(str, item.get("loc", ()))) or "matrix"
                errors.append(f"{loc}: {item.get('msg', 'invalid value')}")
        except Exception:
            pass
    return "; ".join(errors)


def _entrypoint_id(resource: str, row: dict[str, Any]) -> str:
    source_paths = sorted({
        _ref_path_only(str(item))
        for item in row.get("source_refs", [])
    })
    identity = "\0".join((
        resource,
        str(row.get("entrypoint_type") or ""),
        str(row.get("trigger") or ""),
        str(row.get("callback") or ""),
        *source_paths,
    ))
    return "wp-ep-" + hashlib.sha256(identity.encode("utf-8", "replace")).hexdigest()[:14]


def campaign_entrypoint_scope(
    ctx: Any, entrypoints: list[dict[str, Any]],
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Select entrypoints anchored to this Mantis campaign's assigned files.

    Whole-target campaigns deliberately return the full matrix. A sliced
    campaign gets only entries whose registration/source references intersect
    its assigned file or directory. Agents may still inspect neighboring files
    to trace a path; this helper limits the worklist and coverage claims, not
    what source the model is allowed to reason about.
    """
    root = str(getattr(ctx, "jail_dir", "") or getattr(ctx, "path_root", "") or "")
    targets = [str(item) for item in (getattr(ctx, "group_targets", ()) or ()) if str(item)]
    if not targets:
        target = str(getattr(ctx, "target_file", "") or "")
        targets = [target] if target else []
    if not root or not targets:
        return list(entrypoints), {
            "mode": "full_or_scope_unavailable",
            "reason": "Campaign file scope is unavailable; showing the full matrix.",
            "target_paths": [],
            "total_entrypoints": len(entrypoints),
            "in_scope_entrypoints": len(entrypoints),
            "out_of_scope_entrypoints": 0,
        }

    root_real = os.path.realpath(root)
    selected: list[tuple[str, bool]] = []
    display_targets: list[str] = []
    for target in targets:
        target_real = os.path.realpath(target if os.path.isabs(target) else os.path.join(root_real, target))
        try:
            if os.path.commonpath((root_real, target_real)) != root_real:
                continue
        except (OSError, ValueError):
            continue
        rel = os.path.relpath(target_real, root_real).replace(os.sep, "/")
        if rel == ".":
            return list(entrypoints), {
                "mode": "whole_target",
                "reason": "Campaign target is the repository root.",
                "target_paths": ["."],
                "total_entrypoints": len(entrypoints),
                "in_scope_entrypoints": len(entrypoints),
                "out_of_scope_entrypoints": 0,
            }
        is_dir = os.path.isdir(target_real)
        selected.append((rel.rstrip("/") + ("/" if is_dir else ""), is_dir))
        display_targets.append(rel + ("/" if is_dir else ""))

    if not selected:
        return [], {
            "mode": "scope_unresolved",
            "reason": "Campaign targets could not be resolved beneath the repository root; no entries are credited.",
            "target_paths": [],
            "total_entrypoints": len(entrypoints),
            "in_scope_entrypoints": 0,
            "out_of_scope_entrypoints": len(entrypoints),
        }

    scoped: list[dict[str, Any]] = []
    for entry in entrypoints:
        refs = [
            _ref_path_only(str(ref or ""))
            for ref in (entry.get("source_refs") or [])
        ]
        if any(
            ref == target.rstrip("/") if not is_dir
            else (ref == target.rstrip("/") or ref.startswith(target))
            for ref in refs
            for target, is_dir in selected
        ):
            scoped.append(entry)

    return scoped, {
        "mode": "campaign_slice",
        "reason": "Only source-anchored entries in the assigned campaign files are in this worklist; cross-file reads remain allowed.",
        "target_paths": display_targets,
        "total_entrypoints": len(entrypoints),
        "in_scope_entrypoints": len(scoped),
        "out_of_scope_entrypoints": len(entrypoints) - len(scoped),
    }


def _markdown(payload: dict[str, Any]) -> str:
    lines = [
        "# WordPress 插件入口矩阵",
        "",
        f"- 插件：{payload.get('plugin_name') or '未知'}",
        f"- 版本：`{payload.get('plugin_version') or '未知'}`",
        f"- 入口数：{len(payload.get('entrypoints', []))}",
        "",
        "入口由静态源码分析阶段登记；行号和语义仍需后续阶段复核。没有 finding 关联不表示入口安全或已动态测试。",
        "",
        "| ID | 类型 / 触发方式 | 回调 | 来源位置 | 攻击者 / 权限 | Capability / Nonce / 对象范围 | 输入 → 敏感操作 | 动态测试建议 |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for row in payload.get("entrypoints", []):
        guards = "/".join((
            str(row.get("capability_check") or "unknown"),
            str(row.get("nonce_check") or "unknown"),
            str(row.get("object_scope") or "unknown"),
        ))
        lines.append("| " + " | ".join(_cell(value) for value in (
            row.get("entrypoint_id", ""),
            f"{row.get('entrypoint_type', '')}: {row.get('trigger', '')}",
            row.get("callback", ""),
            ", ".join(row.get("source_refs", [])),
            f"{row.get('authentication', 'unknown')} / {row.get('minimum_role', 'unknown')}",
            guards,
            f"{', '.join(row.get('input_sources', []))} → {', '.join(row.get('sinks', []))}",
            row.get("runtime_test_hint", ""),
        )) + " |")
        if row.get("limitations"):
            lines.append(f"  - `{row['entrypoint_id']}` 限制：{_cell('; '.join(row['limitations']))}")
    for heading, values in (
        ("完整性说明", payload.get("completeness_notes", [])),
        ("未检查面", payload.get("unexamined_surfaces", [])),
    ):
        lines.extend(["", f"## {heading}", ""])
        lines.extend(f"- {_cell(value)}" for value in values) if values else lines.append("- 无记录。")
    lines.append("")
    return "\n".join(lines)


def _cell(value: Any) -> str:
    return str(value or "").replace("|", "\\|").replace("\n", " ")[:1000]


def record_wordpress_entrypoints(matrix: WordPressEntrypointMatrixInput) -> str:
    """Validate and save the inventory, assigning stable IDs to cited entrypoints."""
    ctx = current_run_context.get()
    if ctx is None or not getattr(ctx, "run_id", ""):
        return "ERROR: No active Mantis run context."
    try:
        data = matrix if isinstance(matrix, WordPressEntrypointMatrixInput) else WordPressEntrypointMatrixInput.model_validate(matrix)
    except Exception as exc:
        details = _validation_details(exc)
        return f"ERROR: Invalid WordPress entrypoint matrix ({type(exc).__name__})" + (f": {details}" if details else ".")

    for index, entry in enumerate(data.entrypoints, 1):
        if any(not _safe_ref(ref) for ref in entry.source_refs):
            return f"ERROR: Entry {index} source_refs must be safe repository-relative paths, optionally followed by :line."

    resource = _resource(ctx)
    rows = []
    ids: set[str] = set()
    for entry in data.entrypoints:
        row = entry.model_dump()
        row["source_refs"] = sorted(set(ref.strip() for ref in row["source_refs"]))
        file_only_refs = [ref for ref in row["source_refs"] if not _has_valid_line_ref(ref)]
        if file_only_refs:
            warning = "以下引用只有文件路径、没有行号；入口位置需要后续补证：" + ", ".join(file_only_refs[:8])
            row["limitations"] = list(dict.fromkeys([*row.get("limitations", []), warning]))[:30]
        row["entrypoint_id"] = _entrypoint_id(resource, row)
        if row["entrypoint_id"] in ids:
            return "ERROR: Duplicate entrypoint identity; merge the duplicate route/callback into one record."
        ids.add(row["entrypoint_id"])
        rows.append(row)

    payload = {
        "schema_version": 1,
        "plugin_name": data.plugin_name,
        "plugin_version": data.plugin_version,
        "entrypoints": rows,
        "completeness_notes": data.completeness_notes,
        "unexamined_surfaces": data.unexamined_surfaces,
        "interpretation_boundary": "An inventory record is a static discovery lead. It does not prove reachability, vulnerability, or runtime testing.",
    }
    try:
        db_path = resolve_db_path(ctx.db_path)
        base = _matrix_path(resource)
        meta = {"resource": resource, "generated_by": "wordpress_entrypoint_tools.record_wordpress_entrypoints"}
        record_artifact(db_path, ctx.run_id, "wordpress_entrypoint_matrix", base, json.dumps(payload, ensure_ascii=False, indent=2), metadata=meta)
        record_artifact(db_path, ctx.run_id, "wordpress_entrypoint_matrix", base[:-5] + ".md", _markdown(payload), metadata=meta)
        # Every stable entrypoint starts with explicit, unfinished review units.
        # A missing later update remains visible as not_started; it is never
        # collapsed into a clean or safe result.
        from core.wp_audit_graph import initial_worklist

        scoped_rows, campaign_scope = campaign_entrypoint_scope(ctx, rows)
        worklist = initial_worklist(scoped_rows)
        worklist["campaign_scope"] = campaign_scope
        suffix = hashlib.sha256(resource.encode("utf-8", "replace")).hexdigest()[:12]
        coverage_path = f"workspace/kb/wordpress/audit-coverage-{suffix}.json"
        record_artifact(
            db_path,
            ctx.run_id,
            "wordpress_audit_coverage",
            coverage_path,
            json.dumps(worklist, ensure_ascii=False, indent=2),
            metadata=meta,
        )
    except Exception as exc:
        return f"ERROR: Could not save the WordPress entrypoint matrix ({type(exc).__name__})."
    ids_text = ", ".join(row["entrypoint_id"] for row in rows[:30])
    more = f" (showing 30 of {len(rows)}; use get_wordpress_entrypoints for the full list)" if len(rows) > 30 else ""
    return f"SUCCESS: Recorded {len(rows)} WordPress entrypoint(s). IDs: {ids_text}{more}. JSON and Chinese Markdown are saved as campaign artifacts."


def get_wordpress_entrypoints(scope_only: bool = False) -> str:
    """Return the validated matrix, optionally narrowed to the active campaign."""
    ctx = current_run_context.get()
    if ctx is None or not getattr(ctx, "run_id", "") or not getattr(ctx, "db_path", ""):
        return "ERROR: No active Mantis run context or database path."
    resource = _resource(ctx)
    try:
        content = read_artifact(
            resolve_db_path(ctx.db_path),
            filepath=_matrix_path(resource),
            artifact_type="wordpress_entrypoint_matrix",
            run_id=ctx.run_id,
            resource=resource,
        )
    except Exception as exc:
        return f"ERROR: Could not load the WordPress entrypoint matrix ({type(exc).__name__})."
    if not content:
        return "NO_DATA: The WordPress entrypoint matrix has not been recorded for this target."
    try:
        payload = json.loads(content)
    except (TypeError, ValueError, json.JSONDecodeError):
        return "ERROR: The saved WordPress entrypoint matrix is not valid JSON."
    rows = [row for row in payload.get("entrypoints", []) if isinstance(row, dict)]
    scope = {
        "mode": "full_matrix",
        "reason": "Full entrypoint matrix requested.",
        "target_paths": [],
        "total_entrypoints": len(rows),
        "in_scope_entrypoints": len(rows),
        "out_of_scope_entrypoints": 0,
    }
    if scope_only:
        rows, scope = campaign_entrypoint_scope(ctx, rows)
    compact = {
        "schema_version": payload.get("schema_version", 1),
        "plugin_name": payload.get("plugin_name", ""),
        "plugin_version": payload.get("plugin_version", ""),
        "campaign_scope": scope,
        "entrypoints": [
            {
                "entrypoint_id": row.get("entrypoint_id", ""),
                "entrypoint_type": row.get("entrypoint_type", "unknown"),
                "trigger": str(row.get("trigger", ""))[:300],
                "callback": str(row.get("callback", ""))[:300],
                "source_refs": row.get("source_refs", [])[:20],
                "methods": row.get("methods", [])[:12],
                "authentication": row.get("authentication", "unknown"),
                "minimum_role": str(row.get("minimum_role", "unknown"))[:150],
                "capability_check": row.get("capability_check", "unknown"),
                "nonce_check": row.get("nonce_check", "unknown"),
                "object_scope": row.get("object_scope", "unknown"),
                "input_sources": row.get("input_sources", [])[:20],
                "sinks": row.get("sinks", [])[:20],
                "runtime_test_hint": str(row.get("runtime_test_hint", ""))[:500],
                "limitations": row.get("limitations", [])[:10],
            }
            for row in rows
        ],
        "completeness_notes": payload.get("completeness_notes", [])[:30],
        "unexamined_surfaces": payload.get("unexamined_surfaces", [])[:30],
    }
    return wrap_untrusted_content(json.dumps(compact, ensure_ascii=False, indent=2), filename="wordpress_entrypoint_matrix")
