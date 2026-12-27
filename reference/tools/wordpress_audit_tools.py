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

"""WordPress audit graph candidates and entrypoint-perspective coverage ledger."""

from __future__ import annotations

import json
import difflib
import re
from pathlib import Path, PurePosixPath
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from core.context import current_run_context
from core.database import read_artifact, record_artifact
from core.llm_gateway import wrap_untrusted_content
from core.paths import resolve_db_path
from tools.structural_tools import _open_index
from core.wp_audit_graph import (
    PERSPECTIVES,
    apply_coverage_updates,
    build_candidate_graph,
    initial_worklist,
)
from tools.wordpress_entrypoint_tools import campaign_entrypoint_scope

_ENTRYPOINT_PATH = "workspace/kb/wordpress/entrypoint-matrix-current.json"
_PATH_JSON = "workspace/kb/wordpress/entry-to-sink-candidates.json"
_PATH_MD = "workspace/kb/wordpress/entry-to-sink-candidates.md"
_COVERAGE_JSON = "workspace/kb/wordpress/audit-coverage.json"
_FAST_BUNDLES_JSON = "workspace/kb/wordpress/fast-audit-bundles.json"
_MAX_SYMBOLS = 50_000
_MAX_FILES_READ = 2_000
_MAX_SOURCE_BYTES = 512 * 1024
_REF_RE = re.compile(
    r"^`?([^:\r\n`]+?):L?(\d+)(?:-L?(\d+))?`?(?:$|[\s—–,;(\[].*)$",
    re.DOTALL,
)

_SOURCE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("request_input", re.compile(r"\$_(?:GET|POST|REQUEST|COOKIE|FILES|SERVER)\b|php://input|->get_param\s*\(")),
    ("wordpress_query_input", re.compile(r"\bget_query_var\s*\(|\bget_search_query\s*\(")),
    ("persistent_read", re.compile(r"\b(?:get_option|get_site_option|get_user_meta|get_post_meta|get_transient|get_site_transient)\s*\(")),
    ("database_read", re.compile(r"\$\w*wpdb\s*->\s*(?:get_results|get_row|get_var|get_col)\s*\(")),
)

_PERSIST_WRITE_RE = re.compile(
    r"\b(update_option|add_option|update_site_option|set_transient|set_site_transient)\s*\(\s*(['\"])([^'\"]+)\2",
    re.IGNORECASE,
)
_PERSIST_READ_RE = re.compile(
    r"\b(get_option|get_site_option|get_transient|get_site_transient|delete_option)\s*\(\s*(['\"])([^'\"]+)\2",
    re.IGNORECASE,
)
_META_WRITE_RE = re.compile(
    r"\b(update_user_meta|add_user_meta|update_post_meta|add_post_meta)\s*\([^,\n;]+,\s*(['\"])([^'\"]+)\2",
    re.IGNORECASE,
)
_META_READ_RE = re.compile(
    r"\b(get_user_meta|get_post_meta)\s*\([^,\n;]+,\s*(['\"])([^'\"]+)\2",
    re.IGNORECASE,
)
_NONCE_CREATE_RE = re.compile(
    r"\bwp_create_nonce\s*\(\s*(['\"])([^'\"]+)\1",
    re.IGNORECASE,
)
_NONCE_VERIFY_RE = re.compile(
    r"\b(?:check_ajax_referer\s*\(\s*(['\"])([^'\"]+)\1|check_admin_referer\s*\(\s*(['\"])([^'\"]+)\3|wp_verify_nonce\s*\([^,]+,\s*(['\"])([^'\"]+)\5)",
    re.IGNORECASE,
)
_SOFT_NONCE_VERIFY_RE = re.compile(
    r"(?m)^[ \t]*check_ajax_referer\s*\(\s*(['\"])([^'\"]+)\1\s*,\s*[^,\n)]+\s*,\s*(?:false|0)\s*\)\s*;",
    re.IGNORECASE,
)
_CAPABILITY_CHECK_RE = re.compile(
    r"\b(?:current_user_can|current_user_can_for_blog|user_can|is_super_admin)\s*\(",
    re.IGNORECASE,
)
_HIGH_RISK_SINK_CLASSES = {
    "code_execution", "deserialization", "file_upload", "file_write",
    "file_delete", "file_read", "wordpress_upload_api", "role_change",
    "identity_or_role_change", "sql_candidate", "sql_query_or_read",
    "php_file_include_candidate", "shortcode_execution",
}
_MEDIUM_RISK_SINK_CLASSES = {
    "server_side_request", "persistent_state_write", "output_xss_candidate",
    "file_access", "file_copy", "file_move",
}

_SINKS: dict[str, str] = {
    "query": "sql_candidate",
    "get_results": "sql_query_or_read",
    "get_row": "sql_query_or_read",
    "get_var": "sql_query_or_read",
    "get_col": "sql_query_or_read",
    "unserialize": "deserialization",
    "maybe_unserialize": "deserialization",
    "move_uploaded_file": "file_upload",
    "file_put_contents": "file_write",
    "fopen": "file_access",
    "unlink": "file_delete",
    "wp_delete_file": "file_delete",
    "readfile": "file_read",
    "file_get_contents": "file_read",
    "copy": "file_copy",
    "rename": "file_move",
    "wp_handle_upload": "wordpress_upload_api",
    "wp_remote_request": "server_side_request",
    "wp_remote_get": "server_side_request",
    "wp_remote_post": "server_side_request",
    "curl_exec": "server_side_request",
    "wp_update_user": "identity_or_role_change",
    "wp_insert_user": "identity_or_role_change",
    "wp_create_user": "identity_or_role_change",
    "wp_set_auth_cookie": "identity_or_role_change",
    "wp_signon": "identity_or_role_change",
    "add_user_meta": "identity_or_role_change",
    "update_user_meta": "identity_or_role_change",
    "update_option": "persistent_state_write",
    "add_option": "persistent_state_write",
    "update_site_option": "persistent_state_write",
    "set_transient": "persistent_state_write",
    "set_site_transient": "persistent_state_write",
    "update_post_meta": "persistent_state_write",
    "add_post_meta": "persistent_state_write",
    "add_role": "role_change",
    "set_role": "role_change",
    "grant_super_admin": "role_change",
    "do_shortcode": "shortcode_execution",
    "eval": "code_execution",
    "assert": "code_execution",
    "system": "code_execution",
    "exec": "code_execution",
    "shell_exec": "code_execution",
    "passthru": "code_execution",
    "proc_open": "code_execution",
    "popen": "code_execution",
}

_STAGE_PERSPECTIVES = {
    "wordpress_blind_discovery": "blind_discovery",
    "explorer": "forward_path_review",
    "wordpress_explorer": "forward_path_review",
    "wordpress_reverse_sink": "reverse_sink_review",
    "threat_modeler": "wordpress_guard_review",
    "wordpress_threat_modeler": "wordpress_guard_review",
    "researcher": "cross_request_state_review",
    "wordpress_researcher": "cross_request_state_review",
    "wordpress_coverage_scheduler": "*",
    "wp_deep_auditor": "*",
    "wordpress_deep_auditor": "*",
}


class WordPressAuditCoverageUpdate(BaseModel):
    """One agent-reported coverage update tied to an entrypoint and source refs."""

    model_config = ConfigDict(extra="forbid")
    entrypoint_id: str = Field(min_length=3, max_length=100)
    # The stable unit_id is authoritative.  Older model responses sometimes
    # omitted the human-readable role even though they supplied unit_id.  The
    # recorder fills that role from the saved worklist before writing it.
    attacker_role: str | None = Field(default=None, min_length=1, max_length=240)
    unit_id: str | None = Field(default=None, min_length=8, max_length=64)
    perspective: Literal[
        "blind_discovery", "forward_path_review", "reverse_sink_review",
        "wordpress_guard_review", "cross_request_state_review",
    ]
    status: Literal["reviewed_candidate", "reviewed_no_candidate", "unresolved"]
    evidence_refs: list[str] = Field(min_length=1, max_length=30)
    rationale: str = Field(min_length=8, max_length=2000)

    @field_validator("rationale", mode="before")
    @classmethod
    def _clip_verbose_rationale(cls, value: Any) -> Any:
        if isinstance(value, str):
            stripped = value.strip()
            if len(stripped) > 2000:
                return stripped[:1997] + "..."
            return stripped
        return value


class WordPressAuditCoverageBatch(BaseModel):
    model_config = ConfigDict(extra="forbid")
    updates: list[WordPressAuditCoverageUpdate] = Field(min_length=1, max_length=500)


def _resource(ctx: Any) -> str:
    return str(getattr(ctx, "artifact_resource", "") or getattr(ctx, "target_file", "") or "")


def _path_for_resource(resource: str, base: str) -> str:
    """Keep artifact content names campaign scoped without embedding host paths."""
    import hashlib

    suffix = hashlib.sha256(resource.encode("utf-8", "replace")).hexdigest()[:12]
    if "-current" in base:
        return base.replace("-current", f"-{suffix}")
    if "-candidates" in base:
        return base.replace("-candidates", f"-candidates-{suffix}")
    return base.removesuffix(".json") + f"-{suffix}.json"


def _artifact_read(ctx: Any, filepath: str, artifact_type: str) -> str | None:
    if not ctx or not getattr(ctx, "run_id", "") or not getattr(ctx, "db_path", ""):
        return None
    return read_artifact(
        resolve_db_path(ctx.db_path), filepath=filepath, artifact_type=artifact_type,
        run_id=ctx.run_id, resource=_resource(ctx),
    )


def _artifact_write(ctx: Any, filepath: str, artifact_type: str, content: str) -> None:
    meta = {"resource": _resource(ctx), "snapshot_id": getattr(ctx, "snapshot_id", ""),
            "generated_by": "wordpress_audit_tools"}
    record_artifact(resolve_db_path(ctx.db_path), ctx.run_id, artifact_type, filepath, content, metadata=meta)


def _is_safe_rel_path(raw_path: str) -> bool:
    path = str(raw_path or "").strip().replace("\\", "/")
    if not path or "\r" in path or "\n" in path or "\x00" in path:
        return False
    pure = PurePosixPath(path)
    return (
        not path.startswith(("/", "~"))
        and not pure.is_absolute()
        and not re.match(r"^[A-Za-z]:", path)
        and all(part not in ("", ".", "..") for part in path.split("/"))
    )


def _valid_ref(value: str) -> bool:
    match = _REF_RE.match(str(value or "").strip())
    if not match:
        return False
    start = int(match.group(2))
    end = int(match.group(3)) if match.group(3) is not None else None
    if start < 1 or (end is not None and end < start):
        return False
    return _is_safe_rel_path(match.group(1))


def _ref_repo_path(value: str) -> str:
    text = str(value or "").strip()
    match = _REF_RE.match(text)
    if match and _is_safe_rel_path(match.group(1)):
        return match.group(1).strip().replace("\\", "/")
    cleaned = text.strip("`").strip()
    if _is_safe_rel_path(cleaned):
        return cleaned.replace("\\", "/")
    head = cleaned.split(None, 1)[0].strip("`") if cleaned else ""
    return head.replace("\\", "/")


def _safe_source_location(value: str) -> bool:
    """Accept a safe path for bookkeeping; only path:line can complete review."""
    text = str(value or "").strip()
    if _valid_ref(text):
        return True
    cleaned = text.strip("`").strip()
    if _is_safe_rel_path(cleaned):
        return True
    head = cleaned.split(None, 1)[0].strip("`") if cleaned else ""
    return bool(head) and ":" not in head and _is_safe_rel_path(head)


def _md_path_candidates(payload: dict[str, Any]) -> str:
    lines = [
        "# WordPress 入口到敏感操作候选路径",
        "",
        f"- 入口数：{payload.get('entrypoint_count', 0)}",
        f"- 候选路径数：{payload.get('candidate_path_count', 0)}",
        f"- PHP 符号 / 调用边：{payload.get('symbol_count', 0)} / {payload.get('call_edge_count', 0)}",
        f"- 敏感操作调用点：{payload.get('sink_callsite_count', 0)}",
        "",
        "> 这是基于 Tree-sitter 调用关系和源码标记生成的导航候选，不是 taint 证明或漏洞结论。动态回调、框架钩子、参数传播、持久化状态、防护和运行影响需要 Agent 复核。没有候选不等于安全。",
        "",
    ]
    for entry in payload.get("entrypoints", []):
        lines.extend([f"## {entry.get('entrypoint_id')} · `{entry.get('callback')}`", "", f"- 状态：`{entry.get('status')}`"])
        for path in entry.get("paths", []):
            chain = " → ".join(
                f"`{n.get('symbol')}` ({n.get('file_path')}:{n.get('start_line')})"
                for n in path.get("nodes", [])
            )
            sink = path.get("sink", {})
            lines.append(f"- 候选 `{path.get('path_id')}`：{chain} → `{sink.get('name')}` ({sink.get('file_path')}:{sink.get('line')}, {sink.get('class')})")
            if path.get("source_observations"):
                lines.append("  - 沿途源码标记：" + "; ".join(f"{x.get('kind')} {x.get('file_path')}:{x.get('line')}" for x in path["source_observations"][:8]))
            lines.append("  - 参数数据流尚未证明；必须核查权限、nonce、对象范围、校验/转义和影响。")
        for unresolved in entry.get("unresolved_dispatch", []):
            lines.append(f"- 未解析调用：`{unresolved.get('callee_name')}` at {unresolved.get('file_path')}:{unresolved.get('line')} ({unresolved.get('kind')})")
        if not entry.get("paths"):
            lines.append("- 没有静态候选路径；该入口仍属于待审项，不能标为安全。")
        lines.append("")
    stateful = payload.get("persistent_state_leads", [])
    if stateful:
        lines.extend(["## 跨请求状态线索", ""])
        lines.extend(f"- `{item.get('storage_kind')}` `{item.get('key')}`：写入 {item.get('writer_ref')} → 读取 {item.get('reader_ref')}。仅表示同名存储键线索，不证明值可控或到达 sink。" for item in stateful)
        lines.append("")
    nonce_leads = payload.get("nonce_guard_leads", [])
    if nonce_leads:
        lines.extend(["## Nonce 仅校验、软校验与暴露线索", ""])
        for item in nonce_leads:
            creators = ", ".join(item.get("creator_refs", [])[:5]) or "未在索引中发现同名 wp_create_nonce"
            soft_tag = " [软校验未阻断: $die=false 且返回值未检查]" if item.get("soft_nonce_check") else ""
            cap_note = "同函数含 capability 检查（仍须核查软 nonce 绕过）" if item.get("has_capability_check") else "同函数未见 capability 检查"
            lines.append(
                f"- action `{item.get('action')}`{soft_tag}：校验于 `{item.get('verifier_symbol')}` ({item.get('verifier_ref')})，"
                f"{cap_note}；创建点：{creators}。仅表示静态线索，需复核调用链权限校验与实际影响。"
            )
        lines.append("")
    lines.extend(["## 未覆盖与限制", "", f"- {payload.get('coverage_boundary', '')}"])
    lines.extend(f"- {item}" for item in payload.get("limitations", []))
    lines.append("")
    return "\n".join(lines)


async def build_wordpress_path_candidates() -> str:
    """Build a bounded, two-direction PHP call-reachability candidate map."""
    ctx = current_run_context.get()
    if ctx is None or not getattr(ctx, "run_id", ""):
        return "ERROR: No active Mantis run context."
    resource = _resource(ctx)
    matrix_path = _path_for_resource(resource, _ENTRYPOINT_PATH)
    matrix_text = _artifact_read(ctx, matrix_path, "wordpress_entrypoint_matrix")
    if not matrix_text:
        return "ERROR: WordPress entrypoint matrix is missing; path mapping cannot be built."
    try:
        matrix = json.loads(matrix_text)
        entrypoints = [row for row in matrix.get("entrypoints", []) if isinstance(row, dict)]
    except (TypeError, ValueError):
        return "ERROR: WordPress entrypoint matrix is invalid JSON."
    idx, err = _open_index(ctx)
    if idx is None:
        payload = {
            "schema_version": 1, "entrypoint_count": len(entrypoints), "candidate_path_count": 0,
            "symbol_count": 0, "call_edge_count": 0, "sink_callsite_count": 0,
            "entrypoints": [{"entrypoint_id": row.get("entrypoint_id"), "callback": row.get("callback"), "status": "index_unavailable", "paths": [], "unresolved_dispatch": []} for row in entrypoints],
            "persistent_state_leads": [], "nonce_guard_leads": [], "limitations": [str(err or "Tree-sitter index unavailable.")],
            "coverage_boundary": "No graph could be built. All entrypoints remain unresolved; this is not evidence of safety.",
        }
    else:
        symbols = idx._rows(
            "SELECT symbol_id, name, qualified_name, language, file_path, start_line, end_line, kind, signature, backend, precision "
            "FROM symbols WHERE language = 'php' ORDER BY file_path, start_line LIMIT ?", (_MAX_SYMBOLS,),
        )
        edges = idx._rows(
            "SELECT e.caller_id, e.callee_id, e.callee_name, e.qualifier, e.file_path, e.line, e.edge_kind "
            "FROM call_edges e JOIN symbols s ON s.symbol_id = e.caller_id WHERE s.language = 'php' "
            "ORDER BY e.file_path, e.line LIMIT ?", (_MAX_SYMBOLS * 4,),
        )
        sinks = []
        for edge in edges:
            name = str(edge.get("callee_name") or "").lower().lstrip("\\")
            sink_class = _SINKS.get(name)
            if sink_class:
                sinks.append({**edge, "sink_class": sink_class})
        observations, persistent_state, lexical_sinks, nonce_guard_leads, limitations = await _read_source_observations(symbols, ctx)
        sinks.extend(lexical_sinks)
        coverage = idx.manifest.get("coverage") or {}
        if idx.partition_status() != "complete":
            limitations.append(f"Tree-sitter 索引状态为 {idx.partition_status()}；未索引文件仍未知。")
        if int(coverage.get("truncated_files") or 0):
            limitations.append(f"索引报告 {coverage.get('truncated_files')} 个截断/预算跳过文件。")
        payload = build_candidate_graph(entrypoints, symbols, edges, sinks, observations)
        payload["persistent_state_leads"] = persistent_state
        payload["nonce_guard_leads"] = nonce_guard_leads
        payload["limitations"] = limitations
        payload["index"] = {
            "status": idx.partition_status(),
            "indexed_php_symbols": len(symbols),
            "indexed_call_edges": len(edges),
            "manifest_coverage": coverage,
        }
    json_path = _path_for_resource(resource, _PATH_JSON)
    md_path = _path_for_resource(resource, _PATH_MD)
    _artifact_write(ctx, json_path, "wordpress_path_candidates", json.dumps(payload, ensure_ascii=False, indent=2))
    _artifact_write(ctx, md_path, "wordpress_path_candidates", _md_path_candidates(payload))
    # Ensure the deterministic worklist exists even for legacy inventory artifacts.
    coverage_path = _path_for_resource(resource, _COVERAGE_JSON)
    if not _artifact_read(ctx, coverage_path, "wordpress_audit_coverage"):
        scoped_rows, campaign_scope = campaign_entrypoint_scope(ctx, entrypoints)
        worklist = initial_worklist(scoped_rows)
        worklist["campaign_scope"] = campaign_scope
        _artifact_write(ctx, coverage_path, "wordpress_audit_coverage", json.dumps(worklist, ensure_ascii=False, indent=2))
    return (
        f"SUCCESS: Built {payload.get('candidate_path_count', 0)} call-reachability candidate path(s) for "
        f"{payload.get('entrypoint_count', 0)} entrypoint(s); {payload.get('sink_callsite_count', 0)} indexed sink call site(s). "
        "Candidate paths are not taint proof. Dynamic dispatch, state, unindexed files, and all no-path entrypoints remain review items."
    )


async def _read_source_observations(
    symbol_rows: list[dict[str, Any]], ctx: Any,
) -> tuple[
    dict[str, list[dict[str, Any]]], list[dict[str, Any]],
    list[dict[str, Any]], list[dict[str, Any]], list[str],
]:
    """Async safe reader for the active target's indexed PHP function regions."""
    from core.environments.static_env import StaticOnlyEnvironment
    from core.structural_index import _load_parser

    sandbox = getattr(ctx, "sandbox", None)
    if sandbox is None or not hasattr(sandbox, "read_file"):
        target = str(getattr(ctx, "jail_dir", "") or getattr(ctx, "target_file", "") or "")
        sandbox = StaticOnlyEnvironment(target_path=target)
    file_lines: dict[str, list[str]] = {}
    observations: dict[str, list[dict[str, Any]]] = {}
    lexical_sinks: list[dict[str, Any]] = []
    writes: dict[tuple[str, str], list[dict[str, Any]]] = {}
    reads: dict[tuple[str, str], list[dict[str, Any]]] = {}
    nonce_creators: dict[str, list[dict[str, Any]]] = {}
    nonce_only_verifiers: list[dict[str, Any]] = []
    limitations: list[str] = []
    symbols_by_file: dict[str, list[dict[str, Any]]] = {}
    for symbol in symbol_rows:
        symbols_by_file.setdefault(str(symbol.get("file_path") or "").replace("\\", "/"), []).append(symbol)
    for symbol in symbol_rows:
        if symbol.get("kind") not in {"function", "method"}:
            continue
        rel = str(symbol.get("file_path") or "").replace("\\", "/")
        pure = PurePosixPath(rel)
        if pure.is_absolute() or ".." in pure.parts or not rel:
            limitations.append(f"拒绝不安全的索引路径：{rel[:160]}")
            continue
        if rel not in file_lines:
            if len(file_lines) >= _MAX_FILES_READ:
                limitations.append(f"源码读取达到 {_MAX_FILES_READ} 个文件上限；未读取项保持未知。")
                break
            try:
                raw = await sandbox.read_file(Path(rel))
                if len(raw) > _MAX_SOURCE_BYTES:
                    raw = raw[:_MAX_SOURCE_BYTES]
                    limitations.append(f"{rel} 超过 {_MAX_SOURCE_BYTES} bytes，source/sink 提取被截断。")
                file_lines[rel] = raw.decode("utf-8", errors="replace").splitlines()
                parser = _load_parser("php")
                if parser is not None:
                    tree = parser.parse(raw)
                    stack = [tree.root_node]
                    while stack:
                        node = stack.pop()
                        sink_meta = {
                            "echo_statement": ("output_xss_candidate", "echo"),
                            "print_intrinsic": ("output_xss_candidate", "print"),
                            "include_expression": ("php_file_include_candidate", "include"),
                            "include_once_expression": ("php_file_include_candidate", "include_once"),
                            "require_expression": ("php_file_include_candidate", "require"),
                            "require_once_expression": ("php_file_include_candidate", "require_once"),
                        }.get(node.type)
                        if sink_meta:
                            sink_class, callee_label = sink_meta
                            line = node.start_point[0] + 1
                            owners = [
                                candidate for candidate in symbols_by_file.get(rel, [])
                                if candidate.get("kind") in {"function", "method"}
                                and int(candidate.get("start_line") or 1) <= line
                                <= int(candidate.get("end_line") or 1)
                            ]
                            owner = min(
                                owners,
                                key=lambda candidate: int(candidate.get("end_line") or 1)
                                - int(candidate.get("start_line") or 1),
                                default=None,
                            )
                            if owner:
                                lexical_sinks.append({
                                    "caller_id": str(owner.get("symbol_id") or ""),
                                    "callee_name": callee_label,
                                    "sink_class": sink_class,
                                    "file_path": rel,
                                    "line": line,
                                    "qualifier": "",
                                    "detector": "tree_sitter_php_construct",
                                    "source_excerpt": node.text.decode("utf-8", errors="replace")[:160],
                                })
                        stack.extend(node.named_children)
            except Exception as exc:
                file_lines[rel] = []
                limitations.append(f"无法读取 {rel}（{type(exc).__name__}）；source/state 标记保持未知。")
        content_lines = file_lines[rel]
        start = max(1, int(symbol.get("start_line") or 1))
        end = min(len(content_lines), max(start, int(symbol.get("end_line") or start)))
        excerpt = "\n".join(content_lines[start - 1:end])
        sid = str(symbol.get("symbol_id") or "")
        for kind, pattern in _SOURCE_PATTERNS:
            for match in pattern.finditer(excerpt):
                line = start + excerpt[:match.start()].count("\n")
                observations.setdefault(sid, []).append({"kind": kind, "file_path": rel, "line": line, "marker": match.group(0)[:100]})
        for match in _PERSIST_WRITE_RE.finditer(excerpt):
            line = start + excerpt[:match.start()].count("\n")
            raw_write = match.group(1).lower()
            norm_write = "update_option" if raw_write == "add_option" else raw_write
            writes.setdefault((norm_write, match.group(3)), []).append({"symbol_id": sid, "ref": f"{rel}:{line}"})
        for match in _PERSIST_READ_RE.finditer(excerpt):
            line = start + excerpt[:match.start()].count("\n")
            read_name = match.group(1).lower()
            write_kind = {
                "get_option": "update_option",
                "get_site_option": "update_site_option",
                "get_transient": "set_transient",
                "get_site_transient": "set_site_transient",
            }.get(read_name)
            if write_kind:
                reads.setdefault((write_kind, match.group(3)), []).append({"symbol_id": sid, "ref": f"{rel}:{line}"})
        for match in _META_WRITE_RE.finditer(excerpt):
            line = start + excerpt[:match.start()].count("\n")
            raw_meta = match.group(1).lower()
            norm_meta = "update_user_meta" if "user_meta" in raw_meta else "update_post_meta"
            writes.setdefault((norm_meta, match.group(3)), []).append({"symbol_id": sid, "ref": f"{rel}:{line}"})
        for match in _META_READ_RE.finditer(excerpt):
            line = start + excerpt[:match.start()].count("\n")
            read_meta = match.group(1).lower()
            norm_meta = "update_user_meta" if "user_meta" in read_meta else "update_post_meta"
            reads.setdefault((norm_meta, match.group(3)), []).append({"symbol_id": sid, "ref": f"{rel}:{line}"})
        has_cap_check = bool(_CAPABILITY_CHECK_RE.search(excerpt))
        sym_name = str(symbol.get("qualified_name") or symbol.get("name") or sid)
        for match in _NONCE_CREATE_RE.finditer(excerpt):
            line = start + excerpt[:match.start()].count("\n")
            action = match.group(2)
            nonce_creators.setdefault(action, []).append({
                "symbol_id": sid,
                "symbol": sym_name,
                "ref": f"{rel}:{line}",
                "has_capability_check_in_creator": has_cap_check,
            })
        soft_lines: set[tuple[str, int]] = set()
        for match in _SOFT_NONCE_VERIFY_RE.finditer(excerpt):
            line = start + excerpt[:match.start()].count("\n")
            action = match.group(2) or ""
            if action:
                soft_lines.add((action, line))
                nonce_only_verifiers.append({
                    "action": action,
                    "verifier_symbol_id": sid,
                    "verifier_symbol": sym_name,
                    "verifier_ref": f"{rel}:{line}",
                    "soft_nonce_check": True,
                    "has_capability_check": has_cap_check,
                })
        if not has_cap_check:
            for match in _NONCE_VERIFY_RE.finditer(excerpt):
                line = start + excerpt[:match.start()].count("\n")
                action = match.group(2) or match.group(4) or match.group(6) or ""
                if action and (action, line) not in soft_lines:
                    nonce_only_verifiers.append({
                        "action": action,
                        "verifier_symbol_id": sid,
                        "verifier_symbol": sym_name,
                        "verifier_ref": f"{rel}:{line}",
                        "soft_nonce_check": False,
                        "has_capability_check": False,
                    })
    stateful = []
    for (kind, key), writer_rows in writes.items():
        for writer in writer_rows:
            for reader in reads.get((kind, key), []):
                if writer["symbol_id"] != reader["symbol_id"]:
                    stateful.append({"storage_kind": kind, "key": key, "writer_ref": writer["ref"], "reader_ref": reader["ref"], "same_function": False})
    nonce_guard_leads = []
    seen_nonce_leads: set[tuple[str, str]] = set()
    for verifier in nonce_only_verifiers:
        key = (verifier["action"], verifier["verifier_ref"])
        if key in seen_nonce_leads:
            continue
        seen_nonce_leads.add(key)
        creators = nonce_creators.get(verifier["action"], [])
        unguarded_creators = [c for c in creators if not c.get("has_capability_check_in_creator")]
        interpretation = (
            "静态源码中观察到 check_ajax_referer(..., false) 软校验且未检查返回值，可能完全未阻断非法请求；需复核调用链与实际安全影响。"
            if verifier.get("soft_nonce_check")
            else "静态源码中观察到 nonce 校验但同函数未见 capability 检查；需复核调用链权限校验与实际安全影响，不构成漏洞结论。"
        )
        nonce_guard_leads.append({
            **verifier,
            "creator_refs": [c["ref"] for c in creators[:10]],
            "unguarded_creator_refs": [c["ref"] for c in unguarded_creators[:10]],
            "interpretation": interpretation,
        })
    nonce_guard_leads.sort(
        key=lambda row: (
            0 if row.get("soft_nonce_check") else 1,
            0 if row["unguarded_creator_refs"] else 1,
            row["action"],
            row["verifier_ref"],
        )
    )
    return observations, stateful[:500], lexical_sinks[:2_000], nonce_guard_leads[:300], limitations


def get_wordpress_path_candidates() -> str:
    """Return the saved candidate map with its interpretation boundary."""
    ctx = current_run_context.get()
    if ctx is None:
        return "ERROR: No active Mantis run context."
    path = _path_for_resource(_resource(ctx), _PATH_JSON)
    content = _artifact_read(ctx, path, "wordpress_path_candidates")
    if not content:
        return "NO_DATA: Candidate map was not built. The absence of a map is not evidence that the plugin is safe."
    try:
        payload = json.loads(content)
    except (TypeError, ValueError):
        return "ERROR: Saved candidate map is invalid JSON."
    return wrap_untrusted_content(json.dumps(payload, ensure_ascii=False, indent=2)[:60_000], filename="wordpress_entry_to_sink_candidates")


def _role_priority_rank(role: str) -> int:
    """Deterministic Patchstack 2026 role exposure rank (lower is higher priority)."""
    text = str(role or "").strip().lower()
    if any(token in text for token in ("unauth", "public", "guest", "anon")):
        return 0
    if any(token in text for token in ("subscriber", "customer", "role_unknown", "unknown")):
        return 1
    if "contributor" in text:
        return 2
    if any(token in text for token in ("author", "editor")):
        return 3
    if any(token in text for token in ("admin", "manage_options", "super_admin", "shop_manager")):
        return 4
    return 2


def _entrypoint_sink_ranks(ctx: Any) -> dict[str, int]:
    """Map entrypoint_id -> deterministic sink risk rank (0=high, 1=medium/nonce, 2=none)."""
    path_text = _artifact_read(ctx, _path_for_resource(_resource(ctx), _PATH_JSON), "wordpress_path_candidates")
    if not path_text:
        return {}
    try:
        data = json.loads(path_text)
    except (TypeError, ValueError):
        return {}
    soft_nonce_files = {
        str(item.get("verifier_ref") or "").rsplit(":", 1)[0]
        for item in (data.get("nonce_guard_leads") or [])
        if isinstance(item, dict) and item.get("verifier_ref") and item.get("soft_nonce_check")
    }
    nonce_files = {
        str(item.get("verifier_ref") or "").rsplit(":", 1)[0]
        for item in (data.get("nonce_guard_leads") or [])
        if isinstance(item, dict) and item.get("verifier_ref")
    }
    ranks: dict[str, int] = {}
    for entry in data.get("entrypoints", []):
        if not isinstance(entry, dict):
            continue
        ep_id = str(entry.get("entrypoint_id") or "")
        if not ep_id:
            continue
        rank = 2
        for path in entry.get("paths", []):
            sink_class = str((path.get("sink") or {}).get("class") or "")
            if sink_class in _HIGH_RISK_SINK_CLASSES:
                rank = 0
                break
            if sink_class in _MEDIUM_RISK_SINK_CLASSES:
                rank = min(rank, 1)
            for node in path.get("nodes", []):
                node_file = str(node.get("file_path") or "")
                if node_file in soft_nonce_files:
                    rank = 0
                    break
                if node_file in nonce_files:
                    rank = min(rank, 1)
            if rank == 0:
                break
        ranks[ep_id] = rank
    return ranks


def _priority_tier_label(role_rank: int, sink_rank: int) -> str:
    if role_rank == 0 and sink_rank <= 1:
        return "P0_unauth_sink"
    if role_rank == 1 and sink_rank <= 1:
        return "P1_low_priv_sink"
    if role_rank <= 1:
        return "P2_unauth_or_low_priv"
    if role_rank == 2:
        return "P3_contributor"
    return "P4_high_priv"


def get_wordpress_audit_coverage(
    offset: int = 0,
    limit: int = 40,
    scope_only: bool = False,
    pending_only: bool = False,
) -> str:
    """Return a bounded page, deterministically prioritized by Patchstack role & sink risk."""
    ctx = current_run_context.get()
    if ctx is None:
        return "ERROR: No active Mantis run context."
    path = _path_for_resource(_resource(ctx), _COVERAGE_JSON)
    content = _artifact_read(ctx, path, "wordpress_audit_coverage")
    if not content:
        return "NO_DATA: Coverage worklist is missing; coverage must be treated as incomplete."
    try:
        payload = json.loads(content)
    except (TypeError, ValueError):
        return "ERROR: Saved coverage worklist is invalid JSON."
    units = payload.get("units", [])
    global_counts: dict[str, int] = {}
    for unit in units:
        status = str(unit.get("status") or "unknown")
        global_counts[status] = global_counts.get(status, 0) + 1
    try:
        offset = max(0, int(offset))
        limit = min(40, max(1, int(limit)))
    except (TypeError, ValueError):
        return "ERROR: offset must be a non-negative integer and limit must be a positive integer (maximum 40)."
    campaign_total = len(units)
    scope = {
        "mode": "full_worklist",
        "reason": "Full coverage worklist requested.",
        "target_paths": [],
        "total_entrypoints": 0,
        "in_scope_entrypoints": 0,
        "out_of_scope_entrypoints": 0,
    }
    if scope_only:
        matrix_text = _artifact_read(
            ctx,
            _path_for_resource(_resource(ctx), _ENTRYPOINT_PATH),
            "wordpress_entrypoint_matrix",
        )
        try:
            matrix = json.loads(matrix_text or "{}")
            matrix_rows = [row for row in matrix.get("entrypoints", []) if isinstance(row, dict)]
            scoped_rows, scope = campaign_entrypoint_scope(ctx, matrix_rows)
            scoped_ids = {str(row.get("entrypoint_id") or "") for row in scoped_rows}
            units = [row for row in units if str(row.get("entrypoint_id") or "") in scoped_ids]
        except (TypeError, ValueError):
            return "ERROR: Cannot resolve campaign scope because the saved entrypoint matrix is invalid."
    full_units = list(units)
    if pending_only:
        units = [
            row for row in units
            if str(row.get("status") or "unknown") not in {"reviewed_candidate", "reviewed_no_candidate"}
        ]
    sink_ranks = _entrypoint_sink_ranks(ctx)
    indexed_units = list(enumerate(units))
    def _sort_key(item: tuple[int, dict[str, Any]]) -> tuple[int, int, int, int]:
        orig_idx, unit = item
        status = str(unit.get("status") or "unknown")
        status_rank = 0 if status == "unresolved" else (1 if status == "not_started" else 2)
        role_rank = _role_priority_rank(str(unit.get("attacker_role") or "unknown"))
        sink_rank = sink_ranks.get(str(unit.get("entrypoint_id") or ""), 2)
        return (status_rank, role_rank, sink_rank, orig_idx)
    indexed_units.sort(key=_sort_key)
    units = [unit for _, unit in indexed_units]
    counts: dict[str, int] = {}
    risk_tier_counts: dict[str, int] = {
        "P0_unauth_sink": 0,
        "P1_low_priv_sink": 0,
        "P2_unauth_or_low_priv": 0,
        "P3_contributor": 0,
        "P4_high_priv": 0,
    }
    for unit in units:
        status = str(unit.get("status") or "unknown")
        counts[status] = counts.get(status, 0) + 1
        if status not in {"reviewed_candidate", "reviewed_no_candidate"}:
            tier = _priority_tier_label(
                _role_priority_rank(str(unit.get("attacker_role") or "unknown")),
                sink_ranks.get(str(unit.get("entrypoint_id") or ""), 2),
            )
            risk_tier_counts[tier] = risk_tier_counts.get(tier, 0) + 1
    total = len(units)
    page = [
        {
            "unit_id": unit.get("unit_id", ""),
            "entrypoint_id": unit.get("entrypoint_id", ""),
            "attacker_role": unit.get("attacker_role", "unknown"),
            "perspective": unit.get("perspective", "unknown"),
            "status": unit.get("status", "unknown"),
            "priority_tier": _priority_tier_label(
                _role_priority_rank(str(unit.get("attacker_role") or "unknown")),
                sink_ranks.get(str(unit.get("entrypoint_id") or ""), 2),
            ),
            "evidence_refs": (unit.get("evidence_refs") or [])[:8],
            "rationale": str(unit.get("rationale") or "")[:400],
        }
        for unit in units[offset:offset + limit]
    ]
    payload["units"] = page
    payload["summary"] = {
        "unit_count": total,
        "full_unit_count": len(full_units),
        "status_counts": counts,
        "pending_risk_tier_counts": risk_tier_counts,
        "campaign_unit_count": campaign_total,
        "campaign_status_counts": global_counts,
        "scope": scope,
        "campaign_scope": payload.get("campaign_scope", {}),
    }
    payload["page"] = {
        "offset": offset,
        "limit": limit,
        "returned": len(page),
        "next_offset": offset + len(page) if offset + len(page) < total else None,
        "has_more": offset + len(page) < total,
        "pending_only": pending_only,
    }
    payload["interpretation_boundary"] = "Agent-reported source review is bookkeeping, not proof of safety. reviewed_no_candidate is not a secure verdict; unresolved and not_started remain incomplete. Dynamic confirmation comes only from per-finding evidence ledger."
    return wrap_untrusted_content(json.dumps(payload, ensure_ascii=False, indent=2), filename="wordpress_audit_coverage")


def get_wordpress_coverage_progress(ctx: Any | None = None) -> dict[str, Any]:
    """Return deterministic progress for the active campaign's coverage queue."""
    ctx = ctx or current_run_context.get()
    if ctx is None:
        return {"status": "unknown", "unit_count": 0, "reviewed_count": 0, "pending_count": None}
    resource = _resource(ctx)
    coverage_text = _artifact_read(
        ctx, _path_for_resource(resource, _COVERAGE_JSON), "wordpress_audit_coverage"
    )
    matrix_text = _artifact_read(
        ctx, _path_for_resource(resource, _ENTRYPOINT_PATH), "wordpress_entrypoint_matrix"
    )
    if not coverage_text or not matrix_text:
        return {"status": "unknown", "unit_count": 0, "reviewed_count": 0, "pending_count": None}
    try:
        worklist = json.loads(coverage_text)
        matrix = json.loads(matrix_text)
        matrix_rows = [row for row in matrix.get("entrypoints", []) if isinstance(row, dict)]
        scoped_rows, scope = campaign_entrypoint_scope(ctx, matrix_rows)
        scoped_ids = {str(row.get("entrypoint_id") or "") for row in scoped_rows}
        units = [
            row for row in (worklist.get("units") or [])
            if str(row.get("entrypoint_id") or "") in scoped_ids
        ]
        reviewed = sum(
            1 for row in units
            if str(row.get("status") or "unknown") in {"reviewed_candidate", "reviewed_no_candidate"}
        )
        pending = len(units) - reviewed
        return {
            "status": "complete" if pending == 0 else "partial",
            "unit_count": len(units),
            "reviewed_count": reviewed,
            "pending_count": pending,
            "scope": scope,
        }
    except (TypeError, ValueError, KeyError):
        return {"status": "unknown", "unit_count": 0, "reviewed_count": 0, "pending_count": None}


def record_wordpress_audit_coverage(batch: WordPressAuditCoverageBatch) -> str:
    """Record stage-scoped review bookkeeping; it cannot mark a finding confirmed."""
    ctx = current_run_context.get()
    if ctx is None or not getattr(ctx, "run_id", ""):
        return "ERROR: No active Mantis run context."
    stage_id = str(getattr(ctx, "active_node", "") or "")
    perspective = _STAGE_PERSPECTIVES.get(stage_id)
    if not perspective:
        return "ERROR: This workflow stage is not authorized to update WordPress audit coverage."
    try:
        data = batch if isinstance(batch, WordPressAuditCoverageBatch) else WordPressAuditCoverageBatch.model_validate(batch)
    except Exception as exc:
        details = []
        if hasattr(exc, "errors"):
            try:
                details = [
                    f"{'.'.join(map(str, item.get('loc', ())))}: {item.get('msg', 'invalid value')}"
                    for item in exc.errors(include_url=False, include_input=False)[:8]
                ]
            except Exception:
                details = []
        suffix = "; ".join(details)
        return f"ERROR: Invalid coverage update ({type(exc).__name__})" + (f": {suffix}" if suffix else ".")
    for update in data.updates:
        if perspective != "*" and update.perspective != perspective:
            return f"ERROR: Stage '{stage_id}' may update only perspective '{perspective}'."
        if any(not _safe_source_location(ref) for ref in update.evidence_refs):
            return "ERROR: evidence_refs must be safe repository-relative paths, optionally followed by :line."
    resource = _resource(ctx)
    matrix_text = _artifact_read(ctx, _path_for_resource(resource, _ENTRYPOINT_PATH), "wordpress_entrypoint_matrix")
    coverage_path = _path_for_resource(resource, _COVERAGE_JSON)
    coverage_text = _artifact_read(ctx, coverage_path, "wordpress_audit_coverage")
    if not matrix_text or not coverage_text:
        return "ERROR: Entrypoint matrix or coverage worklist is missing; refusing to create coverage claims."
    try:
        matrix = json.loads(matrix_text)
        worklist = json.loads(coverage_text)
        matrix_rows = [row for row in matrix.get("entrypoints", []) if isinstance(row, dict)]
        saved_ids = {str(row.get("entrypoint_id") or "") for row in matrix_rows}
        corrected_updates = []
        corrections = []
        for update in data.updates:
            if update.entrypoint_id in saved_ids:
                corrected_updates.append(update)
                continue
            evidence_paths = {
                _ref_repo_path(ref)
                for ref in update.evidence_refs
            }
            candidates = []
            for row in matrix_rows:
                canonical = str(row.get("entrypoint_id") or "")
                source_paths = {
                    _ref_repo_path(ref)
                    for ref in row.get("source_refs", [])
                }
                # Correct only one-character typos backed by a source citation
                # that intersects this exact entrypoint. Similar-looking IDs by
                # themselves are never enough to move coverage to a different row.
                if (
                    len(canonical) == len(update.entrypoint_id)
                    and sum(a != b for a, b in zip(canonical, update.entrypoint_id)) == 1
                    and evidence_paths.intersection(source_paths)
                ):
                    candidates.append(canonical)
            if len(candidates) == 1:
                canonical = candidates[0]
                corrected_updates.append(update.model_copy(update={"entrypoint_id": canonical}))
                corrections.append(f"{update.entrypoint_id}→{canonical}")
                continue
            close_ids = difflib.get_close_matches(update.entrypoint_id, sorted(saved_ids), n=3, cutoff=0.65)
            suggestion = f" Possible IDs: {', '.join(close_ids)}." if close_ids else ""
            return (
                f"ERROR: Unknown entrypoint ID '{update.entrypoint_id}'."
                + suggestion
                + " Re-read get_wordpress_entrypoints and ensure evidence_refs point to that entrypoint's source file."
            )
        if corrections:
            data = data.model_copy(update={"updates": corrected_updates})
        scoped_rows, scope = campaign_entrypoint_scope(
            ctx,
            [row for row in matrix.get("entrypoints", []) if isinstance(row, dict)],
        )
        scoped_ids = {str(row.get("entrypoint_id") or "") for row in scoped_rows}
        if any(update.entrypoint_id not in scoped_ids for update in data.updates):
            return (
                "ERROR: Coverage update references an entrypoint outside this campaign's assigned source files; "
                "inspect it if needed, but leave its coverage unit for the campaign that owns it."
            )
        # Recover the role from the stable unit identity when a model omitted
        # the display label.  Ambiguous updates stay unrecorded and do not
        # block valid updates in the same batch.
        recoverable_updates = []
        rejected_missing_role = []
        all_units = [row for row in worklist.get("units", []) if isinstance(row, dict)]
        for item in data.updates:
            if item.attacker_role:
                recoverable_updates.append(item)
                continue
            matches = []
            if item.unit_id:
                matches = [row for row in all_units if str(row.get("unit_id") or "") == item.unit_id]
            if not matches:
                matches = [
                    row for row in all_units
                    if row.get("entrypoint_id") == item.entrypoint_id
                    and row.get("perspective") == item.perspective
                ]
            if len(matches) == 1 and str(matches[0].get("attacker_role") or "").strip():
                recoverable_updates.append(item.model_copy(update={"attacker_role": matches[0]["attacker_role"]}))
            else:
                rejected_missing_role.append(item.entrypoint_id)
        if not recoverable_updates:
            suffix = ", ".join(rejected_missing_role[:8])
            return f"ERROR: Coverage updates omitted attacker_role and could not be matched uniquely. Entry points: {suffix}."
        if rejected_missing_role:
            data = data.model_copy(update={"updates": recoverable_updates})
        normalized_updates = []
        downgraded = 0
        for item in data.updates:
            row = item.model_dump()
            file_only = [ref for ref in item.evidence_refs if not _valid_ref(ref)]
            if file_only and item.status != "unresolved":
                row["status"] = "unresolved"
                row["rationale"] = (
                    item.rationale.rstrip()
                    + " [Coverage downgraded to unresolved: citation(s) lack line numbers: "
                    + ", ".join(file_only[:8]) + ".]"
                )[:2000]
                downgraded += 1
            normalized_updates.append(row)
        updated = apply_coverage_updates(
            worklist,
            normalized_updates,
            allowed_perspective=perspective,
            stage_id=stage_id,
        )
    except Exception as exc:
        return f"ERROR: Coverage update was rejected ({type(exc).__name__}: {exc})."
    _artifact_write(ctx, coverage_path, "wordpress_audit_coverage", json.dumps(updated, ensure_ascii=False, indent=2))
    downgrade_note = f" {downgraded} update(s) were conservatively left unresolved because citations lacked line numbers." if downgraded else ""
    correction_note = f" Corrected one-character ID typo(s) using matching source citations: {', '.join(corrections)}." if corrections else ""
    skipped_note = (
        f" Skipped {len(rejected_missing_role)} update(s) whose attacker_role was missing and ambiguous."
        if rejected_missing_role else ""
    )
    return f"SUCCESS: Recorded {len(data.updates)} agent-reported coverage update(s) for '{perspective}'.{correction_note}{downgrade_note}{skipped_note} This does not establish safety or vulnerability confirmation."


def _sink_summary(edges: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Pure helper retained for focused unit tests and source review."""
    return [row for row in edges if str(row.get("callee_name") or "").lower() in _SINKS]


def _fast_bundle_artifact_path(resource: str) -> str:
    return _path_for_resource(resource, _FAST_BUNDLES_JSON)


def _reviewed_entrypoint_ids(ctx: Any) -> set[str]:
    """Return entrypoint IDs that already have at least one recorded coverage review."""
    cov_text = _artifact_read(
        ctx, _path_for_resource(_resource(ctx), _COVERAGE_JSON), "wordpress_audit_coverage"
    )
    if not cov_text:
        return set()
    try:
        worklist = json.loads(cov_text)
    except (TypeError, ValueError):
        return set()
    reviewed: set[str] = set()
    for unit in worklist.get("units", []):
        if str(unit.get("status") or "") in {"reviewed_candidate", "reviewed_no_candidate"}:
            ep_id = str(unit.get("entrypoint_id") or "")
            if ep_id:
                reviewed.add(ep_id)
    return reviewed


def get_wordpress_fast_cluster_progress(ctx: Any | None = None) -> dict[str, Any]:
    """Return deterministic progress for the fast entrypoint-cluster audit queue."""
    ctx = ctx or current_run_context.get()
    if ctx is None or not getattr(ctx, "run_id", "") or not getattr(ctx, "db_path", ""):
        return {
            "status": "unknown",
            "total_clusters": 0,
            "priority_clusters": 0,
            "dispatched_count": 0,
            "pending_priority_count": None,
            "reviewed_entrypoint_count": 0,
        }
    resource = _resource(ctx)
    raw = _artifact_read(ctx, _fast_bundle_artifact_path(resource), "wordpress_fast_bundles")
    if not raw:
        return {
            "status": "unknown",
            "total_clusters": 0,
            "priority_clusters": 0,
            "dispatched_count": 0,
            "pending_priority_count": None,
            "reviewed_entrypoint_count": 0,
        }
    try:
        payload = json.loads(raw)
        clusters = [c for c in (payload.get("clusters") or []) if isinstance(c, dict)]
        dispatched = {int(i) for i in (payload.get("dispatched_clusters") or [])}
        reviewed_eps = _reviewed_entrypoint_ids(ctx)
        priority = [c for c in clusters if c.get("is_priority", True)]
        pending = []
        for cl in priority:
            idx = int(cl.get("cluster_index", -1))
            if idx in dispatched:
                continue
            ep_ids = [str(x) for x in (cl.get("entrypoint_ids") or []) if x]
            if ep_ids and all(eid in reviewed_eps for eid in ep_ids):
                continue
            pending.append(idx)
        return {
            "status": "complete" if not pending else "partial",
            "total_clusters": len(clusters),
            "priority_clusters": len(priority),
            "dispatched_count": len(dispatched),
            "pending_priority_count": len(pending),
            "next_cluster_index": pending[0] if pending else None,
            "reviewed_entrypoint_count": len(reviewed_eps),
        }
    except (TypeError, ValueError, KeyError):
        return {
            "status": "unknown",
            "total_clusters": 0,
            "priority_clusters": 0,
            "dispatched_count": 0,
            "pending_priority_count": None,
            "reviewed_entrypoint_count": 0,
        }


def get_wordpress_fast_audit_bundle(
    cluster_index: int | None = None,
    summary_only: bool = False,
) -> str:
    """Return a pre-extracted, risk-tiered WordPress entrypoint audit bundle with bounded PHP source.

    When `cluster_index` is omitted, automatically dispatches the next pending
    priority cluster (P0 -> P1 -> P2 -> orphan high-risk sinks) and records
    dispatch progress so the fast workflow advances cleanly with fresh context.
    """
    ctx = current_run_context.get()
    if ctx is None or not getattr(ctx, "run_id", "") or not getattr(ctx, "db_path", ""):
        return "ERROR: No active Mantis run context."
    resource = _resource(ctx)
    bundle_path = _fast_bundle_artifact_path(resource)
    raw = _artifact_read(ctx, bundle_path, "wordpress_fast_bundles")
    if not raw:
        return "NO_DATA: Fast WordPress audit bundles were not built. Fall back to get_wordpress_entrypoints and read_file."
    try:
        payload = json.loads(raw)
    except (TypeError, ValueError):
        return "ERROR: Saved fast WordPress audit bundles artifact is invalid JSON."

    clusters = [c for c in (payload.get("clusters") or []) if isinstance(c, dict)]
    dispatched = [int(i) for i in (payload.get("dispatched_clusters") or [])]
    dispatched_set = set(dispatched)
    reviewed_eps = _reviewed_entrypoint_ids(ctx)

    if summary_only:
        overview = {
            "plugin_name": payload.get("plugin_name", ""),
            "plugin_version": payload.get("plugin_version", ""),
            "stats": payload.get("stats", {}),
            "dispatched_clusters": sorted(dispatched_set),
            "clusters": [
                {
                    "cluster_index": c.get("cluster_index"),
                    "cluster_kind": c.get("cluster_kind"),
                    "priority_tier": c.get("priority_tier"),
                    "is_priority": c.get("is_priority", True),
                    "entrypoint_count": c.get("entrypoint_count", 0),
                    "status": (
                        "dispatched" if int(c.get("cluster_index", -1)) in dispatched_set
                        else "pending"
                    ),
                    "triggers": [
                        str(it.get("trigger") or it.get("ref") or "")[:90]
                        for it in (c.get("items") or [])[:6]
                    ],
                }
                for c in clusters
            ],
        }
        return wrap_untrusted_content(
            json.dumps(overview, ensure_ascii=False, indent=2)[:40_000],
            filename="wordpress_fast_audit_bundle_summary",
        )

    selected: dict[str, Any] | None = None
    if cluster_index is not None:
        try:
            want = int(cluster_index)
        except (TypeError, ValueError):
            return "ERROR: cluster_index must be a non-negative integer."
        for cl in clusters:
            if int(cl.get("cluster_index", -1)) == want:
                selected = cl
                break
        if selected is None:
            return f"ERROR: Cluster index {want} not found (valid range: 0..{max(0, len(clusters) - 1)})."
    else:
        locked_idx = getattr(ctx, "wp_fast_visit_cluster_index", None)
        if locked_idx is not None and getattr(ctx, "active_node", "") in (
            "wp_deep_auditor", "wordpress_deep_auditor",
        ):
            return (
                f"CLUSTER_ALREADY_DISPATCHED_THIS_VISIT: Cluster #{locked_idx} was already "
                "dispatched in this visit. Do NOT load a second cluster here—call "
                "report_findings (if you found concrete vulnerabilities) and "
                f"record_wordpress_audit_coverage for Cluster #{locked_idx}, then finish "
                "with your concise summary so wp_cluster_gate starts the next cluster in a fresh context."
            )
        for cl in clusters:
            if not cl.get("is_priority", True):
                continue
            idx = int(cl.get("cluster_index", -1))
            if idx in dispatched_set:
                continue
            ep_ids = [str(x) for x in (cl.get("entrypoint_ids") or []) if x]
            if ep_ids and all(eid in reviewed_eps for eid in ep_ids):
                continue
            selected = cl
            break
        if selected is None:
            return (
                "ALL_PRIORITY_CLUSTERS_COMPLETE: All priority entrypoint/sink clusters "
                f"({len(dispatched_set)}/{sum(1 for c in clusters if c.get('is_priority', True))}) "
                "have been dispatched. Conclude this stage now so reported findings proceed to review."
            )

    sel_idx = int(selected.get("cluster_index", 0))
    if cluster_index is None and hasattr(ctx, "wp_fast_visit_cluster_index"):
        ctx.wp_fast_visit_cluster_index = sel_idx
    if sel_idx not in dispatched_set:
        dispatched.append(sel_idx)
        payload["dispatched_clusters"] = sorted(set(dispatched))
        _artifact_write(
            ctx,
            bundle_path,
            "wordpress_fast_bundles",
            json.dumps(payload, ensure_ascii=False, indent=2),
        )

    remaining = sum(
        1
        for c in clusters
        if c.get("is_priority", True)
        and int(c.get("cluster_index", -1)) not in set(payload["dispatched_clusters"])
    )
    response_obj = {
        "plugin_name": payload.get("plugin_name", ""),
        "plugin_version": payload.get("plugin_version", ""),
        "cluster_index": sel_idx,
        "total_priority_clusters": sum(1 for c in clusters if c.get("is_priority", True)),
        "remaining_priority_clusters_after_this": remaining,
        "cluster_kind": selected.get("cluster_kind", "entrypoints"),
        "priority_tier": selected.get("priority_tier", ""),
        "entrypoint_count": selected.get("entrypoint_count", 0),
        "items": selected.get("items", []),
        "shared_callee_excerpts": selected.get("shared_callee_excerpts", {}),
        "audit_note": (
            "Bundle excerpts are bounded previews; follow any `[BUNDLE EXCERPT TRUNCATED ...]` "
            "marker or cross-file helper with read_file/get_function_boundary/find_callers before "
            "deciding safety or reporting a vulnerability."
        ),
    }
    return wrap_untrusted_content(
        json.dumps(response_obj, ensure_ascii=False, indent=2)[:42_000],
        filename=f"wordpress_fast_bundle_cluster_{sel_idx}",
    )

