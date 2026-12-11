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

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

from core.database import (
    read_artifact,
    read_artifacts_like,
    read_finding_evidence,
    read_findings,
    record_artifact,
)
from core.transcript import read_transcript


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
    return str(value or "").replace("|", "\\|").replace("\n", " ")[:500]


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
    return sorted(traces, key=lambda item: int(item.get("sequence", 0) or 0))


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


def _write_sidecar(path: Path, content: str) -> str:
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        return str(path)
    except OSError:
        return ""


def _timeline_rows(transcript_path: str) -> list[dict[str, Any]]:
    rows = read_transcript(transcript_path) if transcript_path else []
    out: list[dict[str, Any]] = []
    for index, row in enumerate(rows, 1):
        item = dict(row)
        item["sequence"] = int(item.get("sequence") or index)
        item.setdefault("timestamp", "")
        out.append(item)
    return sorted(out, key=lambda item: (str(item.get("recorded_at") or item.get("timestamp") or ""), int(item.get("sequence", 0))))


def _recovery_lines(rows: Iterable[dict[str, Any]]) -> list[str]:
    lines: list[str] = []
    for row in rows:
        if row.get("type") == "error":
            lines.append(
                f"- transcript #{row.get('sequence')}: `{row.get('name', 'error')}` "
                f"{_clip(row.get('text', ''), 500)}"
            )
    return lines


def export_run_artifacts(
    db_path: str,
    run_id: str,
    target: str,
    transcript_path: str = "",
) -> dict[str, str]:
    """Export a deterministic report, timeline, and cleanup report.

    The report is recorded as run-level artifacts and, when a transcript path
    was supplied, also written next to it as ordinary files.  All writes are
    best effort: a report failure must not change the audit result.
    """
    findings = read_findings(db_path, run_id=run_id)
    evidence = {int(row["finding_id"]): row for row in read_finding_evidence(db_path, run_id)}
    traces = _load_tool_traces(db_path, run_id)
    wordpress_histories = _load_wordpress_histories(db_path, run_id)
    timeline = _timeline_rows(transcript_path)

    evidence_by_finding: dict[int, dict[str, Any]] = {}
    for finding in findings:
        try:
            fid = int(finding.get("id"))
        except (TypeError, ValueError):
            continue
        evidence_by_finding[fid] = evidence.get(fid, {})

    timeline_jsonl = "\n".join(_json_line(row) for row in timeline)
    if timeline_jsonl:
        timeline_jsonl += "\n"
    cleanup_rows: list[dict[str, Any]] = []
    for trace in traces:
        before = trace.get("before") if isinstance(trace.get("before"), dict) else {}
        reset = before.get("reset") if isinstance(before.get("reset"), dict) else {}
        cleanup_rows.append({
            "sequence": trace.get("sequence"),
            "finding_id": trace.get("finding_id"),
            "tool": trace.get("tool"),
            "reset_mode": reset.get("mode", "not-recorded"),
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
        "## 先读结论：状态和证据是两条轴",
        "",
        "- `static_confirmed`：代码审查阶段确认了静态候选；它不等于已经通过 HTTP/WordPress 复现。",
        "- `dynamic_confirmed`：只有该 finding 自己的 evidence ledger 记录 `evidence_present`，才允许从 `static_confirmed` 升级。",
        "- `evidence_absent`：是证据账本状态，不是漏洞状态；它表示本次尝试没有捕获独立到达证据，不能把 finding 标成 `dynamic_confirmed`，也不能自动判定“已修复”。",
        "- `not_attempted`：没有真正执行攻击，通常应重试，而不是当成失败复现。",
        "",
        "状态转换：`candidate → static_confirmed → dynamic_confirmed`；动态尝试若为 `evidence_absent`，保持 `static_confirmed` 并记录原因。Patchstack triage 只读取同一份 evidence ledger。",
        "",
        "## Finding 与证据账本",
        "",
        "| ID | 严重性 | finding status | evidence state | 动态证据 | 退出码 | 原因 |",
        "|---:|---|---|---|---|---:|---|",
    ]
    for finding in findings:
        try:
            fid = int(finding.get("id"))
        except (TypeError, ValueError):
            fid = 0
        ev = evidence_by_finding.get(fid, {})
        state = ev.get("evidence_state", "not_attempted")
        present = "YES" if ev.get("reproduced") else "NO"
        report.append(
            f"| {fid or ''} | {_md_cell(finding.get('severity'))} | "
            f"`{_md_cell(finding.get('status'))}` | `{_md_cell(state)}` | {present} | "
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
            f"- evidence_state：`{ev.get('evidence_state', 'not_attempted')}`",
            f"- sink：`{ev.get('sink_symbol', '')}`",
            f"- command：`{_clip(ev.get('command', ''), 2000)}`",
            "- 原因/限制：",
            f"  {_clip(ev.get('reason', '没有该 finding 的独立运行证据。'), 3000)}",
        ])
        if ev.get("output"):
            report.extend(["- 原始工具输出：", "```text", _clip(ev["output"], 4000), "```"])
        report.append("")

    report.extend(["## 时间线与阶段复盘", ""])
    if timeline:
        for row in timeline:
            label = row.get("name") or row.get("type") or "event"
            if row.get("type") in ("stage_enter", "stage_exit"):
                detail = (
                    f"input={_clip(row.get('input', ''), 300)}; "
                    f"output={_clip(row.get('output', ''), 500)}; "
                    f"tool_calls={row.get('tool_calls', 0)}; "
                    f"errors={row.get('errors', [])}; recovered={row.get('recovered', False)}"
                )
            else:
                detail = row.get("text") or row.get("response") or row.get("args") or ""
            report.append(f"{row.get('sequence')}. `{row.get('node', '')}` **{label}**：{_clip(detail, 700)}")
    else:
        report.append("没有读取到 transcript；不能凭 console.log 推断完整阶段顺序。")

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
            wporg = payload.get("wordpress_org", {})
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
            report.append(
                f"  详情保存在 `{payload.get('artifact_paths', {}).get('markdown', 'workspace/kb/wordpress/plugin-history/')}` "
                f"（target `{history.get('resource') or 'run'}`）。"
            )
        report.append("外部公告仅作为历史线索；是否影响当前源码仍由源码路径和动态证据决定。")
    else:
        report.append("本次没有调用 WordPress 插件历史采集工具。")

    recovery = _recovery_lines(timeline)
    report.extend(["", "## 可恢复错误", ""])
    report.extend(recovery or ["本次 transcript 没有记录可恢复错误。"])
    report.extend([
        "",
        "## 机器可读产物",
        "",
        "- `workspace/timeline.jsonl`：按 transcript 顺序排列的事件。",
        "- `workspace/environment-cleanup.md`：每次动态工具调用的 reset、before/after 快照和警告。",
        "- `workspace/.structured/tool_trace/`：逐次工具调用的原始结构化追踪。",
        "- `workspace/.structured/evidence_<id>.json`：每个 finding 的证据账本条目。",
    ])
    report_text = "\n".join(report) + "\n"

    resource = ""  # run-level export; it must be visible to reporter and triage.
    record_artifact(db_path, run_id, "report", "workspace/review_packet-latest.md", report_text,
                    metadata={"resource": resource, "generated_by": "deterministic_export", "target": target})
    record_artifact(db_path, run_id, "timeline", "workspace/timeline.jsonl", timeline_jsonl,
                    metadata={"resource": resource, "generated_by": "deterministic_export", "target": target})
    record_artifact(db_path, run_id, "cleanup_report", "workspace/environment-cleanup.md", cleanup_text,
                    metadata={"resource": resource, "generated_by": "deterministic_export", "target": target})

    sidecars: dict[str, str] = {}
    if transcript_path:
        transcript = Path(transcript_path)
        sidecars["report"] = _write_sidecar(transcript.with_name("review-packet.md"), report_text)
        sidecars["timeline"] = _write_sidecar(transcript.with_name("timeline.jsonl"), timeline_jsonl)
        sidecars["cleanup"] = _write_sidecar(transcript.with_name("environment-cleanup.md"), cleanup_text)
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
    return {
        "report_artifact": "workspace/review_packet-latest.md",
        "timeline_artifact": "workspace/timeline.jsonl",
        "cleanup_artifact": "workspace/environment-cleanup.md",
        **{f"sidecar_{key}": value for key, value in sidecars.items() if value},
    }
