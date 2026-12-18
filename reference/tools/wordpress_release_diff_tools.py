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

"""Fetch pinned WordPress.org release tags and create source-only diffs."""

from __future__ import annotations

import difflib
import hashlib
import json
import logging
import os
import re
import shutil
import stat
import subprocess
import tempfile
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import quote

from core.context import current_run_context
from core.database import read_artifact, read_artifacts_like, record_artifact
from core.llm_gateway import safe_markdown_fence, wrap_untrusted_content
from core.paths import resolve_db_path

logger = logging.getLogger(__name__)

_SLUG_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,98}[a-z0-9])?$")
_VERSION_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.+_!~-]{0,63}$")
_ADVISORY_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
_TEXT_SUFFIXES = {
    ".php", ".phtml", ".inc", ".js", ".jsx", ".ts", ".tsx", ".html", ".htm",
    ".css", ".scss", ".json", ".xml", ".yml", ".yaml", ".twig", ".mustache",
}
_SVN_TIMEOUT_SECONDS = 90
_MAX_FILES = 5000
_MAX_SNAPSHOT_BYTES = 96 * 1024 * 1024
_MAX_DIFF_FILE_BYTES = 2 * 1024 * 1024
_MAX_STORED_DIFF_CHARS = 180_000
_MAX_RETURN_DIFF_CHARS = 36_000
_MAX_DIFF_PAIRS_PER_CAMPAIGN = 5


class _SnapshotLimitExceeded(Exception):
    pass


def _svn_run(args: list[str], cwd: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        args,
        cwd=cwd,
        capture_output=True,
        text=True,
        timeout=_SVN_TIMEOUT_SECONDS,
        check=False,
    )


def _export_tag(slug: str, version: str, destination: Path, cwd: Path) -> dict[str, Any]:
    if shutil.which("svn") is None:
        return {"status": "svn_unavailable"}
    encoded_version = quote(version, safe=".-_~")
    url = f"https://plugins.svn.wordpress.org/{slug}/tags/{encoded_version}"
    try:
        info = _svn_run(["svn", "info", "--xml", "--non-interactive", "--revision", "HEAD", url], cwd)
    except subprocess.TimeoutExpired:
        return {"status": "svn_timeout", "url": url}
    except OSError as exc:
        return {"status": "svn_error", "error_type": type(exc).__name__, "url": url}
    if info.returncode != 0:
        return {"status": "tag_unavailable", "url": url}
    try:
        entry = ET.fromstring(info.stdout).find(".//entry")
        revision = str(entry.attrib["revision"]) if entry is not None else ""
    except (ET.ParseError, KeyError, TypeError):
        revision = ""
    if not revision.isdigit():
        return {"status": "invalid_svn_info", "url": url}

    pinned_url = f"{url}@{revision}"
    try:
        exported = _svn_run(
            [
                "svn", "export", "--quiet", "--non-interactive", "--ignore-externals",
                "--revision", revision, pinned_url, str(destination),
            ],
            cwd,
        )
    except subprocess.TimeoutExpired:
        return {"status": "svn_timeout", "url": url, "revision": revision}
    except OSError as exc:
        return {"status": "svn_error", "error_type": type(exc).__name__, "url": url, "revision": revision}
    if exported.returncode != 0:
        return {"status": "export_failed", "url": url, "revision": revision}
    return {"status": "exported", "url": url, "revision": revision}


def _index_snapshot(root: Path) -> tuple[dict[str, dict[str, Any]], str, int, int]:
    files: dict[str, dict[str, Any]] = {}
    total_bytes = 0
    tree_hash = hashlib.sha256()
    skipped_symlinks = 0
    for current, directories, names in os.walk(root, followlinks=False):
        current_path = Path(current)
        safe_directories: list[str] = []
        for name in sorted(directories):
            path = current_path / name
            if path.is_symlink():
                skipped_symlinks += 1
            else:
                safe_directories.append(name)
        directories[:] = safe_directories
        for name in sorted(names):
            path = current_path / name
            if path.is_symlink():
                skipped_symlinks += 1
                continue
            try:
                details = path.stat(follow_symlinks=False)
            except OSError:
                continue
            if not stat.S_ISREG(details.st_mode):
                continue
            relative = path.relative_to(root).as_posix()
            total_bytes += details.st_size
            if len(files) >= _MAX_FILES or total_bytes > _MAX_SNAPSHOT_BYTES:
                raise _SnapshotLimitExceeded
            digest = hashlib.sha256()
            with path.open("rb") as stream:
                for block in iter(lambda: stream.read(1024 * 1024), b""):
                    digest.update(block)
            file_hash = digest.hexdigest()
            files[relative] = {"path": path, "sha256": file_hash, "size": details.st_size}
            tree_hash.update(relative.encode("utf-8", "replace"))
            tree_hash.update(b"\0")
            tree_hash.update(file_hash.encode("ascii"))
            tree_hash.update(b"\n")
    return files, tree_hash.hexdigest(), total_bytes, skipped_symlinks


def _read_text_file(record: dict[str, Any]) -> list[str] | None:
    if record["size"] > _MAX_DIFF_FILE_BYTES:
        return None
    try:
        data = Path(record["path"]).read_bytes()
    except OSError:
        return None
    if b"\0" in data:
        return None
    try:
        return data.decode("utf-8").splitlines(keepends=True)
    except UnicodeDecodeError:
        return data.decode("utf-8", errors="replace").splitlines(keepends=True)


def _build_diff(
    before: dict[str, dict[str, Any]],
    after: dict[str, dict[str, Any]],
    from_version: str,
    to_version: str,
) -> tuple[str, list[str], list[str], bool]:
    all_changed = sorted(
        path for path in set(before) | set(after)
        if before.get(path, {}).get("sha256") != after.get(path, {}).get("sha256")
    )
    code_paths: list[str] = []
    chunks: list[str] = []
    length = 0
    truncated = False
    for relative in all_changed:
        if Path(relative).suffix.lower() not in _TEXT_SUFFIXES:
            continue
        old_lines = _read_text_file(before[relative]) if relative in before else []
        new_lines = _read_text_file(after[relative]) if relative in after else []
        if old_lines is None or new_lines is None:
            continue
        chunk = "".join(
            difflib.unified_diff(
                old_lines,
                new_lines,
                fromfile=f"a/{from_version}/{relative}" if relative in before else "/dev/null",
                tofile=f"b/{to_version}/{relative}" if relative in after else "/dev/null",
                lineterm="\n",
            )
        )
        if not chunk:
            continue
        code_paths.append(relative)
        remaining = _MAX_STORED_DIFF_CHARS - length
        if len(chunk) > remaining:
            chunks.append(chunk[:max(0, remaining)])
            truncated = True
            break
        chunks.append(chunk)
        length += len(chunk)
    return "".join(chunks), all_changed, code_paths, truncated


def _record_result(ctx: Any, result: dict[str, Any]) -> None:
    resource = str(getattr(ctx, "artifact_resource", "") or getattr(ctx, "target_file", "") or "")
    resource_id = hashlib.sha256(resource.encode("utf-8", "replace")).hexdigest()[:12]
    paths = _artifact_paths(result["plugin_slug"], resource_id, result["from_version"], result["to_version"])
    result["artifact_paths"] = paths
    metadata = {
        "resource": resource,
        "snapshot_id": getattr(ctx, "snapshot_id", ""),
        "plugin_slug": result["plugin_slug"],
        "from_version": result["from_version"],
        "to_version": result["to_version"],
    }
    json_text = json.dumps(result, ensure_ascii=False, indent=2, sort_keys=True)
    diff = str(result.get("diff") or "")
    markdown = "\n".join([
        "# WordPress 插件发行版源码差异",
        "",
        f"- 插件：`{result['plugin_slug']}`",
        f"- 比较：`{result['from_version']}` → `{result['to_version']}`",
        f"- 状态：`{result['status']}`",
        f"- 来源修订：`{result.get('from_revision', '未知')}` → `{result.get('to_revision', '未知')}`",
        f"- 快照 SHA-256：`{result.get('from_tree_sha256', '未知')}` → `{result.get('to_tree_sha256', '未知')}`",
        f"- 变化文件数：{result.get('changed_path_count', len(result.get('changed_paths', [])))}；"
        f"代码文本 diff 文件数：{result.get('diff_path_count', len(result.get('diff_paths', [])))}",
        "",
        "源码来自公开 WordPress.org SVN tag；本工具只生成差异，不判定漏洞是否存在或已修复。",
        "",
        safe_markdown_fence(diff, lang="diff") if diff else "没有可展示的文本代码差异。",
        "",
    ])
    db_path = resolve_db_path(ctx.db_path)
    record_artifact(db_path, ctx.run_id, "wordpress_release_diff", result["artifact_paths"]["json"], json_text, metadata=metadata)
    record_artifact(db_path, ctx.run_id, "wordpress_release_diff", result["artifact_paths"]["markdown"], markdown, metadata=metadata)


def _artifact_paths(slug: str, resource_id: str, from_version: str, to_version: str) -> dict[str, str]:
    pair_id = hashlib.sha256(f"{slug}|{from_version}|{to_version}".encode("utf-8")).hexdigest()[:12]
    base = f"workspace/kb/wordpress/release-diffs/{slug}-{resource_id}-{pair_id}"
    return {"json": f"{base}.json", "markdown": f"{base}.md"}


def _diff_response(result: dict[str, Any], *, cached: bool = False) -> str:
    returned = dict(result)
    if cached:
        returned["artifact_saved"] = True
    returned["diff"] = str(returned.get("diff") or "")[:_MAX_RETURN_DIFF_CHARS]
    if len(str(result.get("diff") or "")) > _MAX_RETURN_DIFF_CHARS:
        returned["response_diff_truncated"] = True
    prefix = "已复用已保存的" if cached else "已生成"
    artifact_path = (
        result.get("artifact_paths", {}).get("markdown", "未能保存")
        if returned.get("artifact_saved", False)
        else "保存失败"
    )
    return (
        f"{prefix} WordPress.org 发行版源码 diff，状态：{result.get('status', 'unknown')}。"
        f"工件：{artifact_path}。"
        "源码快照只在临时目录中处理并清理；diff 是待分析证据，不是漏洞判定。\n"
        + wrap_untrusted_content(
            json.dumps(returned, ensure_ascii=False, indent=2, sort_keys=True),
            filename="wordpress_release_diff",
        )
    )


def collect_wordpress_release_diff(plugin_slug: str, advisory_id: str) -> str:
    """Diff the saved advisory's affected/fixed WordPress.org tags, never arbitrary paths."""
    ctx = current_run_context.get()
    if ctx is None or not getattr(ctx, "run_id", ""):
        return "ERROR: No active Mantis run context."
    slug = str(plugin_slug or "").strip().lower()
    advisory_id = str(advisory_id or "").strip()
    if not _SLUG_RE.fullmatch(slug):
        return "ERROR: plugin_slug must be a lowercase WordPress.org plugin slug."
    if not _ADVISORY_ID_RE.fullmatch(advisory_id):
        return "ERROR: advisory_id contains unsupported characters."
    resource = str(getattr(ctx, "artifact_resource", "") or getattr(ctx, "target_file", "") or "")
    resource_id = hashlib.sha256(resource.encode("utf-8", "replace")).hexdigest()[:12]
    history_path = f"workspace/kb/wordpress/plugin-history/{slug}-{resource_id}.json"
    try:
        history_text = read_artifact(
            resolve_db_path(ctx.db_path),
            filepath=history_path,
            run_id=ctx.run_id,
            resource=resource,
        )
        history = json.loads(history_text) if history_text else None
    except (OSError, ValueError, TypeError, json.JSONDecodeError):
        history = None
    if not isinstance(history, dict) or history.get("plugin_slug") != slug:
        return "ERROR: Saved history artifact is unavailable; run collect_wordpress_plugin_history first."
    wpscan = history.get("wpscan", {})
    rows = wpscan.get("advisories", []) if isinstance(wpscan, dict) else []
    advisory = next(
        (row for row in rows if isinstance(row, dict) and str(row.get("id", "")) == advisory_id),
        None,
    )
    pair = advisory.get("release_diff_candidate") if isinstance(advisory, dict) else None
    if not isinstance(pair, dict):
        return "INFO: This advisory has no reliable published affected/fixed tag pair; no source diff was guessed."
    from_version = str(pair.get("from_version") or "").strip()
    to_version = str(pair.get("to_version") or "").strip()
    if not _VERSION_RE.fullmatch(from_version) or not _VERSION_RE.fullmatch(to_version):
        return "ERROR: Saved advisory contains unsupported release version values."
    if from_version == to_version:
        return "ERROR: from_version and to_version must be different releases."

    db_path = resolve_db_path(ctx.db_path)
    resource_id = hashlib.sha256(resource.encode("utf-8", "replace")).hexdigest()[:12]
    artifact_paths = _artifact_paths(slug, resource_id, from_version, to_version)
    cached_text = read_artifact(
        db_path,
        filepath=artifact_paths["json"],
        run_id=ctx.run_id,
        resource=resource,
    )
    if cached_text:
        try:
            cached_result = json.loads(cached_text)
        except (TypeError, ValueError, json.JSONDecodeError):
            cached_result = None
        if isinstance(cached_result, dict):
            return _diff_response(cached_result, cached=True)

    existing_diffs = read_artifacts_like(
        db_path,
        ctx.run_id,
        "workspace/kb/wordpress/release-diffs/%.json",
        artifact_type="wordpress_release_diff",
    )
    resource_diff_count = 0
    for row in existing_diffs:
        try:
            metadata = json.loads(row.get("metadata_json") or "{}")
        except (TypeError, ValueError, json.JSONDecodeError):
            metadata = {}
        if str(metadata.get("resource") or "") == resource:
            resource_diff_count += 1
    if resource_diff_count >= _MAX_DIFF_PAIRS_PER_CAMPAIGN:
        return (
            f"INFO: This campaign has reached its {_MAX_DIFF_PAIRS_PER_CAMPAIGN}-pair release-diff limit. "
            "Record this advisory pair as deferred; no additional source was downloaded."
        )

    now = datetime.now(timezone.utc).isoformat()
    base_result: dict[str, Any] = {
        "schema_version": 1,
        "plugin_slug": slug,
        "from_version": from_version,
        "to_version": to_version,
        "advisory_id": advisory_id,
        "advisory_ids": [],
        "pair_confidence": pair.get("confidence", "unknown"),
        "pair_note": pair.get("note", ""),
        "collected_at": now,
        "source": "WordPress.org SVN release tags",
        "status": "source_error",
        "diff": "",
        "changed_paths": [],
        "diff_paths": [],
        "diff_truncated": False,
    }
    try:
        with tempfile.TemporaryDirectory(prefix="wp-mantis-release-diff-") as temp:
            temp_root = Path(temp)
            from_root = temp_root / "from"
            to_root = temp_root / "to"
            before_info = _export_tag(slug, from_version, from_root, temp_root)
            after_info = _export_tag(slug, to_version, to_root, temp_root)
            base_result["from_source"] = before_info
            base_result["to_source"] = after_info
            if before_info.get("status") != "exported" or after_info.get("status") != "exported":
                base_result["status"] = "source_unavailable"
            else:
                before, before_hash, before_bytes, before_symlinks = _index_snapshot(from_root)
                after, after_hash, after_bytes, after_symlinks = _index_snapshot(to_root)
                diff, changed_paths, diff_paths, truncated = _build_diff(
                    before, after, from_version, to_version
                )
                base_result.update(
                    status=("diff_ready" if diff else "no_changes" if not changed_paths else "no_text_code_diff"),
                    from_revision=before_info["revision"],
                    to_revision=after_info["revision"],
                    from_tree_sha256=before_hash,
                    to_tree_sha256=after_hash,
                    from_file_count=len(before),
                    to_file_count=len(after),
                    from_total_bytes=before_bytes,
                    to_total_bytes=after_bytes,
                    skipped_symlink_count=before_symlinks + after_symlinks,
                    changed_paths=changed_paths[:500],
                    diff_paths=diff_paths[:500],
                    changed_path_count=len(changed_paths),
                    diff_path_count=len(diff_paths),
                    diff=diff,
                    diff_truncated=truncated,
                )
    except _SnapshotLimitExceeded:
        base_result["status"] = "snapshot_limit_exceeded"
    except (OSError, ValueError, ET.ParseError) as exc:
        logger.info("WordPress release diff collection failed (%s).", type(exc).__name__)
        base_result["status"] = "collection_error"
        base_result["error_type"] = type(exc).__name__

    if isinstance(wpscan, dict):
        for candidate in wpscan.get("release_diff_candidates", []):
            if (
                isinstance(candidate, dict)
                and candidate.get("from_version") == from_version
                and candidate.get("to_version") == to_version
            ):
                base_result["advisory_ids"] = candidate.get("advisory_ids", [])
                break

    try:
        _record_result(ctx, base_result)
        base_result["artifact_saved"] = True
    except Exception as exc:
        logger.warning("Could not persist WordPress release diff artifact (%s).", type(exc).__name__)
        base_result["artifact_saved"] = False
    return _diff_response(base_result)
