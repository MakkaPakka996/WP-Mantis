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

"""Two-run handoff from WordPress static findings to isolated verification.

The manifest is a pointer to findings in the knowledge database, not an
instruction file. Verification re-reads each finding from the source run and
copies it into a new run before any agent receives it.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import subprocess
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

MANIFEST_SCHEMA = "wp-mantis-verification-candidates/v1"
_SKIP_DIRS = {".git", ".hg", ".svn"}


class VerificationManifestError(ValueError):
    """A static-to-dynamic handoff is invalid or no longer matches its source."""


def require_readonly_runtime_target(snapshot: dict[str, Any]) -> None:
    """Fail closed unless the plugin tree is on a read-only runtime mount."""
    if not isinstance(snapshot, dict) or snapshot.get("read_only") is not True:
        mount = snapshot.get("mount_point") if isinstance(snapshot, dict) else None
        options = snapshot.get("mount_options") if isinstance(snapshot, dict) else None
        raise VerificationManifestError(
            "容器内插件目录必须位于只读挂载；拒绝在可写源码目录执行动态验证。"
            f" mount={mount or 'unknown'}, options={options or 'unknown'}"
        )


def build_verification_candidate_directive(
    *,
    priority: int,
    verification_finding_id: int,
    source_finding_id: int,
    description: str,
    base_url: str = "",
    source_execution_status: str = "completed",
) -> str:
    """Build the per-candidate instruction, including the reachable WP URL."""
    lines = [
        "WP-MANTIS DYNAMIC VERIFICATION TASK",
        f"Priority: {int(priority)}",
        f"Verification-run finding ID: #{int(verification_finding_id)}",
        f"Source static-run finding ID: #{int(source_finding_id)}",
    ]
    if str(source_execution_status or "completed").lower() != "completed":
        lines.append(
            "The source static run was partial. Validate this listed candidate only. "
            "Do not infer that unlisted entrypoints or coverage units were audited."
        )
    normalized_url = str(base_url or "").strip().rstrip("/")
    if normalized_url:
        parsed = urlparse(normalized_url)
        if (
            parsed.scheme not in {"http", "https"}
            or not parsed.netloc
            or any(ord(char) < 0x20 for char in normalized_url)
        ):
            raise ValueError("wordpress_base_url must be a valid http(s) URL without control characters")
        lines.append(
            f"WordPress test instance base URL: {normalized_url}. "
            "This URL is reachable from inside the configured verification container."
        )
    lines.extend([
        "The static finding is a hypothesis to test, not proof of exploitability. "
        "Use only the exact verification-run finding ID for the evidence tool. "
        "Do not edit the audited source. A clean reset is required before each test. "
        "When the read-only WordPress runtime oracle MU-plugin is enabled in the container, "
        "include the `X-Mantis-Nonce: $MANTIS_SENTINEL_NONCE` header ONLY on the final "
        "HTTP exploit/verification request (never on fixture-setup or control requests) and "
        "pass the target PHP function/method as `sink_symbol` so runtime hook telemetry can "
        "be correlated fail-closed without misattributing setup or benign upstream hooks. "
        "Never mint WordPress nonces via `wp_create_nonce()`, `wp_nonce_field()`, or "
        "`wp_nonce_url()` in WP-CLI/PHP; any required nonce must be fetched over real HTTP "
        "from a page or endpoint accessible to the claimed attacker role.",
        str(description or ""),
    ])
    return "\n".join(line for line in lines if line)


def _canonical_json(value: Any) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")


def fingerprint_source_tree(root: str | os.PathLike[str]) -> dict[str, Any]:
    """Hash every regular file under root, without following symlinks."""
    root_path = Path(root).resolve(strict=True)
    if not root_path.is_dir():
        raise VerificationManifestError(f"目标必须是源码目录：{root_path}")
    rows: list[dict[str, Any]] = []
    ignored_symlinks: list[str] = []
    for current, dirs, files in os.walk(root_path, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d not in _SKIP_DIRS)
        base = Path(current)
        for name in sorted(files):
            path = base / name
            rel = path.relative_to(root_path).as_posix()
            if path.is_symlink():
                ignored_symlinks.append(rel)
                continue
            try:
                if not path.is_file():
                    continue
                digest = hashlib.sha256()
                size = 0
                with path.open("rb") as stream:
                    for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                        digest.update(chunk)
                        size += len(chunk)
                rows.append({"path": rel, "sha256": digest.hexdigest(), "size": size})
            except OSError as exc:
                raise VerificationManifestError(f"无法固定源码文件 {rel}: {exc}") from exc
    rows.sort(key=lambda row: row["path"])
    digest = hashlib.sha256(_canonical_json(rows)).hexdigest()
    commit = ""
    dirty = None
    try:
        commit = subprocess.run(
            ["git", "-C", str(root_path), "rev-parse", "HEAD"],
            check=True, capture_output=True, text=True, timeout=5,
        ).stdout.strip()
        dirty = bool(subprocess.run(
            ["git", "-C", str(root_path), "status", "--porcelain"],
            check=True, capture_output=True, text=True, timeout=5,
        ).stdout.strip())
    except (OSError, subprocess.SubprocessError):
        pass
    return {
        "algorithm": "sha256-tree-v1",
        "sha256": digest,
        "file_count": len(rows),
        "files": rows,
        "ignored_symlinks": ignored_symlinks,
        "git_commit": commit,
        "git_dirty": dirty,
    }


def _candidate_priority_details(row: dict[str, Any]) -> tuple[int, int, int, int, int, str]:
    """Rank verification candidates by Patchstack high-yield class, attacker role, and severity.

    Ordering prioritizes unauthenticated/low-privilege high-impact classes
    (RCE, arbitrary file ops, SQLi, PHP Object Injection, privilege escalation,
    XSS, BAC/IDOR, CSRF, SSRF) ahead of low-yield noise (PHP 8 TypeError,
    open redirects, UI notice dismissals) and explicit admin-only paths, while
    retaining every static_confirmed candidate in the manifest.
    """
    title = str(row.get("title") or "").lower()
    desc = str(row.get("description") or "").lower()
    cwe = str(row.get("cwe") or "").lower()
    terms = (title + " " + cwe).replace("-", " ")
    full_terms = (title + " " + desc[:600] + " " + cwe).replace("-", " ")

    low_yield_markers = (
        "cwe 704", "cwe 457", "cwe 601", "cwe 116", "cwe 697",
        "typeerror", "illegal offset type", "undefined variable",
        "open redirect", "dismiss_notice", "xdismiss", "dismiss_xnotice",
        "track_form_view", "计数污染", "html 注入", "属性注入",
    )
    high_impact_markers = (
        "rce", "code execution", "command injection", "arbitrary file upload",
        "arbitrary upload", "arbitrary file delet", "arbitrary delet",
        "arbitrary file download", "arbitrary file read", "sql injection",
        "sqli", "deserialization", "php object injection", "unserialize",
        "lfi", "rfi", "file inclusion", "privilege escalation",
        "cwe 78", "cwe 89", "cwe 94", "cwe 98", "cwe 434", "cwe 502", "cwe 269",
        "任意文件", "sql 注入", "sql注入", "命令执行", "代码执行", "反序列化", "提权",
    )
    medium_impact_markers = (
        "xss", "cross site scripting", "ssrf", "file download", "csrf",
        "broken access control", "broken authentication", "idor",
        "arbitrary settings", "option overwrite", "shortcode execution",
        "cwe 79", "cwe 918", "cwe 352", "cwe 862", "cwe 863", "cwe 287", "cwe 306", "cwe 639",
        "越权", "未授权", "跨站脚本",
    )

    if any(term in terms for term in low_yield_markers):
        class_rank = 3
    elif any(term in terms for term in high_impact_markers):
        class_rank = 0
    elif any(term in terms for term in medium_impact_markers):
        class_rank = 1
    else:
        class_rank = 2

    # Strip victim-role phrases so "victim is unauthenticated" does not look like an unauth attacker.
    actor_text = (
        full_terms
        .replace("受害者为未认证", "")
        .replace("输出到未认证访客", "")
        .replace("victim is unauthenticated", "")
    )
    if any(tok in actor_text for tok in (
        "unauthenticated", "wp_ajax_nopriv_", "未认证", "匿名访客", "匿名提交", "匿名可控",
    )):
        role_rank = 0
    elif any(tok in actor_text for tok in (
        "subscriber", "customer", "订阅者", "任意已登录", "低权限用户",
    )):
        role_rank = 1
    elif any(tok in actor_text for tok in (
        "admin only", "administrator only", "manage_options 可", "仅管理员", "editor_or_higher",
    )) and "privilege escalation" not in terms and "提权" not in terms:
        role_rank = 3
    else:
        role_rank = 2

    if class_rank in (0, 1) and role_rank <= 2:
        bucket, bucket_label = 0, "patchstack_high_yield"
    elif class_rank == 2 and role_rank <= 2:
        bucket, bucket_label = 1, "standard"
    else:
        bucket, bucket_label = 2, "low_yield_or_admin_only"

    severity = {"critical": 0, "high": 1, "medium": 2, "low": 3}.get(
        str(row.get("severity") or "").lower(), 4
    )
    return bucket, class_rank, role_rank, severity, int(row.get("id") or 0), bucket_label


def _candidate_priority(row: dict[str, Any]) -> tuple[int, int, int, int, int]:
    bucket, class_rank, role_rank, severity, fid, _ = _candidate_priority_details(row)
    return bucket, class_rank, role_rank, severity, fid


_CWE_FAMILY_MAP: dict[str, str] = {
    "CWE-287": "auth_identity",
    "CWE-288": "auth_identity",
    "CWE-289": "auth_identity",
    "CWE-290": "auth_identity",
    "CWE-306": "auth_identity",
    "CWE-345": "auth_identity",
    "CWE-862": "authz_csrf",
    "CWE-863": "authz_csrf",
    "CWE-639": "authz_csrf",
    "CWE-284": "authz_csrf",
    "CWE-285": "authz_csrf",
    "CWE-352": "authz_csrf",
    "CWE-79": "xss",
    "CWE-80": "xss",
    "CWE-83": "xss",
    "CWE-89": "sqli",
    "CWE-943": "sqli",
    "CWE-434": "file_ops",
    "CWE-22": "file_ops",
    "CWE-73": "file_ops",
    "CWE-98": "file_ops",
    "CWE-200": "info_disclosure",
    "CWE-203": "info_disclosure",
    "CWE-204": "info_disclosure",
}

_WP_CLASS_METHOD_RE = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]*::[A-Za-z_][A-Za-z0-9_]*)\b")
_WP_AJAX_ACTION_RE = re.compile(r"\bwp_ajax_(?:nopriv_)?([A-Za-z0-9_-]{4,})\b", re.IGNORECASE)
_WP_CAMEL_OR_SNAKE_IDENT_RE = re.compile(
    r"\b(?:[a-z][a-z0-9]*[A-Z][A-Za-z0-9_]{2,}|[a-z][a-z0-9]{2,}_[a-z0-9_]{3,})\b"
)
_GENERIC_WP_IDENTIFIERS = frozenset({
    "wordpress", "wp_ajax", "wp_ajax_nopriv", "wp_options", "wp_postmeta", "wp_usermeta",
    "wp_posts", "wp_comments", "wp_users", "wp_die", "wp_mail", "wp_kses", "wp_kses_post",
    "wp_verify_nonce", "check_ajax_referer", "check_admin_referer", "current_user_can",
    "update_option", "add_option", "delete_option", "update_post_meta", "get_post_meta",
    "update_user_meta", "get_user_meta", "wp_delete_comment", "wp_delete_attachment",
    "wp_set_auth_cookie", "wp_localize_script", "move_uploaded_file", "wp_handle_upload",
    "do_shortcode", "maybe_unserialize", "esc_html", "esc_attr", "esc_url", "esc_url_raw",
    "sanitize_text_field", "admin_init", "manage_options", "edit_posts", "comment_post",
    "comment_author", "comment_author_email", "comment_author_url", "comment_type",
    "activation_key", "user_email", "user_login", "post_title", "post_meta", "user_meta",
    "remote_addr", "default_email", "client_id", "id_token", "error_description",
    "__construct", "init", "hooks", "start_el", "end_el", "render", "register", "setup",
    "config", "load", "run", "execute", "handle", "dispatch", "process", "callback",
})
_PHP_EXTS = (".php", ".phtml", ".inc")
_FRONTEND_CALLER_EXTS = (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".html", ".htm")


def _cwe_family(cwe: str) -> str:
    norm = str(cwe or "").strip().upper()
    return _CWE_FAMILY_MAP.get(norm, norm)


def _is_generic_symbol(sym: str) -> bool:
    norm = str(sym or "").strip().lower().lstrip("\\")
    if len(norm) < 4 or norm in _GENERIC_WP_IDENTIFIERS:
        return True
    tail = norm.rsplit("::", 1)[-1].rsplit(".", 1)[-1]
    return tail in _GENERIC_WP_IDENTIFIERS or tail.startswith("__")


def _extract_wp_root_cause_symbols(row: dict[str, Any]) -> set[str]:
    """Conservatively extract backend handler/action/method identifiers for cross-campaign dedup."""
    symbols: set[str] = set()
    for field in ("qualified_symbol", "target_symbol"):
        raw = str(row.get(field) or "").strip()
        if raw and not _is_generic_symbol(raw):
            norm = raw.lower().lstrip("\\")
            symbols.add(norm)
            tail = norm.rsplit("::", 1)[-1].rsplit(".", 1)[-1]
            if len(tail) >= 5 and not _is_generic_symbol(tail):
                symbols.add(tail)
    title = str(row.get("title") or "")
    for m in _WP_CLASS_METHOD_RE.finditer(title):
        cm = m.group(1).lower()
        if not _is_generic_symbol(cm):
            symbols.add(cm)
            method = cm.rsplit("::", 1)[-1]
            if len(method) >= 5 and not _is_generic_symbol(method):
                symbols.add(method)
    for m in _WP_AJAX_ACTION_RE.finditer(title):
        act = m.group(1).lower()
        if not _is_generic_symbol(act):
            symbols.add(act)
    for m in _WP_CAMEL_OR_SNAKE_IDENT_RE.finditer(title):
        ident = m.group(0).lower()
        if not _is_generic_symbol(ident) and not ident.startswith(("cwe_", "http_", "wp_ajax")):
            symbols.add(ident)
    return symbols


def _lines_strongly_overlap(a: set[int], b: set[int]) -> bool:
    """True when two finding line sets share substantial overlap (not one shared constructor line)."""
    if not a or not b:
        return False
    shared = a & b
    if not shared:
        return False
    smaller = min(len(a), len(b))
    if smaller == 1:
        return len(shared) == 1
    return len(shared) >= 2 and (len(shared) / smaller) >= 0.3


def _is_php_path(path: str) -> bool:
    return str(path or "").strip().lower().endswith(_PHP_EXTS)


def _is_frontend_caller_path(path: str) -> bool:
    return str(path or "").strip().lower().endswith(_FRONTEND_CALLER_EXTS)


def build_candidate_manifest(db_path: str, run_id: str, target_root: str, execution_status: str) -> dict[str, Any]:
    from core.database import read_findings

    root = str(Path(target_root).resolve(strict=True))
    source = fingerprint_source_tree(root)
    rows = read_findings(db_path, run_id=run_id)
    eligible = [
        row for row in rows
        if str(row.get("status") or "").lower() in {"static_confirmed", "viable"}
    ]
    eligible.sort(key=_candidate_priority)
    deduped_rows: list[dict[str, Any]] = []
    deduped_meta: list[dict[str, Any]] = []
    seen_exact: dict[tuple[Any, ...], int] = {}
    dedup_groups: dict[int, list[int]] = {}
    dedup_count = 0

    for row in eligible:
        canonical_fp = str(row.get("filepath") or "").strip().lower()
        cwe_norm = str(row.get("cwe") or "").strip().upper()
        cwe_fam = _cwe_family(cwe_norm)
        lines_list = sorted(
            int(x)
            for x in (row.get("line_numbers") or [])
            if isinstance(x, int) and not isinstance(x, bool)
        )
        lines_tuple = tuple(lines_list)
        lines_set = set(lines_list)
        sig_norm = str(row.get("signature") or "").strip().lower()
        title_norm = str(row.get("title") or "").strip().lower()
        symbols = _extract_wp_root_cause_symbols(row)

        dedup_key: tuple[Any, ...] | None = None
        if canonical_fp:
            if sig_norm and lines_tuple:
                dedup_key = ("sig_lines", canonical_fp, cwe_norm, lines_tuple, sig_norm)
            elif sig_norm and cwe_norm:
                dedup_key = ("sig", canonical_fp, cwe_norm, sig_norm)
            elif title_norm and lines_tuple:
                dedup_key = ("title_lines", canonical_fp, cwe_norm, lines_tuple, title_norm)

        rep_idx: int | None = None
        if dedup_key is not None and dedup_key in seen_exact:
            rep_idx = seen_exact[dedup_key]
        else:
            # Conservative cross-campaign deduplication (requires matching non-empty CWE family
            # AND at least one shared non-generic backend handler/action symbol):
            # 1) Same file + same CWE family + shared symbol + strong line overlap
            # 2) Frontend .js/.html caller finding + backend .php handler finding sharing
            #    the same CWE family and an explicit WordPress action/handler symbol.
            for idx, existing in enumerate(deduped_meta):
                if not cwe_fam or not existing["cwe_fam"] or cwe_fam != existing["cwe_fam"]:
                    continue
                shared_syms = symbols & existing["symbols"]
                if not shared_syms:
                    continue
                same_file = bool(canonical_fp and canonical_fp == existing["fp"])
                if same_file:
                    if _lines_strongly_overlap(lines_set, existing["lines"]):
                        rep_idx = idx
                        break
                elif (
                    (_is_frontend_caller_path(canonical_fp) and _is_php_path(existing["fp"]))
                    or (_is_php_path(canonical_fp) and _is_frontend_caller_path(existing["fp"]))
                ):
                    rep_idx = idx
                    break

        if rep_idx is not None:
            existing_row = deduped_rows[rep_idx]
            existing_fp = deduped_meta[rep_idx]["fp"]
            # Prefer a backend PHP finding over a frontend .js/.html caller finding as canonical
            # while preserving the stronger severity/priority observed across merged copies.
            if _is_php_path(canonical_fp) and _is_frontend_caller_path(existing_fp):
                old_id = int(existing_row["id"])
                merged_row = dict(row)
                sev_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3}
                if sev_rank.get(str(existing_row.get("severity") or "").lower(), 4) < sev_rank.get(
                    str(merged_row.get("severity") or "").lower(), 4
                ):
                    merged_row["severity"] = existing_row.get("severity")
                deduped_rows[rep_idx] = merged_row
                deduped_meta[rep_idx]["fp"] = canonical_fp
                deduped_meta[rep_idx]["lines"] = set(lines_set)
                deduped_meta[rep_idx]["symbols"] = set(symbols)
                dedup_groups.setdefault(rep_idx, []).append(old_id)
            else:
                dedup_groups.setdefault(rep_idx, []).append(int(row["id"]))
            dedup_count += 1
            continue

        idx = len(deduped_rows)
        if dedup_key is not None:
            seen_exact[dedup_key] = idx
        deduped_rows.append(row)
        deduped_meta.append({
            "fp": canonical_fp,
            "cwe_fam": cwe_fam,
            "lines": set(lines_set),
            "symbols": set(symbols),
        })

    # Re-sort after PHP canonical promotion so priority ordering remains deterministic.
    order = sorted(range(len(deduped_rows)), key=lambda i: _candidate_priority(deduped_rows[i]))
    ordered_rows = [deduped_rows[i] for i in order]
    ordered_groups = {
        new_pos: dedup_groups[old_idx]
        for new_pos, old_idx in enumerate(order)
        if old_idx in dedup_groups
    }
    deduped_rows = ordered_rows
    dedup_groups = ordered_groups

    candidates = []
    for rank, row in enumerate(deduped_rows, 1):
        _, class_rank, _, _, _, bucket_label = _candidate_priority_details(row)
        entry: dict[str, Any] = {
            "priority": rank,
            "priority_class": class_rank,
            "priority_bucket": bucket_label,
            "source_finding_id": int(row["id"]),
            "title": str(row.get("title") or ""),
            "severity": str(row.get("severity") or "UNKNOWN"),
            "filepath": str(row.get("filepath") or ""),
            "line_numbers": row.get("line_numbers") or [],
            "cwe": str(row.get("cwe") or ""),
            "entrypoint_ids": row.get("entrypoint_ids") or [],
            "status": str(row.get("status") or ""),
        }
        dup_ids = dedup_groups.get(rank - 1)
        if dup_ids:
            entry["deduplicated_source_ids"] = dup_ids
        candidates.append(entry)
    manifest: dict[str, Any] = {
        "schema": MANIFEST_SCHEMA,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "source_run_id": str(run_id),
        "source_execution_status": str(execution_status or "unknown"),
        "source_scope_status": (
            "complete" if str(execution_status or "unknown").lower() == "completed" else "partial"
        ),
        "target_root": root,
        "source_snapshot": source,
        "deduplicated_count": dedup_count,
        "candidates": candidates,
    }
    manifest["manifest_sha256"] = hashlib.sha256(_canonical_json(manifest)).hexdigest()
    return manifest


def manifest_output_path(transcript_path: str, db_path: str, run_id: str) -> Path:
    if transcript_path:
        return Path(transcript_path).expanduser().resolve().with_name("verification-candidates.json")
    db_parent = Path(db_path).expanduser().resolve().parent
    return db_parent / f"verification-candidates-{run_id}.json"


def write_candidate_manifest(
    db_path: str, run_id: str, target_root: str, transcript_path: str, execution_status: str
) -> tuple[dict[str, Any], str]:
    from core.database import record_artifact

    manifest = build_candidate_manifest(db_path, run_id, target_root, execution_status)
    destination = manifest_output_path(transcript_path, db_path, run_id)
    destination.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(manifest, ensure_ascii=False, indent=2) + "\n"
    fd, temp_name = tempfile.mkstemp(prefix=destination.name + ".", suffix=".tmp", dir=str(destination.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temp_name, destination)
    finally:
        try:
            os.unlink(temp_name)
        except FileNotFoundError:
            pass
    record_artifact(
        db_path, run_id, "wp_verification_candidates", "workspace/kb/wordpress/verification-candidates.json",
        payload, metadata={"generated_by": "deterministic_export", "target": str(Path(target_root).resolve())},
    )
    return manifest, str(destination)


def load_and_validate_manifest(path: str, target_root: str) -> dict[str, Any]:
    try:
        raw = json.loads(Path(path).expanduser().read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise VerificationManifestError(f"无法读取候选清单 {path}: {exc}") from exc
    if not isinstance(raw, dict) or raw.get("schema") != MANIFEST_SCHEMA:
        raise VerificationManifestError("候选清单 schema 缺失或版本不受支持。")
    claimed = str(raw.get("manifest_sha256") or "")
    unsigned = dict(raw)
    unsigned.pop("manifest_sha256", None)
    actual = hashlib.sha256(_canonical_json(unsigned)).hexdigest()
    if not claimed or not hmac.compare_digest(claimed, actual):
        raise VerificationManifestError("候选清单完整性校验失败。")
    expected_root = str(Path(target_root).resolve(strict=True))
    if expected_root != str(raw.get("target_root") or ""):
        raise VerificationManifestError(
            f"源码目录与静态运行不一致：清单固定为 {raw.get('target_root')}，当前为 {expected_root}。"
        )
    source_status = str(raw.get("source_execution_status") or "unknown").lower()
    if source_status not in {"completed", "failed", "paused"}:
        raise VerificationManifestError(
            "静态运行状态无效，动态验证只接受 completed、failed 或 paused 的候选清单。"
        )
    snapshot = raw.get("source_snapshot") or {}
    current = fingerprint_source_tree(expected_root)
    if snapshot.get("algorithm") != current.get("algorithm") or snapshot.get("sha256") != current.get("sha256"):
        raise VerificationManifestError("源码快照已变化；请重新运行静态审计生成新清单。")
    candidates = raw.get("candidates")
    if not isinstance(candidates, list) or not candidates:
        raise VerificationManifestError("静态报告没有可供动态验证的 static_confirmed 候选。")
    ids = [item.get("source_finding_id") for item in candidates if isinstance(item, dict)]
    if len(ids) != len(candidates) or any(not isinstance(fid, int) or fid <= 0 for fid in ids) or len(set(ids)) != len(ids):
        raise VerificationManifestError("候选清单中的 finding ID 无效或重复。")
    return raw


def _resolve_finding_file(target_root: str, row: dict[str, Any]) -> str:
    root = Path(target_root).resolve(strict=True)
    raw = Path(str(row.get("filepath") or ""))
    path = raw if raw.is_absolute() else root / raw
    resolved = path.resolve(strict=True)
    if root != resolved and root not in resolved.parents:
        raise VerificationManifestError(f"finding 路径超出固定源码目录：{row.get('filepath')}")
    if not resolved.is_file():
        raise VerificationManifestError(f"finding 对应源码文件不存在：{resolved}")
    return str(resolved)


def resolve_verification_source_db(
    db_path: str,
    manifest_path: str,
    manifest: dict[str, Any],
    explicit_source_db: str = "",
) -> str:
    """Resolve the static-run SQLite DB for ``--verify-manifest``.

    Precedence:
    1. Explicit ``--verification-source-db``.
    2. Current ``db_path`` if it already contains ``source_run_id`` findings.
    3. Sibling ``knowledge.db`` next to ``manifest_path`` if it contains ``source_run_id`` findings.
    4. Fallback to ``db_path`` (so callers get the standard error message).
    """
    if str(explicit_source_db or "").strip():
        return str(explicit_source_db).strip()
    from core.database import read_findings

    source_run = str(manifest.get("source_run_id") or "")
    if source_run and db_path and Path(db_path).expanduser().is_file():
        try:
            if read_findings(db_path, run_id=source_run):
                return db_path
        except Exception:
            pass
    if source_run and manifest_path:
        try:
            sibling = Path(manifest_path).expanduser().resolve().with_name("knowledge.db")
            if sibling.is_file() and read_findings(str(sibling), run_id=source_run):
                return str(sibling)
        except Exception:
            pass
    return db_path


def clone_manifest_findings(
    db_path: str,
    manifest: dict[str, Any],
    verification_run_id: str,
    *,
    source_db_path: str | None = None,
) -> list[dict[str, Any]]:
    """Rehydrate static candidates into an independent verification run.

    ``db_path`` is the destination database for the dynamic run.  Older callers
    kept the static and dynamic rows in one database, so the source database
    defaults to that destination for backwards compatibility.  A separate
    ``source_db_path`` lets ``--verify-manifest`` keep the two runs isolated.
    """
    from core.database import read_findings, record_artifact, write_findings

    source_run = str(manifest["source_run_id"])
    source_db = source_db_path or db_path
    source_rows = {
        int(row["id"]): row
        for row in read_findings(source_db, run_id=source_run)
        if row.get("id") is not None
    }
    if not source_rows:
        raise VerificationManifestError(
            f"在数据库 '{source_db}' 中未找到静态运行 {source_run} 的 finding 记录；"
            "请确认与清单同目录存在静态运行的 knowledge.db，或显式传入 --verification-source-db <静态 knowledge.db>。"
        )
    result: list[dict[str, Any]] = []
    for item in manifest["candidates"]:
        source_id = int(item["source_finding_id"])
        row = source_rows.get(source_id)
        if not row or str(row.get("status") or "").lower() not in {"static_confirmed", "viable"}:
            raise VerificationManifestError(f"静态 finding #{source_id} 不存在或已不再是可验证状态。")
        filepath = _resolve_finding_file(manifest["target_root"], row)
        rel_filepath = Path(filepath).relative_to(Path(manifest["target_root"]).resolve()).as_posix()
        clone = dict(row)
        clone.pop("id", None)
        clone["filepath"] = rel_filepath
        clone["status"] = "static_confirmed"
        clone["repro_status"] = "not_attempted"
        clone["repro_output"] = ""
        clone["repro_file_path"] = ""
        clone["run_command"] = ""
        clone["patch_status"] = "VERIFICATION_INCOMPLETE"
        clone["patch_diff"] = ""
        clone["entrypoint_ids"] = row.get("entrypoint_ids") or []
        clone["history_lead_ids"] = row.get("history_lead_ids") or []
        clone["reasoning"] = (
            f"Source static run {source_run}, finding #{source_id}; "
            "this verification row is a separate copy linked by the run mapping artifact."
        )
        write_findings(db_path, manifest["target_root"], [clone], run_id=verification_run_id, status="static_confirmed")
        candidates = read_findings(db_path, run_id=verification_run_id, filepath=rel_filepath)
        match = next((candidate for candidate in reversed(candidates)
                      if candidate.get("title") == row.get("title")
                      and (candidate.get("line_numbers") or []) == (row.get("line_numbers") or [])), None)
        if not match:
            raise VerificationManifestError(f"无法为静态 finding #{source_id} 建立独立验证记录。")
        result.append({
            **item,
            "source_finding_id": source_id,
            "verification_finding_id": int(match["id"]),
            "filepath": filepath,
            "description": str(row.get("description") or ""),
        })
    mapping = {
        "schema": "wp-mantis-verification-map/v1",
        "source_run_id": source_run,
        "verification_run_id": verification_run_id,
        "findings": [
            {"source_finding_id": row["source_finding_id"], "verification_finding_id": row["verification_finding_id"]}
            for row in result
        ],
    }
    record_artifact(db_path, verification_run_id, "wp_verification_map", "workspace/kb/wordpress/source-finding-map.json",
                    json.dumps(mapping, ensure_ascii=False, indent=2), metadata={"generated_by": "verification_harness"})
    # Carry over saved WordPress.org/advisory history snapshots from the static run
    # into the verification finalize campaign so Patchstack preflight and submission
    # packets retain plugin_snapshot (active installs, latest version, 3-year window).
    try:
        from core.database import read_artifacts_like

        finalize_resource = f"{Path(manifest['target_root']).resolve()}#wpverify-finalize"
        history_rows = read_artifacts_like(
            source_db,
            source_run,
            "workspace/kb/wordpress/plugin-history/%",
            artifact_type="wordpress_history",
        )
        for hrow in history_rows:
            hpath = str(hrow.get("filepath") or "").strip()
            hcontent = str(hrow.get("content") or "")
            if not hpath or not hcontent:
                continue
            try:
                hmeta = json.loads(hrow.get("metadata_json") or "{}")
                if not isinstance(hmeta, dict):
                    hmeta = {}
            except (TypeError, ValueError, json.JSONDecodeError):
                hmeta = {}
            hmeta["resource"] = finalize_resource
            hmeta["cloned_from_run_id"] = source_run
            record_artifact(
                db_path,
                verification_run_id,
                "wordpress_history",
                hpath,
                hcontent,
                metadata=hmeta,
            )
    except Exception:
        pass
    return result


def apply_verification_graph(raw_workflow: dict[str, Any]) -> dict[str, Any]:
    """Return the dedicated verify-only graph, never the static discovery graph."""
    from copy import deepcopy

    workflow = deepcopy(raw_workflow)
    workflow["nodes"] = [
        {
            "id": "wp_verification_dispatcher",
            "type": "classifier",
            "routes": ["candidate", "finalize"],
        },
        {
            "id": "reproducer",
            "type": "agent",
            "skill": "wordpress-reproducer",
            "on_enter_status": "static_confirmed",
            "output_key": "verdict",
            "output_schema": "ReproVerdict",
            "tools": [
                "run_sandbox_with_evidence", "get_findings", "get_evidence_ledger",
                "get_threat_model", "read_file", "list_files", "get_function_boundary",
                "find_symbol", "find_callers", "find_callees",
                "get_wordpress_entrypoints",
            ],
        },
        {"id": "repro_classifier", "type": "classifier", "routes": ["success"]},
        {
            "id": "chainer", "type": "agent", "skill": "wordpress-chainer",
            "tools": ["read_file", "get_findings", "get_evidence_ledger",
                      "get_wordpress_entrypoints", "get_threat_model", "record_exploit_chain"],
        },
        {
            "id": "calibrator", "type": "agent", "skill": "wordpress-calibrator",
            "output_schema": "FindingCalibration",
            "tools": ["score_risk", "calibrate_finding", "get_findings", "get_evidence_ledger",
                      "get_wordpress_entrypoints", "get_threat_model", "read_file", "write_file"],
        },
        {
            "id": "wp_patchstack_focus", "type": "agent", "skill": "wordpress-patchstack-focus",
            "tools": ["get_findings", "get_evidence_ledger", "record_wordpress_policy_decisions"],
        },
        {
            "id": "wp_patchstack_triage", "type": "agent", "skill": "wordpress-patchstack-triage",
            "tools": ["read_file", "write_file", "get_findings", "get_evidence_ledger", "get_plan",
                      "get_threat_model", "get_wordpress_policy_decisions"],
        },
        {
            "id": "reporter", "type": "agent", "skill": "wordpress-reporter",
            "tools": ["read_file", "get_findings", "get_evidence_ledger", "get_plan",
                      "get_threat_model", "get_summary", "generate_report", "get_wordpress_entrypoints",
                      "get_wordpress_path_candidates", "get_wordpress_audit_coverage",
                      "get_wordpress_policy_decisions"],
        },
    ]
    workflow["edges"] = [
        {"from": "START", "to": "wp_verification_dispatcher"},
        {"from": "wp_verification_dispatcher", "to": "reproducer", "on": "candidate"},
        {"from": "wp_verification_dispatcher", "to": "wp_patchstack_focus", "on": "finalize"},
        {"from": "wp_verification_dispatcher", "to": "reporter", "on": "__DEFAULT__"},
        {"from": "reproducer", "to": "repro_classifier"},
        {"from": "repro_classifier", "to": "chainer", "on": "success"},
        {"from": "repro_classifier", "to": "calibrator", "on": "__DEFAULT__"},
        {"from": "chainer", "to": "calibrator"},
        {"from": "calibrator", "to": "reporter"},
        {"from": "wp_patchstack_focus", "to": "wp_patchstack_triage"},
        {"from": "wp_patchstack_triage", "to": "reporter"},
    ]
    return workflow

