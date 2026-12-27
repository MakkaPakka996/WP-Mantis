#!/usr/bin/env python3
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

"""Pre-audit WordPress target screener aligned with Patchstack 2026 rules & AXP precedent library.

Read-only helper that ranks candidate WordPress plugin checkouts BEFORE spending
Stage 1 / Stage 2 LLM budget, combining:
  1. Local PHP low-privilege attack-surface & high-AXP sink density
     (wp_ajax_nopriv_, public REST routes, shortcodes, unserialize, file ops,
     raw $wpdb calls, privilege/option writes, raw request echo).
  2. Local Nov-Dec 2026 Patchstack positive-AXP case library lookup
     (prior report density and captured active_vdp / no_vdp badge snapshot).
  3. Optional live WordPress.org Plugin Info API lookup (--wporg) to check
     active installs tier (100-999 vs >=1,000), latest stable version match,
     and the 3-year maintenance window.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

_REF_ROOT = Path(__file__).resolve().parents[1]
_CASES_PATH = _REF_ROOT / "data" / "patchstack_points_library" / "cases.jsonl"

_SKIP_DIRS = {".git", ".hg", ".svn", "node_modules", "vendor", "tests", "test"}

_PATTERNS: dict[str, re.Pattern[str]] = {
    "ajax_nopriv": re.compile(r"""['"]wp_ajax_nopriv_[^'"]+['"]"""),
    "ajax_auth": re.compile(r"""['"]wp_ajax_(?!nopriv_)[^'"]+['"]"""),
    "admin_post_nopriv": re.compile(r"""['"]admin_post_nopriv_[^'"]+['"]"""),
    "rest_routes": re.compile(r"\bregister_rest_route\s*\("),
    "rest_public_perm": re.compile(r"""['"]permission_callback['"]\s*=>\s*['"]__return_true['"]"""),
    "shortcodes": re.compile(r"\badd_shortcode\s*\("),
    "unserialize_sinks": re.compile(r"\b(?:maybe_)?unserialize\s*\("),
    "file_write_delete_sinks": re.compile(
        r"\b(?:move_uploaded_file|wp_handle_upload|unlink|wp_delete_file|file_put_contents)\s*\("
    ),
    "file_read_include_sinks": re.compile(
        r"\b(?:file_get_contents|readfile|include|include_once|require|require_once)\s*\([^;\n]*\$_(?:GET|POST|REQUEST|COOKIE)"
    ),
    "privesc_option_sinks": re.compile(
        r"\b(?:wp_update_user|set_role|update_user_meta|wp_set_auth_cookie|update_option)\s*\("
    ),
    "raw_echo_input": re.compile(
        r"\b(?:echo|print)\b[^;\n]*\$_(?:GET|POST|REQUEST|SERVER\s*\[\s*['\"](?:REQUEST_URI|PHP_SELF|QUERY_STRING)['\"])"
    ),
    "unescaped_attr_template_tags": re.compile(
        r"""\b(?:alt|title|value|placeholder|data-[a-z0-9_-]+)\s*=\s*"[^"]*<\?(?:php\s+|=)(?![^?]*\b(?:esc_attr|esc_url|esc_html|absint|intval|wp_json_encode|checked|selected|esc_attr__|esc_attr_e|esc_html__|esc_html_e|__|_e|_x|_ex)\b)[^?]+\?>""",
        re.IGNORECASE,
    ),
    "frontend_nonce_mint": re.compile(r"\bwp_create_nonce\s*\("),
    "soft_nonce_checks": re.compile(
        r"(?m)^[ \t]*check_ajax_referer\s*\([^;\n]*,\s*(?:false|0)\s*\)\s*;",
        re.IGNORECASE,
    ),
    "do_shortcode_sinks": re.compile(r"\bdo_shortcode\s*\("),
    "block_render_callbacks": re.compile(r"\bregister_block_type(?:_from_metadata)?\s*\([^;]{0,400}render_callback", re.DOTALL),
    "critical_option_writes": re.compile(
        r"\b(?:update_option|update_site_option)\s*\(\s*(?:\$[A-Za-z_][A-Za-z0-9_]*|['\"](?:users_can_register|default_role|admin_email|siteurl|home|active_plugins)['\"])",
        re.IGNORECASE,
    ),
}

_ENTRY_KEYS_AFFECTED_BY_DEAD_ABSTRACT = (
    "ajax_nopriv",
    "ajax_auth",
    "admin_post_nopriv",
    "rest_routes",
    "rest_public_perm",
)
_CLASS_DECL_RE = re.compile(
    r"\b(abstract\s+)?class\s+([A-Za-z_][A-Za-z0-9_]*)(?:\s+extends\s+([\\A-Za-z0-9_]+))?",
    re.IGNORECASE,
)
_WPDB_CALL_RE = re.compile(r"\$wpdb->(?:query|get_results|get_var|get_row|get_col)\s*\(")
_SAFE_WPDB_PROPS_RE = re.compile(
    r"\$wpdb->(?:prefix|base_prefix|posts|postmeta|options|users|usermeta|terms|term_relationships|term_taxonomy|comments|commentmeta|blogs|sitemeta)\b"
)
_SAFE_INT_CAST_RE = re.compile(r"\b(?:intval|absint)\s*\([^()]*\)|\(\s*int\s*\)\s*\$[A-Za-z_][A-Za-z0-9_]*")
_PHP_VAR_RE = re.compile(r"\$[A-Za-z_][A-Za-z0-9_]*")
_AJAX_AUTH_REG_RE = re.compile(
    r"""add_action\s*\(\s*['"]wp_ajax_(?!nopriv_)([^'"]+)['"]\s*,\s*(?:['"]([^'"]+)['"]|(?:array\s*\(|\[)\s*[^,\]]+,\s*['"]([^'"]+)['"]\s*(?:\)|\]))""",
    re.IGNORECASE,
)
_FUNC_DEF_RE = re.compile(r"\bfunction\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(", re.IGNORECASE)
_CAP_GUARD_RE = re.compile(
    r"\b(?:current_user_can|current_user_can_for_blog|user_can|is_super_admin)\s*\(",
    re.IGNORECASE,
)
_JS_CONTENT_TYPE_RE = re.compile(r"content-type\s*:\s*(?:application|text)/javascript", re.IGNORECASE)
_JSONP_ECHO_RE = re.compile(r"\becho\b[^;\n]*\$_(?:GET|POST|REQUEST)\b", re.IGNORECASE)
_FILE_CONSTRAINT_RE = re.compile(r"\b(?:upload_mimes|sanitize_file_name|basename)\b", re.IGNORECASE)

_COMPANION_ECOSYSTEM_TAGS = (
    "buddypress",
    "woocommerce",
    "elementor",
    "bbpress",
    "learndash",
    "memberpress",
    "paid-memberships-pro",
    "easy-digital-downloads",
    "gravityforms",
    "contact-form-7",
)


def load_axp_cases(cases_path: Path = _CASES_PATH) -> list[dict[str, Any]]:
    """Load unique Patchstack positive-AXP case records from the local library."""
    if not cases_path.is_file():
        return []
    rows: list[dict[str, Any]] = []
    with cases_path.open("r", encoding="utf-8") as handle:
        for line in handle:
            if line.strip():
                try:
                    item = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if isinstance(item, dict):
                    rows.append(item)
    return rows


def summarize_axp_library(cases: list[dict[str, Any]]) -> dict[str, Any]:
    """Produce high-level statistics from the local positive-AXP library."""
    by_vdp: Counter[str] = Counter()
    by_role: Counter[str] = Counter()
    by_type_role: Counter[tuple[str, str]] = Counter()
    axp_values: dict[tuple[str, str], list[float]] = defaultdict(list)
    by_vdp_type_role: dict[str, Counter[tuple[str, str]]] = defaultdict(Counter)

    for case in cases:
        observations = case.get("observations") or []
        if not observations:
            continue
        obs = observations[-1]
        vdp = str(obs.get("observed_vdp_status") or "unknown")
        role = str(obs.get("required_privilege") or "unknown")
        vtype = str(obs.get("normalized_vulnerability_class") or obs.get("raw_vulnerability_type") or "unknown")
        axp = float(obs.get("report_axp") or 0.0)
        by_vdp[vdp] += 1
        by_role[role] += 1
        by_type_role[(vtype, role)] += 1
        axp_values[(vtype, role)].append(axp)
        by_vdp_type_role[vdp][(vtype, role)] += 1

    top_pairs = [
        {
            "vulnerability_class": vtype,
            "required_privilege": role,
            "count": cnt,
            "avg_axp": round(sum(axp_values[(vtype, role)]) / len(axp_values[(vtype, role)]), 2),
            "max_axp": round(max(axp_values[(vtype, role)]), 2),
        }
        for (vtype, role), cnt in by_type_role.most_common(15)
    ]
    return {
        "total_cases": len(cases),
        "by_vdp": dict(by_vdp),
        "by_role": dict(by_role),
        "top_type_role_pairs": top_pairs,
        "no_vdp_top_pairs": [
            {"vulnerability_class": k[0], "required_privilege": k[1], "count": v}
            for k, v in by_vdp_type_role["no_vdp"].most_common(10)
        ],
        "active_vdp_top_pairs": [
            {"vulnerability_class": k[0], "required_privilege": k[1], "count": v}
            for k, v in by_vdp_type_role["active_vdp"].most_common(10)
        ],
    }


def _detect_plugin_header(plugin_dir: Path) -> dict[str, Any]:
    """Read plugin slug, display name, Version, Requires Plugins, and companion ecosystem tags."""
    slug = plugin_dir.name
    plugin_name = ""
    version = ""
    requires_plugins: list[str] = []
    companion_ecosystems: set[str] = set()

    for candidate in sorted(plugin_dir.glob("*.php")):
        try:
            head = candidate.read_text(encoding="utf-8", errors="replace")[:8192]
        except OSError:
            continue
        name_m = re.search(r"(?im)^\s*\*?\s*Plugin Name:\s*(.+?)\s*$", head)
        if name_m:
            plugin_name = name_m.group(1).strip()
            ver_m = re.search(r"(?im)^\s*\*?\s*Version:\s*([^\s*]+)", head)
            if ver_m:
                version = ver_m.group(1).strip()
            req_m = re.search(r"(?im)^\s*\*?\s*Requires Plugins:\s*(.+?)\s*$", head)
            if req_m:
                requires_plugins = [
                    p.strip().lower() for p in req_m.group(1).split(",") if p.strip()
                ]
            break

    for readme_name in ("readme.txt", "README.txt", "readme.md"):
        readme = plugin_dir / readme_name
        if readme.is_file():
            try:
                txt = readme.read_text(encoding="utf-8", errors="replace")[:8192]
            except OSError:
                continue
            if not version:
                tag_m = re.search(r"(?im)^Stable tag:\s*([^\s]+)", txt)
                if tag_m:
                    version = tag_m.group(1).strip()
            tags_m = re.search(r"(?im)^Tags:\s*(.+?)\s*$", txt)
            if tags_m:
                tag_tokens = {t.strip().lower() for t in tags_m.group(1).split(",") if t.strip()}
                for eco in _COMPANION_ECOSYSTEM_TAGS:
                    if eco in tag_tokens or any(eco in tok for tok in tag_tokens):
                        companion_ecosystems.add(eco)
            break

    for dep in requires_plugins:
        for eco in _COMPANION_ECOSYSTEM_TAGS:
            if eco in dep:
                companion_ecosystems.add(eco)

    return {
        "slug": slug,
        "plugin_name": plugin_name,
        "local_version": version,
        "requires_plugins": requires_plugins,
        "companion_ecosystems": sorted(companion_ecosystems),
    }


def _extract_balanced_call_args(content: str, open_paren_pos: int, max_chars: int = 600) -> str:
    """Return text inside a balanced (...) call starting at open_paren_pos."""
    end_limit = min(len(content), open_paren_pos + max_chars)
    depth = 0
    in_quote = ""
    escaped = False
    for idx in range(open_paren_pos, end_limit):
        ch = content[idx]
        if in_quote:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == in_quote:
                in_quote = ""
            continue
        if ch in ("'", '"'):
            in_quote = ch
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return content[open_paren_pos + 1 : idx]
    return content[open_paren_pos + 1 : end_limit]


def _count_dynamic_raw_wpdb(content: str) -> tuple[int, int]:
    """Count non-prepared $wpdb calls that interpolate dynamic variables.

    Returns (dynamic_raw_count, static_or_prefix_only_skipped).
    """
    dynamic_count = 0
    static_skipped = 0
    for match in _WPDB_CALL_RE.finditer(content):
        args_text = _extract_balanced_call_args(content, match.end() - 1)
        if "$wpdb->prepare" in args_text:
            continue
        stripped = _SAFE_WPDB_PROPS_RE.sub("", args_text)
        stripped = _SAFE_INT_CAST_RE.sub("", stripped)
        if _PHP_VAR_RE.search(stripped):
            dynamic_count += 1
        else:
            static_skipped += 1
    return dynamic_count, static_skipped


def _extract_function_bodies(content: str, max_body_chars: int = 4000) -> dict[str, list[str]]:
    """Lightweight function/method body extractor for capability-guard screening."""
    bodies: dict[str, list[str]] = defaultdict(list)
    n = len(content)
    for match in _FUNC_DEF_RE.finditer(content):
        fn_name = match.group(1).lower()
        brace_pos = content.find("{", match.end())
        semi_pos = content.find(";", match.end())
        if brace_pos == -1 or (semi_pos != -1 and semi_pos < brace_pos):
            continue
        end_limit = min(n, brace_pos + max_body_chars)
        depth = 0
        in_quote = ""
        escaped = False
        body_end = end_limit
        for idx in range(brace_pos, end_limit):
            ch = content[idx]
            if in_quote:
                if escaped:
                    escaped = False
                elif ch == "\\":
                    escaped = True
                elif ch == in_quote:
                    in_quote = ""
                continue
            if ch in ("'", '"'):
                in_quote = ch
            elif ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    body_end = idx + 1
                    break
        bodies[fn_name].append(content[brace_pos:body_end])
    return bodies


def _count_jsonp_callback_sinks(content: str) -> int:
    """Count request-echo statements governed by a preceding JS Content-Type header."""
    hits = 0
    for match in _JS_CONTENT_TYPE_RE.finditer(content):
        window_end = content.find("}", match.end())
        if window_end == -1 or window_end - match.end() > 600:
            window_end = min(len(content), match.end() + 600)
        window = content[match.end() : window_end]
        hits += len(_JSONP_ECHO_RE.findall(window))
    return hits


def scan_plugin_surface(plugin_dir: Path) -> dict[str, int]:
    """Count low-privilege WordPress entrypoints and high-AXP sink patterns across PHP files."""
    counts: dict[str, int] = {key: 0 for key in _PATTERNS}
    counts.update({
        "php_files": 0,
        "raw_wpdb_sinks": 0,
        "static_wpdb_skipped": 0,
        "dead_abstract_entries": 0,
        "ajax_auth_missing_cap": 0,
        "jsonp_callback_sinks": 0,
        "constrained_file_guards": 0,
    })

    file_contents: list[tuple[str, str]] = []
    file_abstracts: dict[str, set[str]] = {}
    file_concretes: dict[str, set[str]] = {}
    extended_parents: set[str] = set()
    all_func_bodies: dict[str, list[str]] = defaultdict(list)

    for root, dirs, files in os.walk(plugin_dir, followlinks=False):
        dirs[:] = [d for d in dirs if d not in _SKIP_DIRS]
        for fname in files:
            if not fname.lower().endswith(".php"):
                continue
            fpath = Path(root) / fname
            if fpath.is_symlink() or not fpath.is_file():
                continue
            counts["php_files"] += 1
            try:
                content = fpath.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            rel = str(fpath)
            file_contents.append((rel, content))

            abstracts: set[str] = set()
            concretes: set[str] = set()
            for cm in _CLASS_DECL_RE.finditer(content):
                is_abstract = bool(cm.group(1))
                cname = cm.group(2).lower()
                parent_raw = (cm.group(3) or "").strip()
                if is_abstract:
                    abstracts.add(cname)
                else:
                    concretes.add(cname)
                if parent_raw:
                    extended_parents.add(parent_raw.rsplit("\\", 1)[-1].lower())
            file_abstracts[rel] = abstracts
            file_concretes[rel] = concretes
            for fn_name, bodies in _extract_function_bodies(content).items():
                all_func_bodies[fn_name].extend(bodies)

    ajax_auth_callbacks: set[str] = set()

    for rel, content in file_contents:
        abstracts = file_abstracts.get(rel, set())
        concretes = file_concretes.get(rel, set())
        dead_abstract_only = bool(abstracts and not concretes and not (abstracts & extended_parents))

        for key, pattern in _PATTERNS.items():
            hits = len(pattern.findall(content))
            if dead_abstract_only and key in _ENTRY_KEYS_AFFECTED_BY_DEAD_ABSTRACT:
                counts["dead_abstract_entries"] += hits
            else:
                counts[key] += hits

        dyn_sql, static_sql = _count_dynamic_raw_wpdb(content)
        counts["raw_wpdb_sinks"] += dyn_sql
        counts["static_wpdb_skipped"] += static_sql

        counts["jsonp_callback_sinks"] += _count_jsonp_callback_sinks(content)
        if _FILE_CONSTRAINT_RE.search(content):
            counts["constrained_file_guards"] += 1

        if not dead_abstract_only:
            for am in _AJAX_AUTH_REG_RE.finditer(content):
                cb = (am.group(2) or am.group(3) or "").strip()
                if "::" in cb:
                    cb = cb.rsplit("::", 1)[-1]
                if cb:
                    ajax_auth_callbacks.add(cb.lower())

    for cb_name in ajax_auth_callbacks:
        bodies = all_func_bodies.get(cb_name)
        if bodies and not any(_CAP_GUARD_RE.search(body) for body in bodies):
            counts["ajax_auth_missing_cap"] += 1

    return counts


def _normalize_slug(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", str(text or "").strip().lower()).strip("-")


def lookup_plugin_in_axp_library(
    cases: list[dict[str, Any]],
    slug: str,
    plugin_name: str = "",
) -> dict[str, Any]:
    """Find any prior Nov-Dec 2026 AXP cases matching the candidate plugin slug/name."""
    want_slug = _normalize_slug(slug)
    want_name = _normalize_slug(plugin_name)
    matched: list[dict[str, Any]] = []
    vdp_statuses: Counter[str] = Counter()
    vuln_types: Counter[str] = Counter()

    for case in cases:
        url = str(case.get("url") or "").lower()
        c_plugin = _normalize_slug(str(case.get("plugin") or ""))
        url_slug = ""
        m = re.search(r"/wordpress/plugin/([^/]+)/", url)
        if m:
            url_slug = m.group(1).lower()
        if (want_slug and (url_slug == want_slug or c_plugin == want_slug)) or (
            want_name and c_plugin == want_name
        ):
            obs = (case.get("observations") or [{}])[-1]
            vdp_statuses[str(obs.get("observed_vdp_status") or "unknown")] += 1
            vuln_types[str(obs.get("normalized_vulnerability_class") or obs.get("raw_vulnerability_type") or "unknown")] += 1
            matched.append(case)

    vdp_snapshot = "unknown"
    if vdp_statuses.get("active_vdp"):
        vdp_snapshot = "active_vdp"
    elif vdp_statuses.get("no_vdp"):
        vdp_snapshot = "no_vdp"

    return {
        "matched_axp_reports": len(matched),
        "observed_vdp_snapshot": vdp_snapshot,
        "prior_vulnerability_classes": dict(vuln_types.most_common(6)),
    }


def fetch_wporg_metadata(slug: str, timeout: float = 10.0) -> dict[str, Any]:
    """Query WordPress.org Plugin Info API v1.2 for installs, latest version, and last_updated."""
    params = urllib.parse.urlencode({
        "action": "plugin_information",
        "request[slug]": slug,
        "request[fields][active_installs]": "1",
        "request[fields][last_updated]": "1",
        "request[fields][versions]": "0",
        "request[fields][sections]": "0",
        "request[fields][description]": "0",
    })
    url = f"https://api.wordpress.org/plugins/info/1.2/?{params}"
    req = urllib.request.Request(url, headers={"User-Agent": "WP-Mantis-Screener/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read(256 * 1024).decode("utf-8", errors="replace"))
    except Exception as exc:
        return {"status": "error", "reason": f"{type(exc).__name__}: {exc}"}
    if not isinstance(data, dict) or data.get("error"):
        return {"status": "not_found", "reason": str((data or {}).get("error") or "not found")}

    last_updated = str(data.get("last_updated") or "")
    within_3y: bool | None = None
    days_since_update: int | None = None
    m = re.match(r"^(\d{4}-\d{2}-\d{2})\b", last_updated)
    if m:
        try:
            dt = datetime.strptime(m.group(1), "%Y-%m-%d").replace(tzinfo=timezone.utc)
            delta_days = (datetime.now(timezone.utc) - dt).days
            days_since_update = max(0, delta_days)
            within_3y = (datetime.now(timezone.utc) - dt) <= timedelta(days=3 * 365)
        except ValueError:
            pass
    installs = data.get("active_installs")
    return {
        "status": "checked",
        "latest_version": str(data.get("version") or ""),
        "active_installs": installs if isinstance(installs, int) else None,
        "last_updated": last_updated,
        "days_since_update": days_since_update,
        "updated_within_3_years": within_3y,
    }


def _install_tier_multiplier(installs: int | None) -> float | None:
    """Return documented Patchstack 2026 active-install multiplier tier."""
    if installs is None:
        return None
    for minimum, mult in (
        (5_000_000, 10.0),
        (3_200_000, 9.0),
        (1_600_000, 8.0),
        (800_000, 7.0),
        (400_000, 6.0),
        (200_000, 5.0),
        (100_000, 4.0),
        (50_000, 3.0),
        (25_000, 2.0),
        (10_000, 1.0),
        (5_000, 0.75),
        (1_000, 0.5),
        (100, 0.25),
    ):
        if installs >= minimum:
            return mult
    return 0.0


def fetch_patchstack_vdp_status(slug: str, timeout: float = 10.0) -> dict[str, Any]:
    """Read-only live check for whether a plugin has an active Patchstack mVDP page."""
    clean_slug = urllib.parse.quote(str(slug or "").strip().lower(), safe="-_")
    vdp_url = f"https://patchstack.com/database/vdp/{clean_slug}"
    req = urllib.request.Request(vdp_url, headers={"User-Agent": "WP-Mantis-Screener/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            final_url = str(resp.geturl() or "")
            body = resp.read(128 * 1024).decode("utf-8", errors="replace").lower()
            if resp.status == 200 and f"/vdp/{clean_slug}" in final_url.lower() and "vulnerability disclosure" in body:
                return {"status": "active_vdp", "source_ref": vdp_url}
            return {"status": "no_vdp", "source_ref": vdp_url}
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return {"status": "no_vdp", "source_ref": vdp_url}
        return {"status": "error", "source_ref": vdp_url, "reason": f"HTTP {exc.code}"}
    except Exception as exc:
        return {"status": "error", "source_ref": vdp_url, "reason": f"{type(exc).__name__}: {exc}"}


def screen_plugin_directory(
    plugin_dir: Path,
    *,
    cases: list[dict[str, Any]],
    query_wporg: bool = False,
    query_vdp: bool = False,
) -> dict[str, Any]:
    """Score a local WordPress plugin checkout for Patchstack 2026 audit viability."""
    resolved = plugin_dir.resolve()
    header = _detect_plugin_header(resolved)
    surface = scan_plugin_surface(resolved)
    axp_match = lookup_plugin_in_axp_library(cases, header["slug"], header["plugin_name"])
    wporg = fetch_wporg_metadata(header["slug"]) if query_wporg else {"status": "skipped"}
    live_vdp = fetch_patchstack_vdp_status(header["slug"]) if query_vdp else {"status": "skipped"}

    # Weighted low-privilege attack-surface score (heuristic prioritization only).
    surface_score = (
        surface["ajax_nopriv"] * 4
        + surface["admin_post_nopriv"] * 4
        + surface["rest_public_perm"] * 4
        + surface["rest_routes"] * 2
        + surface["shortcodes"] * 2
        + surface["ajax_auth"] * 1
        + surface["ajax_auth_missing_cap"] * 3
        + surface["soft_nonce_checks"] * 5
        + surface["jsonp_callback_sinks"] * 4
        + surface["do_shortcode_sinks"] * 2
        + surface["unserialize_sinks"] * 4
        + surface["file_write_delete_sinks"] * 3
        + surface["file_read_include_sinks"] * 5
        + surface["raw_wpdb_sinks"] * 2
        + surface["privesc_option_sinks"] * 1
        + surface["raw_echo_input"] * 3
        + min(surface["unescaped_attr_template_tags"], 15) * 2
        + min(surface["frontend_nonce_mint"], 10) * 1
    )

    blockers: list[str] = []
    notes: list[str] = []
    installs = wporg.get("active_installs") if wporg.get("status") == "checked" else None
    install_mult = _install_tier_multiplier(installs)
    vdp_snapshot = (
        live_vdp["status"]
        if live_vdp.get("status") in {"active_vdp", "no_vdp"}
        else axp_match["observed_vdp_snapshot"]
    )

    if wporg.get("status") == "checked":
        if wporg.get("updated_within_3_years") is False:
            blockers.append("组件超过 3 年未更新（不符合 Patchstack 维护窗口）")
        if isinstance(installs, int) and installs < 100 and vdp_snapshot != "active_vdp":
            blockers.append(f"活跃安装量 {installs} < 100（非 mVDP 低于普通 Bug Bounty 门槛）")
        elif isinstance(installs, int) and 100 <= installs < 1000 and vdp_snapshot != "active_vdp":
            notes.append(f"活跃安装量 {installs}（100–999 档非 mVDP 要求 CVSS >= 8.5）")
        local_ver = header["local_version"]
        latest_ver = str(wporg.get("latest_version") or "")
        if local_ver and latest_ver and local_ver != latest_ver:
            notes.append(f"本地版本 {local_ver} != WordPress.org 最新版 {latest_ver}（提交前须切到最新版）")

    if header["companion_ecosystems"]:
        eco_list = ", ".join(header["companion_ecosystems"])
        notes.append(
            f"配套生态提示：插件面向 {eco_list}；本地动态复现时建议同时启用配套插件以暴露默认 Subscriber 入口"
        )
    if surface["unescaped_attr_template_tags"] > 0:
        notes.append(
            f"属性转义线索：检测到 {surface['unescaped_attr_template_tags']} 处 HTML 属性内未显式 esc_attr/esc_url 的模板输出，优先核查 wp_kses/wptexturize 上下文错配"
        )
    if surface["soft_nonce_checks"] > 0:
        notes.append(
            f"软 Nonce 校验线索：检测到 {surface['soft_nonce_checks']} 处 check_ajax_referer(..., false) 未检查返回值（可能形同虚设），优先核查未阻断状态变更"
        )
    if surface["ajax_auth_missing_cap"] > 0:
        notes.append(
            f"Subscriber AJAX 权限面：检测到 {surface['ajax_auth_missing_cap']} 个 wp_ajax_* 回调体未见 current_user_can()，优先核查前端 Nonce 可达性与低权越权"
        )
    if surface["jsonp_callback_sinks"] > 0:
        notes.append(
            f"JSONP / JS 上下文输出线索：检测到 {surface['jsonp_callback_sinks']} 处 application/javascript 响应直接输出请求参数，核查是否误用 esc_attr/sanitize_text_field 替代严格标识符白名单"
        )
    if surface["do_shortcode_sinks"] > 0:
        notes.append(
            f"Shortcode 执行线索：检测到 {surface['do_shortcode_sinks']} 处 do_shortcode() 调用；Patchstack 2026 明确接收 Unauthenticated/Subscriber/Customer 短代码执行（Contributor+ 即使在 mVDP 也不收）"
        )
    if surface["dead_abstract_entries"] > 0:
        notes.append(
            f"抽象基类降噪：已过滤 {surface['dead_abstract_entries']} 处仅存在于无子类继承的 abstract class 中的 REST/AJAX 注册（常见于免费版遗留的 Pro 基类），避免误拉高攻击面评分"
        )
    if surface["file_write_delete_sinks"] > 0 and surface["constrained_file_guards"] > 0:
        notes.append(
            "文件约束提示：代码中出现 upload_mimes / sanitize_file_name / basename 限制，按 Patchstack 2026 规则须验证路径与扩展名是否同时完全可控"
        )

    if vdp_snapshot == "active_vdp":
        notes.append(f"VDP 状态为 Active VDP（历史快照曾出现 {axp_match['matched_axp_reports']} 条正 AXP 报告；BAC/低权范围更宽，注意查重）")
    elif axp_match["matched_axp_reports"] >= 3:
        notes.append(f"近期已有 {axp_match['matched_axp_reports']} 条正 AXP 报告，提交前注意去重")

    days_since_update = wporg.get("days_since_update") if wporg.get("status") == "checked" else None
    recently_hardened = bool(
        axp_match["matched_axp_reports"] >= 1
        and isinstance(days_since_update, int)
        and days_since_update <= 45
    )
    sweet_spot_target = bool(
        isinstance(installs, int)
        and installs >= 10_000
        and isinstance(days_since_update, int)
        and 45 < days_since_update <= 900
        and not recently_hardened
    )
    if recently_hardened:
        notes.append(
            f"近期饱和提示：近 {days_since_update} 天内刚更新且历史库已有 {axp_match['matched_axp_reports']} 条正 AXP 报告，"
            "厂商大概率刚完成安全加固，建议优先看刚新增的端点或转向未近期大改的 10,000+ 安装插件"
        )
    elif sweet_spot_target:
        notes.append(
            f"高 ROI 甜点靶：活跃安装量 {installs:,}（AXP 安装量系数 x{install_mult}），"
            f"距上次更新 {days_since_update} 天且无近期批量加固迹象"
        )
    elif vdp_snapshot != "active_vdp":
        notes.append(
            "非 Active VDP 插件在 Patchstack 2026-06-01 下仅优先收高影响类（无交互 XSS / SQLi / 任意文件读写删 / RCE / 提权 / POP 链反序列化），"
            "race condition、盲 SSRF、改价/支付绕过以及附件/订单/工单类 IDOR 默认不在非 mVDP 范围内"
        )

    if blockers:
        verdict = "skip_out_of_scope"
    elif surface_score >= 20:
        verdict = "recommended_high_surface"
    elif surface_score >= 6:
        verdict = "viable_medium_surface"
    else:
        verdict = "low_surface_density"

    return {
        "path": str(resolved),
        **header,
        "verdict": verdict,
        "surface_score": surface_score,
        "install_multiplier": install_mult,
        "sweet_spot_target": sweet_spot_target,
        "surface": surface,
        "axp_library": axp_match,
        "live_vdp": live_vdp,
        "wordpress_org": wporg,
        "blockers": blockers,
        "notes": notes,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("targets", nargs="*", help="Local WordPress plugin directories to screen")
    parser.add_argument("--wporg", action="store_true", help="Query live WordPress.org API for installs/version/3-year window")
    parser.add_argument("--check-vdp", action="store_true", help="Query Patchstack VDP page live (read-only) to confirm active_vdp vs no_vdp")
    parser.add_argument("--library-report", action="store_true", help="Print Nov-Dec 2026 Patchstack positive-AXP summary")
    parser.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON output")
    args = parser.parse_args(argv)

    cases = load_axp_cases()
    if args.library_report or not args.targets:
        summary = summarize_axp_library(cases)
        if args.as_json:
            print(json.dumps(summary, ensure_ascii=False, indent=2))
        else:
            print(f"Patchstack Nov-Dec 2026 positive-AXP library: {summary['total_cases']} unique reports")
            print(f"  VDP snapshot: {summary['by_vdp']}")
            print(f"  Roles:        {summary['by_role']}")
            print("  Top (vuln_class, role):")
            for row in summary["top_type_role_pairs"][:10]:
                print(
                    f"    {row['count']:3d}x | {row['vulnerability_class']:24s} | "
                    f"{row['required_privilege']:15s} | avg={row['avg_axp']:5.1f} max={row['max_axp']:5.1f}"
                )
        if not args.targets:
            return 0

    results = [
        screen_plugin_directory(
            Path(target),
            cases=cases,
            query_wporg=args.wporg,
            query_vdp=args.check_vdp,
        )
        for target in args.targets
    ]
    verdict_order = {
        "recommended_high_surface": 0,
        "viable_medium_surface": 1,
        "low_surface_density": 2,
        "skip_out_of_scope": 3,
    }
    results.sort(
        key=lambda r: (
            verdict_order.get(r["verdict"], 9),
            0 if r.get("sweet_spot_target") else 1,
            -(float(r["install_multiplier"]) if isinstance(r.get("install_multiplier"), (int, float)) else 0.0),
            -int(r["surface_score"]),
            r["slug"],
        )
    )

    if args.as_json:
        print(json.dumps(results, ensure_ascii=False, indent=2))
        return 0

    for item in results:
        s = item["surface"]
        wp = item["wordpress_org"]
        inst = wp.get("active_installs") if wp.get("status") == "checked" else "unchecked"
        vdp_display = (
            item["live_vdp"]["status"]
            if item.get("live_vdp", {}).get("status") in {"active_vdp", "no_vdp"}
            else item["axp_library"]["observed_vdp_snapshot"]
        )
        print(
            f"[{item['verdict']}] {item['slug']} (v{item['local_version'] or '?'}, "
            f"score={item['surface_score']}, php={s['php_files']}, installs={inst}, "
            f"vdp={vdp_display})"
        )
        print(
            f"  entries: nopriv_ajax={s['ajax_nopriv']} auth_ajax={s['ajax_auth']}(nocap={s['ajax_auth_missing_cap']}) "
            f"rest={s['rest_routes']}(public={s['rest_public_perm']}) shortcodes={s['shortcodes']} "
            f"nonces={s['frontend_nonce_mint']}(soft={s['soft_nonce_checks']}) dead_abs={s['dead_abstract_entries']} | "
            f"sinks: unserialize={s['unserialize_sinks']} file_w/d={s['file_write_delete_sinks']} "
            f"file_r/i={s['file_read_include_sinks']} raw_wpdb={s['raw_wpdb_sinks']}(static_skip={s['static_wpdb_skipped']}) "
            f"echo_in={s['raw_echo_input']} jsonp={s['jsonp_callback_sinks']} do_sc={s['do_shortcode_sinks']} "
            f"attr_unesc={s['unescaped_attr_template_tags']}"
        )
        for b in item["blockers"]:
            print(f"  [BLOCKER] {b}")
        for n in item["notes"]:
            print(f"  [NOTE]    {n}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
