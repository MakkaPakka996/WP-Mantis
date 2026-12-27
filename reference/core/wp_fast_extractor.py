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

"""Deterministic PHP WordPress attack-surface extractor and risk-tiered cluster bundler.

Runs with zero LLM tokens before focused auditing to:
  1. Discover AJAX (`wp_ajax_*`, `wp_ajax_nopriv_*`, custom `*_nopriv_*`),
     REST (`register_rest_route`), `admin_post*`, `add_shortcode`, request-reading
     lifecycle hooks (`init`/`admin_init`/`template_redirect`/`wp_loaded`), and
     unguarded direct-access PHP scripts using Tree-sitter PHP.
  2. Resolve OOP callbacks (`[$this, 'm']`, `[&$this, 'm']`, `[$this->prop, 'm']`,
     `[Class::class, 'm']`, inline closures) via class hierarchy and property-to-class
     bindings, while excluding unextended dead abstract base classes.
  3. Inspect capability guards, terminating vs soft `check_ajax_referer(..., false)`
     nonce checks, `wp_create_nonce` minting exposure, input sources, and 1-3 hop
     call-reachable sinks.
  4. Persist canonical `wordpress_entrypoint_matrix`, `wordpress_audit_coverage`,
     `wordpress_path_candidates`, and compact `wordpress_fast_bundles` clusters with
     pre-extracted bounded source code for clean-context LLM deep auditing.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Any

from core.structural_index import _load_parser

_SKIP_DIRS = frozenset({
    ".git", ".hg", ".svn", "node_modules", "vendor",
    "tests", "test", "languages", "locale", "locales", "i18n",
})
_MAX_PHP_FILES = 2_000
_MAX_FILE_BYTES = 512 * 1024
_MAX_BUNDLE_CHARS = 30_000
_MAX_ENTRIES_PER_CLUSTER = 6
_MAX_CALLBACK_EXCERPT_LINES = 180
_MAX_CALLEE_EXCERPT_LINES = 70
_MAX_ORPHAN_LEADS = 18

_GUARD_HELPER_NAME_RE = re.compile(
    r"(?:nonce|auth|perm|cap|can|verify|check|validate|guard|access|allow|sanitize)",
    re.IGNORECASE,
)

_REQUEST_HOOKS = frozenset({
    "init", "admin_init", "template_redirect", "wp_loaded", "wp",
    "parse_request", "plugins_loaded",
})
_RENDER_OUTPUT_HOOKS = frozenset({
    "the_content", "comment_text", "wp_footer", "wp_head",
    "admin_notices", "network_admin_notices", "manage_posts_custom_column",
})

_INPUT_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("$_POST", re.compile(r"\$_POST\b")),
    ("$_GET", re.compile(r"\$_GET\b")),
    ("$_REQUEST", re.compile(r"\$_REQUEST\b")),
    ("$_FILES", re.compile(r"\$_FILES\b")),
    ("$_COOKIE", re.compile(r"\$_COOKIE\b")),
    ("php://input", re.compile(r"php://input", re.IGNORECASE)),
    ("RESTRequest", re.compile(r"->\s*(?:get_param|get_params|get_json_params|get_body_params|get_file_params|get_body)\s*\(")),
)

_CAP_CALL_RE = re.compile(
    r"\b(current_user_can|current_user_can_for_blog|user_can|is_super_admin)\s*\(\s*(?:[^,)]*,\s*)?(['\"]([^'\"]+)['\"])?",
    re.IGNORECASE,
)
_NEGATED_CAP_GUARD_RE = re.compile(
    r"(?:!\s*(?:current_user_can|current_user_can_for_blog|user_can|is_super_admin)\s*\(\s*(?:[^,)]*,\s*)?(['\"]([^'\"]+)['\"])?"
    r"|\b(?:current_user_can|current_user_can_for_blog|user_can|is_super_admin)\s*\(\s*(?:[^,)]*,\s*)?(['\"]([^'\"]+)['\"])?\s*\)\s*(?:===?|==)\s*false\b"
    r"|\bfalse\s*(?:===?|==)\s*(?:current_user_can|current_user_can_for_blog|user_can|is_super_admin)\s*\(\s*(?:[^,)]*,\s*)?(['\"]([^'\"]+)['\"])?)",
    re.IGNORECASE,
)
_LOGGED_IN_RE = re.compile(r"\bis_user_logged_in\s*\(", re.IGNORECASE)
_OWNERSHIP_RE = re.compile(
    r"\b(?:get_current_user_id|wp_get_current_user)\s*\(|\b(?:post_author|comment_author|user_id)\b",
    re.IGNORECASE,
)
_SOFT_NONCE_RE = re.compile(
    r"(?m)^[ \t]*check_ajax_referer\s*\(\s*(['\"])([^'\"]+)\1\s*,\s*[^,\n)]+\s*,\s*(?:false|0)\s*\)\s*;",
    re.IGNORECASE,
)
_SOFT_NONCE_ANY_RE = re.compile(
    r"(?m)^[ \t]*check_ajax_referer\s*\([^;\n]*,\s*(?:false|0)\s*\)\s*;",
    re.IGNORECASE,
)
_NONCE_VERIFY_RE = re.compile(
    r"\b(?:check_ajax_referer\s*\(\s*(['\"])([^'\"]+)\1|check_admin_referer\s*\(\s*(['\"])([^'\"]+)\3|wp_verify_nonce\s*\([^,;\n]+,\s*(['\"])([^'\"]+)\5)",
    re.IGNORECASE,
)
_NONCE_ANY_VERIFY_RE = re.compile(
    r"\b(?:check_ajax_referer|check_admin_referer|wp_verify_nonce)\s*\(",
    re.IGNORECASE,
)
_NONCE_CREATE_RE = re.compile(
    r"\b(?:wp_create_nonce\s*\(\s*(['\"])([^'\"]+)\1|wp_nonce_field\s*\(\s*(['\"])([^'\"]+)\3|wp_nonce_url\s*\([^,;\n]+,\s*(['\"])([^'\"]+)\5)",
    re.IGNORECASE,
)
_FILE_GUARD_RE = re.compile(
    r"\b(?:basename|sanitize_file_name|wp_check_filetype|wp_check_filetype_and_ext|upload_mimes)\b",
    re.IGNORECASE,
)
_ABSPATH_GUARD_RE = re.compile(
    r"\bdefined\s*\(\s*['\"](?:ABSPATH|WPINC)['\"]\s*\)",
    re.IGNORECASE,
)
_WPDB_CALL_RE = re.compile(
    r"(?:\$\w*wpdb|\$this->(?:db|wpdb|dbManager))\s*->\s*(query|get_results|get_var|get_row|get_col)\s*\(",
    re.IGNORECASE,
)
_SAFE_WPDB_PROPS_RE = re.compile(
    r"\$\w*wpdb->(?:prefix|base_prefix|posts|postmeta|options|users|usermeta|terms|term_relationships|term_taxonomy|comments|commentmeta|blogs|sitemeta)\b"
)
_SAFE_INT_CAST_RE = re.compile(
    r"\b(?:intval|absint)\s*\([^()]*\)|\(\s*int\s*\)\s*\$[A-Za-z_][A-Za-z0-9_]*"
)
_PHP_VAR_RE = re.compile(r"\$[A-Za-z_][A-Za-z0-9_]*")
_JS_CONTENT_TYPE_RE = re.compile(r"content-type\s*:\s*(?:application|text)/javascript", re.IGNORECASE)
_JSONP_ECHO_RE = re.compile(r"\becho\b[^;\n]*\$_(?:GET|POST|REQUEST)\b", re.IGNORECASE)
_UNESCAPED_ATTR_RE = re.compile(
    r"""\b(?:alt|title|value|placeholder|data-[a-z0-9_-]+)\s*=\s*"[^"]*<\?(?:php\s+|=)(?![^?]*\b(?:esc_attr|esc_url|esc_html|absint|intval|wp_json_encode|checked|selected|esc_attr__|esc_attr_e|esc_html__|esc_html_e|__|_e|_x|_ex)\b)[^?]+\?>""",
    re.IGNORECASE,
)
_RAW_ECHO_INPUT_RE = re.compile(
    r"\b(?:echo|print)\b[^;\n]*\$_(?:GET|POST|REQUEST|SERVER\s*\[\s*['\"](?:REQUEST_URI|PHP_SELF|QUERY_STRING)['\"])",
    re.IGNORECASE,
)
_ATTR_KSES_MISMATCH_RE = re.compile(
    r"""\b(?:alt|title|value|placeholder|href|src|data-[a-z0-9_-]+)\s*=\s*['"][^'"]*<\?(?:php\s+|=)[^?]*\b(?:wp_kses_post|wp_filter_kses|wptexturize)\s*\([^?]+\?>""",
    re.IGNORECASE,
)
_UNESCAPED_QUERY_ARG_ECHO_RE = re.compile(
    r"\b(?:echo|print)\b(?![^;\n]*\b(?:esc_url|esc_attr|esc_html)\s*\()[^;\n]*\b(?:add_query_arg|remove_query_arg)\s*\(",
    re.IGNORECASE,
)
_CRITICAL_OPTION_WRITE_RE = re.compile(
    r"\b(?:update_option|update_site_option|add_option)\s*\(\s*(?:\$[A-Za-z_][A-Za-z0-9_]*|['\"](?:users_can_register|default_role|admin_email|siteurl|home|active_plugins|template|stylesheet|blogname)['\"])",
    re.IGNORECASE,
)
_DYNAMIC_CALL_USER_FUNC_RE = re.compile(
    r"\bcall_user_func(?:_array)?\s*\(\s*(?:\$[A-Za-z_][A-Za-z0-9_]*|(?:\[|array\s*\()\s*[^,)\]]+,\s*\$[A-Za-z_][A-Za-z0-9_]*)",
    re.IGNORECASE,
)

_HIGH_IMPACT_SINKS: dict[str, str] = {
    "eval": "code_execution",
    "assert": "code_execution",
    "system": "code_execution",
    "exec": "code_execution",
    "shell_exec": "code_execution",
    "passthru": "code_execution",
    "proc_open": "code_execution",
    "popen": "code_execution",
    "unserialize": "deserialization",
    "maybe_unserialize": "deserialization",
    "move_uploaded_file": "file_upload",
    "wp_handle_upload": "wordpress_upload_api",
    "file_put_contents": "file_write",
    "unlink": "file_delete",
    "wp_delete_file": "file_delete",
    "readfile": "file_read",
    "file_get_contents": "file_read",
    "copy": "file_copy",
    "rename": "file_move",
    "do_shortcode": "shortcode_execution",
    "wp_update_user": "identity_or_role_change",
    "wp_insert_user": "identity_or_role_change",
    "wp_create_user": "identity_or_role_change",
    "wp_set_auth_cookie": "identity_or_role_change",
    "wp_signon": "identity_or_role_change",
    "add_role": "role_change",
    "set_role": "role_change",
    "grant_super_admin": "role_change",
    "wp_delete_comment": "destructive_delete",
    "wp_delete_post": "destructive_delete",
    "wp_delete_attachment": "destructive_delete",
    "wp_delete_user": "destructive_delete",
    "query": "sql_candidate",
    "get_results": "sql_query_or_read",
    "get_row": "sql_query_or_read",
    "get_var": "sql_query_or_read",
    "get_col": "sql_query_or_read",
}

_MEDIUM_IMPACT_SINKS: dict[str, str] = {
    "update_option": "persistent_state_write",
    "add_option": "persistent_state_write",
    "delete_option": "persistent_state_write",
    "update_site_option": "persistent_state_write",
    "update_user_meta": "identity_or_role_change",
    "add_user_meta": "identity_or_role_change",
    "update_post_meta": "persistent_state_write",
    "add_post_meta": "persistent_state_write",
    "wp_remote_get": "server_side_request",
    "wp_remote_post": "server_side_request",
    "wp_remote_request": "server_side_request",
    "curl_exec": "server_side_request",
    "fopen": "file_access",
}

_ALL_FUNC_SINKS: dict[str, str] = {**_HIGH_IMPACT_SINKS, **_MEDIUM_IMPACT_SINKS}

_ADMIN_CAPS = frozenset({
    "manage_options", "activate_plugins", "install_plugins", "delete_plugins",
    "edit_plugins", "edit_theme_options", "manage_network", "manage_network_options",
    "update_core", "edit_users", "delete_users", "promote_users", "create_users",
    "unfiltered_html",
})
_EDITOR_CAPS = frozenset({
    "edit_others_posts", "delete_others_posts", "publish_pages", "edit_others_pages",
    "moderate_comments", "manage_categories", "manage_links",
})
_AUTHOR_CAPS = frozenset({"publish_posts", "upload_files", "delete_published_posts"})
_CONTRIBUTOR_CAPS = frozenset({"edit_posts", "delete_posts"})

_HIGH_SINK_CLASSES = frozenset({
    "code_execution", "deserialization", "file_upload", "wordpress_upload_api",
    "file_write", "file_delete", "file_read", "php_file_include_candidate",
    "sql_candidate", "sql_query_or_read", "shortcode_execution",
    "identity_or_role_change", "role_change", "destructive_delete",
    "jsonp_xss_candidate", "attr_context_mismatch_xss",
    "reflected_xss_candidate", "critical_option_write", "dynamic_callback_rce",
})


@dataclass
class _SymbolDef:
    key: str  # e.g. "ClassName::method" or "func_name"
    name: str
    class_name: str
    file_path: str
    start_line: int
    end_line: int
    body: str
    calls: list[tuple[str, str, int]] = field(default_factory=list)  # (qualifier, callee_name, line)
    is_abstract_class: bool = False


@dataclass
class _ClassInfo:
    name: str
    file_path: str
    start_line: int
    end_line: int
    is_abstract: bool = False
    parent: str = ""
    interfaces: list[str] = field(default_factory=list)
    constants: dict[str, str] = field(default_factory=dict)
    properties: dict[str, str] = field(default_factory=dict)
    methods: dict[str, _SymbolDef] = field(default_factory=dict)


@dataclass
class _ParsedCorpus:
    plugin_name: str = ""
    plugin_version: str = ""
    file_lines: dict[str, list[str]] = field(default_factory=dict)
    classes: dict[str, _ClassInfo] = field(default_factory=dict)
    classes_lower: dict[str, str] = field(default_factory=dict)
    interfaces: dict[str, dict[str, str]] = field(default_factory=dict)
    global_constants: dict[str, str] = field(default_factory=dict)
    functions: dict[str, _SymbolDef] = field(default_factory=dict)
    methods_by_name: dict[str, list[_SymbolDef]] = field(default_factory=dict)
    prop_types: dict[str, str] = field(default_factory=dict)  # prop_lower -> ClassName
    var_types: dict[tuple[str, str], str] = field(default_factory=dict)  # (file, var_lower) -> ClassName
    dead_abstract_classes: set[str] = field(default_factory=set)
    nonce_creators: dict[str, list[dict[str, Any]]] = field(default_factory=dict)
    direct_php_files: list[dict[str, Any]] = field(default_factory=list)
    raw_trees: dict[str, Any] = field(default_factory=dict)
    limitations: list[str] = field(default_factory=list)


def _node_text(node: Any) -> str:
    if node is None:
        return ""
    raw = getattr(node, "text", b"")
    if isinstance(raw, bytes):
        return raw.decode("utf-8", errors="replace")
    return str(raw)


def _unquote_php_string(text: str) -> str:
    s = text.strip()
    if len(s) >= 2 and s[0] == s[-1] and s[0] in ("'", '"'):
        return s[1:-1]
    return s


def _is_safe_rel_path(rel: str) -> bool:
    norm = str(rel or "").strip().replace("\\", "/")
    if not norm or "\x00" in norm or "\n" in norm or "\r" in norm:
        return False
    p = PurePosixPath(norm)
    return not p.is_absolute() and not norm.startswith(("/", "~")) and all(
        part not in ("", ".", "..") for part in norm.split("/")
    )


def _iter_php_rel_paths(target_root: Path) -> tuple[list[str], list[str]]:
    """Safely enumerate repository-relative PHP files (read-only, no escaping symlinks)."""
    root_real = target_root.resolve()
    rel_paths: list[str] = []
    limitations: list[str] = []
    for current, dirs, files in os.walk(root_real, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d.lower() not in _SKIP_DIRS)
        cur_path = Path(current)
        for fname in sorted(files):
            low = fname.lower()
            if not low.endswith(".php") or low.endswith(".l10n.php"):
                continue
            full = cur_path / fname
            if full.is_symlink():
                continue
            try:
                rel = full.relative_to(root_real).as_posix()
            except ValueError:
                continue
            if _is_safe_rel_path(rel):
                rel_paths.append(rel)
                if len(rel_paths) >= _MAX_PHP_FILES:
                    limitations.append(f"PHP 扫描达到 {_MAX_PHP_FILES} 文件上限，其余文件未扫描。")
                    return rel_paths, limitations
    return rel_paths, limitations


def _detect_plugin_header(file_texts: dict[str, str], target_root: Path | None = None) -> tuple[str, str]:
    plugin_name = ""
    plugin_version = ""
    root_php = sorted(p for p in file_texts if "/" not in p)
    for rel in root_php:
        head = file_texts[rel][:8192]
        m_name = re.search(r"^\s*\*?\s*Plugin Name:\s*(.+?)\s*$", head, re.MULTILINE | re.IGNORECASE)
        m_ver = re.search(r"^\s*\*?\s*Version:\s*([^\r\n]+?)\s*$", head, re.MULTILINE | re.IGNORECASE)
        if m_name:
            plugin_name = m_name.group(1).strip()[:200]
            if m_ver:
                plugin_version = m_ver.group(1).strip()[:80]
            break
    if not plugin_version and target_root is not None:
        for readme_name in ("readme.txt", "README.txt"):
            rp = target_root / readme_name
            if rp.is_file() and not rp.is_symlink():
                try:
                    txt = rp.read_text(encoding="utf-8", errors="replace")[:8192]
                    m_st = re.search(r"^\s*Stable tag:\s*([^\r\n]+?)\s*$", txt, re.MULTILINE | re.IGNORECASE)
                    if m_st and m_st.group(1).strip().lower() != "trunk":
                        plugin_version = m_st.group(1).strip()[:80]
                        break
                except OSError:
                    pass
    if not plugin_name and target_root is not None:
        plugin_name = target_root.name[:200]
    return plugin_name, plugin_version


def _extract_balanced_parens(text: str, open_idx: int) -> str:
    depth = 0
    in_quote: str | None = None
    escaped = False
    for idx in range(open_idx, min(len(text), open_idx + 2000)):
        ch = text[idx]
        if in_quote:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == in_quote:
                in_quote = None
            continue
        if ch in ("'", '"'):
            in_quote = ch
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return text[open_idx + 1:idx]
    return text[open_idx + 1:min(len(text), open_idx + 400)]


def _is_dynamic_unprepared_wpdb(text: str, open_paren_idx: int) -> bool:
    """Return True only when a $wpdb call contains dynamic non-int/non-prefix variables without prepare()."""
    arg_expr = _extract_balanced_parens(text, open_paren_idx)
    if not arg_expr or "prepare(" in arg_expr.lower():
        return False
    cleaned = _SAFE_WPDB_PROPS_RE.sub("", arg_expr)
    cleaned = _SAFE_INT_CAST_RE.sub("", cleaned)
    # Strip known safe $this->db/tbl property references (e.g. $this->tbl_users)
    cleaned = re.sub(r"\$this->(?:db|wpdb|tbl_[A-Za-z0-9_]+|table[A-Za-z0-9_]*)\b", "", cleaned)
    return bool(_PHP_VAR_RE.search(cleaned))


def _eval_php_expr(
    node: Any,
    enclosing_class: _ClassInfo | None,
    corpus: _ParsedCorpus,
) -> tuple[str, bool]:
    """Best-effort static evaluator for PHP hook/route string expressions.

    Returns (evaluated_string, is_dynamic).
    """
    if node is None:
        return "", True
    ntype = node.type
    if ntype in ("string", "encapsed_string"):
        raw = _node_text(node)
        unq = _unquote_php_string(raw)
        if ntype == "encapsed_string" and ("$" in unq or "{" in unq):
            return unq, True
        return unq, False
    if ntype == "binary_expression":
        children = node.named_children
        if len(children) >= 2:
            left, dyn_l = _eval_php_expr(children[0], enclosing_class, corpus)
            right, dyn_r = _eval_php_expr(children[1], enclosing_class, corpus)
            return left + right, (dyn_l or dyn_r)
    if ntype == "class_constant_access_expression":
        parts = [_node_text(c) for c in node.named_children]
        if len(parts) == 2:
            cls_ref, const_name = parts[0].lstrip("\\"), parts[1]
            target_cls = enclosing_class if cls_ref.lower() in ("self", "static") else corpus.classes.get(
                corpus.classes_lower.get(cls_ref.lower(), "")
            )
            if target_cls:
                if const_name in target_cls.constants:
                    return target_cls.constants[const_name], False
                for iface in target_cls.interfaces:
                    if const_name in corpus.interfaces.get(iface.lower(), {}):
                        return corpus.interfaces[iface.lower()][const_name], False
            if cls_ref.lower() in corpus.interfaces and const_name in corpus.interfaces[cls_ref.lower()]:
                return corpus.interfaces[cls_ref.lower()][const_name], False
            if const_name in corpus.global_constants:
                return corpus.global_constants[const_name], False
            return f"<{cls_ref}::{const_name}>", True
    if ntype == "member_access_expression":
        txt = _node_text(node).strip()
        m = re.match(r"^\$this\s*->\s*([A-Za-z_][A-Za-z0-9_]*)$", txt)
        if m and enclosing_class and m.group(1) in enclosing_class.properties:
            return enclosing_class.properties[m.group(1)], False
        return f"<{txt[:40]}>", True
    if ntype == "name":
        txt = _node_text(node).strip()
        if txt.upper() in ("GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"):
            return txt.upper(), False
        return f"<{txt[:40]}>", True
    if ntype == "parenthesized_expression" and node.named_children:
        return _eval_php_expr(node.named_children[0], enclosing_class, corpus)
    txt = _node_text(node).strip()
    return f"<{txt[:50]}>", True


def _extract_calls_from_subtree(root: Any) -> list[tuple[str, str, int]]:
    """Return list of (qualifier, callee_name, 1-based line) inside a function/method AST."""
    calls: list[tuple[str, str, int]] = []
    stack = [root]
    while stack:
        node = stack.pop()
        ntype = node.type
        if ntype == "function_call_expression":
            fn = node.child_by_field_name("function")
            if fn is not None:
                name = _node_text(fn).strip().lstrip("\\")
                if name:
                    calls.append(("", name, node.start_point[0] + 1))
        elif ntype == "member_call_expression":
            obj = node.child_by_field_name("object")
            name_node = node.child_by_field_name("name")
            if name_node is not None:
                calls.append((
                    _node_text(obj).strip()[:80] if obj is not None else "",
                    _node_text(name_node).strip(),
                    node.start_point[0] + 1,
                ))
        elif ntype == "scoped_call_expression":
            scope = node.child_by_field_name("scope")
            name_node = node.child_by_field_name("name")
            if name_node is not None:
                calls.append((
                    _node_text(scope).strip().lstrip("\\")[:80] if scope is not None else "",
                    _node_text(name_node).strip(),
                    node.start_point[0] + 1,
                ))
        elif ntype in ("include_expression", "include_once_expression", "require_expression", "require_once_expression"):
            calls.append(("", ntype.replace("_expression", ""), node.start_point[0] + 1))
        elif ntype in ("echo_statement", "print_intrinsic"):
            calls.append(("", "echo" if ntype == "echo_statement" else "print", node.start_point[0] + 1))
        stack.extend(reversed(node.named_children))
    return calls


def _extract_object_bindings(tree_root: Any, rel_path: str, corpus: _ParsedCorpus) -> None:
    """Capture `$this->prop = new ClassName()` and `$var = new ClassName()` bindings."""
    stack = [tree_root]
    while stack:
        node = stack.pop()
        if node.type == "assignment_expression":
            left = node.child_by_field_name("left")
            right = node.child_by_field_name("right")
            if left is not None and right is not None and right.type == "object_creation_expression":
                # Find class name child inside object_creation_expression
                cls_name = ""
                for ch in right.named_children:
                    if ch.type in ("name", "qualified_name"):
                        cls_name = _node_text(ch).strip().lstrip("\\").rsplit("\\", 1)[-1]
                        break
                if cls_name:
                    ltxt = _node_text(left).strip()
                    m_prop = re.search(r"->\s*([A-Za-z_][A-Za-z0-9_]*)$", ltxt)
                    if m_prop:
                        corpus.prop_types.setdefault(m_prop.group(1).lower(), cls_name)
                    elif left.type == "variable_name":
                        corpus.var_types[(rel_path, ltxt.lstrip("$").lower())] = cls_name
        elif node.type == "property_declaration":
            # PHP 7.4+ typed property: `private HelperClass $helper;`
            type_node = None
            prop_name = ""
            for ch in node.named_children:
                if ch.type in ("named_type", "optional_type", "name", "qualified_name"):
                    type_node = ch
                elif ch.type == "property_element":
                    for pe in ch.named_children:
                        if pe.type == "variable_name":
                            prop_name = _node_text(pe).strip().lstrip("$")
                            break
            if type_node is not None and prop_name:
                tname = _node_text(type_node).strip().lstrip("?\\").rsplit("\\", 1)[-1]
                if tname and tname.lower() not in {"string", "int", "float", "bool", "array", "object", "mixed", "callable", "iterable"}:
                    corpus.prop_types.setdefault(prop_name.lower(), tname)
        stack.extend(node.named_children)


def _index_php_corpus(
    file_bytes: dict[str, bytes],
    target_root: Path | None = None,
    limitations: list[str] | None = None,
) -> _ParsedCorpus:
    """Pass 1: parse all PHP files with Tree-sitter, index classes/methods/functions/nonces."""
    corpus = _ParsedCorpus(limitations=list(limitations or []))
    parser = _load_parser("php")
    file_texts: dict[str, str] = {}
    for rel, raw in file_bytes.items():
        txt = raw.decode("utf-8", errors="replace")
        file_texts[rel] = txt
        corpus.file_lines[rel] = txt.splitlines()

    corpus.plugin_name, corpus.plugin_version = _detect_plugin_header(file_texts, target_root)

    if parser is None:
        corpus.limitations.append("tree-sitter-php 不可用，未能执行确定性 AST 入口解析。")
        return corpus

    for rel, raw in file_bytes.items():
        try:
            tree = parser.parse(raw)
        except Exception as exc:
            corpus.limitations.append(f"解析 {rel} 失败 ({type(exc).__name__})。")
            continue
        corpus.raw_trees[rel] = tree
        lines = corpus.file_lines[rel]
        _extract_object_bindings(tree.root_node, rel, corpus)

        # Check direct-access PHP scripts (no early ABSPATH/WPINC guard + top-level request input)
        head_text = "\n".join(lines[:40])
        full_text = file_texts[rel]
        if not _ABSPATH_GUARD_RE.search(head_text):
            # Look for top-level (non-class, non-function) request superglobal use
            has_top_level_code = False
            for child in tree.root_node.named_children:
                if child.type in ("expression_statement", "if_statement", "switch_statement", "foreach_statement"):
                    snippet = _node_text(child)
                    if any(pat.search(snippet) for _, pat in _INPUT_PATTERNS[:5]):
                        has_top_level_code = True
                        break
            if has_top_level_code:
                corpus.direct_php_files.append({
                    "file_path": rel,
                    "start_line": 1,
                    "end_line": min(len(lines), 120),
                    "body": full_text[:20_000],
                })

        # Walk interfaces, traits, classes, and top-level functions
        stack: list[tuple[Any, _ClassInfo | None]] = [(tree.root_node, None)]
        while stack:
            node, cur_cls = stack.pop()
            ntype = node.type
            if ntype == "interface_declaration":
                iname = ""
                decl_list = None
                for ch in node.named_children:
                    if ch.type == "name" and not iname:
                        iname = _node_text(ch).strip()
                    elif ch.type == "declaration_list":
                        decl_list = ch
                if iname and decl_list is not None:
                    imap = corpus.interfaces.setdefault(iname.lower(), {})
                    for member in decl_list.named_children:
                        if member.type == "const_declaration":
                            for ce in member.named_children:
                                if ce.type == "const_element" and len(ce.named_children) >= 2:
                                    cname_c = _node_text(ce.named_children[0]).strip()
                                    val, is_dyn = _eval_php_expr(ce.named_children[1], None, corpus)
                                    if cname_c and not is_dyn:
                                        imap[cname_c] = val
                                        corpus.global_constants.setdefault(cname_c, val)
                continue
            if ntype in ("class_declaration", "trait_declaration"):
                cls_name = ""
                is_abstract = False
                parent = ""
                interfaces: list[str] = []
                decl_list = None
                for ch in node.named_children:
                    if ch.type == "abstract_modifier":
                        is_abstract = True
                    elif ch.type == "name" and not cls_name:
                        cls_name = _node_text(ch).strip()
                    elif ch.type == "base_clause":
                        for bc in ch.named_children:
                            if bc.type in ("name", "qualified_name"):
                                parent = _node_text(bc).strip().lstrip("\\").rsplit("\\", 1)[-1]
                                break
                    elif ch.type == "class_interface_clause":
                        for ic in ch.named_children:
                            if ic.type in ("name", "qualified_name"):
                                interfaces.append(_node_text(ic).strip().lstrip("\\").rsplit("\\", 1)[-1])
                    elif ch.type == "declaration_list":
                        decl_list = ch
                if cls_name:
                    cinfo = _ClassInfo(
                        name=cls_name,
                        file_path=rel,
                        start_line=node.start_point[0] + 1,
                        end_line=node.end_point[0] + 1,
                        is_abstract=is_abstract,
                        parent=parent,
                        interfaces=interfaces,
                    )
                    if decl_list is not None:
                        for member in decl_list.named_children:
                            if member.type == "const_declaration":
                                for ce in member.named_children:
                                    if ce.type == "const_element" and len(ce.named_children) >= 2:
                                        cname = _node_text(ce.named_children[0]).strip()
                                        val, is_dyn = _eval_php_expr(ce.named_children[1], cinfo, corpus)
                                        if cname and not is_dyn:
                                            cinfo.constants[cname] = val
                                            corpus.global_constants.setdefault(cname, val)
                            elif member.type == "property_declaration":
                                for pe in member.named_children:
                                    if pe.type == "property_element" and len(pe.named_children) >= 2:
                                        pname = _node_text(pe.named_children[0]).strip().lstrip("$")
                                        val, is_dyn = _eval_php_expr(pe.named_children[1], cinfo, corpus)
                                        if pname and not is_dyn:
                                            cinfo.properties[pname] = val
                            elif member.type == "method_declaration":
                                mname = ""
                                for mc in member.named_children:
                                    if mc.type == "name":
                                        mname = _node_text(mc).strip()
                                        break
                                if mname:
                                    sline = member.start_point[0] + 1
                                    eline = member.end_point[0] + 1
                                    body = "\n".join(lines[sline - 1:eline])
                                    if mname.lower() == "__construct":
                                        for pm in re.finditer(
                                            r"\$this\s*->\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(['\"])([^'\"\r\n]{1,120})\2\s*;",
                                            body,
                                        ):
                                            cinfo.properties.setdefault(pm.group(1), pm.group(3))
                                    sym = _SymbolDef(
                                        key=f"{cls_name}::{mname}",
                                        name=mname,
                                        class_name=cls_name,
                                        file_path=rel,
                                        start_line=sline,
                                        end_line=eline,
                                        body=body,
                                        calls=_extract_calls_from_subtree(member),
                                        is_abstract_class=is_abstract,
                                    )
                                    cinfo.methods[mname.lower()] = sym
                                    corpus.methods_by_name.setdefault(mname.lower(), []).append(sym)
                    corpus.classes[cls_name] = cinfo
                    corpus.classes_lower[cls_name.lower()] = cls_name
                continue
            elif ntype == "function_definition" and cur_cls is None:
                fname = ""
                for fc in node.named_children:
                    if fc.type == "name":
                        fname = _node_text(fc).strip()
                        break
                if fname:
                    sline = node.start_point[0] + 1
                    eline = node.end_point[0] + 1
                    body = "\n".join(lines[sline - 1:eline])
                    sym = _SymbolDef(
                        key=fname,
                        name=fname,
                        class_name="",
                        file_path=rel,
                        start_line=sline,
                        end_line=eline,
                        body=body,
                        calls=_extract_calls_from_subtree(node),
                    )
                    corpus.functions[fname.lower()] = sym
                continue
            for ch in reversed(node.named_children):
                stack.append((ch, cur_cls))

    # Compute dead abstract classes (abstract with zero concrete descendants anywhere in plugin)
    subclasses: dict[str, list[str]] = {}
    for cname, cinfo in corpus.classes.items():
        if cinfo.parent:
            parent_canon = corpus.classes_lower.get(cinfo.parent.lower(), cinfo.parent)
            subclasses.setdefault(parent_canon, []).append(cname)

    def _has_concrete_descendant(cname: str, seen: set[str]) -> bool:
        for child in subclasses.get(cname, []):
            if child in seen:
                continue
            seen.add(child)
            cobj = corpus.classes.get(child)
            if cobj and not cobj.is_abstract:
                return True
            if _has_concrete_descendant(child, seen):
                return True
        return False

    for cname, cinfo in corpus.classes.items():
        if cinfo.is_abstract and not _has_concrete_descendant(cname, {cname}):
            corpus.dead_abstract_classes.add(cname)

    # Index nonce creation sites across all non-dead-abstract symbols (and top-level file bodies)
    all_symbols: list[_SymbolDef] = list(corpus.functions.values())
    for cinfo in corpus.classes.values():
        if cinfo.name in corpus.dead_abstract_classes:
            continue
        all_symbols.extend(cinfo.methods.values())

    for sym in all_symbols:
        has_cap = bool(_CAP_CALL_RE.search(sym.body))
        for m in _NONCE_CREATE_RE.finditer(sym.body):
            action = m.group(2) or m.group(4) or m.group(6) or ""
            if not action:
                continue
            line = sym.start_line + sym.body[:m.start()].count("\n")
            corpus.nonce_creators.setdefault(action, []).append({
                "symbol": sym.key,
                "ref": f"{sym.file_path}:{line}",
                "has_cap_check": has_cap,
            })

    return corpus


def _resolve_callback_node(
    cb_node: Any,
    rel_path: str,
    enclosing_class: _ClassInfo | None,
    corpus: _ParsedCorpus,
) -> tuple[str, _SymbolDef | None]:
    """Resolve a PHP callable AST node to (display_name, SymbolDef | None)."""
    if cb_node is None:
        return "unknown", None
    ntype = cb_node.type

    # Inline closure / arrow function
    if ntype in ("anonymous_function_creation_expression", "arrow_function"):
        sline = cb_node.start_point[0] + 1
        eline = cb_node.end_point[0] + 1
        lines = corpus.file_lines.get(rel_path, [])
        body = "\n".join(lines[sline - 1:eline])
        key = f"<closure>@{rel_path}:{sline}"
        sym = _SymbolDef(
            key=key,
            name="<closure>",
            class_name=enclosing_class.name if enclosing_class else "",
            file_path=rel_path,
            start_line=sline,
            end_line=eline,
            body=body,
            calls=_extract_calls_from_subtree(cb_node),
        )
        return key, sym

    # String callback: 'func_name' or 'Class::method'
    if ntype in ("string", "encapsed_string"):
        val, _ = _eval_php_expr(cb_node, enclosing_class, corpus)
        val = val.strip().lstrip("\\")
        if "::" in val:
            cls_part, meth_part = val.split("::", 1)
            cls_part = cls_part.rsplit("\\", 1)[-1]
            cobj = corpus.classes.get(corpus.classes_lower.get(cls_part.lower(), ""))
            if cobj and meth_part.lower() in cobj.methods:
                sym = cobj.methods[meth_part.lower()]
                return sym.key, sym
            return f"{cls_part}::{meth_part}", None
        sym = corpus.functions.get(val.lower())
        if sym:
            return sym.key, sym
        return val or "unknown", None

    # Array callable: [$this, 'method'], [&$this, 'method'], [$this->helper, 'm'], [Class::class, 'm']
    if ntype == "array_creation_expression":
        elems = [c for c in cb_node.named_children if c.type == "array_element_initializer"]
        if len(elems) >= 2:
            target_node = elems[0].named_children[0] if elems[0].named_children else elems[0]
            # Unwrap by_ref (`&$this` / `&$this->helper`)
            if target_node.type == "by_ref" and target_node.named_children:
                target_node = target_node.named_children[0]
            method_node = elems[1].named_children[0] if elems[1].named_children else elems[1]
            method_name, is_dyn = _eval_php_expr(method_node, enclosing_class, corpus)
            method_name = method_name.strip()
            if not method_name or is_dyn:
                return _node_text(cb_node).strip()[:160], None

            target_txt = _node_text(target_node).strip()
            resolved_cls: _ClassInfo | None = None
            cls_hint = ""

            if target_txt == "$this" and enclosing_class is not None:
                resolved_cls = enclosing_class
                cls_hint = enclosing_class.name
            elif target_txt in ("__CLASS__", "self::class", "static::class") and enclosing_class is not None:
                resolved_cls = enclosing_class
                cls_hint = enclosing_class.name
            elif target_node.type == "class_constant_access_expression":
                cls_part = target_txt.split("::", 1)[0].strip().lstrip("\\").rsplit("\\", 1)[-1]
                cls_hint = cls_part
                resolved_cls = corpus.classes.get(corpus.classes_lower.get(cls_part.lower(), ""))
            elif target_node.type in ("string", "encapsed_string"):
                cls_part, _ = _eval_php_expr(target_node, enclosing_class, corpus)
                cls_part = cls_part.strip().lstrip("\\").rsplit("\\", 1)[-1]
                cls_hint = cls_part
                resolved_cls = corpus.classes.get(corpus.classes_lower.get(cls_part.lower(), ""))
            elif "->" in target_txt:
                m_prop = re.search(r"->\s*([A-Za-z_][A-Za-z0-9_]*)$", target_txt)
                if m_prop:
                    prop_cls = corpus.prop_types.get(m_prop.group(1).lower(), "")
                    if prop_cls:
                        cls_hint = prop_cls
                        resolved_cls = corpus.classes.get(corpus.classes_lower.get(prop_cls.lower(), ""))
            elif target_txt.startswith("$"):
                var_cls = corpus.var_types.get((rel_path, target_txt.lstrip("$").lower()), "")
                if var_cls:
                    cls_hint = var_cls
                    resolved_cls = corpus.classes.get(corpus.classes_lower.get(var_cls.lower(), ""))

            # Walk class + parent chain for method
            cur = resolved_cls
            seen_c: set[str] = set()
            while cur is not None and cur.name not in seen_c:
                seen_c.add(cur.name)
                if method_name.lower() in cur.methods:
                    sym = cur.methods[method_name.lower()]
                    return sym.key, sym
                if cur.parent:
                    cur = corpus.classes.get(corpus.classes_lower.get(cur.parent.lower(), ""))
                else:
                    cur = None

            # Fallback: unique non-dead-abstract method match across plugin
            matches = [
                s for s in corpus.methods_by_name.get(method_name.lower(), [])
                if s.class_name not in corpus.dead_abstract_classes
            ]
            if len(matches) == 1:
                return matches[0].key, matches[0]
            if cls_hint:
                return f"{cls_hint}::{method_name}", None
            return f"{target_txt}::{method_name}", None

    return _node_text(cb_node).strip()[:160] or "unknown", None


def _parse_php_assoc_array(arr_node: Any) -> dict[str, Any]:
    """Extract string-keyed entries from a PHP array_creation_expression."""
    out: dict[str, Any] = {}
    if arr_node is None or arr_node.type != "array_creation_expression":
        return out
    for ch in arr_node.named_children:
        if ch.type == "array_element_initializer" and len(ch.named_children) >= 2:
            key_txt = _unquote_php_string(_node_text(ch.named_children[0])).strip().lower()
            out[key_txt] = ch.named_children[1]
    return out


def _extract_rest_methods(methods_node: Any, enclosing_class: _ClassInfo | None, corpus: _ParsedCorpus) -> list[str]:
    if methods_node is None:
        return ["GET"]
    txt = _node_text(methods_node)
    found: list[str] = []
    upper = txt.upper()
    if "CREATABLE" in upper or "EDITABLE" in upper:
        found.append("POST")
    if "READABLE" in upper:
        found.append("GET")
    if "DELETABLE" in upper:
        found.append("DELETE")
    if "ALLMETHODS" in upper:
        found.extend(["GET", "POST", "PUT", "PATCH", "DELETE"])
    for m in ("GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"):
        if re.search(rf"\b{m}\b", upper) and m not in found:
            found.append(m)
    if not found:
        val, _ = _eval_php_expr(methods_node, enclosing_class, corpus)
        for token in re.findall(r"GET|POST|PUT|PATCH|DELETE", val.upper()):
            if token not in found:
                found.append(token)
    return found or ["GET"]


def _inspect_permission_callback(
    perm_node: Any,
    rel_path: str,
    enclosing_class: _ClassInfo | None,
    corpus: _ParsedCorpus,
) -> tuple[str, str, str, str]:
    """Analyze REST permission_callback -> (auth, min_role, cap_check, note)."""
    if perm_node is None:
        return "public", "none", "missing", "REST route omits permission_callback."
    raw = _node_text(perm_node).strip()
    unq = _unquote_php_string(raw).strip().lstrip("\\")
    if unq == "__return_true" or re.search(r"return\s+true\s*;|=>\s*true\b", raw, re.IGNORECASE) and not _CAP_CALL_RE.search(raw) and not _LOGGED_IN_RE.search(raw):
        return "public", "none", "missing", f"permission_callback is public ({unq or 'closure returning true'})."
    if unq == "__return_false":
        return "authenticated", "disabled", "present", "permission_callback returns false."

    cb_name, sym = _resolve_callback_node(perm_node, rel_path, enclosing_class, corpus)
    if sym is None:
        return "unknown", "unknown", "unknown", f"permission_callback '{cb_name}' could not be resolved statically."
    body = sym.body
    caps = _extract_capabilities(body)
    if caps:
        min_role = _min_role_from_caps(caps)
        return "authenticated", min_role, "present", f"permission_callback {cb_name} checks capability ({', '.join(caps[:3])})."
    if _LOGGED_IN_RE.search(body):
        return "authenticated", "subscriber", "missing", f"permission_callback {cb_name} checks is_user_logged_in() without capability check."
    if re.search(r"return\s+true\b", body, re.IGNORECASE):
        return "public", "none", "missing", f"permission_callback {cb_name} returns true without capability check."
    return "conditional", "unknown", "conditional", f"permission_callback {cb_name} requires manual review."


def _extract_capabilities(body: str) -> list[str]:
    caps: list[str] = []
    for m in _CAP_CALL_RE.finditer(body):
        fn = m.group(1).lower()
        cap = (m.group(3) or "").strip()
        if fn == "is_super_admin":
            caps.append("super_admin")
        elif cap:
            caps.append(cap)
        else:
            caps.append("<dynamic_cap>")
    return list(dict.fromkeys(caps))


def _extract_negated_guard_capabilities(body: str) -> list[str]:
    """Return capability strings used in explicit negated authorization guards (`!current_user_can(...)`)."""
    caps: list[str] = []
    for m in _NEGATED_CAP_GUARD_RE.finditer(body):
        raw = m.group(0).lower()
        cap = (m.group(2) or m.group(4) or m.group(6) or "").strip()
        if "is_super_admin" in raw:
            caps.append("super_admin")
        elif cap:
            caps.append(cap)
        else:
            caps.append("<dynamic_cap>")
    return list(dict.fromkeys(caps))


def _min_role_from_caps(caps: list[str]) -> str:
    low = {c.lower() for c in caps}
    if "super_admin" in low or low & _ADMIN_CAPS:
        return "administrator"
    if low & _EDITOR_CAPS:
        return "editor"
    if low & _AUTHOR_CAPS:
        return "author"
    if low & _CONTRIBUTOR_CAPS:
        return "contributor"
    if "read" in low:
        return "subscriber"
    return "conditional_role"


def _resolve_callee_symbols(
    caller: _SymbolDef,
    qualifier: str,
    callee_name: str,
    corpus: _ParsedCorpus,
) -> list[_SymbolDef]:
    low = callee_name.lower()
    if not low or low in _ALL_FUNC_SINKS:
        return []
    q = qualifier.strip()
    if not q:
        sym = corpus.functions.get(low)
        return [sym] if sym else []
    target_cls: _ClassInfo | None = None
    if q == "$this" and caller.class_name:
        target_cls = corpus.classes.get(caller.class_name)
    elif q.lower() in ("self", "static", "parent") and caller.class_name:
        c = corpus.classes.get(caller.class_name)
        if q.lower() == "parent" and c and c.parent:
            target_cls = corpus.classes.get(corpus.classes_lower.get(c.parent.lower(), ""))
        else:
            target_cls = c
    elif "->" in q:
        m_prop = re.search(r"->\s*([A-Za-z_][A-Za-z0-9_]*)$", q)
        if m_prop:
            pcls = corpus.prop_types.get(m_prop.group(1).lower(), "")
            if pcls:
                target_cls = corpus.classes.get(corpus.classes_lower.get(pcls.lower(), ""))
    elif q.startswith("$"):
        vcls = corpus.var_types.get((caller.file_path, q.lstrip("$").lower()), "")
        if vcls:
            target_cls = corpus.classes.get(corpus.classes_lower.get(vcls.lower(), ""))
    else:
        cname = q.rsplit("\\", 1)[-1]
        target_cls = corpus.classes.get(corpus.classes_lower.get(cname.lower(), ""))

    if target_cls is not None:
        cur: _ClassInfo | None = target_cls
        seen: set[str] = set()
        while cur is not None and cur.name not in seen:
            seen.add(cur.name)
            if low in cur.methods:
                return [cur.methods[low]]
            cur = corpus.classes.get(corpus.classes_lower.get(cur.parent.lower(), "")) if cur.parent else None
        return []

    # Fallback: unique non-dead-abstract method match
    matches = [
        s for s in corpus.methods_by_name.get(low, [])
        if s.class_name not in corpus.dead_abstract_classes
    ]
    return matches[:1] if len(matches) == 1 else []


def _scan_body_sinks(sym: _SymbolDef, hop: int) -> list[dict[str, Any]]:
    """Detect direct sinks inside one PHP function/method body."""
    found: list[dict[str, Any]] = []
    seen: set[tuple[str, int, str]] = set()
    body = sym.body

    def _add(sink_class: str, name: str, line: int) -> None:
        k = (sink_class, line, name)
        if k not in seen:
            seen.add(k)
            found.append({
                "class": sink_class,
                "name": name,
                "file_path": sym.file_path,
                "line": line,
                "hop": hop,
                "via_symbol": sym.key,
            })

    # 1. Dynamic unprepared $wpdb calls (skip static / prefix-only / absint-only queries)
    for m in _WPDB_CALL_RE.finditer(body):
        open_idx = m.end() - 1
        if _is_dynamic_unprepared_wpdb(body, open_idx):
            line = sym.start_line + body[:m.start()].count("\n")
            fn = m.group(1).lower()
            sclass = "sql_candidate" if fn == "query" else "sql_query_or_read"
            _add(sclass, f"wpdb->{fn}", line)

    # 2. AST call sites for non-SQL sinks
    for qual, cname, line in sym.calls:
        low = cname.lower()
        if low in ("query", "get_results", "get_row", "get_var", "get_col"):
            continue
        if low in ("include", "include_once", "require", "require_once"):
            # Only flag dynamic include/require (containing a $ variable on that line)
            line_idx = line - sym.start_line
            body_lines = body.splitlines()
            if 0 <= line_idx < len(body_lines) and "$" in body_lines[line_idx]:
                _add("php_file_include_candidate", low, line)
            continue
        if low in ("echo", "print"):
            line_idx = line - sym.start_line
            body_lines = body.splitlines()
            if 0 <= line_idx < len(body_lines):
                ln_txt = body_lines[line_idx]
                if _RAW_ECHO_INPUT_RE.search(ln_txt):
                    _add("output_xss_candidate", f"{low}($_INPUT)", line)
            continue
        sclass = _ALL_FUNC_SINKS.get(low)
        if sclass:
            _add(sclass, low, line)

    # 3. JSONP Content-Type: application/javascript + echo $_INPUT
    for m in _JS_CONTENT_TYPE_RE.finditer(body):
        window = body[m.end():m.end() + 700]
        me = _JSONP_ECHO_RE.search(window)
        if me:
            line = sym.start_line + body[:m.end() + me.start()].count("\n")
            _add("jsonp_xss_candidate", "jsonp_echo", line)

    # 4. Unescaped HTML attribute echo inside template/shortcode/handler
    for m in _UNESCAPED_ATTR_RE.finditer(body):
        line = sym.start_line + body[:m.start()].count("\n")
        _add("output_xss_candidate", "unescaped_html_attr", line)

    # 5. Filter-to-output context mismatch (wp_kses_post/wptexturize inside HTML attribute)
    for m in _ATTR_KSES_MISMATCH_RE.finditer(body):
        line = sym.start_line + body[:m.start()].count("\n")
        _add("attr_context_mismatch_xss", "kses_in_html_attr", line)

    # 6. Reflected XSS via unescaped add_query_arg / remove_query_arg echo
    for m in _UNESCAPED_QUERY_ARG_ECHO_RE.finditer(body):
        line = sym.start_line + body[:m.start()].count("\n")
        _add("reflected_xss_candidate", "unescaped_add_query_arg", line)

    # 7. Critical / dynamic option writes (e.g. update_option($key, ...) or users_can_register)
    for m in _CRITICAL_OPTION_WRITE_RE.finditer(body):
        line = sym.start_line + body[:m.start()].count("\n")
        _add("critical_option_write", "critical_update_option", line)

    # 8. Dynamic callback dispatch (call_user_func($user_cb) / [Class, $method])
    for m in _DYNAMIC_CALL_USER_FUNC_RE.finditer(body):
        line = sym.start_line + body[:m.start()].count("\n")
        _add("dynamic_callback_rce", "dynamic_call_user_func", line)

    return found


def _analyze_callback_chain(
    root_sym: _SymbolDef | None,
    corpus: _ParsedCorpus,
    max_hops: int = 3,
) -> dict[str, Any]:
    """Walk callback + up to 3 hops of callees for guards, inputs, nonces, and sinks."""
    if root_sym is None:
        return {
            "caps": [],
            "guard_caps": [],
            "has_logged_in": False,
            "has_ownership": False,
            "has_file_guard": False,
            "nonce_actions": [],
            "has_any_nonce": False,
            "soft_nonce_actions": [],
            "nonce_creators": [],
            "unguarded_nonce_creators": [],
            "inputs": [],
            "sinks": [],
            "callees": [],
            "has_dynamic_dispatch": False,
        }

    visited: set[str] = {root_sym.key}
    queue: deque[tuple[_SymbolDef, int]] = deque([(root_sym, 0)])
    chain_syms: list[tuple[_SymbolDef, int]] = []
    has_dynamic_dispatch = False

    while queue and len(chain_syms) < 25:
        sym, hop = queue.popleft()
        chain_syms.append((sym, hop))
        if hop >= max_hops:
            continue
        for qual, cname, _ in sym.calls:
            low = cname.lower()
            if low in ("call_user_func", "call_user_func_array", "do_action", "apply_filters"):
                has_dynamic_dispatch = True
            for callee in _resolve_callee_symbols(sym, qual, cname, corpus):
                if callee.key not in visited:
                    visited.add(callee.key)
                    queue.append((callee, hop + 1))

    caps: list[str] = []
    guard_caps: list[str] = []
    has_logged_in = False
    has_ownership = False
    has_file_guard = False
    nonce_actions: list[str] = []
    has_any_nonce = False
    soft_nonce_actions: list[str] = []
    inputs: list[str] = []
    sinks: list[dict[str, Any]] = []
    callees_with_sinks: list[_SymbolDef] = []
    guard_helper_callees: list[_SymbolDef] = []

    for sym, hop in chain_syms:
        body = sym.body
        if hop == 1 and _GUARD_HELPER_NAME_RE.search(sym.name) and sym not in guard_helper_callees:
            guard_helper_callees.append(sym)
        # Guards checked in callback or 1-hop guard helpers
        if hop == 0:
            guard_caps.extend(_extract_negated_guard_capabilities(body))
        if hop <= 1:
            caps.extend(_extract_capabilities(body))
            if _LOGGED_IN_RE.search(body):
                has_logged_in = True
            if _OWNERSHIP_RE.search(body):
                has_ownership = True
            if _NONCE_ANY_VERIFY_RE.search(body):
                has_any_nonce = True
            for m in _SOFT_NONCE_RE.finditer(body):
                soft_nonce_actions.append(m.group(2))
            if not soft_nonce_actions and _SOFT_NONCE_ANY_RE.search(body):
                soft_nonce_actions.append("<dynamic_nonce>")
            for m in _NONCE_VERIFY_RE.finditer(body):
                act = m.group(2) or m.group(4) or m.group(6) or ""
                if act and act not in nonce_actions:
                    nonce_actions.append(act)
        if _FILE_GUARD_RE.search(body):
            has_file_guard = True
        for label, pat in _INPUT_PATTERNS:
            if label not in inputs and pat.search(body):
                inputs.append(label)
        sym_sinks = _scan_body_sinks(sym, hop)
        if sym_sinks:
            sinks.extend(sym_sinks)
            if hop >= 1 and sym not in callees_with_sinks:
                callees_with_sinks.append(sym)

    # Sort sinks: high impact first, then closest hop
    sinks.sort(key=lambda s: (0 if s["class"] in _HIGH_SINK_CLASSES else 1, s["hop"], s["file_path"], s["line"]))

    nonce_creators: list[dict[str, Any]] = []
    unguarded_creators: list[dict[str, Any]] = []
    for act in list(dict.fromkeys(nonce_actions + soft_nonce_actions)):
        for c in corpus.nonce_creators.get(act, []):
            nonce_creators.append({"action": act, **c})
            if not c.get("has_cap_check"):
                unguarded_creators.append({"action": act, **c})

    # Combine sink-bearing callees + up to 2 direct guard/nonce helper callees
    # (e.g. validateNonce) so wp_deep_auditor does not re-search them on every cluster.
    bundled_callees: list[_SymbolDef] = list(callees_with_sinks[:2])
    for gh in guard_helper_callees:
        if gh not in bundled_callees and len(bundled_callees) < 3:
            bundled_callees.append(gh)

    return {
        "caps": list(dict.fromkeys(caps)),
        "guard_caps": list(dict.fromkeys(guard_caps)),
        "has_logged_in": has_logged_in,
        "has_ownership": has_ownership,
        "has_file_guard": has_file_guard,
        "nonce_actions": list(dict.fromkeys(nonce_actions)),
        "has_any_nonce": has_any_nonce,
        "soft_nonce_actions": list(dict.fromkeys(soft_nonce_actions)),
        "nonce_creators": nonce_creators[:8],
        "unguarded_nonce_creators": unguarded_creators[:8],
        "inputs": inputs,
        "sinks": sinks[:25],
        "callees": bundled_callees,
        "has_dynamic_dispatch": has_dynamic_dispatch,
    }


def _extract_raw_entrypoints(corpus: _ParsedCorpus) -> list[dict[str, Any]]:
    """Pass 2: extract WordPress entrypoints from all non-dead-abstract PHP ASTs."""
    raw_entries: list[dict[str, Any]] = []

    for rel, tree in corpus.raw_trees.items():
        # Walk AST tracking enclosing class so we skip dead abstract classes & resolve $this
        stack: list[tuple[Any, _ClassInfo | None]] = [(tree.root_node, None)]
        while stack:
            node, cur_cls = stack.pop()
            if node.type == "class_declaration":
                cname = ""
                for ch in node.named_children:
                    if ch.type == "name":
                        cname = _node_text(ch).strip()
                        break
                if cname in corpus.dead_abstract_classes:
                    continue
                next_cls = corpus.classes.get(cname, cur_cls)
                for ch in reversed(node.named_children):
                    stack.append((ch, next_cls))
                continue

            if node.type == "function_call_expression":
                fn_node = node.child_by_field_name("function")
                args_node = node.child_by_field_name("arguments")
                fn_name = _node_text(fn_node).strip().lstrip("\\").lower() if fn_node is not None else ""
                args = [
                    a.named_children[0] if (a.type == "argument" and a.named_children) else a
                    for a in (args_node.named_children if args_node is not None else [])
                ]
                reg_line = node.start_point[0] + 1

                if fn_name in ("add_action", "add_filter") and len(args) >= 2:
                    hook_val, hook_dyn = _eval_php_expr(args[0], cur_cls, corpus)
                    hook_low = hook_val.lower()
                    ep_type = ""
                    auth = "unknown"
                    min_role = "unknown"
                    pair_key = ""
                    methods = ["POST", "GET"]

                    if hook_low.startswith("wp_ajax_nopriv_"):
                        ep_type = "ajax"
                        auth = "public"
                        min_role = "none"
                        pair_key = "wp_ajax:" + hook_val[len("wp_ajax_nopriv_"):]
                    elif hook_low.startswith("wp_ajax_"):
                        ep_type = "ajax"
                        auth = "authenticated"
                        min_role = "subscriber"
                        pair_key = "wp_ajax:" + hook_val[len("wp_ajax_"):]
                    elif "_nopriv_" in hook_low and not hook_low.startswith("admin_post_"):
                        ep_type = "ajax"
                        auth = "public"
                        min_role = "none"
                        pair_key = "custom_ajax:" + hook_val.replace("_nopriv_", "_", 1)
                    elif hook_low.startswith("admin_post_nopriv_"):
                        ep_type = "admin_post"
                        auth = "public"
                        min_role = "none"
                        pair_key = "admin_post:" + hook_val[len("admin_post_nopriv_"):]
                    elif hook_low.startswith("admin_post_"):
                        ep_type = "admin_post"
                        auth = "authenticated"
                        min_role = "subscriber"
                        pair_key = "admin_post:" + hook_val[len("admin_post_"):]
                    elif hook_low.startswith("admin_action_"):
                        ep_type = "settings"
                        auth = "authenticated"
                        min_role = "subscriber"
                    elif hook_low in _REQUEST_HOOKS:
                        ep_type = "settings" if hook_low == "admin_init" else "frontend"
                        auth = "authenticated" if hook_low == "admin_init" else "public"
                        min_role = "subscriber" if hook_low == "admin_init" else "none"
                    elif hook_low in _RENDER_OUTPUT_HOOKS:
                        ep_type = "frontend"
                        auth = "public"
                        min_role = "none"

                    if ep_type:
                        cb_name, sym = _resolve_callback_node(args[1], rel, cur_cls, corpus)
                        # Filter noisy init/admin_init/wp_loaded hooks unless they read input or hit a high-risk sink
                        if hook_low in _REQUEST_HOOKS:
                            if sym is None:
                                pass
                            else:
                                quick = _analyze_callback_chain(sym, corpus, max_hops=2)
                                if not quick["inputs"] and not any(s["class"] in _HIGH_SINK_CLASSES for s in quick["sinks"]):
                                    ep_type = ""
                        elif hook_low in _RENDER_OUTPUT_HOOKS:
                            if sym is None:
                                ep_type = ""
                            else:
                                quick = _analyze_callback_chain(sym, corpus, max_hops=2)
                                xss_or_high = {
                                    "output_xss_candidate", "attr_context_mismatch_xss",
                                    "reflected_xss_candidate", "jsonp_xss_candidate",
                                    "deserialization", "shortcode_execution",
                                    "sql_candidate", "sql_query_or_read",
                                    "php_file_include_candidate",
                                }
                                if not any(s["class"] in xss_or_high for s in quick["sinks"]):
                                    ep_type = ""
                        if ep_type:
                            # Merge all AJAX hooks (e.g. wp_ajax_*, wp_ajax_nopriv_*, custom *_nopriv_*)
                            # targeting the exact same resolved PHP handler into one canonical entrypoint.
                            if ep_type == "ajax" and sym is not None:
                                pair_key = f"ajax_cb:{sym.key}"
                            elif ep_type == "admin_post" and sym is not None:
                                pair_key = f"admin_post_cb:{sym.key}"
                            raw_entries.append({
                                "entrypoint_type": ep_type,
                                "trigger": hook_val,
                                "hook_dynamic": hook_dyn,
                                "pair_key": pair_key,
                                "callback": cb_name,
                                "symbol": sym,
                                "reg_ref": f"{rel}:{reg_line}",
                                "methods": methods,
                                "auth": auth,
                                "min_role": min_role,
                                "perm_cap": "unknown",
                                "perm_note": "",
                            })

                elif fn_name == "register_rest_route" and len(args) >= 3:
                    ns_val, _ = _eval_php_expr(args[0], cur_cls, corpus)
                    rt_val, _ = _eval_php_expr(args[1], cur_cls, corpus)
                    route_str = f"/{ns_val.strip('/')}/{rt_val.lstrip('/')}"
                    spec_node = args[2]
                    route_specs: list[dict[str, Any]] = []
                    assoc = _parse_php_assoc_array(spec_node)
                    if "callback" in assoc or "permission_callback" in assoc or "methods" in assoc:
                        route_specs.append(assoc)
                    elif spec_node.type == "array_creation_expression":
                        for elem in spec_node.named_children:
                            if elem.type == "array_element_initializer" and elem.named_children:
                                sub = _parse_php_assoc_array(elem.named_children[-1])
                                if sub:
                                    route_specs.append(sub)
                    if not route_specs:
                        route_specs.append({})

                    for rspec in route_specs:
                        cb_node = rspec.get("callback")
                        cb_name, sym = _resolve_callback_node(cb_node, rel, cur_cls, corpus)
                        methods = _extract_rest_methods(rspec.get("methods"), cur_cls, corpus)
                        auth, min_role, perm_cap, perm_note = _inspect_permission_callback(
                            rspec.get("permission_callback"), rel, cur_cls, corpus
                        )
                        raw_entries.append({
                            "entrypoint_type": "rest",
                            "trigger": f"{'/'.join(methods)} {route_str}",
                            "hook_dynamic": False,
                            "pair_key": "",
                            "callback": cb_name,
                            "symbol": sym,
                            "reg_ref": f"{rel}:{reg_line}",
                            "methods": methods,
                            "auth": auth,
                            "min_role": min_role,
                            "perm_cap": perm_cap,
                            "perm_note": perm_note,
                        })

                elif fn_name == "add_shortcode" and len(args) >= 2:
                    tag_val, tag_dyn = _eval_php_expr(args[0], cur_cls, corpus)
                    cb_name, sym = _resolve_callback_node(args[1], rel, cur_cls, corpus)
                    raw_entries.append({
                        "entrypoint_type": "shortcode",
                        "trigger": f"[{tag_val}]",
                        "hook_dynamic": tag_dyn,
                        "pair_key": "",
                        "callback": cb_name,
                        "symbol": sym,
                        "reg_ref": f"{rel}:{reg_line}",
                        "methods": ["GET"],
                        "auth": "conditional",
                        "min_role": "contributor_or_subscriber",
                        "perm_cap": "not_applicable",
                        "perm_note": "Shortcode rendered on frontend; invokable by Contributor+ or via do_shortcode() chains.",
                    })

                elif fn_name in ("register_block_type", "register_block_type_from_metadata") and len(args) >= 2:
                    blk_val, blk_dyn = _eval_php_expr(args[0], cur_cls, corpus)
                    assoc = _parse_php_assoc_array(args[1])
                    rcb_node = assoc.get("render_callback")
                    if rcb_node is not None:
                        cb_name, sym = _resolve_callback_node(rcb_node, rel, cur_cls, corpus)
                        raw_entries.append({
                            "entrypoint_type": "block",
                            "trigger": f"block:{blk_val}",
                            "hook_dynamic": blk_dyn,
                            "pair_key": "",
                            "callback": cb_name,
                            "symbol": sym,
                            "reg_ref": f"{rel}:{reg_line}",
                            "methods": ["GET"],
                            "auth": "conditional",
                            "min_role": "contributor_or_subscriber",
                            "perm_cap": "not_applicable",
                            "perm_note": "Gutenberg dynamic block render_callback; inspect block attributes for Stored XSS, SQLi, LFI, and do_shortcode.",
                        })

            for ch in reversed(node.named_children):
                stack.append((ch, cur_cls))

    # Add direct-access standalone PHP scripts (e.g. custom ajax endpoints lacking ABSPATH exit)
    for dfile in corpus.direct_php_files:
        rel = dfile["file_path"]
        syn_sym = _SymbolDef(
            key=f"<top-level>@{rel}",
            name="<top-level>",
            class_name="",
            file_path=rel,
            start_line=dfile["start_line"],
            end_line=dfile["end_line"],
            body=dfile["body"],
            calls=_extract_calls_from_subtree(corpus.raw_trees[rel].root_node) if rel in corpus.raw_trees else [],
        )
        raw_entries.append({
            "entrypoint_type": "frontend",
            "trigger": f"direct_php:{rel}",
            "hook_dynamic": False,
            "pair_key": "",
            "callback": syn_sym.key,
            "symbol": syn_sym,
            "reg_ref": f"{rel}:1",
            "methods": ["GET", "POST"],
            "auth": "public",
            "min_role": "none",
            "perm_cap": "missing",
            "perm_note": "PHP script lacks early ABSPATH/WPINC guard and reads request superglobals at top-level.",
        })

    # Merge paired nopriv + authenticated hooks targeting the same callback
    merged: list[dict[str, Any]] = []
    pair_index: dict[tuple[str, str], int] = {}
    for item in raw_entries:
        pkey = item.get("pair_key") or ""
        if pkey:
            key = (pkey, item["callback"])
            if key in pair_index:
                existing = merged[pair_index[key]]
                if item["trigger"] not in existing["triggers"]:
                    existing["triggers"].append(item["trigger"])
                if item["reg_ref"] not in existing["reg_refs"]:
                    existing["reg_refs"].append(item["reg_ref"])
                if item["auth"] == "public":
                    existing["auth"] = "public"
                    existing["min_role"] = "none"
                continue
            pair_index[key] = len(merged)
        merged.append({
            **item,
            "triggers": [item["trigger"]],
            "reg_refs": [item["reg_ref"]],
        })

    return merged


def _score_and_classify_entry(entry: dict[str, Any], analysis: dict[str, Any]) -> tuple[str, int, list[str]]:
    """Compute deterministic Patchstack-aligned risk tier, score (0-100), and reasons."""
    auth = entry["authentication"]
    min_role = str(entry["minimum_role"] or "unknown").lower()
    cap_check = entry["capability_check"]
    sinks = analysis["sinks"]
    high_sinks = [s for s in sinks if s["class"] in _HIGH_SINK_CLASSES]
    med_sinks = [s for s in sinks if s["class"] not in _HIGH_SINK_CLASSES]
    soft_nonces = analysis["soft_nonce_actions"]
    unguarded_nonces = analysis["unguarded_nonce_creators"]

    score = 0
    reasons: list[str] = []

    is_public = auth == "public" or min_role in ("none", "unauthenticated", "public")
    is_low_priv = min_role in ("subscriber", "customer", "subscriber_or_unknown", "unknown", "conditional_role")
    is_admin = min_role in ("administrator", "editor", "disabled")

    if is_public:
        score += 45
        reasons.append("unauthenticated/public surface")
    elif is_low_priv:
        score += 30
        reasons.append(f"low-privilege surface ({min_role})")
    elif entry["entrypoint_type"] == "shortcode":
        score += 22
        reasons.append("shortcode surface")
    elif is_admin:
        score += 5
        reasons.append(f"capability-guarded ({min_role})")

    if soft_nonces:
        score += 35
        reasons.append(f"soft unchecked check_ajax_referer(..., false) on {', '.join(soft_nonces[:2])}")
    if cap_check == "missing" and not is_admin and entry["entrypoint_type"] in ("ajax", "rest", "admin_post"):
        score += 15
        reasons.append("no current_user_can() guard in handler/1-hop")
    if unguarded_nonces and cap_check == "missing" and not is_public:
        score += 15
        reasons.append("nonce minted in unguarded/frontend function")

    if high_sinks:
        score += 38
        top_classes = list(dict.fromkeys(s["class"] for s in high_sinks))[:3]
        reasons.append("high-impact sink(s): " + ", ".join(top_classes))
    elif med_sinks:
        score += 18
        top_classes = list(dict.fromkeys(s["class"] for s in med_sinks))[:3]
        reasons.append("medium sink(s): " + ", ".join(top_classes))

    if analysis["inputs"] and not high_sinks and not med_sinks:
        score += 8
        reasons.append("reads request input")
    if entry["symbol"] is None:
        score += 10
        reasons.append("callback unresolved statically")
    if analysis["has_dynamic_dispatch"]:
        score += 8
        reasons.append("dynamic dispatch present")

    # Dampen clearly hardened admin-only handlers (but never drop them from matrix)
    if is_admin and cap_check == "present" and entry["nonce_check"] == "present" and not soft_nonces:
        score = min(score, 22)

    score = max(0, min(100, score))
    if score >= 75:
        tier = "P0_CRITICAL_SURFACE"
    elif score >= 48:
        tier = "P1_HIGH_SIGNAL"
    elif score >= 25:
        tier = "P2_MEDIUM_LOW_PRIV"
    else:
        tier = "P3_ADMIN_OR_HARDENED"
    return tier, score, reasons


def _format_numbered_excerpt(
    lines: list[str],
    file_path: str,
    start_line: int,
    end_line: int,
    max_lines: int,
) -> str:
    if not lines:
        return f"// {file_path}:{start_line}-{end_line} (source unavailable)"
    s = max(1, start_line)
    e = min(len(lines), max(s, end_line))
    truncated = False
    actual_end = e
    if (e - s + 1) > max_lines:
        actual_end = s + max_lines - 1
        truncated = True
    out = [f"--- {file_path}:L{s}-L{actual_end} ---"]
    for idx in range(s, actual_end + 1):
        out.append(f"{idx:4d} | {lines[idx - 1][:220]}")
    if truncated:
        out.append(
            f"[BUNDLE EXCERPT TRUNCATED at {file_path}:L{actual_end} of L{e}; "
            f"call read_file('{file_path}', start_line={actual_end + 1}, end_line={e}) "
            "or get_function_boundary before concluding safety]"
        )
    return "\n".join(out)


def _scan_orphan_high_signal_leads(
    corpus: _ParsedCorpus,
    covered_sym_keys: set[str],
) -> list[dict[str, Any]]:
    """Find high-signal sinks/patterns outside already-bundled entrypoint callbacks."""
    leads: list[dict[str, Any]] = []
    seen_refs: set[str] = set()

    def _add_lead(kind: str, file_path: str, line: int, symbol: str, detail: str, start_line: int, end_line: int) -> None:
        ref = f"{file_path}:{line}"
        if ref in seen_refs or len(leads) >= _MAX_ORPHAN_LEADS:
            return
        seen_refs.add(ref)
        leads.append({
            "kind": kind,
            "ref": ref,
            "file_path": file_path,
            "line": line,
            "symbol": symbol,
            "detail": detail,
            "excerpt": _format_numbered_excerpt(
                corpus.file_lines.get(file_path, []), file_path, start_line, end_line, 45
            ),
        })

    all_syms: list[_SymbolDef] = list(corpus.functions.values())
    for cinfo in corpus.classes.values():
        if cinfo.name in corpus.dead_abstract_classes:
            continue
        all_syms.extend(cinfo.methods.values())

    for sym in all_syms:
        if sym.key in covered_sym_keys:
            continue
        if _SOFT_NONCE_ANY_RE.search(sym.body):
            m = _SOFT_NONCE_ANY_RE.search(sym.body)
            ln = sym.start_line + sym.body[:m.start()].count("\n") if m else sym.start_line
            _add_lead("soft_nonce_check", sym.file_path, ln, sym.key,
                      "Bare check_ajax_referer(..., false); return value unchecked",
                      max(sym.start_line, ln - 10), min(sym.end_line, ln + 25))
        sinks = _scan_body_sinks(sym, 0)
        for s in sinks:
            if s["class"] in {
                "code_execution", "deserialization", "file_upload", "wordpress_upload_api",
                "file_write", "file_delete", "shortcode_execution", "jsonp_xss_candidate",
                "sql_candidate", "sql_query_or_read", "attr_context_mismatch_xss",
                "reflected_xss_candidate", "critical_option_write", "dynamic_callback_rce",
            }:
                ln = int(s["line"])
                _add_lead(
                    s["class"], sym.file_path, ln, sym.key,
                    f"Orphan high-risk sink `{s['name']}` outside extracted hook callbacks (check dynamic hooks/callers)",
                    max(sym.start_line, ln - 12), min(sym.end_line, ln + 20),
                )
                break

    # Scan template/view PHP files for unescaped HTML attribute echo tags & JSONP outside functions
    for rel, lines in sorted(corpus.file_lines.items()):
        if len(leads) >= _MAX_ORPHAN_LEADS:
            break
        txt = "\n".join(lines)
        for m in _UNESCAPED_ATTR_RE.finditer(txt):
            ln = txt[:m.start()].count("\n") + 1
            _add_lead(
                "unescaped_html_attr", rel, ln, f"<template>@{rel}",
                "HTML attribute contains PHP echo without esc_attr()/esc_html()",
                max(1, ln - 8), min(len(lines), ln + 12),
            )
            break
        for m in _JS_CONTENT_TYPE_RE.finditer(txt):
            win = txt[m.end():m.end() + 700]
            if _JSONP_ECHO_RE.search(win):
                ln = txt[:m.start()].count("\n") + 1
                _add_lead(
                    "jsonp_xss_candidate", rel, ln, f"<jsonp>@{rel}",
                    "Content-Type: application/javascript followed by echoed request input",
                    max(1, ln - 5), min(len(lines), ln + 25),
                )
                break

    return leads


def _build_enriched_entries_and_bundles(
    corpus: _ParsedCorpus,
) -> dict[str, Any]:
    """Run Passes 2-4 and return canonical matrix dict + risk-tiered clusters."""
    merged = _extract_raw_entrypoints(corpus)
    matrix_rows: list[dict[str, Any]] = []
    enriched_rows: list[dict[str, Any]] = []
    seen_identities: set[tuple[str, str, str, tuple[str, ...]]] = set()

    for item in merged:
        sym: _SymbolDef | None = item["symbol"]
        analysis = _analyze_callback_chain(sym, corpus, max_hops=3)

        # Determine canonical source_refs (registration + callback definition)
        source_refs = list(item["reg_refs"])
        if sym is not None:
            cb_ref = f"{sym.file_path}:{sym.start_line}"
            if cb_ref not in source_refs:
                source_refs.append(cb_ref)
        source_refs = sorted(set(source_refs))[:25]

        # Refine authentication / minimum_role / guards from callback analysis.
        # CRITICAL: Never demote an explicitly public surface (wp_ajax_nopriv_*,
        # admin_post_nopriv_*, public REST, direct PHP) out of public/none just
        # because a conditional `if (current_user_can(...))` branch exists inside
        # the body (e.g. admin-only comment visibility or upload size exemptions).
        auth = item["auth"]
        min_role = item["min_role"]
        cap_check = item["perm_cap"]
        explicitly_public = (auth == "public")

        if explicitly_public:
            if analysis["guard_caps"] or analysis["caps"]:
                cap_check = "conditional"
            elif cap_check == "unknown":
                cap_check = "missing" if item["entrypoint_type"] in ("ajax", "rest", "admin_post", "settings") else "not_applicable"
        elif analysis["guard_caps"]:
            cap_check = "present"
            min_role = _min_role_from_caps(analysis["guard_caps"])
        elif analysis["caps"]:
            # Positive-only `if (current_user_can(...))` or 1-hop helper check is
            # conditional, not a confirmed handler-level authorization gate.
            cap_check = "conditional"
        elif cap_check == "unknown":
            cap_check = "missing" if item["entrypoint_type"] in ("ajax", "rest", "admin_post", "settings") else "not_applicable"

        if analysis["soft_nonce_actions"]:
            nonce_check = "missing"
        elif analysis["has_any_nonce"]:
            nonce_check = "present"
        else:
            nonce_check = "missing" if item["entrypoint_type"] in ("ajax", "admin_post", "settings") else "not_applicable"

        obj_scope = "conditional" if analysis["has_ownership"] else (
            "missing" if any(s["class"] == "destructive_delete" for s in analysis["sinks"]) else "unknown"
        )

        trigger_str = " / ".join(dict.fromkeys(item["triggers"]))[:1800]
        callback_str = str(item["callback"] or "unknown")[:900]
        src_paths = tuple(sorted({ref.split(":", 1)[0] for ref in source_refs}))
        ident = (item["entrypoint_type"], trigger_str, callback_str, src_paths)
        if ident in seen_identities:
            continue
        seen_identities.add(ident)

        limitations: list[str] = []
        if item.get("hook_dynamic"):
            limitations.append("Hook name contains dynamic expression; verify runtime action slug.")
        if item.get("perm_note"):
            limitations.append(item["perm_note"])
        if sym is None:
            limitations.append("Callback could not be resolved to a PHP definition; inspect manually.")
        if analysis["soft_nonce_actions"]:
            limitations.append(
                f"SOFT NONCE CHECK: bare check_ajax_referer({', '.join(analysis['soft_nonce_actions'][:2])}, ..., false); return value unchecked."
            )
        if analysis["unguarded_nonce_creators"]:
            refs = ", ".join(c["ref"] for c in analysis["unguarded_nonce_creators"][:3])
            limitations.append(f"Verified nonce action is minted in unguarded function(s): {refs}.")
        if analysis["has_file_guard"] and any(s["class"].startswith("file_") or s["class"] == "wordpress_upload_api" for s in analysis["sinks"]):
            limitations.append("File guard helper (basename/sanitize_file_name/upload_mimes) detected in call chain; verify path+extension control.")

        sink_labels = list(dict.fromkeys(
            f"{s['name']} ({s['class']}@{s['file_path']}:{s['line']})"
            for s in analysis["sinks"][:12]
        ))

        matrix_entry = {
            "entrypoint_type": item["entrypoint_type"],
            "trigger": trigger_str,
            "callback": callback_str,
            "source_refs": source_refs,
            "methods": item["methods"][:12],
            "authentication": auth,
            "minimum_role": min_role,
            "capability_check": cap_check,
            "nonce_check": nonce_check,
            "object_scope": obj_scope,
            "input_sources": analysis["inputs"][:20],
            "sinks": sink_labels[:20],
            "runtime_test_hint": (
                f"Test {item['entrypoint_type']} `{trigger_str}` as {min_role} over HTTP "
                f"(callback `{callback_str}`)."
            )[:500],
            "limitations": limitations[:20],
        }
        tier, score, reasons = _score_and_classify_entry(
            {**matrix_entry, "symbol": sym}, analysis
        )
        matrix_rows.append(matrix_entry)
        enriched_rows.append({
            "matrix_index": len(matrix_rows) - 1,
            "matrix_entry": matrix_entry,
            "symbol": sym,
            "analysis": analysis,
            "priority_tier": tier,
            "priority_score": score,
            "priority_reasons": reasons,
        })

    # Sort enriched rows by priority score desc, then deterministic trigger/callback order
    enriched_rows.sort(
        key=lambda r: (
            -int(r["priority_score"]),
            r["matrix_entry"]["entrypoint_type"],
            r["matrix_entry"]["trigger"],
            r["matrix_entry"]["callback"],
        )
    )

    # Group priority tiers into compact audit clusters keeping sibling class methods together
    clusters: list[dict[str, Any]] = []
    covered_sym_keys: set[str] = set()
    tier_order = ("P0_CRITICAL_SURFACE", "P1_HIGH_SIGNAL", "P2_MEDIUM_LOW_PRIV", "P3_ADMIN_OR_HARDENED")

    for tier in tier_order:
        tier_rows = [r for r in enriched_rows if r["priority_tier"] == tier]
        if not tier_rows:
            continue
        # Group by callback class or primary file so sibling handlers land together
        grouped: dict[str, list[dict[str, Any]]] = {}
        for r in tier_rows:
            sym = r["symbol"]
            grp_key = (
                sym.class_name if (sym and sym.class_name)
                else (sym.file_path if sym else r["matrix_entry"]["source_refs"][0].split(":", 1)[0])
            )
            grouped.setdefault(grp_key, []).append(r)

        ordered_groups = sorted(
            grouped.items(),
            key=lambda kv: (-max(x["priority_score"] for x in kv[1]), kv[0]),
        )

        # Pack into bounded clusters
        cur_items: list[dict[str, Any]] = []
        cur_chars = 0
        cur_callees: dict[str, str] = {}

        def _flush_cluster(cluster_tier: str) -> None:
            nonlocal cur_items, cur_chars, cur_callees
            if not cur_items:
                return
            clusters.append({
                "cluster_index": len(clusters),
                "cluster_kind": "entrypoints",
                "priority_tier": cluster_tier,
                "is_priority": cluster_tier != "P3_ADMIN_OR_HARDENED",
                "max_score": max(x["priority_score"] for x in cur_items),
                "entrypoint_count": len(cur_items),
                "matrix_indices": [x["matrix_index"] for x in cur_items],
                "items": cur_items,
                "shared_callee_excerpts": dict(cur_callees),
                "approx_chars": cur_chars,
            })
            cur_items = []
            cur_chars = 0
            cur_callees = {}

        for _grp_name, grp_rows in ordered_groups:
            for r in grp_rows:
                sym = r["symbol"]
                if sym is not None:
                    covered_sym_keys.add(sym.key)
                cb_excerpt = ""
                if sym is not None and tier != "P3_ADMIN_OR_HARDENED":
                    cb_excerpt = _format_numbered_excerpt(
                        corpus.file_lines.get(sym.file_path, []),
                        sym.file_path,
                        sym.start_line,
                        sym.end_line,
                        _MAX_CALLBACK_EXCERPT_LINES,
                    )
                new_callees: dict[str, str] = {}
                if tier != "P3_ADMIN_OR_HARDENED":
                    for callee in r["analysis"]["callees"][:3]:
                        covered_sym_keys.add(callee.key)
                        if callee.key not in cur_callees:
                            new_callees[callee.key] = _format_numbered_excerpt(
                                corpus.file_lines.get(callee.file_path, []),
                                callee.file_path,
                                callee.start_line,
                                callee.end_line,
                                _MAX_CALLEE_EXCERPT_LINES,
                            )
                item_chars = len(cb_excerpt) + sum(len(v) for v in new_callees.values()) + 650
                if cur_items and (
                    len(cur_items) >= _MAX_ENTRIES_PER_CLUSTER
                    or (cur_chars + item_chars) > _MAX_BUNDLE_CHARS
                ):
                    _flush_cluster(tier)
                cur_callees.update(new_callees)
                cur_items.append({
                    "matrix_index": r["matrix_index"],
                    "entrypoint_type": r["matrix_entry"]["entrypoint_type"],
                    "trigger": r["matrix_entry"]["trigger"],
                    "callback": r["matrix_entry"]["callback"],
                    "source_refs": r["matrix_entry"]["source_refs"],
                    "methods": r["matrix_entry"]["methods"],
                    "authentication": r["matrix_entry"]["authentication"],
                    "minimum_role": r["matrix_entry"]["minimum_role"],
                    "capability_check": r["matrix_entry"]["capability_check"],
                    "capabilities_found": r["analysis"]["caps"][:6],
                    "nonce_check": r["matrix_entry"]["nonce_check"],
                    "soft_nonce_actions": r["analysis"]["soft_nonce_actions"],
                    "nonce_creators": r["analysis"]["nonce_creators"][:4],
                    "unguarded_nonce_creators": r["analysis"]["unguarded_nonce_creators"][:4],
                    "input_sources": r["matrix_entry"]["input_sources"],
                    "sinks": r["analysis"]["sinks"][:10],
                    "limitations": r["matrix_entry"]["limitations"],
                    "priority_tier": r["priority_tier"],
                    "priority_score": r["priority_score"],
                    "priority_reasons": r["priority_reasons"],
                    "callback_excerpt": cb_excerpt,
                    "callee_keys": [c.key for c in r["analysis"]["callees"][:2]],
                })
                cur_chars += item_chars

        _flush_cluster(tier)

    # Orphan high-signal sink/template/JSONP cluster
    orphan_leads = _scan_orphan_high_signal_leads(corpus, covered_sym_keys)
    if orphan_leads:
        # Insert orphan sweep right before P3_ADMIN_OR_HARDENED clusters
        insert_pos = next(
            (i for i, c in enumerate(clusters) if c["priority_tier"] == "P3_ADMIN_OR_HARDENED"),
            len(clusters),
        )
        orphan_cluster = {
            "cluster_index": insert_pos,
            "cluster_kind": "orphan_sinks",
            "priority_tier": "P1_ORPHAN_SINK_SWEEP",
            "is_priority": True,
            "max_score": 65,
            "entrypoint_count": len(orphan_leads),
            "matrix_indices": [],
            "items": orphan_leads,
            "shared_callee_excerpts": {},
            "approx_chars": sum(len(x["excerpt"]) + 200 for x in orphan_leads),
        }
        clusters.insert(insert_pos, orphan_cluster)
        for idx, cl in enumerate(clusters):
            cl["cluster_index"] = idx

    completeness_notes = [
        f"Deterministic Tree-sitter PHP extractor scanned {len(corpus.file_lines)} PHP file(s), "
        f"{len(corpus.classes)} class(es), {len(corpus.functions)} global function(s), "
        f"and {len(corpus.nonce_creators)} distinct wp_create_nonce action(s).",
    ]
    if corpus.dead_abstract_classes:
        completeness_notes.append(
            f"Excluded {len(corpus.dead_abstract_classes)} unextended abstract base class(es) "
            f"(no concrete subclass in target build): {', '.join(sorted(corpus.dead_abstract_classes)[:10])}."
        )
    completeness_notes.extend(corpus.limitations[:20])

    tier_counts = {
        t: sum(1 for r in enriched_rows if r["priority_tier"] == t)
        for t in tier_order
    }

    return {
        "matrix_input": {
            "plugin_name": corpus.plugin_name or "Unknown WordPress Plugin",
            "plugin_version": corpus.plugin_version or "unknown",
            "entrypoints": matrix_rows[:1000],
            "completeness_notes": completeness_notes[:50],
            "unexamined_surfaces": [
                "Dynamic hook loops (e.g. foreach registering variable action names) and runtime-only third-party filters require follow-up inspection via orphan_sinks cluster and find_callers.",
                "Client-side JavaScript DOM XSS is excluded from PHP entrypoint extraction unless linked to a PHP handler.",
            ],
        },
        "clusters": clusters,
        "stats": {
            "php_files_scanned": len(corpus.file_lines),
            "classes_indexed": len(corpus.classes),
            "functions_indexed": len(corpus.functions),
            "dead_abstract_classes": sorted(corpus.dead_abstract_classes),
            "nonce_actions_minted": len(corpus.nonce_creators),
            "entrypoints_extracted": len(matrix_rows),
            "tier_counts": tier_counts,
            "orphan_leads_count": len(orphan_leads),
            "total_clusters": len(clusters),
            "priority_clusters": sum(1 for c in clusters if c.get("is_priority")),
        },
    }


def extract_wordpress_surface_from_dir(target_dir: str | os.PathLike[str]) -> dict[str, Any]:
    """Synchronous read-only deterministic extraction for CLI dry-runs and unit tests."""
    root = Path(target_dir).resolve()
    rel_paths, limitations = _iter_php_rel_paths(root)
    file_bytes: dict[str, bytes] = {}
    for rel in rel_paths:
        full = root / rel
        try:
            raw = full.read_bytes()
            if len(raw) > _MAX_FILE_BYTES:
                raw = raw[:_MAX_FILE_BYTES]
                limitations.append(f"{rel} 超过 {_MAX_FILE_BYTES} bytes，按上限截断。")
            file_bytes[rel] = raw
        except OSError as exc:
            limitations.append(f"无法读取 {rel} ({type(exc).__name__})。")
    corpus = _index_php_corpus(file_bytes, target_root=root, limitations=limitations)
    return _build_enriched_entries_and_bundles(corpus)


async def extract_and_persist_wordpress_fast_surface(ctx: Any) -> dict[str, Any]:
    """Async deterministic extraction inside an active Mantis RunContext.

    Reads target source strictly read-only through `ctx.sandbox` (INV-4),
    writes canonical `wordpress_entrypoint_matrix`, `wordpress_audit_coverage`,
    `wordpress_path_candidates`, and `wordpress_fast_bundles` artifacts.
    """
    from core.database import read_artifact, record_artifact
    from core.environments.static_env import StaticOnlyEnvironment
    from core.paths import resolve_db_path
    from core.schemas import WordPressEntrypointMatrixInput
    from tools.wordpress_audit_tools import (
        _COVERAGE_JSON,
        _ENTRYPOINT_PATH,
        _path_for_resource,
        build_wordpress_path_candidates,
    )
    from tools.wordpress_entrypoint_tools import (
        campaign_entrypoint_scope,
        record_wordpress_entrypoints,
    )

    jail = str(getattr(ctx, "path_root", "") or getattr(ctx, "jail_dir", "") or getattr(ctx, "target_file", "") or "")
    if not jail:
        return {"status": "skipped", "reason": "No target root in RunContext."}
    root = Path(jail).resolve()
    if root.is_file():
        root = root.parent

    sandbox = getattr(ctx, "sandbox", None)
    if sandbox is None or not hasattr(sandbox, "read_file"):
        sandbox = StaticOnlyEnvironment(target_path=str(root))

    rel_paths, limitations = _iter_php_rel_paths(root)
    file_bytes: dict[str, bytes] = {}
    for rel in rel_paths:
        try:
            raw = await sandbox.read_file(Path(rel))
            if len(raw) > _MAX_FILE_BYTES:
                raw = raw[:_MAX_FILE_BYTES]
                limitations.append(f"{rel} 超过 {_MAX_FILE_BYTES} bytes，按上限截断。")
            file_bytes[rel] = raw
        except Exception as exc:
            limitations.append(f"无法通过 sandbox 读取 {rel} ({type(exc).__name__})。")

    corpus = _index_php_corpus(file_bytes, target_root=root, limitations=limitations)
    result = _build_enriched_entries_and_bundles(corpus)

    # 1. Persist canonical wordpress_entrypoint_matrix + initial wordpress_audit_coverage
    matrix_input = WordPressEntrypointMatrixInput.model_validate(result["matrix_input"])
    rec_msg = record_wordpress_entrypoints(matrix_input)

    # 2. Build canonical Tree-sitter path candidates (reuses structural_index when available)
    path_msg = ""
    if rec_msg.startswith("SUCCESS"):
        path_msg = await build_wordpress_path_candidates()

    # 3. Enrich bundle items with saved entrypoint_ids, unit_ids, and active campaign scope
    resource = str(getattr(ctx, "artifact_resource", "") or getattr(ctx, "target_file", "") or "")
    db_path = resolve_db_path(ctx.db_path)
    matrix_text = read_artifact(
        db_path,
        filepath=_path_for_resource(resource, _ENTRYPOINT_PATH),
        artifact_type="wordpress_entrypoint_matrix",
        run_id=ctx.run_id,
        resource=resource,
    )
    coverage_text = read_artifact(
        db_path,
        filepath=_path_for_resource(resource, _COVERAGE_JSON),
        artifact_type="wordpress_audit_coverage",
        run_id=ctx.run_id,
        resource=resource,
    )

    saved_entries: list[dict[str, Any]] = []
    scoped_ids: set[str] | None = None
    if matrix_text:
        saved_matrix = json.loads(matrix_text)
        saved_entries = [r for r in saved_matrix.get("entrypoints", []) if isinstance(r, dict)]
        scoped_rows, _scope = campaign_entrypoint_scope(ctx, saved_entries)
        scoped_ids = {str(r.get("entrypoint_id") or "") for r in scoped_rows}

    units_by_ep: dict[str, list[dict[str, str]]] = {}
    if coverage_text:
        worklist = json.loads(coverage_text)
        for u in worklist.get("units", []):
            ep_id = str(u.get("entrypoint_id") or "")
            if ep_id:
                units_by_ep.setdefault(ep_id, []).append({
                    "unit_id": str(u.get("unit_id") or ""),
                    "attacker_role": str(u.get("attacker_role") or ""),
                    "perspective": str(u.get("perspective") or ""),
                })

    final_clusters: list[dict[str, Any]] = []
    for cl in result["clusters"]:
        if cl["cluster_kind"] == "entrypoints":
            scoped_items = []
            for item in cl["items"]:
                idx = int(item.get("matrix_index", -1))
                ep_id = str(saved_entries[idx].get("entrypoint_id") or "") if 0 <= idx < len(saved_entries) else ""
                if scoped_ids is not None and ep_id and ep_id not in scoped_ids:
                    continue
                ep_units = units_by_ep.get(ep_id, [])
                # Prefer forward_path_review unit_id as primary quick-reference unit
                primary_unit = next(
                    (u for u in ep_units if u.get("perspective") == "forward_path_review"),
                    ep_units[0] if ep_units else None,
                )
                scoped_items.append({
                    **item,
                    "entrypoint_id": ep_id,
                    "primary_unit": primary_unit,
                    "unit_ids": [u["unit_id"] for u in ep_units],
                })
            if not scoped_items:
                continue
            final_clusters.append({
                **cl,
                "cluster_index": len(final_clusters),
                "entrypoint_count": len(scoped_items),
                "entrypoint_ids": [x["entrypoint_id"] for x in scoped_items if x.get("entrypoint_id")],
                "items": scoped_items,
            })
        else:
            final_clusters.append({
                **cl,
                "cluster_index": len(final_clusters),
                "entrypoint_ids": [],
            })

    bundle_payload = {
        "schema_version": 1,
        "plugin_name": result["matrix_input"]["plugin_name"],
        "plugin_version": result["matrix_input"]["plugin_version"],
        "stats": {
            **result["stats"],
            "scoped_clusters": len(final_clusters),
            "scoped_priority_clusters": sum(1 for c in final_clusters if c.get("is_priority")),
        },
        "dispatched_clusters": [],
        "clusters": final_clusters,
    }

    suffix = hashlib.sha256(resource.encode("utf-8", "replace")).hexdigest()[:12]
    bundle_path = f"workspace/kb/wordpress/fast-audit-bundles-{suffix}.json"
    record_artifact(
        db_path,
        ctx.run_id,
        "wordpress_fast_bundles",
        bundle_path,
        json.dumps(bundle_payload, ensure_ascii=False, indent=2),
        metadata={"resource": resource, "generated_by": "core.wp_fast_extractor"},
    )

    return {
        "status": "ok" if rec_msg.startswith("SUCCESS") else "error",
        "record_message": rec_msg,
        "path_message": path_msg,
        "stats": bundle_payload["stats"],
        "bundle_path": bundle_path,
    }
