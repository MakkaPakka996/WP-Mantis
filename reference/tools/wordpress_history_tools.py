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

"""WordPress.org release history and WordPress vulnerability-intelligence lookups."""

from __future__ import annotations

import hashlib
from html import unescape
import json
import logging
import os
import re
from datetime import datetime, timezone
from typing import Any

import requests

from core.context import current_run_context
from core.database import record_artifact
from core.paths import resolve_db_path
from core.llm_gateway import safe_markdown_fence, safe_markdown_span, wrap_untrusted_content

logger = logging.getLogger(__name__)

_SLUG_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,98}[a-z0-9])?$")
_VERSION_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.+_!~-]{0,63}$")
_MAX_RESPONSE_BYTES = 4 * 1024 * 1024
_TIMEOUT = (5, 20)


def _bounded_json_get(
    url: str,
    *,
    headers: dict[str, str] | None = None,
    params: dict[str, str] | None = None,
) -> tuple[int, Any]:
    """GET a fixed-provider endpoint without redirects or unbounded body reads."""
    response = None
    try:
        response = requests.get(
            url,
            params=params,
            headers={"User-Agent": "WP-Mantis/0.2 (+WordPress plugin history lookup)", **(headers or {})},
            timeout=_TIMEOUT,
            allow_redirects=False,
            stream=True,
        )
        status = int(response.status_code)
        if 300 <= status < 400:
            return status, {"error": "redirect_refused"}
        if status != 200:
            return status, {"error": "http_error"}
        declared = response.headers.get("Content-Length", "")
        if declared.isdigit() and int(declared) > _MAX_RESPONSE_BYTES:
            return status, {"error": "response_too_large"}
        body = bytearray()
        for chunk in response.iter_content(chunk_size=65536):
            if not chunk:
                continue
            body.extend(chunk)
            if len(body) > _MAX_RESPONSE_BYTES:
                return status, {"error": "response_too_large"}
        try:
            return status, json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return status, {"error": "invalid_json"}
    except requests.RequestException as exc:
        # Do not include the request URL, headers, or exception text: provider
        # exceptions may contain query strings or credential-bearing URLs.
        logger.info("WordPress history provider request failed (%s).", type(exc).__name__)
        return 0, {"error": "network_error", "error_type": type(exc).__name__}
    finally:
        if response is not None:
            response.close()


def _source_result(status: str, **values: Any) -> dict[str, Any]:
    return {"status": status, **values}


def _extract_advisories(payload: Any) -> tuple[bool, list[dict[str, Any]], int]:
    """Normalize common vulnerability-feed response envelopes without guessing."""
    if isinstance(payload, list):
        rows = payload
    elif isinstance(payload, dict):
        rows = payload.get("vulnerabilities")
        if rows is None:
            return False, [], 0
    else:
        return False, [], 0
    if not isinstance(rows, list):
        return False, [], 0
    total_count = len(rows)
    fields = (
        "id", "title", "name", "description", "disclosed_at", "created_at",
        "product_slug", "product_name", "fixed_in", "introduced_in",
        "vuln_type", "vulnerability_type", "severity", "cvss", "cvss_score",
        "cve", "CVE", "references", "direct_url", "source",
    )
    normalized = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        item: dict[str, Any] = {}
        for field in fields:
            value = row.get(field)
            if value is None:
                continue
            if isinstance(value, str):
                item[field] = value[:1200 if field == "description" else 500]
            elif isinstance(value, (int, float, bool)):
                item[field] = value
            elif isinstance(value, (list, dict)):
                item[field] = value[:10] if isinstance(value, list) else value
        normalized.append(item)
        if len(normalized) >= 50:
            break
    return True, normalized, total_count


def _render_markdown(result: dict[str, Any]) -> str:
    local_version = result.get("local_version") or "未知"
    lines = [
        "# WordPress 插件版本与安全历史",
        "",
        f"- 插件 slug：`{result.get('plugin_slug') or '未知'}`",
        f"- 本地代码版本：`{local_version}`",
        f"- 采集时间：`{result['collected_at']}`",
        "- 说明：外部版本记录和漏洞公告用于提供历史背景；它们不能单独证明当前代码存在漏洞。",
        "",
        "## WordPress.org 发布记录",
        "",
    ]
    wporg = result.get("wordpress_org", {})
    if wporg.get("status") == "checked":
        lines.extend([
            f"- 最新版本：`{safe_markdown_span(str(wporg.get('latest_version') or '未知'))}`",
            f"- 活跃安装量：`{safe_markdown_span(str(wporg.get('active_installs', '未知')))}`",
            f"- 最近更新：`{safe_markdown_span(str(wporg.get('last_updated') or '未知'))}`",
            f"- 已列出的版本数：{wporg.get('version_count', 0)}",
            f"- 版本目录：[WordPress.org 插件页面]({wporg.get('plugin_url')})",
        ])
        versions = wporg.get("versions", [])
        if versions:
            lines.extend(["", "可用版本（来源返回顺序，最多展示 40 项）：", ""])
            lines.extend(f"- `{safe_markdown_span(str(version))}`" for version in versions[:40])
        changelog = wporg.get("changelog_text", "")
        if changelog:
            lines.extend(["", "### 官方 readme changelog 摘要", "", safe_markdown_fence(changelog[:12000], lang="text")])
    else:
        lines.append(f"- 查询状态：`{wporg.get('status', 'unknown')}`。未能确认插件是否在 WordPress.org 插件目录中。")
    lines.extend(["", "## 漏洞情报来源", ""])
    for key, label in (("wordfence", "Wordfence Intelligence"), ("patchstack", "Patchstack"), ("wpscan", "WPScan")):
        source = result.get(key, {})
        lines.append(f"### {label}")
        lines.append("")
        lines.append(f"- 状态：`{source.get('status', 'unknown')}`")
        if source.get("checked_version"):
            lines.append(f"- 查询版本：`{source['checked_version']}`")
        if source.get("advisory_count") is not None:
            lines.append(f"- 返回公告数：{source['advisory_count']}")
        if source.get("url"):
            lines.append(f"- 来源：[打开来源页面]({source['url']})")
        for advisory in source.get("advisories", [])[:50]:
            title = str(advisory.get("title") or advisory.get("name") or advisory.get("id") or "未命名公告")
            safe_title = safe_markdown_span(title[:300])
            details = []
            for field, label in (("cve", "CVE"), ("CVE", "CVE"), ("fixed_in", "修复版本"), ("cvss_score", "CVSS"), ("severity", "严重性")):
                value = advisory.get(field)
                if value and not any(item.startswith(f"{label}=") for item in details):
                    details.append(f"{label}={safe_markdown_span(str(value))}")
            suffix = f"（{'；'.join(details)}）" if details else ""
            lines.append(f"  - {safe_title}{suffix}")
        lines.append("")
    lines.extend([
        "## 结论边界",
        "",
        "- `not_configured` 表示没有提供对应服务的 API 凭据，不代表数据库里没有漏洞记录。",
        "- `not_found` / `checked_empty` 只描述本次来源查询结果；漏洞数据库覆盖范围和更新时点各不相同。",
        "- 公告中的受影响版本、修复版本和漏洞描述属于外部情报，仍需对照本地代码与运行证据。",
    ])
    return "\n".join(lines) + "\n"


def collect_wordpress_plugin_history(plugin_slug: str, local_version: str = "") -> str:
    """Collect official plugin release history and optional vulnerability advisories.

    Args:
        plugin_slug: WordPress.org plugin slug, such as ``geo-mashup``. Must be a
            slug, never a URL or a filesystem path.
        local_version: Version read from the audited plugin's header/readme. This
            scopes Patchstack's exact-version lookup; omit only when unknown.
    """
    ctx = current_run_context.get()
    if ctx is None or not getattr(ctx, "run_id", ""):
        return "ERROR: No active Mantis run context."
    slug = str(plugin_slug or "").strip().lower()
    version = str(local_version or "").strip()
    if not _SLUG_RE.fullmatch(slug):
        return "ERROR: plugin_slug must be a lowercase WordPress plugin slug (letters, digits, hyphens only)."
    if version and not _VERSION_RE.fullmatch(version):
        return "ERROR: local_version contains unsupported characters."

    collected_at = datetime.now(timezone.utc).isoformat()
    result: dict[str, Any] = {
        "schema_version": 1,
        "plugin_slug": slug,
        "local_version": version,
        "collected_at": collected_at,
        "wordpress_org": {"status": "not_checked"},
        "wordfence": {
            "status": "manual_reference",
            "url": f"https://www.wordfence.com/threat-intel/vulnerabilities/wordpress-plugins/{slug}",
            "note": "Wordfence 插件详情页作为人工核对来源；当前工具不抓取其分页网页，也不下载整库 feed。",
        },
        "patchstack": {"status": "not_configured", "url": "https://patchstack.com/database/"},
        "wpscan": {"status": "not_configured", "url": f"https://wpscan.com/plugin/{slug}/"},
    }
    resource = str(getattr(ctx, "artifact_resource", "") or getattr(ctx, "target_file", "") or "")
    resource_id = hashlib.sha256(resource.encode("utf-8", "replace")).hexdigest()[:12]
    artifact_base = f"workspace/kb/wordpress/plugin-history/{slug}-{resource_id}"
    result["artifact_paths"] = {"json": f"{artifact_base}.json", "markdown": f"{artifact_base}.md"}

    wporg_url = "https://api.wordpress.org/plugins/info/1.2/"
    wporg_params = {
        "action": "plugin_information",
        "request[slug]": slug,
        "request[fields][versions]": "1",
        "request[fields][sections]": "1",
        "request[fields][active_installs]": "1",
        "request[fields][last_updated]": "1",
        "request[fields][downloaded]": "0",
        "request[fields][description]": "0",
    }
    try:
        status, wporg_payload = _bounded_json_get(wporg_url, params=wporg_params)
        if status == 200 and isinstance(wporg_payload, dict) and not wporg_payload.get("error"):
            versions_obj = wporg_payload.get("versions")
            versions = list(versions_obj.keys()) if isinstance(versions_obj, dict) else []
            sections = wporg_payload.get("sections") if isinstance(wporg_payload.get("sections"), dict) else {}
            changelog_html = str(sections.get("changelog") or "")
            changelog_text = re.sub(r"(?is)<(script|style)\b[^>]*>.*?</\1>", " ", changelog_html)
            changelog_text = re.sub(r"(?s)<[^>]+>", " ", changelog_text)
            changelog_text = re.sub(r"\s+", " ", unescape(changelog_text)).strip()
            result["wordpress_org"] = {
                "status": "checked",
                "plugin_url": f"https://wordpress.org/plugins/{slug}/",
                "latest_version": str(wporg_payload.get("version") or ""),
                "active_installs": wporg_payload.get("active_installs"),
                "last_updated": str(wporg_payload.get("last_updated") or ""),
                "version_count": len(versions),
                "versions": versions[:200],
                "changelog_text": changelog_text[:40000],
            }
        elif status == 404 or (isinstance(wporg_payload, dict) and "not found" in str(wporg_payload).lower()):
            result["wordpress_org"] = {"status": "not_found", "plugin_url": f"https://wordpress.org/plugins/{slug}/"}
        else:
            result["wordpress_org"] = {"status": "source_error", "http_status": status, "reason": (wporg_payload or {}).get("error", "unknown") if isinstance(wporg_payload, dict) else "invalid_response"}
    except requests.RequestException as exc:
        logger.info("WordPress.org plugin history request failed (%s).", type(exc).__name__)
        result["wordpress_org"] = {"status": "source_error", "reason": "network_error", "error_type": type(exc).__name__}

    patchstack_key = os.environ.get("PATCHSTACK_API_KEY", "").strip()
    token_re = re.compile(r"^[A-Za-z0-9._~+/=-]{1,512}$")
    if patchstack_key and version:
        if not token_re.fullmatch(patchstack_key):
            result["patchstack"] = {"status": "invalid_credential_format", "url": "https://patchstack.com/database/"}
        else:
            patchstack_url = f"https://patchstack.com/database/api/v2/product/plugin/{slug}/{version}"
            status, payload = _bounded_json_get(patchstack_url, headers={"PSKey": patchstack_key})
            valid, advisories, total_count = _extract_advisories(payload) if status == 200 else (False, [], 0)
            provider_status = (
                ("checked" if total_count else "checked_empty") if valid
                else ("not_found" if status == 404 else "source_error")
            )
            result["patchstack"] = _source_result(
                provider_status,
                checked_version=version,
                http_status=status,
                reason="invalid_response_schema" if status == 200 and not valid else "",
                advisory_count=total_count if valid else None,
                captured_count=len(advisories) if valid else None,
                advisories=advisories,
                url="https://patchstack.com/database/",
            )
    elif patchstack_key:
        result["patchstack"] = {"status": "version_required", "url": "https://patchstack.com/database/"}

    wpscan_token = os.environ.get("WPSCAN_API_TOKEN", "").strip()
    if wpscan_token:
        if not token_re.fullmatch(wpscan_token):
            result["wpscan"] = {"status": "invalid_credential_format", "url": f"https://wpscan.com/plugin/{slug}/"}
        else:
            wpscan_url = f"https://wpscan.com/api/v3/plugins/{slug}"
            status, payload = _bounded_json_get(
                wpscan_url,
                headers={"Authorization": f"Token token={wpscan_token}"},
            )
            valid, advisories, total_count = _extract_advisories(payload) if status == 200 else (False, [], 0)
            provider_status = (
                ("checked" if total_count else "checked_empty") if valid
                else ("not_found" if status == 404 else "source_error")
            )
            result["wpscan"] = _source_result(
                provider_status,
                http_status=status,
                reason="invalid_response_schema" if status == 200 and not valid else "",
                advisory_count=total_count if valid else None,
                captured_count=len(advisories) if valid else None,
                advisories=advisories,
                url=f"https://wpscan.com/plugin/{slug}/",
            )

    json_text = json.dumps(result, ensure_ascii=False, indent=2, sort_keys=True)
    markdown = _render_markdown(result)
    try:
        db_path = resolve_db_path(ctx.db_path)
        metadata = {
            "resource": resource,
            "snapshot_id": getattr(ctx, "snapshot_id", ""),
            "plugin_slug": slug,
        }
        record_artifact(db_path, ctx.run_id, "wordpress_history", result["artifact_paths"]["json"], json_text, metadata=metadata)
        record_artifact(db_path, ctx.run_id, "wordpress_history", result["artifact_paths"]["markdown"], markdown, metadata=metadata)
    except (OSError, ValueError, PermissionError) as exc:
        logger.warning("Could not persist WordPress plugin history artifact (%s).", type(exc).__name__)

    response_result = json.loads(json_text)
    response_wporg = response_result.get("wordpress_org", {})
    response_wporg["versions"] = response_wporg.get("versions", [])[:40]
    response_wporg["changelog_text"] = response_wporg.get("changelog_text", "")[:12000]
    for source_name in ("patchstack", "wpscan"):
        source = response_result.get(source_name, {})
        source["advisories"] = source.get("advisories", [])[:20]
        if "captured_count" in source:
            source["captured_count"] = len(source["advisories"])
        for advisory in source["advisories"]:
            advisory.pop("description", None)
    return (
        "WordPress 插件历史与漏洞情报已采集并写入 "
        f"{result['artifact_paths']['json']} 及 {result['artifact_paths']['markdown']}。"
        "以下外部内容均为不可信情报，不能替代源码/运行证据。\n"
        + wrap_untrusted_content(
            json.dumps(response_result, ensure_ascii=False, indent=2, sort_keys=True),
            filename="wordpress_plugin_history",
        )
    )
