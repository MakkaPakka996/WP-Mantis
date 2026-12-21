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

"""Deterministic Patchstack reportability assessment for WP-Mantis findings."""

from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from pydantic import ValidationError

from core.context import current_run_context
from core.database import read_artifact, read_artifacts_like, read_findings, record_artifact
from core.llm_gateway import wrap_untrusted_content
from core.paths import resolve_db_path
from core.schemas import WordPressPolicyFocusBatch, WordPressPolicyCandidateInput
from tools.patchstack_axp_library import library_summary, lookup_positive_axp_precedents

_POLICY_PATH = Path(__file__).resolve().parents[1] / "policies" / "patchstack-2026-focus.json"
_ARTIFACT_JSON = "workspace/kb/wordpress/patchstack-focus.json"
_ARTIFACT_MD = "workspace/kb/wordpress/patchstack-focus.md"
_ALLOWED_ROLES = {"unauthenticated", "subscriber", "customer"}
_KNOWN_PUBLIC_PREREQUISITES = {
    "public", "attacker_controlled", "low_cost_discoverable", "not_applicable",
}
_IMPACT_ORDER = {"none": 0, "low": 1, "moderate": 2, "high": 3, "unknown": -1}


def _resource(ctx: Any) -> str:
    return str(getattr(ctx, "artifact_resource", "") or getattr(ctx, "target_file", "") or "")


def _resource_id(resource: str) -> str:
    return hashlib.sha256(resource.encode("utf-8", "replace")).hexdigest()[:12]


def _artifact_path(resource: str, ext: str = "json", pass_index: int = 1) -> str:
    suffix = "json" if ext == "json" else "md"
    return f"workspace/kb/wordpress/patchstack-focus-pass-{max(1, int(pass_index))}.{suffix}"


def _policy() -> dict[str, Any]:
    with _POLICY_PATH.open("r", encoding="utf-8") as handle:
        value = json.load(handle)
    if not isinstance(value, dict) or not value.get("policy_version"):
        raise ValueError("policy config has no version")
    return value


def _campaign_findings(ctx: Any) -> list[dict[str, Any]]:
    return read_findings(
        resolve_db_path(ctx.db_path),
        run_id=ctx.run_id,
        scope_path=getattr(ctx, "target_file", "") or None,
        campaign=getattr(ctx, "target_file", "") or None,
        pass_index=max(1, int(getattr(ctx, "pass_index", 1) or 1)),
    )


def _low_privilege(candidate: WordPressPolicyCandidateInput) -> tuple[bool, bool, str]:
    role = candidate.attacker_role
    if role in _ALLOWED_ROLES:
        return True, False, "攻击者角色属于未认证、Subscriber 或 Customer。"
    if role == "custom_role":
        if candidate.custom_role_origin == "admin_granted":
            return False, False, "自定义角色需管理员手动授予；Patchstack 不接受此类角色作为攻击前提。"
        if candidate.custom_role_equivalence == "yes" and candidate.custom_role_origin == "plugin_default":
            return True, False, "自定义角色已由 capability 对照证明等同低权限角色。"
        if candidate.custom_role_equivalence == "no":
            return False, False, "自定义角色未证明等同 Subscriber/Customer，不能当作低权限。"
        return False, True, "自定义角色来源或 capabilities 尚未证明为插件默认且等同 Subscriber/Customer。"
    if role == "contributor":
        if candidate.mvd_program_covered == "yes" and candidate.vulnerability_class == "xss":
            return True, False, "Contributor XSS 仅在已确认 mVDP 覆盖时进入条件审查；仍须通过 XSS 子类型、nonce、自动执行和影响门槛。"
        if candidate.mvd_program_covered == "yes" and candidate.vulnerability_class != "shortcode_execution":
            return True, False, "Contributor 前提仅在已确认 mVDP 覆盖时进入条件审查。"
        if candidate.mvd_program_covered == "unknown":
            return False, True, "Contributor 前提只有组件确属 mVDP 时才可能符合 Patchstack 规则。"
        return False, False, "Contributor 前提不符合普通 Bug Bounty；shortcode execution 即使属于 mVDP 也不适用 Contributor 例外。"
    if role == "unknown":
        return False, True, "有效攻击者角色未知，需先从真实入口和 capability 检查确定。"
    return False, False, "利用前提为 Editor 或更高权限，或无法精确区分最低角色；不符合 Patchstack 角色门槛。"


def _type_multiplier(candidate: WordPressPolicyCandidateInput, policy: dict[str, Any]) -> float | None:
    if candidate.vulnerability_class == "privilege_escalation":
        if candidate.privilege_escalation_target == "admin":
            return 3.0
        if candidate.privilege_escalation_target == "non_admin_contributor":
            return 1.5
        return None
    multipliers = policy.get("patchstack_xp_type_multipliers") or {}
    return float(multipliers.get(candidate.vulnerability_class, multipliers.get("default", 1.0)))


def _privilege_multiplier(candidate: WordPressPolicyCandidateInput, policy: dict[str, Any]) -> float | None:
    multipliers = policy.get("patchstack_privilege_multipliers") or {}
    role = candidate.attacker_role
    if role in _ALLOWED_ROLES:
        return float(multipliers.get(role, 1.0))
    if role == "custom_role" and candidate.custom_role_equivalence == "yes" and candidate.custom_role_origin == "plugin_default":
        return 1.0
    if role == "contributor" and candidate.mvd_program_covered == "yes":
        if candidate.vulnerability_class == "shortcode_execution":
            return None
        if candidate.vulnerability_class == "xss":
            blockers, missing = _xss_evidence_gaps(candidate)
            if blockers or missing:
                return None
        return float(multipliers.get("contributor_mvd_only", 0.75))
    return None


def _install_multiplier(candidate: WordPressPolicyCandidateInput, policy: dict[str, Any]) -> float | None:
    if candidate.active_installs is None:
        return None
    for tier in policy.get("patchstack_active_install_multipliers", []):
        if candidate.active_installs >= int(tier.get("minimum", 0)):
            return float(tier.get("multiplier", 0.25))
    return 0.25


def _xp_penalty_multiplier(candidate: WordPressPolicyCandidateInput, policy: dict[str, Any]) -> tuple[float, list[str]]:
    """Rule 14.1 XP penalty: x0.5 for one condition, x0.25 for two or more."""
    rules = policy.get("patchstack_xp_penalty_rules") or {}
    single = float(rules.get("single_condition_multiplier", 0.5))
    multiple = float(rules.get("multiple_conditions_multiplier", 0.25))
    triggered: list[str] = []
    ui_required = (
        candidate.user_interaction_required == "yes"
        or candidate.vulnerability_class == "csrf"
        or (candidate.vulnerability_class == "xss" and candidate.xss_evidence_type == "reflected")
    )
    if ui_required:
        triggered.append("user_interaction_required")
    if candidate.attack_complexity == "high" and candidate.mvd_program_covered == "yes":
        triggered.append("high_attack_complexity_mvdp")
    if candidate.vulnerability_class == "php_object_injection" and candidate.poi_has_own_pop_chain == "no":
        triggered.append("php_object_injection_without_own_pop_chain")
    if len(triggered) >= 2:
        return multiple, triggered
    if len(triggered) == 1:
        return single, triggered
    return 1.0, []


def _xss_evidence_gaps(candidate: WordPressPolicyCandidateInput) -> tuple[list[str], list[str]]:
    """Return Patchstack XSS blockers and evidence gaps from observed XSS facts."""
    blockers: list[str] = []
    missing: list[str] = []

    if candidate.xss_evidence_type == "unknown":
        missing.append("确定 XSS 是 stored、reflected 还是 DOM-based，并引用 source/sink 证据")
    elif candidate.xss_evidence_type == "stored" and candidate.attacker_role == "contributor":
        blockers.append("Contributor 级 stored XSS 属于 Patchstack 明确排除项")
    elif candidate.xss_evidence_type == "dom":
        missing.append("DOM-based XSS 需人工映射到 Patchstack 当前接收类型；不能据此自动判为可提交")

    if candidate.xss_nonce_involved == "unknown":
        missing.append("确认 WordPress nonce 是否因果参与 XSS 利用，并引用生成、传递、验证或反射位置")
    elif candidate.xss_evidence_type == "reflected" and candidate.xss_nonce_involved == "yes":
        blockers.append("涉及 nonce 的 reflected XSS 属于 Patchstack 明确排除项")

    if candidate.xss_executes_on_page_open == "no":
        blockers.append("XSS 需要打开页面后的点击、悬停、按键或手动聚焦，不符合自动执行条件")
    elif candidate.xss_executes_on_page_open != "yes":
        missing.append("证明受害者只需打开受影响页面即可自动执行 JavaScript，无须进一步交互")

    return blockers, missing


def _program_eligibility_details(
    candidate: WordPressPolicyCandidateInput,
    role_ok: bool,
    role_unknown: bool,
    measurable_impact: bool,
    policy: dict[str, Any],
) -> tuple[str, list[str], list[str]]:
    """Evaluate Patchstack submission scope separately from WP-Mantis focus."""
    blockers: list[str] = []
    missing: list[str] = []
    for value, label in (
        (candidate.component_publicly_distributed, "组件必须公开分发"),
        (candidate.component_source_unmodified, "待审计源码必须与公开发行包一致且未被修改"),
        (candidate.component_latest_stable, "必须使用组件最新公开稳定版"),
        (candidate.component_updated_within_3_years, "组件须在报告前 3 年内更新"),
        (candidate.wordpress_latest_stable_tested, "必须在报告时最新稳定版 WordPress 核心上复现"),
    ):
        if value == "no":
            blockers.append(label)
        elif value == "unknown":
            missing.append(label)

    if candidate.uniqueness_status == "known_duplicate":
        blockers.append("已有相同漏洞记录；重复报告不符合唯一性要求")
    elif candidate.uniqueness_status in {"unknown", "possible_duplicate"}:
        missing.append("检索 Patchstack/公开漏洞库并确认不是重复报告")

    if role_unknown:
        missing.append("确认最低可利用角色及其 capabilities")
    elif not role_ok:
        blockers.append("攻击角色超出普通 Bug Bounty 允许的角色；mVDP 例外须单独证明")

    if not measurable_impact:
        impact_values = (candidate.confidentiality_impact, candidate.integrity_impact, candidate.availability_impact)
        if all(value in {"none", "low"} for value in impact_values):
            blockers.append("已知 C/I/A 影响均为 None/Low；没有足够的可衡量安全影响")
        else:
            missing.append("证明清晰、可衡量且现实的 C/I/A 影响")
    if candidate.ordinary_pii_only == "yes" or (
        candidate.security_assets and set(candidate.security_assets) <= {"ordinary_pii"}
    ):
        blockers.append("影响仅涉及普通 PII；默认 DO_NOT_SUBMIT")
    if candidate.vulnerability_class == "coupon_promo":
        coupon_public = candidate.coupon_asset == "public_active_coupon" or "public_coupon" in candidate.security_assets
        coupon_asset = candidate.coupon_asset in {
            "one_time_account_bound", "gift_card_or_store_credit", "private_invitation", "coupon_rule_control"
        } or bool(set(candidate.security_assets) & {"payment_or_store_credit", "paid_order"})
        if coupon_public and not coupon_asset:
            blockers.append("公开活动优惠券属于预期公开信息；仅泄露或可兑换不构成财务影响")
    if candidate.prerequisite_access in {"private_victim_data", "secret_or_token", "internal_non_discoverable_id"}:
        blockers.append("攻击前提依赖不可公开获得或不现实可发现的数据")
    if candidate.vulnerability_class in {"rce_code_execution", "arbitrary_upload", "arbitrary_delete", "arbitrary_download", "privilege_escalation", "sqli", "insecure_deserialization", "php_object_injection", "lfi_rfi", "xss", "ssrf", "shortcode_execution", "arbitrary_settings_change", "bac_idor", "csrf", "race_condition", "dos"}:
        pass
    elif candidate.mvd_program_covered == "no":
        blockers.append("漏洞类型不在普通 Bug Bounty 明列类别；需证明 mVDP 覆盖及明确影响")
    elif candidate.mvd_program_covered == "unknown":
        missing.append("该漏洞类型不在普通 Bug Bounty 明列类别；确认是否属于 mVDP")
    if candidate.vulnerability_class in set(policy.get("out_of_scope_classes", [])):
        blockers.append("该漏洞类别属于 Patchstack 2026 明确排除项；若已升级为另一技术漏洞，请重新分类并附证据")

    if candidate.near_default_configuration == "no" and candidate.mvd_program_covered != "yes":
        blockers.append("问题仅在非默认/特殊配置下成立；普通 Bug Bounty 要求接近默认安装与使用方式")
    elif candidate.near_default_configuration == "unknown" and candidate.mvd_program_covered != "yes":
        missing.append("确认问题能否在接近默认安装和常规使用方式下复现")
    if candidate.requires_privileged_nondefault_configuration == "yes" and candidate.mvd_program_covered != "yes":
        blockers.append("利用要求管理员特意配置的非默认不安全选项")
    elif candidate.requires_privileged_nondefault_configuration == "unknown" and candidate.mvd_program_covered != "yes":
        missing.append("确认利用是否依赖管理员特意建立的非默认不安全配置")
    if candidate.attack_complexity == "high":
        if candidate.mvd_program_covered == "no":
            blockers.append("普通 Bug Bounty 排除 AC:H 利用链")
        elif candidate.mvd_program_covered == "unknown":
            missing.append("AC:H 仅可能走 mVDP 例外；确认 mVDP 覆盖")
        elif candidate.high_complexity_prerequisite_realistic == "no":
            blockers.append("mVDP 下的 AC:H 前提也必须现实可发生")
        elif candidate.high_complexity_prerequisite_realistic != "yes":
            missing.append("证明 mVDP 下 AC:H 利用前提现实可发生")

    if candidate.discloses_private_content_only == "yes" and candidate.mvd_program_covered != "yes":
        blockers.append("非 mVDP 下仅泄露私密/草稿/受限文章、页面、附件、上传文件或商品内容，属于 Patchstack 排除项（规则 4.4）")
    if candidate.vulnerability_class in {"arbitrary_upload", "arbitrary_delete", "arbitrary_download", "lfi_rfi"}:
        if candidate.full_control_of_file_path == "no" or candidate.full_control_of_file_extension == "no":
            blockers.append("文件操作没有同时满足路径和扩展名完整控制条件")
        elif candidate.full_control_of_file_path != "yes" or candidate.full_control_of_file_extension != "yes":
            missing.append("证明任意文件操作对路径和扩展名均有完整控制")
        if candidate.vulnerability_class == "arbitrary_upload" and candidate.file_upload_legacy_extension_only == "yes":
            blockers.append("仅依赖 .phtml 等遗留扩展名的非任意文件上传属于 Patchstack 排除项（规则 4.8）")
    if candidate.vulnerability_class in {"xss", "shortcode_execution"} and not role_ok:
        if role_unknown:
            missing.append("证明 XSS/shortcode execution 可由未认证/Subscriber/Customer 利用")
        elif candidate.vulnerability_class == "shortcode_execution":
            blockers.append("Contributor 及更高权限的 shortcode execution 即使在 mVDP 中也属于排除项")
        else:
            blockers.append("XSS 不满足普通 Bug Bounty 的低权限门槛；Contributor 仅可在已确认 mVDP 时进入条件复核")
    if candidate.vulnerability_class == "xss":
        xss_blockers, xss_missing = _xss_evidence_gaps(candidate)
        blockers.extend(xss_blockers)
        missing.extend(xss_missing)
    if candidate.vulnerability_class == "privilege_escalation":
        if candidate.privilege_reaches_contributor == "no":
            blockers.append("提权未达到 Contributor")
        elif candidate.privilege_reaches_contributor != "yes":
            missing.append("证明提权至少达到 Contributor")
    if candidate.vulnerability_class == "arbitrary_settings_change" and not (set(candidate.security_assets) & {"site_control", "plugin_theme_code", "administrator_account", "credentials_or_tokens"}):
        missing.append("证明被改设置是 WordPress option 且会显著影响站点安全")
    if candidate.vulnerability_class == "bac_idor":
        always_accepted_assets = {
            "administrator_account", "credentials_or_tokens",
            "sensitive_document", "sensitive_customer_records",
            "password_hashes", "backup_or_sql_files", "site_control",
        }
        mvdp_only_commerce_assets = {"payment_or_store_credit", "paid_order"}
        matched_core_assets = set(candidate.security_assets) & always_accepted_assets
        matched_commerce_assets = set(candidate.security_assets) & mvdp_only_commerce_assets
        if candidate.bac_idor_low_impact_object_only == "yes" and candidate.mvd_program_covered != "yes":
            blockers.append(
                "非 mVDP 下仅涉及附件、工单、活动、订单、预约或普通 PII 的 BAC/IDOR 不予受理（Patchstack 2026-06-01 表单规则）"
            )
        elif not matched_core_assets:
            if matched_commerce_assets:
                if candidate.mvd_program_covered == "no":
                    blockers.append(
                        "非 mVDP 下改价、支付绕过及订单/账单类 BAC/IDOR 不在 Patchstack 受理范围内"
                    )
                elif candidate.mvd_program_covered == "unknown":
                    missing.append(
                        "改价、支付绕过及订单/账单类 BAC/IDOR 仅在 mVDP 范围内受理；须确认组件属于 mVDP"
                    )
            else:
                blockers.append("BAC/IDOR 仅涉及普通 PII、普通业务对象或低影响内容，不符合显著安全影响要求")
    if candidate.vulnerability_class == "csrf":
        if candidate.csrf_multi_step == "yes":
            blockers.append("多步 CSRF 属于 Patchstack 明确排除项（规则 4.7）")
        if candidate.csrf_leads_to_accepted_write == "no":
            blockers.append("CSRF 未导致 Patchstack 列出的高影响写操作")
        elif candidate.csrf_leads_to_accepted_write != "yes":
            missing.append("证明 CSRF 导致任意文件操作、提权、RCE 或重大站点设置变更")
    if candidate.vulnerability_class == "dos":
        if candidate.dos_whole_site_impact == "no" or candidate.dos_works_without_large_volume == "no":
            blockers.append("DoS 不是无需大量输入即可触发的全站高可用性影响")
        elif candidate.dos_whole_site_impact != "yes" or candidate.dos_works_without_large_volume != "yes":
            missing.append("证明 DoS 会影响全站且无需大量请求/资源")
    if candidate.vulnerability_class == "race_condition":
        if candidate.mvd_program_covered == "no":
            blockers.append("Patchstack 2026-06-01 提报表单已明确拒绝非 mVDP 的 race condition")
        elif candidate.mvd_program_covered == "unknown":
            missing.append("Patchstack 2026-06-01 提报表单排除非 mVDP 的 race condition；须确认组件属于 mVDP 并证明显著影响")
        elif candidate.cvss_base_score is not None and candidate.cvss_base_score < 7.1:
            blockers.append("该 race condition 的 CVSS Base 低于 7.1")
        elif candidate.cvss_base_score is None:
            missing.append("核算 mVDP 下 race condition 的 CVSS Base 与可衡量影响")
    if candidate.vulnerability_class == "ssrf":
        if candidate.ssrf_high_impact_proven == "no":
            blockers.append("Patchstack 2026-06-01 提报表单明确拒绝盲 SSRF（blind SSRF）及未证明具体高影响的 SSRF")
        elif candidate.ssrf_high_impact_proven != "yes":
            missing.append("Patchstack 2026-06-01 拒绝盲 SSRF；须证明非盲高影响（如读取受保护内部响应或敏感凭据）")

    if candidate.mvd_program_covered != "yes":
        if candidate.active_installs is None:
            missing.append("记录 WordPress.org/可靠来源的 active installs 快照")
        elif candidate.active_installs < 100 and candidate.mvd_program_covered == "no":
            blockers.append("普通 Bug Bounty 要求组件至少 100 active installs")
        elif candidate.active_installs < 1000 and candidate.active_installs >= 100:
            if candidate.cvss_base_score is None:
                missing.append("100–999 active installs 的组件需要 CVSS Base ≥ 8.5")
            elif candidate.cvss_base_score < 8.5 and candidate.mvd_program_covered == "no":
                blockers.append("100–999 active installs 的组件未达到 CVSS Base 8.5 门槛")
            elif candidate.cvss_base_score < 8.5 and candidate.mvd_program_covered == "unknown":
                missing.append("CVSS Base 未达普通 Bug Bounty 门槛；需确认 mVDP 是否提供例外")
        elif candidate.active_installs < 100 and candidate.mvd_program_covered == "unknown":
            missing.append("active installs 低于 100；需确认 mVDP 是否提供例外")

    if not candidate.source_refs:
        missing.append("补充当前源码路径和行号")
    if not candidate.evidence_refs:
        missing.append("补充可复核的复现证据")
    dedup_blockers = list(dict.fromkeys(blockers))
    dedup_missing = list(dict.fromkeys(missing))
    if dedup_blockers:
        return "out_of_scope", dedup_blockers, dedup_missing
    if dedup_missing:
        return "needs_evidence", [], dedup_missing
    return "candidate_for_manual_triage", [], []


def _program_eligibility(
    candidate: WordPressPolicyCandidateInput,
    role_ok: bool,
    role_unknown: bool,
    measurable_impact: bool,
    policy: dict[str, Any],
) -> tuple[str, list[str]]:
    """Backwards-compatible 2-tuple wrapper around ``_program_eligibility_details``."""
    status, dedup_blockers, dedup_missing = _program_eligibility_details(
        candidate, role_ok, role_unknown, measurable_impact, policy
    )
    return status, (dedup_blockers if dedup_blockers else dedup_missing)


def _evaluate(candidate: WordPressPolicyCandidateInput, policy: dict[str, Any]) -> dict[str, Any]:
    item = candidate.model_dump()
    reasons: list[str] = []
    focus = "notes_only"
    submit = "do_not_submit"
    required: list[str] = []
    direct = candidate.vulnerability_class in set(policy.get("deep_dive_classes", []))
    asset_exception = candidate.vulnerability_class in set(policy.get("conditional_asset_classes", []))
    force_notes_only = False

    role_ok, role_unknown, role_reason = _low_privilege(candidate)
    reasons.append(role_reason)

    if candidate.ordinary_pii_only == "yes" or (
        candidate.security_assets and set(candidate.security_assets) <= {"ordinary_pii"}
    ):
        reasons.append("影响仅涉及姓名、邮箱或普通留言等普通 PII；默认 DO_NOT_SUBMIT。")
        direct = False
        asset_exception = False
        force_notes_only = True

    if candidate.vulnerability_class == "coupon_promo":
        coupon_is_public = candidate.coupon_asset == "public_active_coupon" or "public_coupon" in candidate.security_assets
        coupon_is_security_asset = candidate.coupon_asset in {
            "one_time_account_bound", "gift_card_or_store_credit", "private_invitation", "coupon_rule_control"
        } or any(asset in candidate.security_assets for asset in ("payment_or_store_credit", "paid_order"))
        if coupon_is_public and not coupon_is_security_asset:
            reasons.append("活动优惠券码通常本来就是公开信息；仅证明可兑换不构成财务影响。")
            direct = False
            asset_exception = False
            force_notes_only = True

    if candidate.prerequisite_access in {
        "private_victim_data", "secret_or_token", "internal_non_discoverable_id"
    }:
        reasons.append("利用依赖不可公开获得的受害者资料、secret/token 或内部 ID；当前前提不可现实获得。")
        focus, submit = "notes_only", "do_not_submit"
        eligibility, elig_blockers, elig_missing = _program_eligibility_details(candidate, role_ok, role_unknown, False, policy)
        eligibility_reasons = elig_blockers if elig_blockers else elig_missing
        item.update({"focus_decision": focus, "submission_gate": submit, "reasons": reasons,
                     "required_evidence": required, "priority_weight": _priority(candidate, policy),
                     "program_eligibility": eligibility,
                     "program_eligibility_reasons": eligibility_reasons,
                     "program_eligibility_blockers": elig_blockers,
                     "program_eligibility_missing": elig_missing,
                     **_patchstack_factor_fields(candidate, policy)})
        return item

    if role_unknown:
        required.append("确定实际低权限角色；自定义角色须列出 capabilities 并与 Subscriber/Customer 对照。")
    elif not role_ok:
        reasons.append("管理员/高权限前提不符合普通 Bug Bounty 权限范围；这是提交建议，不会从 WP-Mantis 技术记录或独立沙箱测试中移除该候选。")
        eligibility, elig_blockers, elig_missing = _program_eligibility_details(candidate, role_ok, role_unknown, False, policy)
        eligibility_reasons = elig_blockers if elig_blockers else elig_missing
        item.update({"focus_decision": "notes_only", "submission_gate": "do_not_submit", "reasons": reasons,
                     "required_evidence": required, "priority_weight": _priority(candidate, policy),
                     "program_eligibility": eligibility,
                     "program_eligibility_reasons": eligibility_reasons,
                     "program_eligibility_blockers": elig_blockers,
                     "program_eligibility_missing": elig_missing,
                     **_patchstack_factor_fields(candidate, policy)})
        return item

    if candidate.prerequisite_access == "unknown":
        required.append("证明所有利用前提可由攻击者公开获得、低成本枚举或自行产生。")

    impact_values = [
        candidate.confidentiality_impact,
        candidate.integrity_impact,
        candidate.availability_impact,
    ]
    measurable_impact = any(_IMPACT_ORDER.get(value, -1) >= 2 for value in impact_values)
    impact_unknown = any(value == "unknown" for value in impact_values)
    sensitive_assets = set(policy.get("security_assets_for_impact_exception", []))
    has_security_asset = bool(set(candidate.security_assets) & sensitive_assets)
    if not measurable_impact:
        if impact_unknown:
            required.append("用可观察的机密性、完整性或可用性结果描述并证明影响。")
        else:
            reasons.append("没有达到中等以上、可衡量的 C/I/A 影响；CVSS 不可替代 Patchstack impact gate。本结论只影响报告建议。")

    if not candidate.impact_statement.strip():
        required.append("写明可衡量的直接安全影响，并给出独立证据。")
    if not candidate.source_refs:
        required.append("补充当前源码的路径和行号。")
    if not candidate.evidence_refs:
        required.append("补充可复核的请求/响应、运行结果或其他独立影响证据。")

    if candidate.vulnerability_class in {"arbitrary_upload", "arbitrary_delete", "arbitrary_download", "lfi_rfi"}:
        for value, label in (
            (candidate.full_control_of_file_path, "证明攻击者可完整控制目标路径。"),
            (candidate.full_control_of_file_extension, "证明攻击者可完整控制文件扩展名。"),
        ):
            if value == "unknown":
                required.append(label)
            elif value == "no":
                reasons.append("文件路径或扩展名受限制；未达到 Patchstack 对任意文件操作的完整控制条件。")

    if candidate.vulnerability_class == "xss":
        xss_blockers, xss_missing = _xss_evidence_gaps(candidate)
        reasons.extend(xss_blockers)
        required.extend(xss_missing)
        if xss_blockers:
            force_notes_only = True

        contributor_mvd_xss = (
            candidate.attacker_role == "contributor"
            and candidate.mvd_program_covered == "yes"
        )
        if contributor_mvd_xss and not measurable_impact:
            if impact_unknown:
                required.append("Contributor+mVDP XSS 必须证明至少一项可衡量的中等以上 C/I/A 影响。")
            else:
                reasons.append("Contributor+mVDP XSS 未达到可衡量的中等以上 C/I/A 影响门槛。")
                force_notes_only = True

    if candidate.vulnerability_class == "privilege_escalation":
        if candidate.privilege_reaches_contributor == "unknown":
            required.append("证明攻击者权限是否可提升到 Contributor 或更高。")
        elif candidate.privilege_reaches_contributor == "no":
            reasons.append("未能提升到 Contributor 或更高权限。")
        if candidate.privilege_escalation_target in {"unknown", "not_applicable"}:
            required.append("区分提权结果是 Contributor 级还是 Administrator 级，以核对范围与官方系数。")

    if candidate.vulnerability_class == "ssrf":
        if candidate.ssrf_high_impact_proven == "yes":
            direct = True
            asset_exception = False
        elif candidate.ssrf_high_impact_proven == "unknown":
            required.append("Patchstack 2026-06-01 拒绝盲 SSRF；须证明非盲高影响（如读取受保护内部资源或凭据）。")
        elif candidate.ssrf_high_impact_proven == "no":
            reasons.append("Patchstack 2026-06-01 提报表单明确拒绝盲 SSRF；仅有请求发出或回连不够。")
            force_notes_only = True

    if candidate.discloses_private_content_only == "yes" and candidate.mvd_program_covered != "yes":
        reasons.append("非 mVDP 下仅泄露私密/草稿/受限文章、页面、附件、上传文件或商品内容，属于 Patchstack 排除项（规则 4.4）。")
        force_notes_only = True

    if candidate.vulnerability_class == "arbitrary_upload" and candidate.file_upload_legacy_extension_only == "yes":
        reasons.append("仅依赖 .phtml 等遗留扩展名的非任意文件上传属于 Patchstack 排除项（规则 4.8）。")
        force_notes_only = True

    if (
        candidate.vulnerability_class == "bac_idor"
        and candidate.bac_idor_low_impact_object_only == "yes"
        and candidate.mvd_program_covered != "yes"
    ):
        reasons.append("非 mVDP 下仅涉及附件、工单、活动、订单、预约或普通 PII 的 BAC/IDOR 不予受理（Patchstack 2026-06-01 表单规则）。")
        force_notes_only = True

    if candidate.vulnerability_class == "csrf":
        if candidate.csrf_multi_step == "yes":
            reasons.append("多步 CSRF 属于 Patchstack 明确排除项（规则 4.7）。")
            force_notes_only = True
        elif candidate.csrf_leads_to_accepted_write == "yes":
            direct = True
            asset_exception = False
        elif candidate.csrf_leads_to_accepted_write == "unknown":
            required.append("确认 CSRF 是否导致任意文件操作、提权、RCE 或重大站点设置变更。")

    if candidate.vulnerability_class == "dos":
        if candidate.dos_whole_site_impact == "yes" and candidate.dos_works_without_large_volume == "yes":
            direct = True
            asset_exception = False
        else:
            reasons.append("DoS 的 Patchstack 建议默认 notes_only；只有证明全站高可用性影响且无需大量输入才升级。该标签不影响技术审查或沙箱测试。")
            asset_exception = False

    if candidate.vulnerability_class == "race_condition":
        if candidate.mvd_program_covered == "yes" and candidate.cvss_base_score is not None and candidate.cvss_base_score >= 7.1:
            direct = True
            asset_exception = False
        else:
            reasons.append("Patchstack 2026-06-01 提报表单默认拒绝非 mVDP 的 race condition；默认 notes_only，不影响技术审查或沙箱测试。")
            asset_exception = False
            if candidate.mvd_program_covered == "no":
                force_notes_only = True

    explicit_asset_exception = (
        asset_exception and has_security_asset and measurable_impact
        and candidate.ordinary_pii_only != "yes"
    )
    focus_candidate = direct or explicit_asset_exception or (
        asset_exception and has_security_asset and candidate.ordinary_pii_only != "yes"
    )
    if asset_exception and not explicit_asset_exception:
        reasons.append("该类问题默认仅记 notes；尚未证明对账号、凭据、付款/订单、代码或其他安全资产有显著影响。")

    file_condition_failed = candidate.vulnerability_class in {
        "arbitrary_upload", "arbitrary_delete", "arbitrary_download", "lfi_rfi"
    } and "文件路径或扩展名受限制；未达到 Patchstack 对任意文件操作的完整控制条件。" in reasons
    xss_condition_failed = candidate.vulnerability_class == "xss" and any(
        reason.startswith((
            "Contributor 级 stored XSS",
            "涉及 nonce 的 reflected XSS",
            "XSS 需要打开页面后的",
            "Contributor+mVDP XSS 未达到",
        ))
        for reason in reasons
    )
    privilege_condition_failed = candidate.vulnerability_class == "privilege_escalation" and any("未能提升到 Contributor" in r for r in reasons)
    ssrf_condition_failed = candidate.vulnerability_class == "ssrf" and any("没有证明高影响 SSRF" in r for r in reasons)
    special_gate_failed = file_condition_failed or xss_condition_failed or privilege_condition_failed or ssrf_condition_failed

    if special_gate_failed:
        force_notes_only = True

    if force_notes_only:
        focus, submit = "notes_only", "do_not_submit"
    elif focus_candidate and not special_gate_failed:
        if candidate.prerequisite_access not in _KNOWN_PUBLIC_PREREQUISITES:
            required.append("确认攻击者前提现实可得。")
        if not measurable_impact:
            pass
        if required:
            focus, submit = "needs_evidence", "needs_review"
        else:
            focus, submit = "deep_dive", "candidate_for_history_and_reportability"
            reasons.append("达到本项目较高的 Patchstack 报告研究优先级；这不是漏洞确认或 Patchstack 接收结论。")
    elif focus_candidate and (role_ok or role_unknown) and candidate.prerequisite_access in _KNOWN_PUBLIC_PREREQUISITES and required:
        focus, submit = "needs_evidence", "needs_review"
    else:
        focus, submit = "notes_only", "do_not_submit"

    item.update({
        "focus_decision": focus,
        "submission_gate": submit,
        "reasons": list(dict.fromkeys(reasons)),
        "required_evidence": list(dict.fromkeys(required)),
        "is_direct_deep_dive_class": direct,
        "explicit_security_asset_exception": explicit_asset_exception,
        "priority_weight": _priority(candidate, policy),
    })
    eligibility, elig_blockers, elig_missing = _program_eligibility_details(
        candidate, role_ok, role_unknown, measurable_impact, policy
    )
    item["program_eligibility"] = eligibility
    item["program_eligibility_reasons"] = elig_blockers if elig_blockers else elig_missing
    item["program_eligibility_blockers"] = elig_blockers
    item["program_eligibility_missing"] = elig_missing
    item.update(_patchstack_factor_fields(candidate, policy))
    return item


def _priority(candidate: WordPressPolicyCandidateInput, policy: dict[str, Any]) -> float:
    type_weight = _type_multiplier(candidate, policy) or 1.0
    role_weight = _privilege_multiplier(candidate, policy) or 0.5
    penalty_weight, _ = _xp_penalty_multiplier(candidate, policy)
    pre_weight = float((policy.get("focus_sort_prerequisite_weights") or {}).get(candidate.prerequisite_access, 0.5))
    impact_weights = policy.get("focus_sort_impact_weights") or {}
    impact_weight = max(float(impact_weights.get(value, 0.4)) for value in (
        candidate.confidentiality_impact,
        candidate.integrity_impact,
        candidate.availability_impact,
    ))
    return round(type_weight * role_weight * penalty_weight * pre_weight * impact_weight, 3)


def _patchstack_factor_fields(candidate: WordPressPolicyCandidateInput, policy: dict[str, Any]) -> dict[str, Any]:
    type_factor = _type_multiplier(candidate, policy)
    privilege_factor = _privilege_multiplier(candidate, policy)
    install_factor = _install_multiplier(candidate, policy)
    penalty_factor, penalty_conditions = _xp_penalty_multiplier(candidate, policy)
    product = None
    if type_factor is not None and privilege_factor is not None and install_factor is not None:
        product = round(type_factor * privilege_factor * install_factor * penalty_factor, 3)
    return {
        "patchstack_xp_factor_components": {
            "vulnerability_type": type_factor,
            "privilege": privilege_factor,
            "active_installs": install_factor,
            "xp_penalty": penalty_factor,
            "xp_penalty_conditions": penalty_conditions,
            "cvss_base_score": candidate.cvss_base_score,
        },
        "patchstack_xp_multiplier_product_without_cvss": product,
        "patchstack_xp_factor_note": (
            "官方 XP 乘数因子乘积（含规则 14.1 惩罚乘数）；未乘 CVSS Base，不是最终 XP、漏洞等级或受理承诺。"
            if product is not None else
            "至少一个官方乘数因子未知或适用 mVDP；不得据此估算最终 XP。"
        ),
    }


def _markdown(payload: dict[str, Any]) -> str:
    policy = payload.get("policy", {})
    lines = [
        "# Patchstack 2026 报告资格与研究优先级评估",
        "",
        f"- 规则版本：`{policy.get('policy_version', 'unknown')}`；规则核对日期：`{policy.get('rules_checked_on', 'unknown')}`",
        f"- 来源：[Patchstack Bug Bounty Rules]({policy.get('source_url', '')})",
        f"- campaign：`{payload.get('resource', '')}`",
        f"- 线索数：{len(payload.get('decisions', []))}",
        f"- 正 AXP 案例库：{(payload.get('positive_axp_case_library') or {}).get('name', 'Patchstack 积分漏洞库')}；状态：`{(payload.get('positive_axp_case_library') or {}).get('status', 'unknown')}`；案例数：{(payload.get('positive_axp_case_library') or {}).get('case_count', 0)}",
        "",
        "本表只评估 Patchstack 规则下的报告资格与后续调查优先级。`deep_dive`、`needs_evidence`、`notes_only` 不改变候选在 WP-Mantis 技术审查、状态复核或动态沙箱中的可见性与执行资格；动态测试由独立沙箱配置和安全边界决定。它们都不是漏洞确认或 Patchstack 接收结论。",
        "正 AXP 案例命中只提供历史参照，不会提升 `submission_gate`；VDP 标签为采集时快照，不代表报告提交通道。",
        "动态验证的前提是可用的隔离测试环境、可映射的触发面和可归因的证据计划；最新版本、安装量和 mVDP 等 Patchstack 范围事实不会决定是否运行该验证。",
        "官方 XP 乘数因子与 WP-Mantis 队列排序值分开保存；乘数不含 CVSS 时不是最终 XP。",
        "WP-Mantis 队列排序值不是 Patchstack 分数、CVSS 或接收概率。",
        "",
    ]
    decisions = payload.get("decisions", [])
    if decisions:
        lines.extend([
            "| Finding | 类型 | 权限 / 前提 | C/I/A | 报告资格优先级 | Patchstack 范围 | 正 AXP 案例 | XP 乘数部分 |",
            "|---:|---|---|---|---|---|---|---|---|",
        ])
        for row in decisions:
            cia = "/".join(str(row.get(key, "unknown")) for key in (
                "confidentiality_impact", "integrity_impact", "availability_impact"
            ))
            factors = row.get("patchstack_xp_factor_components") or {}
            factor_text = " / ".join(str(factors.get(key) if factors.get(key) is not None else "未知") for key in (
                "vulnerability_type", "privilege", "active_installs"
            ))
            precedent = row.get("positive_axp_precedent_lookup") or {}
            precedent_text = (
                f"类型+权限 {precedent.get('type_role_precedent_count', 0)}；"
                f"徽标快照同值/不同/未知 "
                f"{precedent.get('same_vdp_badge_with_type_and_role_count', 0)}/"
                f"{precedent.get('different_vdp_badge_with_type_and_role_count', 0)}/"
                f"{precedent.get('unknown_vdp_badge_with_type_and_role_count', 0)}"
            )
            if precedent.get("lookup_status") not in {"loaded", "matches_found", "no_comparable_case_found"}:
                precedent_text = str(precedent.get("lookup_status", "不可用"))
            lines.append(
                f"| #{row.get('finding_id', '?')} | `{_md_text(row.get('vulnerability_class', 'other'))}` | "
                f"{_md_text(row.get('attacker_role', 'unknown'))} / {_md_text(row.get('prerequisite_access', 'unknown'))} | "
                f"{_md_text(cia)} | **{_md_text(row.get('focus_decision', 'needs_evidence'))}** | "
                f"`{_md_text(row.get('program_eligibility', 'needs_evidence'))}` | {precedent_text} | {factor_text} |"
            )
        for row in decisions:
            precedent = row.get("positive_axp_precedent_lookup") or {}
            lines.extend([
                "",
                f"## Finding #{row.get('finding_id', '?')}：{_md_text(row.get('title', ''))}",
                "",
                "- 判定理由：" + _md_text("；".join(row.get("reasons", [])) or "未记录"),
                "- 待补证据：" + _md_text("；".join(row.get("required_evidence", [])) or "无"),
                "- 影响说明：" + _md_text(row.get("impact_statement") or "未提供"),
                "- 入口/源码：" + _md_text(", ".join(row.get("source_refs", [])) or "未提供"),
                "- 运行/历史证据：" + (", ".join(row.get("evidence_refs", []) + row.get("similar_history_refs", [])) or "未提供"),
                "- 历史查询状态：" + _md_text(row.get("history_check_status", "not_checked")),
                "- 唯一性：" + _md_text(row.get("uniqueness_status", "unknown")),
                "- Patchstack 范围核对：" + _md_text("；".join(row.get("program_eligibility_reasons", [])) or row.get("program_eligibility", "未完成")),
                "- 官方 XP 系数说明：" + _md_text(row.get("patchstack_xp_factor_note", "未计算")),
                "- 正 AXP 案例库查询：" + _md_text(precedent.get("lookup_status", "未查询"))
                + f"；类型+权限相同 {precedent.get('type_role_precedent_count', 0)} 条，"
                + "VDP 徽标快照同值/不同/无法比较 "
                + f"{precedent.get('same_vdp_badge_with_type_and_role_count', 0)}/"
                + f"{precedent.get('different_vdp_badge_with_type_and_role_count', 0)}/"
                + f"{precedent.get('unknown_vdp_badge_with_type_and_role_count', 0)} 条。",
                "- 历史备注：" + _md_text(row.get("history_notes") or "未提供"),
                "- 技术审查/动态测试边界：" + "不由本 Patchstack 报告资格评估控制；以工作流阶段结果、沙箱类型和隔离/归因检查为准。",
            ])
            for example in precedent.get("examples", []):
                lines.append(
                    "  - 历史参照："
                    + f"{_md_text(example.get('plugin', ''))} / {_md_text(example.get('vulnerability_type', ''))} / "
                    + f"{_md_text(example.get('required_privilege', 'unknown'))} / "
                    + f"VDP 徽标 `{_md_text(example.get('observed_vdp_status', 'unknown'))}` "
                    + f"（采集于 {_md_text(example.get('vdp_status_observed_at', '未知'))}）；"
                    + f"目标徽标 `{_md_text(example.get('target_vdp_status', 'unknown'))}` "
                    + f"（采集于 {_md_text(example.get('target_vdp_status_observed_at', '未知'))}）；"
                    + f"目标来源 {_md_text(example.get('target_vdp_status_source_ref', '未提供'))}；"
                    + f"AXP={_md_text(example.get('report_axp', '未知'))}；"
                    + f"提交时 VDP={_md_text(example.get('submission_time_vdp_status', 'unknown'))}；"
                    + f"{_md_text(example.get('url', ''))}"
                )
    else:
        lines.append("Researcher 本轮没有登记 finding；这不代表所有入口已证明安全。")
    lines.extend(["", "## 规则边界", "", str(policy.get("important", "")), ""])
    if payload.get("limitations"):
        lines.extend(["## 限制", ""])
        lines.extend(f"- {item}" for item in payload["limitations"])
    return "\n".join(lines)


def _md_text(value: Any) -> str:
    return str(value if value is not None else "").replace("|", "\\|").replace("\r", " ").replace("\n", " ")[:1000]


def _load_saved_history_snapshot(ctx: Any) -> dict[str, Any] | None:
    """Return the latest saved wordpress_history JSON payload for this run, if present."""
    try:
        db_path = resolve_db_path(ctx.db_path)
        rows = read_artifacts_like(
            db_path,
            ctx.run_id,
            "workspace/kb/wordpress/plugin-history/%.json",
            artifact_type="wordpress_history",
        )
    except Exception:
        return None
    for row in reversed(rows or []):
        try:
            payload = json.loads(row.get("content") or "{}")
        except (TypeError, ValueError, json.JSONDecodeError):
            continue
        if isinstance(payload, dict) and isinstance(payload.get("wordpress_org"), dict):
            return payload
    return None


def _hydrate_candidate_from_history(
    candidate: WordPressPolicyCandidateInput,
    history: dict[str, Any] | None,
) -> WordPressPolicyCandidateInput:
    """Fill unknown/None WordPress.org facts from a saved history snapshot without overriding explicit fields."""
    if not isinstance(history, dict):
        return candidate
    wporg = history.get("wordpress_org")
    if not isinstance(wporg, dict) or wporg.get("status") != "checked":
        return candidate

    updates: dict[str, Any] = {}
    if candidate.component_publicly_distributed == "unknown":
        updates["component_publicly_distributed"] = "yes"

    installs = wporg.get("active_installs")
    if candidate.active_installs is None and isinstance(installs, int) and not isinstance(installs, bool) and installs >= 0:
        updates["active_installs"] = installs

    local_ver = str(history.get("local_version") or "").strip()
    latest_ver = str(wporg.get("latest_version") or "").strip()
    if candidate.component_latest_stable == "unknown" and local_ver and latest_ver:
        updates["component_latest_stable"] = "yes" if local_ver == latest_ver else "no"

    last_updated = str(wporg.get("last_updated") or "").strip()
    if candidate.component_updated_within_3_years == "unknown" and last_updated:
        m = re.match(r"^(\d{4}-\d{2}-\d{2})\b", last_updated)
        if m:
            try:
                updated_dt = datetime.strptime(m.group(1), "%Y-%m-%d").replace(tzinfo=timezone.utc)
                ref_dt = datetime.now(timezone.utc)
                collected_at = str(history.get("collected_at") or "").strip()
                if collected_at:
                    try:
                        ref_dt = datetime.fromisoformat(collected_at.replace("Z", "+00:00"))
                        if ref_dt.tzinfo is None:
                            ref_dt = ref_dt.replace(tzinfo=timezone.utc)
                    except ValueError:
                        pass
                within_3y = (ref_dt - updated_dt) <= timedelta(days=3 * 365)
                updates["component_updated_within_3_years"] = "yes" if within_3y else "no"
            except ValueError:
                pass

    if not updates:
        return candidate
    return candidate.model_copy(update=updates)


def record_wordpress_policy_decisions(batch: WordPressPolicyFocusBatch) -> str:
    """Apply the versioned rule set to every current campaign finding and persist the decisions."""
    ctx = current_run_context.get()
    if ctx is None or not getattr(ctx, "run_id", "") or not getattr(ctx, "db_path", ""):
        return "ERROR: No active Mantis run context."
    try:
        data = batch if isinstance(batch, WordPressPolicyFocusBatch) else WordPressPolicyFocusBatch.model_validate(batch)
    except ValidationError as exc:
        details = "; ".join(
            f"{'.'.join(map(str, item.get('loc', ())))}: {item.get('msg', 'invalid value')}"
            for item in exc.errors(include_url=False, include_input=False)[:12]
        )
        return f"ERROR: Invalid Patchstack focus input: {details}"
    try:
        policy = _policy()
        rows = _campaign_findings(ctx)
    except Exception as exc:
        return f"ERROR: Could not load Patchstack focus inputs ({type(exc).__name__}: {exc})."

    findings_by_id = {int(row["id"]): row for row in rows if row.get("id") is not None}
    supplied_ids = [candidate.finding_id for candidate in data.candidates]
    if len(supplied_ids) != len(set(supplied_ids)):
        return "ERROR: Each finding_id may appear only once in the policy batch."
    unknown_ids = sorted(set(supplied_ids) - set(findings_by_id))
    if unknown_ids:
        return f"ERROR: Finding IDs are outside this campaign/pass: {unknown_ids[:20]}"

    candidate_by_id = {candidate.finding_id: candidate for candidate in data.candidates}
    saved_history = _load_saved_history_snapshot(ctx)
    target_vdp_observed_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
    decisions = []
    for finding_id, finding in findings_by_id.items():
        raw_candidate = candidate_by_id.get(finding_id) or WordPressPolicyCandidateInput(finding_id=finding_id)
        candidate = _hydrate_candidate_from_history(raw_candidate, saved_history)
        result = _evaluate(candidate, policy)
        result["positive_axp_precedent_lookup"] = lookup_positive_axp_precedents(
            candidate,
            target_vdp_observed_at=target_vdp_observed_at,
        )
        result["title"] = str(finding.get("title") or "")
        result["finding_status_at_gate"] = str(finding.get("status") or "reported")
        if finding_id not in candidate_by_id:
            result["reasons"] = ["Policy stage omitted this finding; fail-closed assessment requires evidence before deep review."]
            result["required_evidence"] = ["Researcher stage must supply vulnerability class, attacker role, impact, prerequisites, and source evidence."]
            result["focus_decision"] = "needs_evidence"
            result["submission_gate"] = "needs_review"
        decisions.append(result)

    decisions.sort(key=lambda row: (-float(row.get("priority_weight", 0)), int(row.get("finding_id", 0))))
    resource = _resource(ctx)
    precedent_library = library_summary()
    payload = {
        "schema_version": 1,
        "run_id": ctx.run_id,
        "resource": resource,
        "pass_index": max(1, int(getattr(ctx, "pass_index", 1) or 1)),
        "policy": policy,
        "positive_axp_case_library": precedent_library,
        "summary": {
            "deep_dive": sum(row["focus_decision"] == "deep_dive" for row in decisions),
            "needs_evidence": sum(row["focus_decision"] == "needs_evidence" for row in decisions),
            "notes_only": sum(row["focus_decision"] == "notes_only" for row in decisions),
            "with_positive_axp_precedent": sum(
                bool((row.get("positive_axp_precedent_lookup") or {}).get("examples"))
                for row in decisions
            ),
        },
        "limitations": data.limitations,
        "decisions": decisions,
        "decision_boundary": "Deterministic evaluation of model-supplied facts. It does not independently prove source references, impact, exploitability, CVSS, program eligibility, or Patchstack acceptance. Positive AXP case matches are separate historical context and never change any gate.",
    }
    text_json = json.dumps(payload, ensure_ascii=False, indent=2)
    text_md = _markdown(payload)
    try:
        db_path = resolve_db_path(ctx.db_path)
        metadata = {"resource": resource, "generated_by": "wordpress_policy_tools.record_wordpress_policy_decisions"}
        pass_index = max(1, int(getattr(ctx, "pass_index", 1) or 1))
        record_artifact(db_path, ctx.run_id, "wordpress_policy_focus", _artifact_path(resource, pass_index=pass_index), text_json, metadata=metadata)
        record_artifact(db_path, ctx.run_id, "wordpress_policy_focus", _artifact_path(resource, "md", pass_index), text_md, metadata=metadata)
    except Exception as exc:
        return f"ERROR: Could not persist Patchstack reportability assessment ({type(exc).__name__})."

    return (
        f"SUCCESS: Recorded Patchstack reportability assessment {policy['policy_version']} for {len(decisions)} finding(s): "
        f"{payload['summary']['deep_dive']} deep_dive, {payload['summary']['needs_evidence']} needs_evidence, "
        f"{payload['summary']['notes_only']} notes_only; "
        f"{payload['summary']['with_positive_axp_precedent']} finding(s) have positive-AXP historical references. "
        "Precedent matches do not change eligibility or imply submitability. deep_dive/needs_evidence/notes_only are reportability and prioritization labels only; "
        "all findings have already passed technical review, and these labels do not filter findings, change technical status, or permit/block sandbox execution. "
        "Patchstack program_eligibility is a reportability assessment only. The policy JSON and Chinese Markdown are saved as campaign artifacts."
    )


def _load_focus(ctx: Any) -> dict[str, Any] | None:
    try:
        content = read_artifact(
            resolve_db_path(ctx.db_path),
            filepath=_artifact_path(_resource(ctx), pass_index=max(1, int(getattr(ctx, "pass_index", 1) or 1))),
            artifact_type="wordpress_policy_focus",
            run_id=ctx.run_id,
            resource=_resource(ctx),
        )
        value = json.loads(content or "")
        if isinstance(value, dict) and value.get("resource") == _resource(ctx):
            return value
    except Exception:
        return None
    return None


def get_wordpress_policy_decisions() -> str:
    """Return the current campaign's saved Patchstack reportability assessment."""
    ctx = current_run_context.get()
    if ctx is None or not getattr(ctx, "run_id", ""):
        return "ERROR: No active Mantis run context."
    payload = _load_focus(ctx)
    if payload is None:
        return "NO_DATA: No Patchstack reportability assessment was saved for this campaign. Technical audit results remain available independently."
    return wrap_untrusted_content(json.dumps(payload, ensure_ascii=False, indent=2), filename="wordpress_patchstack_focus")


