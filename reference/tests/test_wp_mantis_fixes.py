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

"""Regression unit tests for the 6 WP-Mantis postmortem engineering fixes.

Designed to run both under the project virtualenv (pytest/unittest) and under a
plain stdlib Python 3 runtime (stubbing optional third-party modules only when
absent from sys.modules / site-packages).
"""

from __future__ import annotations

import json
import os
import sys
import tempfile
import time
import types
import unittest
from pathlib import Path
from types import SimpleNamespace

REF_DIR = Path(__file__).resolve().parent.parent
if str(REF_DIR) not in sys.path:
    sys.path.insert(0, str(REF_DIR))


def _ensure_optional_stubs() -> None:
    """Install minimal stubs only when optional runtime deps are unavailable."""
    try:
        import pydantic  # noqa: F401
    except ModuleNotFoundError:
        pyd_mod = types.ModuleType("pydantic")

        class _ValidationError(Exception):
            pass

        class _BaseModel:
            def __init__(self, **kwargs):
                for k, v in kwargs.items():
                    setattr(self, k, v)

            def model_dump(self, **_kwargs):
                return dict(self.__dict__)

            @classmethod
            def model_validate(cls, obj):
                if isinstance(obj, cls):
                    return obj
                return cls(**(obj or {}))

        def _noop_decorator(*_args, **_kwargs):
            def _wrap(fn):
                return fn
            return _wrap

        pyd_mod.BaseModel = _BaseModel
        pyd_mod.Field = lambda default=None, **_kw: default
        pyd_mod.ConfigDict = lambda **kw: kw
        pyd_mod.AliasChoices = lambda *args: args
        pyd_mod.field_validator = _noop_decorator
        pyd_mod.model_validator = _noop_decorator
        pyd_mod.ValidationError = _ValidationError
        sys.modules["pydantic"] = pyd_mod

    try:
        import google.adk.environment  # noqa: F401
    except Exception:
        google_mod = sys.modules.setdefault("google", types.ModuleType("google"))
        adk_mod = sys.modules.setdefault("google.adk", types.ModuleType("google.adk"))
        env_mod = types.ModuleType("google.adk.environment")

        class _ExecutionResult:
            def __init__(self, stdout: str = "", stderr: str = "", exit_code: int = 0, timed_out: bool = False):
                self.stdout = stdout
                self.stderr = stderr
                self.exit_code = exit_code
                self.timed_out = timed_out

        class _BaseEnvironment:
            pass

        env_mod.BaseEnvironment = _BaseEnvironment
        env_mod.ExecutionResult = _ExecutionResult
        adk_mod.environment = env_mod
        google_mod.adk = adk_mod
        sys.modules["google.adk.environment"] = env_mod

    try:
        import requests  # noqa: F401
    except ModuleNotFoundError:
        req_mod = types.ModuleType("requests")
        req_mod.RequestException = Exception
        sys.modules["requests"] = req_mod


_ensure_optional_stubs()

from core.database import init_db, read_finding_evidence, read_findings, write_findings
from core.report_export import _load_tool_traces, export_run_artifacts
from core.run_status import completion_summary
from core.trace import record_tool_trace
from core.wp_verification import (
    VerificationManifestError,
    apply_verification_graph,
    build_candidate_manifest,
    clone_manifest_findings,
    resolve_verification_source_db,
)
from tools.sandbox_tools import _record_finding_evidence


class TestWPMantisFixes(unittest.TestCase):
    def test_fix1_reproducer_toolset_and_single_file_bypass(self) -> None:
        raw_workflow = {"config": {"wordpress_audit_profile": True}, "nodes": [], "edges": []}
        wf = apply_verification_graph(raw_workflow)
        reproducer = next(n for n in wf["nodes"] if n["id"] == "reproducer")
        tools = set(reproducer["tools"])
        for removed in ("get_prior_poc", "record_regression_check", "list_prior_findings"):
            self.assertNotIn(removed, tools)
        for added in ("list_files", "find_symbol", "find_callees"):
            self.assertIn(added, tools)

        # Verify _is_single_file_campaign logic directly (via source AST/module if pydantic is present)
        with tempfile.TemporaryDirectory() as tmp:
            plugin_file = Path(tmp) / "plugin.php"
            plugin_file.write_text("<?php // test\n", encoding="utf-8")
            normal_ctx = SimpleNamespace(
                target_file=str(plugin_file),
                group_targets=(),
                scan_mode="",
                verification_finding_id=None,
            )
            verify_ctx = SimpleNamespace(
                target_file=str(plugin_file),
                group_targets=(),
                scan_mode="",
                verification_finding_id=7,
            )
            try:
                from tools.research_tools import _is_single_file_campaign

                self.assertTrue(_is_single_file_campaign(normal_ctx))
                self.assertFalse(_is_single_file_campaign(verify_ctx))
            except ModuleNotFoundError:
                # Fallback when pydantic is not installed in the minimal runner:
                # verify the exact guard exists in research_tools.py and structural_tools.py.
                rt_src = (REF_DIR / "tools" / "research_tools.py").read_text(encoding="utf-8")
                st_src = (REF_DIR / "tools" / "structural_tools.py").read_text(encoding="utf-8")
                self.assertIn('getattr(ctx, "verification_finding_id", None) is not None', rt_src)
                self.assertIn('getattr(ctx, "verification_finding_id", None) is None', st_src)

    def test_fix2_tool_traces_do_not_overwrite_across_findings_and_sort_chronologically(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = str(Path(tmp) / "knowledge.db")
            init_db(db_path)
            run_id = "verify-run-001"

            ctx1 = SimpleNamespace(
                db_path=db_path,
                run_id=run_id,
                active_node="reproducer",
                target_file=str(Path(tmp) / "a.php"),
                artifact_resource="finding-1",
                snapshot_id="",
                tool_trace_sequence=0,
            )
            ctx2 = SimpleNamespace(
                db_path=db_path,
                run_id=run_id,
                active_node="reproducer",
                target_file=str(Path(tmp) / "b.php"),
                artifact_resource="finding-2",
                snapshot_id="",
                tool_trace_sequence=0,
            )

            record_tool_trace(ctx1, node="reproducer", tool="run_sandbox_with_evidence", finding_id=1, response="r1-a")
            time.sleep(0.01)
            record_tool_trace(ctx1, node="reproducer", tool="run_sandbox_with_evidence", finding_id=1, response="r1-b")
            time.sleep(0.01)
            record_tool_trace(ctx2, node="reproducer", tool="run_sandbox_with_evidence", finding_id=2, response="r2-a")

            traces = _load_tool_traces(db_path, run_id)
            self.assertEqual(len(traces), 3)
            self.assertEqual([t["finding_id"] for t in traces], [1, 1, 2])
            self.assertEqual([t["response"] for t in traces], ["r1-a", "r1-b", "r2-a"])

    def test_fix3_monotonic_evidence_preservation_outside_patcher(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = str(Path(tmp) / "knowledge.db")
            init_db(db_path)
            run_id = "verify-run-002"
            ctx = SimpleNamespace(
                db_path=db_path,
                run_id=run_id,
                active_node="reproducer",
                target_file=str(Path(tmp) / "plugin.php"),
                artifact_resource="",
                snapshot_id="",
                finding_evidence={},
                sandbox_lock_info={"scope": "run", "serialized": True, "contended": False, "wait_ms": 0.0},
            )

            # First attempt observes structured state delta -> effect_observed
            _record_finding_evidence(
                ctx,
                finding_id=42,
                evidence_present=False,
                reason="Structured state probe observed a change in database",
                sink_symbol="ajax_handler",
                ran=True,
                command="curl http://wp/wp-admin/admin-ajax.php",
                exit_code=0,
                output='HTTP/1.1 200 OK\n{"success":true}',
                sentinel_path="sentinel_42",
                observed_state_changes=[{"section": "database", "before_sha256": "aaa", "after_sha256": "bbb"}],
            )
            # Second attempt fails reset -> not_attempted (must NOT clobber effect_observed)
            _record_finding_evidence(
                ctx,
                finding_id=42,
                evidence_present=False,
                reason="reset-failed",
                sink_symbol="ajax_handler",
                ran=False,
                command="curl http://wp/retry",
                exit_code=None,
                output="",
                sentinel_path="sentinel_42",
                observed_state_changes=[],
            )

            ev_rows = read_finding_evidence(db_path, run_id)
            self.assertEqual(len(ev_rows), 1)
            ev = ev_rows[0]
            self.assertEqual(ev["evidence_state"], "effect_observed")
            self.assertTrue(ev["target_behavior_observed"])
            self.assertEqual(ev["exit_code"], 0)
            self.assertEqual(len(ev["observed_state_changes"]), 1)
            self.assertEqual(ev["last_attempt_state"], "not_attempted")
            self.assertEqual(ev["last_attempt_reason"], "reset-failed")

            # Inside patcher, last re-attack still updates the state cleanly
            ctx.active_node = "patcher"
            ctx.patch_applied = True
            _record_finding_evidence(
                ctx,
                finding_id=42,
                evidence_present=False,
                reason="EVIDENCE_ABSENT: patched",
                sink_symbol="ajax_handler",
                ran=True,
                command="curl http://wp/reattack",
                exit_code=0,
                output="",
                sentinel_path="sentinel_42",
                observed_state_changes=[],
            )
            ev_after_patch = read_finding_evidence(db_path, run_id)[0]
            self.assertEqual(ev_after_patch["evidence_state"], "evidence_absent")
            self.assertFalse(ctx.finding_evidence["42"]["reattack_present"])

    def test_fix4_auto_resolve_verification_source_db(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "plugin"
            root.mkdir()
            target_php = root / "index.php"
            target_php.write_text("<?php echo 1;\n", encoding="utf-8")

            static_dir = Path(tmp) / "static_run"
            static_dir.mkdir()
            static_db = str(static_dir / "knowledge.db")
            init_db(static_db)
            static_run_id = "static-run-abc"
            write_findings(
                static_db,
                str(target_php),
                [{
                    "title": "Test SQLi",
                    "severity": "HIGH",
                    "filepath": "index.php",
                    "line_numbers": [1],
                    "description": "demo",
                    "cwe": "CWE-89",
                }],
                status="static_confirmed",
                run_id=static_run_id,
            )
            manifest = build_candidate_manifest(static_db, static_run_id, str(root), "completed")
            manifest_path = static_dir / "verification-candidates.json"
            manifest_path.write_text(json.dumps(manifest), encoding="utf-8")

            dynamic_dir = Path(tmp) / "dynamic_run"
            dynamic_dir.mkdir()
            dynamic_db = str(dynamic_dir / "knowledge.db")
            init_db(dynamic_db)

            # Auto-resolves sibling knowledge.db when dynamic_db has no static_run_id rows
            resolved = resolve_verification_source_db(dynamic_db, str(manifest_path), manifest)
            self.assertEqual(Path(resolved).resolve(), Path(static_db).resolve())

            # Explicit override wins
            explicit = resolve_verification_source_db(dynamic_db, str(manifest_path), manifest, explicit_source_db="/custom/db.sqlite")
            self.assertEqual(explicit, "/custom/db.sqlite")

            # Cloning from auto-resolved DB succeeds
            cloned = clone_manifest_findings(dynamic_db, manifest, "dynamic-run-xyz", source_db_path=resolved)
            self.assertEqual(len(cloned), 1)
            self.assertEqual(len(read_findings(dynamic_db, run_id="dynamic-run-xyz")), 1)

            # Empty source DB raises clear hint about --verification-source-db
            with self.assertRaises(VerificationManifestError) as exc_info:
                clone_manifest_findings(dynamic_db, manifest, "dynamic-run-empty", source_db_path=dynamic_db)
            self.assertIn("--verification-source-db", str(exc_info.exception))

    def test_fix5_coverage_scheduler_no_fork_from_explorer(self) -> None:
        wf = json.loads((REF_DIR / "workflow.wordpress.json").read_text(encoding="utf-8"))
        sched = next(n for n in wf["nodes"] if n["id"] == "wordpress_coverage_scheduler")
        self.assertNotIn("fork_from", sched)
        self.assertNotIn("prefix_group", sched)

    def test_fix6_completion_summary_dynamic_verification_status(self) -> None:
        empty_cov = {"status": "unknown", "unit_count": 0, "reviewed_count": 0, "pending_count": 0}
        findings = [
            {"id": 1, "status": "dynamic_confirmed"},
            {"id": 2, "status": "static_confirmed"},
        ]

        # Static backward compatibility when no evidence is supplied
        static_res = completion_summary(findings, empty_cov, "completed")
        self.assertEqual(static_res["audit_status"], "unknown")
        self.assertNotIn("dynamic_verification", static_res)

        # Partial dynamic verification
        partial_res = completion_summary(
            findings,
            empty_cov,
            "completed",
            evidence_by_finding={
                1: {"evidence_state": "evidence_present", "target_behavior_observed": True},
                2: {"evidence_state": "output_observed", "target_behavior_observed": True},
            },
        )
        self.assertEqual(partial_res["audit_status"], "partial_verified")
        self.assertEqual(partial_res["dynamic_verification"]["dynamic_confirmed"], 1)
        self.assertEqual(partial_res["dynamic_verification"]["target_behavior_observed"], 2)
        self.assertEqual(
            partial_res["dynamic_verification"]["evidence_state_counts"],
            {"evidence_present": 1, "output_observed": 1},
        )

        # All unconfirmed dynamic run
        unconfirmed_res = completion_summary(
            [{"id": 1, "status": "static_confirmed"}],
            empty_cov,
            "completed",
            evidence_by_finding={1: {"evidence_state": "output_observed", "target_behavior_observed": False}},
        )
        self.assertEqual(unconfirmed_res["audit_status"], "unconfirmed")

        # All confirmed dynamic run
        verified_res = completion_summary(
            [{"id": 1, "status": "dynamic_confirmed"}],
            empty_cov,
            "completed",
            evidence_by_finding={1: {"evidence_state": "evidence_present", "target_behavior_observed": True}},
        )
        self.assertEqual(verified_res["audit_status"], "verified")

        # End-to-end export_run_artifacts includes dynamic_verification in run-completion.json & review-packet.md
        with tempfile.TemporaryDirectory() as tmp:
            db_path = str(Path(tmp) / "knowledge.db")
            init_db(db_path)
            run_id = "dyn-export-run"
            write_findings(
                db_path,
                str(Path(tmp) / "a.php"),
                [{"title": "Demo", "severity": "HIGH", "filepath": "a.php", "line_numbers": [1], "description": "d"}],
                status="static_confirmed",
                run_id=run_id,
            )
            fid = int(read_findings(db_path, run_id=run_id)[0]["id"])
            ctx = SimpleNamespace(
                db_path=db_path,
                run_id=run_id,
                active_node="reproducer",
                target_file=str(Path(tmp) / "a.php"),
                artifact_resource="",
                snapshot_id="",
                finding_evidence={},
                sandbox_lock_info={},
            )
            _record_finding_evidence(
                ctx,
                finding_id=fid,
                evidence_present=False,
                reason="output only",
                ran=True,
                output="HTTP/1.1 200 OK",
            )
            transcript_path = str(Path(tmp) / "transcript.jsonl")
            Path(transcript_path).write_text("", encoding="utf-8")
            exported = export_run_artifacts(
                db_path, run_id, tmp, transcript_path=transcript_path, execution_status="completed"
            )
            self.assertEqual(exported["completion"]["audit_status"], "unconfirmed")
            self.assertIn("dynamic_verification", exported["completion"])
            packet_text = Path(tmp, "review-packet.md").read_text(encoding="utf-8")
            self.assertIn("动态验证汇总", packet_text)

    def test_batch_a_patchstack_rule_14_1_xp_penalty(self) -> None:
        from core.schemas import WordPressPolicyCandidateInput
        from tools.wordpress_policy_tools import _evaluate, _policy

        policy = _policy()
        self.assertEqual(policy["policy_version"], "2026.12.20")

        base_kwargs = dict(
            finding_id=10,
            vulnerability_class="sqli",
            attacker_role="unauthenticated",
            prerequisite_access="public",
            confidentiality_impact="high",
            integrity_impact="high",
            availability_impact="low",
            impact_statement="Unauthenticated SQL injection reads database tables.",
            source_refs=["plugin.php:42"],
            evidence_refs=["poc-output.txt"],
            component_publicly_distributed="yes",
            component_source_unmodified="yes",
            component_latest_stable="yes",
            component_updated_within_3_years="yes",
            wordpress_latest_stable_tested="yes",
            uniqueness_status="unique",
            near_default_configuration="yes",
            requires_privileged_nondefault_configuration="no",
            active_installs=50_000,
            cvss_base_score=9.8,
        )
        baseline = _evaluate(WordPressPolicyCandidateInput(**base_kwargs), policy)
        self.assertEqual(baseline["patchstack_xp_factor_components"]["xp_penalty"], 1.0)
        self.assertEqual(baseline["patchstack_xp_factor_components"]["xp_penalty_conditions"], [])

        # Single Rule 14.1 condition: CSRF (UI:R)
        csrf_res = _evaluate(
            WordPressPolicyCandidateInput(
                **{
                    **base_kwargs,
                    "finding_id": 11,
                    "vulnerability_class": "csrf",
                    "csrf_leads_to_accepted_write": "yes",
                    "csrf_multi_step": "no",
                }
            ),
            policy,
        )
        self.assertEqual(csrf_res["patchstack_xp_factor_components"]["xp_penalty"], 0.5)
        self.assertEqual(
            csrf_res["patchstack_xp_factor_components"]["xp_penalty_conditions"],
            ["user_interaction_required"],
        )

        # Single Rule 14.1 condition: Reflected XSS (UI:R)
        rxss_res = _evaluate(
            WordPressPolicyCandidateInput(
                **{
                    **base_kwargs,
                    "finding_id": 12,
                    "vulnerability_class": "xss",
                    "xss_evidence_type": "reflected",
                    "xss_nonce_involved": "no",
                    "xss_executes_on_page_open": "yes",
                }
            ),
            policy,
        )
        self.assertEqual(rxss_res["patchstack_xp_factor_components"]["xp_penalty"], 0.5)
        self.assertIn("user_interaction_required", rxss_res["patchstack_xp_factor_components"]["xp_penalty_conditions"])

        # Single Rule 14.1 condition: POI without own POP chain
        poi_no_pop = _evaluate(
            WordPressPolicyCandidateInput(
                **{
                    **base_kwargs,
                    "finding_id": 13,
                    "vulnerability_class": "php_object_injection",
                    "poi_has_own_pop_chain": "no",
                }
            ),
            policy,
        )
        self.assertEqual(poi_no_pop["patchstack_xp_factor_components"]["xp_penalty"], 0.5)
        self.assertEqual(
            poi_no_pop["patchstack_xp_factor_components"]["xp_penalty_conditions"],
            ["php_object_injection_without_own_pop_chain"],
        )

        # Two Rule 14.1 conditions: UI:R + AC:H (mVDP) -> x0.25
        two_cond = _evaluate(
            WordPressPolicyCandidateInput(
                **{
                    **base_kwargs,
                    "finding_id": 14,
                    "user_interaction_required": "yes",
                    "attack_complexity": "high",
                    "mvd_program_covered": "yes",
                    "high_complexity_prerequisite_realistic": "yes",
                }
            ),
            policy,
        )
        self.assertEqual(two_cond["patchstack_xp_factor_components"]["xp_penalty"], 0.25)
        self.assertEqual(len(two_cond["patchstack_xp_factor_components"]["xp_penalty_conditions"]), 2)
        self.assertAlmostEqual(two_cond["priority_weight"], round(baseline["priority_weight"] * 0.25, 3), places=2)

    def test_batch_a_patchstack_out_of_scope_rules_3_9_4_4_4_7_4_8(self) -> None:
        from core.schemas import WordPressPolicyCandidateInput
        from tools.wordpress_policy_tools import _evaluate, _policy

        policy = _policy()
        common = dict(
            attacker_role="subscriber",
            prerequisite_access="public",
            confidentiality_impact="moderate",
            integrity_impact="moderate",
            availability_impact="none",
            impact_statement="Demonstrates impact.",
            source_refs=["plugin.php:10"],
            evidence_refs=["ev.txt"],
            component_publicly_distributed="yes",
            component_source_unmodified="yes",
            component_latest_stable="yes",
            component_updated_within_3_years="yes",
            wordpress_latest_stable_tested="yes",
            uniqueness_status="unique",
            near_default_configuration="yes",
            requires_privileged_nondefault_configuration="no",
            active_installs=10_000,
            cvss_base_score=7.5,
        )

        # Rule 3.9: low-impact IDOR objects
        idor_res = _evaluate(
            WordPressPolicyCandidateInput(
                finding_id=21,
                vulnerability_class="bac_idor",
                security_assets=["paid_order"],
                bac_idor_low_impact_object_only="yes",
                **common,
            ),
            policy,
        )
        self.assertEqual(idor_res["program_eligibility"], "out_of_scope")
        self.assertEqual(idor_res["focus_decision"], "notes_only")

        # Rule 4.4: private/draft/restricted content disclosure outside mVDP
        priv_non_mvdp = _evaluate(
            WordPressPolicyCandidateInput(
                finding_id=22,
                vulnerability_class="bac_idor",
                security_assets=["sensitive_document"],
                discloses_private_content_only="yes",
                mvd_program_covered="no",
                **common,
            ),
            policy,
        )
        self.assertEqual(priv_non_mvdp["program_eligibility"], "out_of_scope")
        self.assertEqual(priv_non_mvdp["focus_decision"], "notes_only")

        priv_mvdp = _evaluate(
            WordPressPolicyCandidateInput(
                finding_id=23,
                vulnerability_class="bac_idor",
                security_assets=["sensitive_document"],
                discloses_private_content_only="yes",
                mvd_program_covered="yes",
                **common,
            ),
            policy,
        )
        self.assertNotEqual(priv_mvdp["program_eligibility"], "out_of_scope")

        # Rule 4.7: multi-step CSRF
        csrf_multi = _evaluate(
            WordPressPolicyCandidateInput(
                finding_id=24,
                vulnerability_class="csrf",
                csrf_leads_to_accepted_write="yes",
                csrf_multi_step="yes",
                **common,
            ),
            policy,
        )
        self.assertEqual(csrf_multi["program_eligibility"], "out_of_scope")
        self.assertEqual(csrf_multi["focus_decision"], "notes_only")

        # Rule 4.8: legacy extension file upload (.phtml)
        legacy_upload = _evaluate(
            WordPressPolicyCandidateInput(
                finding_id=25,
                vulnerability_class="arbitrary_upload",
                full_control_of_file_path="yes",
                full_control_of_file_extension="yes",
                file_upload_legacy_extension_only="yes",
                **common,
            ),
            policy,
        )
        self.assertEqual(legacy_upload["program_eligibility"], "out_of_scope")
        self.assertEqual(legacy_upload["focus_decision"], "notes_only")

    def test_batch_a_coverage_risk_priority_sorting(self) -> None:
        from core.context import current_run_context
        from core.database import record_artifact
        from tools.wordpress_audit_tools import (
            _COVERAGE_JSON,
            _PATH_JSON,
            _path_for_resource,
            get_wordpress_audit_coverage,
        )

        with tempfile.TemporaryDirectory() as tmp:
            db_path = str(Path(tmp) / "knowledge.db")
            init_db(db_path)
            run_id = "cov-sort-run"
            resource = str(Path(tmp) / "plugin")
            ctx = SimpleNamespace(
                db_path=db_path,
                run_id=run_id,
                target_file=resource,
                artifact_resource=resource,
                snapshot_id="",
            )
            worklist = {
                "schema_version": 1,
                "units": [
                    {"unit_id": "u_admin", "entrypoint_id": "ep_admin", "attacker_role": "administrator", "perspective": "forward_path_review", "status": "not_started"},
                    {"unit_id": "u_contrib", "entrypoint_id": "ep_contrib", "attacker_role": "contributor", "perspective": "forward_path_review", "status": "not_started"},
                    {"unit_id": "u_sub_plain", "entrypoint_id": "ep_sub_plain", "attacker_role": "subscriber", "perspective": "forward_path_review", "status": "not_started"},
                    {"unit_id": "u_sub_sink", "entrypoint_id": "ep_sub_sink", "attacker_role": "subscriber", "perspective": "forward_path_review", "status": "not_started"},
                    {"unit_id": "u_unauth_sink", "entrypoint_id": "ep_unauth_sink", "attacker_role": "unauthenticated", "perspective": "forward_path_review", "status": "not_started"},
                    {"unit_id": "u_unresolved", "entrypoint_id": "ep_admin", "attacker_role": "administrator", "perspective": "wordpress_guard_review", "status": "unresolved"},
                ],
            }
            path_candidates = {
                "schema_version": 1,
                "entrypoints": [
                    {"entrypoint_id": "ep_unauth_sink", "paths": [{"sink": {"class": "sql_candidate"}, "nodes": []}]},
                    {"entrypoint_id": "ep_sub_sink", "paths": [{"sink": {"class": "file_upload"}, "nodes": []}]},
                ],
                "nonce_guard_leads": [],
            }
            record_artifact(db_path, run_id, "wordpress_audit_coverage", _path_for_resource(resource, _COVERAGE_JSON), json.dumps(worklist), metadata={"resource": resource})
            record_artifact(db_path, run_id, "wordpress_path_candidates", _path_for_resource(resource, _PATH_JSON), json.dumps(path_candidates), metadata={"resource": resource})

            token = current_run_context.set(ctx)
            try:
                raw = get_wordpress_audit_coverage(pending_only=True)
            finally:
                current_run_context.reset(token)

            json_start = raw.find("{")
            json_end = raw.rfind("}")
            parsed = json.loads(raw[json_start:json_end + 1])
            ordered_ids = [u["unit_id"] for u in parsed["units"]]
            self.assertEqual(
                ordered_ids,
                ["u_unresolved", "u_unauth_sink", "u_sub_sink", "u_sub_plain", "u_contrib", "u_admin"],
            )
            tiers = {u["unit_id"]: u["priority_tier"] for u in parsed["units"]}
            self.assertEqual(tiers["u_unauth_sink"], "P0_unauth_sink")
            self.assertEqual(tiers["u_sub_sink"], "P1_low_priv_sink")
            self.assertEqual(tiers["u_sub_plain"], "P2_unauth_or_low_priv")
            self.assertEqual(tiers["u_contrib"], "P3_contributor")
            self.assertEqual(tiers["u_admin"], "P4_high_priv")
            self.assertEqual(
                parsed["summary"]["pending_risk_tier_counts"],
                {
                    "P0_unauth_sink": 1,
                    "P1_low_priv_sink": 1,
                    "P2_unauth_or_low_priv": 1,
                    "P3_contributor": 1,
                    "P4_high_priv": 2,
                },
            )

    def test_batch_a_static_nonce_guard_leads(self) -> None:
        import asyncio
        from tools.wordpress_audit_tools import _read_source_observations

        php_code = (
            "<?php\n"
            "function enqueue_assets() {\n"
            "    $n = wp_create_nonce('demo_action');\n"
            "    return $n;\n"
            "}\n"
            "function ajax_unguarded() {\n"
            "    check_ajax_referer('demo_action', 'nonce');\n"
            "    update_option('demo_opt', 'x');\n"
            "}\n"
            "function ajax_guarded() {\n"
            "    check_ajax_referer('demo_action', 'nonce');\n"
            "    if (!current_user_can('manage_options')) { return; }\n"
            "    update_option('demo_opt', 'y');\n"
            "}\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            plugin_dir = Path(tmp) / "demo-plugin"
            plugin_dir.mkdir()
            (plugin_dir / "demo.php").write_text(php_code, encoding="utf-8")
            symbols = [
                {"symbol_id": "s1", "name": "enqueue_assets", "qualified_name": "enqueue_assets", "kind": "function", "file_path": "demo.php", "start_line": 2, "end_line": 5},
                {"symbol_id": "s2", "name": "ajax_unguarded", "qualified_name": "ajax_unguarded", "kind": "function", "file_path": "demo.php", "start_line": 6, "end_line": 9},
                {"symbol_id": "s3", "name": "ajax_guarded", "qualified_name": "ajax_guarded", "kind": "function", "file_path": "demo.php", "start_line": 10, "end_line": 14},
            ]
            ctx = SimpleNamespace(jail_dir=str(plugin_dir), target_file=str(plugin_dir), sandbox=None)
            _obs, _stateful, _lexical, nonce_leads, _limits = asyncio.run(_read_source_observations(symbols, ctx))

            self.assertEqual(len(nonce_leads), 1)
            lead = nonce_leads[0]
            self.assertEqual(lead["action"], "demo_action")
            self.assertEqual(lead["verifier_symbol"], "ajax_unguarded")
            self.assertEqual(lead["verifier_ref"], "demo.php:7")
            self.assertEqual(lead["creator_refs"], ["demo.php:3"])
            self.assertEqual(lead["unguarded_creator_refs"], ["demo.php:3"])

    def test_batch_b_observed_state_changes_changed_fields(self) -> None:
        from tools.sandbox_tools import _observed_state_changes

        before = {
            "database": {"dump_sha256": "1111"},
            "application_state": {
                "critical_options_sha256": "aaaa",
                "user_roles_sha256": "bbbb",
                "posts_summary": {"publish": 2},
                "uploads_file_count": 0,
            },
        }
        after = {
            "database": {"dump_sha256": "2222"},
            "application_state": {
                "critical_options_sha256": "cccc",
                "user_roles_sha256": "dddd",
                "posts_summary": {"publish": 2},
                "uploads_file_count": 0,
            },
        }
        changes = _observed_state_changes(before, after)
        self.assertEqual([c["section"] for c in changes], ["database", "application_state"])
        app_delta = next(c for c in changes if c["section"] == "application_state")
        self.assertEqual(
            app_delta["changed_fields"],
            ["critical_options_sha256", "user_roles_sha256"],
        )
        serialized = json.dumps(changes)
        self.assertNotIn("cccc", serialized)
        self.assertNotIn("dddd", serialized)

    def test_batch_b_channel_c_wp_oracle_positive_confirmation(self) -> None:
        from tools.sandbox_tools import (
            WP_ORACLE_SCHEMA,
            _note_dynamic_evidence,
            check_reached_sink_evidence,
        )

        nonce = "0123456789abcdef0123456789abcdef"
        oracle_line = json.dumps(
            {
                "schema": WP_ORACLE_SCHEMA,
                "nonce": nonce,
                "event_type": "option_updated",
                "plugin_frames": [
                    {"file": "demo-plugin/includes/settings.php", "line": 48, "symbol": "Demo_Settings::save_options"}
                ],
            }
        )
        ok, reason = check_reached_sink_evidence(
            output='HTTP/1.1 200 OK\n{"success":true}',
            exit_code=0,
            sink_symbol="save_options",
            sentinel_content="",
            expected_nonce=nonce,
            oracle_content=oracle_line + "\n",
            observed_state_changes=[{"section": "application_state", "changed_fields": ["critical_options_sha256"]}],
        )
        self.assertTrue(ok)
        self.assertIn("EVIDENCE_PRESENT", reason)
        self.assertIn("save_options", reason)

        # Events with empty plugin_frames (e.g. WordPress Core auto-draft or core
        # role/option bookkeeping outside WP_PLUGIN_DIR) must fail closed even
        # when application_state deltas are present.
        oracle_no_frames = json.dumps(
            {
                "schema": WP_ORACLE_SCHEMA,
                "nonce": nonce,
                "event": "role_changed",
                "plugin_frames": [],
            }
        )
        ok_delta, _reason_delta = check_reached_sink_evidence(
            output="HTTP/1.1 200 OK",
            exit_code=0,
            sink_symbol="",
            expected_nonce=nonce,
            oracle_content=oracle_no_frames,
            observed_state_changes=[{"section": "application_state", "changed_fields": ["user_roles_sha256"]}],
        )
        self.assertFalse(ok_delta)

        ctx = SimpleNamespace(sandbox_executed=False)
        _note_dynamic_evidence(
            ctx,
            output="HTTP/1.1 200 OK",
            exit_code=0,
            sink_symbol="save_options",
            sentinel_content="",
            expected_nonce=nonce,
            oracle_content=oracle_line,
            observed_state_changes=[],
        )
        self.assertTrue(ctx.sandbox_executed)

    def test_batch_b_channel_c_wp_oracle_fail_closed(self) -> None:
        import asyncio
        from core.context import current_run_context
        from tools.sandbox_tools import (
            WP_ORACLE_SCHEMA,
            check_reached_sink_evidence,
            run_sandbox_with_evidence,
        )

        nonce = "abcdef0123456789abcdef0123456789"
        wrong_nonce = "99999999999999999999999999999999"

        rec_wrong_nonce = json.dumps(
            {
                "schema": WP_ORACLE_SCHEMA,
                "nonce": wrong_nonce,
                "event": "option_updated",
                "plugin_frames": [{"symbol": "save_options"}],
            }
        )
        ok, _ = check_reached_sink_evidence(
            output="HTTP/1.1 200 OK",
            exit_code=0,
            sink_symbol="save_options",
            expected_nonce=nonce,
            oracle_content=rec_wrong_nonce,
        )
        self.assertFalse(ok)

        ok_short, _ = check_reached_sink_evidence(
            output="HTTP/1.1 200 OK",
            exit_code=0,
            sink_symbol="save_options",
            expected_nonce="short",
            oracle_content=rec_wrong_nonce,
        )
        self.assertFalse(ok_short)

        ok_bad_json, _ = check_reached_sink_evidence(
            output="HTTP/1.1 200 OK",
            exit_code=0,
            expected_nonce=nonce,
            oracle_content="{not-json\n",
        )
        self.assertFalse(ok_bad_json)

        rec_dispatch_mismatch = json.dumps(
            {
                "schema": WP_ORACLE_SCHEMA,
                "nonce": nonce,
                "event": "rest_dispatch",
                "plugin_frames": [{"symbol": "other_handler"}],
            }
        )
        ok_disp, _ = check_reached_sink_evidence(
            output="HTTP/1.1 200 OK",
            exit_code=0,
            sink_symbol="target_handler",
            expected_nonce=nonce,
            oracle_content=rec_dispatch_mismatch,
        )
        self.assertFalse(ok_disp)

        rec_mut_mismatch = json.dumps(
            {
                "schema": WP_ORACLE_SCHEMA,
                "nonce": nonce,
                "event": "option_updated",
                "plugin_frames": [{"symbol": "unrelated_option_hook"}],
            }
        )
        ok_mut, _ = check_reached_sink_evidence(
            output="HTTP/1.1 200 OK",
            exit_code=0,
            sink_symbol="target_save_handler",
            expected_nonce=nonce,
            oracle_content=rec_mut_mismatch,
            observed_state_changes=[],
        )
        self.assertFalse(ok_mut)

        class StaticOnlyEnvironment:
            read_called = False

            async def read_file(self, _path):
                self.read_called = True
                return b""

        static_env = StaticOnlyEnvironment()
        ctx = SimpleNamespace(
            sandbox=static_env,
            active_node="reproducer",
            finding_evidence={},
            sandbox_executed=False,
            db_path="",
            run_id="",
            verification_finding_id=None,
            wordpress_audit_profile=False,
        )
        tok = current_run_context.set(ctx)
        try:
            res = asyncio.run(run_sandbox_with_evidence("echo ok", finding_id=1))
        finally:
            current_run_context.reset(tok)
        self.assertFalse(res["evidence_present"])
        self.assertFalse(static_env.read_called)

    def test_batch_b_probe_script_and_verification_directive(self) -> None:
        import importlib.util
        from core.wp_verification import build_verification_candidate_directive

        directive = build_verification_candidate_directive(
            priority=1,
            verification_finding_id=101,
            source_finding_id=12,
            description="Check settings endpoint behavior.",
            base_url="http://127.0.0.1:8089",
        )
        self.assertIn("X-Mantis-Nonce", directive)
        self.assertIn("$MANTIS_SENTINEL_NONCE", directive)

        probe_path = REF_DIR / "scripts" / "wp-mantis-state-probe.py"
        oracle_path = REF_DIR / "scripts" / "wp-mantis-oracle.php"
        self.assertTrue(probe_path.is_file())
        self.assertTrue(oracle_path.is_file())

        oracle_text = oracle_path.read_text(encoding="utf-8")
        self.assertIn("wp-mantis-oracle/v1", oracle_text)
        self.assertIn("HTTP_X_MANTIS_NONCE", oracle_text)

        spec = importlib.util.spec_from_file_location("wp_mantis_state_probe", probe_path)
        self.assertIsNotNone(spec)
        mod = importlib.util.module_from_spec(spec)
        assert spec.loader is not None
        spec.loader.exec_module(mod)
        with tempfile.TemporaryDirectory() as tmp:
            uploads_dir = Path(tmp) / "uploads"
            uploads_dir.mkdir()
            (uploads_dir / "sample.txt").write_text("benign", encoding="utf-8")
            manifest = mod._probe_uploads(uploads_dir)
            self.assertEqual(manifest["file_count"], 1)
            self.assertEqual(len(manifest["manifest_sha256"]), 64)

    def test_batch_c_submission_ready_positive_with_xp_penalty_warning(self) -> None:
        from core.patchstack_submission import (
            SUBMISSION_PACKET_SCHEMA,
            build_patchstack_submission_packet,
            render_patchstack_submission_markdown,
        )

        findings = [
            {
                "id": 101,
                "title": "Reflected XSS in Search Parameter",
                "severity": "MEDIUM",
                "status": "dynamic_confirmed",
                "cwe": "CWE-79",
                "filepath": "includes/search.php",
                "line_numbers": [42],
                "description": "Unescaped search parameter rendered on page load.",
            }
        ]
        evidence_by_finding = {
            101: {
                "dynamic_confirmed": True,
                "evidence_present": True,
                "evidence_state": "evidence_present",
                "output_observed": True,
                "output_sha256": "abc123",
                "observed_state_changes": [
                    {"section": "application_state", "changed_fields": ["oracle_event_count"]}
                ],
                "reason": "EVIDENCE_PRESENT: WordPress runtime oracle confirmed match",
            }
        }
        policy_focuses = [
            {
                "resource": "plugin",
                "payload": {
                    "pass_index": 2,
                    "decisions": [
                        {
                            "finding_id": 101,
                            "vulnerability_class": "xss",
                            "attacker_role": "unauthenticated",
                            "prerequisite_access": "public",
                            "focus_decision": "deep_dive",
                            "program_eligibility": "eligible",
                            "program_eligibility_reasons": [],
                            "priority_weight": 2.5,
                            "source_refs": ["includes/search.php:42"],
                            "impact_statement": "Executes script on page open.",
                            "patchstack_xp_factor_components": {
                                "vulnerability_type": 1.0,
                                "privilege": 2.0,
                                "active_installs": 1.0,
                                "xp_penalty": 0.5,
                                "xp_penalty_conditions": ["user_interaction_required"],
                            },
                        }
                    ],
                },
            }
        ]
        packet = build_patchstack_submission_packet(
            run_id="run-c1",
            target="/tmp/demo-plugin",
            findings=findings,
            evidence_by_finding=evidence_by_finding,
            wordpress_policy_focuses=policy_focuses,
            wordpress_histories=[],
            triage_conflicts=[],
        )
        self.assertEqual(packet["schema"], SUBMISSION_PACKET_SCHEMA)
        self.assertEqual(packet["summary"]["ready_to_submit"], 1)
        self.assertEqual(packet["summary"]["with_xp_penalty"], 1)
        sub = packet["submissions"][0]
        self.assertEqual(sub["readiness_status"], "ready_to_submit")
        self.assertEqual(sub["blockers"], [])
        warn_codes = {w["code"] for w in sub["warnings"]}
        self.assertIn("rule_14_1_xp_penalty", warn_codes)
        self.assertIn("history_snapshot_absent", warn_codes)

        md = render_patchstack_submission_markdown(packet)
        self.assertIn("Patchstack 2026 提交就绪报告包与拒稿风险预检清单", md)
        self.assertIn("ready_to_submit", md)
        self.assertIn("x0.5", md)
        self.assertIn("oracle_event_count", md)

    def test_batch_c_submission_fail_closed_blockers(self) -> None:
        from core.patchstack_submission import build_patchstack_submission_packet

        findings = [
            {
                "id": 201,
                "title": "Multi-step CSRF",
                "severity": "MEDIUM",
                "status": "dynamic_confirmed",
                "cwe": "CWE-352",
                "filepath": "includes/forms.php",
                "line_numbers": [15],
            },
            {
                "id": 202,
                "title": "Unverified Static Candidate",
                "severity": "HIGH",
                "status": "static_confirmed",
                "cwe": "CWE-89",
                "filepath": "includes/query.php",
                "line_numbers": [88],
            },
            {
                "id": 203,
                "title": "Conflicting Triage Finding",
                "severity": "HIGH",
                "status": "dynamic_confirmed",
                "cwe": "CWE-89",
                "filepath": "includes/db.php",
                "line_numbers": [20],
            },
        ]
        evidence_by_finding = {
            201: {"dynamic_confirmed": True, "evidence_state": "evidence_present"},
            202: {"dynamic_confirmed": False, "evidence_state": "output_observed"},
            203: {"dynamic_confirmed": True, "evidence_state": "evidence_present"},
        }
        policy_focuses = [
            {
                "resource": "plugin",
                "payload": {
                    "pass_index": 1,
                    "decisions": [
                        {
                            "finding_id": 201,
                            "vulnerability_class": "csrf",
                            "program_eligibility": "out_of_scope",
                            "program_eligibility_reasons": ["Rule 4.7 multi-step CSRF"],
                            "focus_decision": "notes_only",
                        },
                        {
                            "finding_id": 202,
                            "vulnerability_class": "sqli",
                            "program_eligibility": "eligible",
                            "focus_decision": "deep_dive",
                        },
                        {
                            "finding_id": 203,
                            "vulnerability_class": "sqli",
                            "program_eligibility": "eligible",
                            "focus_decision": "deep_dive",
                        },
                    ],
                },
            }
        ]
        triage_conflicts = [
            {
                "resource": "plugin",
                "kind": "evidence_ledger_mismatch",
                "item": "finding #203.evidence_present",
                "claimed": True,
                "observed": False,
            }
        ]
        packet = build_patchstack_submission_packet(
            run_id="run-c2",
            target="/tmp/demo-plugin",
            findings=findings,
            evidence_by_finding=evidence_by_finding,
            wordpress_policy_focuses=policy_focuses,
            triage_conflicts=triage_conflicts,
        )
        by_id = {s["finding_id"]: s for s in packet["submissions"]}
        self.assertEqual(by_id[201]["readiness_status"], "do_not_submit")
        self.assertIn("out_of_scope", {b["code"] for b in by_id[201]["blockers"]})

        self.assertEqual(by_id[202]["readiness_status"], "needs_verification_or_facts")
        self.assertIn("not_dynamically_confirmed", {b["code"] for b in by_id[202]["blockers"]})

        self.assertEqual(by_id[203]["readiness_status"], "needs_verification_or_facts")
        self.assertIn("triage_reconciliation_conflict", {b["code"] for b in by_id[203]["blockers"]})
        self.assertEqual(packet["summary"]["ready_to_submit"], 0)
        self.assertEqual(packet["summary"]["do_not_submit"], 1)
        self.assertEqual(packet["summary"]["needs_verification_or_facts"], 2)

    def test_batch_c_potential_duplicate_root_cause_grouping(self) -> None:
        from core.patchstack_submission import build_patchstack_submission_packet

        findings = [
            {"id": 301, "title": "Endpoint A SQLi", "severity": "HIGH", "status": "dynamic_confirmed", "cwe": "CWE-89", "filepath": "includes/api.php", "line_numbers": [10]},
            {"id": 302, "title": "Endpoint B SQLi", "severity": "HIGH", "status": "dynamic_confirmed", "cwe": "CWE-89", "filepath": "includes/api.php", "line_numbers": [45]},
        ]
        packet = build_patchstack_submission_packet(
            run_id="run-c3",
            target="/tmp/demo-plugin",
            findings=findings,
            evidence_by_finding={301: {"dynamic_confirmed": True}, 302: {"dynamic_confirmed": True}},
            wordpress_policy_focuses=[],
        )
        self.assertEqual(packet["summary"]["potential_duplicate_groups"], 1)
        self.assertEqual(packet["potential_duplicate_groups"][0]["finding_ids"], [301, 302])
        for sub in packet["submissions"]:
            self.assertIn("root_cause_dedup_check", {w["code"] for w in sub["warnings"]})

    def test_batch_c_export_run_artifacts_writes_submission_sidecars(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = str(Path(tmp) / "knowledge.db")
            init_db(db_path)
            run_id = "run-c4-export"
            write_findings(
                db_path,
                str(Path(tmp) / "plugin.php"),
                [
                    {
                        "title": "Settings Update Missing Capability Check",
                        "severity": "HIGH",
                        "filepath": "plugin.php",
                        "line_numbers": [12],
                        "description": "Missing current_user_can check.",
                        "cwe": "CWE-862",
                    }
                ],
                status="static_confirmed",
                run_id=run_id,
            )
            transcript_path = str(Path(tmp) / "transcript.jsonl")
            Path(transcript_path).write_text("", encoding="utf-8")
            exported = export_run_artifacts(
                db_path,
                run_id,
                tmp,
                transcript_path=transcript_path,
                execution_status="completed",
            )
            self.assertIn("patchstack_submission_summary", exported)
            self.assertEqual(exported["patchstack_submission_summary"]["total_findings"], 1)
            self.assertTrue(Path(exported["sidecar_wordpress_patchstack_submission_json"]).is_file())
            self.assertTrue(Path(exported["sidecar_wordpress_patchstack_submission_md"]).is_file())
            review_text = Path(tmp, "review-packet.md").read_text(encoding="utf-8")
            self.assertIn("Patchstack 2026 提交就绪度与拒稿风险预检", review_text)

    def test_batch_b_oracle_ignores_wp_core_transient_noise(self):
        from tools.sandbox_tools import _verify_wp_oracle_evidence

        nonce = "c3d4e5f60718293a4b5c6d7e8f901234"
        oracle_line = json.dumps(
            {
                "schema": "wp-mantis-oracle/v1",
                "timestamp": "2026-12-17T10:00:00Z",
                "nonce": nonce,
                "event_type": "option_added",
                "hook": "added_option",
                "target_key": "_site_transient_timeout_wp_theme_files_patterns-abc123",
                "actor_user_id": 0,
                "actor_roles": [],
                "request_uri": "/wp-json/",
                "plugin_frames": [],
            }
        )
        # Even if database dump hash and oracle_event_count changed, WordPress core
        # transient noise with no plugin frames must stay fail-closed.
        changes = [
            {"section": "database", "before_sha256": "a" * 64, "after_sha256": "b" * 64},
            {
                "section": "application_state",
                "before_sha256": "c" * 64,
                "after_sha256": "d" * 64,
                "changed_fields": ["oracle_event_count", "oracle_events_sha256"],
            },
        ]
        ok, _ = _verify_wp_oracle_evidence(
            oracle_line,
            expected_nonce=nonce,
            sink_symbol="",
            observed_state_changes=changes,
        )
        self.assertFalse(ok)

    def test_sandbox_string_and_dict_override_preserves_remote_options(self) -> None:
        from scripts.configure import _apply_config_updates_to_dict

        base_opts = {
            "transport": "container",
            "container": "wp-mantis-weforms-latest-wp",
            "reset_cmd": "echo reset",
            "runtime_target_path": "/var/www/html/wp-content/plugins/weforms",
        }
        # String override matching current type ("remote") must preserve options
        cfg1 = {"sandbox": {"type": "remote", "options": dict(base_opts)}}
        _apply_config_updates_to_dict(cfg1, {"sandbox": "remote"})
        self.assertEqual(cfg1["sandbox"]["type"], "remote")
        self.assertEqual(cfg1["sandbox"]["options"], base_opts)

        # Dict override without options or with empty options must preserve options
        cfg2 = {"sandbox": {"type": "remote", "options": dict(base_opts)}}
        _apply_config_updates_to_dict(cfg2, {"sandbox": {"type": "remote"}})
        self.assertEqual(cfg2["sandbox"]["options"], base_opts)

        # Switching to static-only must still clear options
        cfg3 = {"sandbox": {"type": "remote", "options": dict(base_opts)}}
        _apply_config_updates_to_dict(cfg3, {"sandbox": "static-only"})
        self.assertEqual(cfg3["sandbox"], {"type": "static-only", "options": {}})

        # Switching to a different non-static type must clear incompatible options
        cfg4 = {"sandbox": {"type": "remote", "options": dict(base_opts)}}
        _apply_config_updates_to_dict(cfg4, {"sandbox": "gvisor"})
        self.assertEqual(cfg4["sandbox"], {"type": "gvisor", "options": {}})

    def test_postmortem_fix1_clone_manifest_preserves_relative_filepath(self) -> None:
        from core.context import current_run_context
        from core.database import canonical_filepath

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "weforms"
            sub = root / "includes"
            sub.mkdir(parents=True)
            target_php = sub / "ajax.php"
            target_php.write_text("<?php // demo\n", encoding="utf-8")

            # canonical_filepath must not collapse a file path to "" when target_file is a file
            ctx = SimpleNamespace(path_root=str(root), jail_dir=str(root), sandbox=None)
            tok = current_run_context.set(ctx)
            try:
                self.assertEqual(
                    canonical_filepath(str(target_php), target_file=str(target_php)),
                    "includes/ajax.php",
                )
            finally:
                current_run_context.reset(tok)

            static_db = str(Path(tmp) / "static.db")
            verify_db = str(Path(tmp) / "verify.db")
            init_db(static_db)
            init_db(verify_db)
            write_findings(
                static_db,
                str(root),
                [
                    {
                        "title": "Unauth AJAX Action",
                        "severity": "HIGH",
                        "filepath": "includes/ajax.php",
                        "line_numbers": [1],
                        "description": "demo",
                        "cwe": "CWE-862",
                    }
                ],
                status="static_confirmed",
                run_id="static-run-fp",
            )
            manifest = build_candidate_manifest(static_db, "static-run-fp", str(root), "completed")
            cloned = clone_manifest_findings(verify_db, manifest, "verify-run-fp", source_db_path=static_db)
            self.assertEqual(len(cloned), 1)
            rows = read_findings(verify_db, run_id="verify-run-fp")
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["filepath"], "includes/ajax.php")

    def test_postmortem_fix2_channel_c_oracle_extended_hooks(self) -> None:
        from tools.sandbox_tools import (
            WP_ORACLE_SCHEMA,
            _WP_ORACLE_MUTATION_EVENTS,
            check_reached_sink_evidence,
        )

        oracle_text = (REF_DIR / "scripts" / "wp-mantis-oracle.php").read_text(encoding="utf-8")
        for needle in (
            "before_delete_post",
            "delete_attachment",
            "post_deleted",
            "wp_mail",
            "mail_dispatched",
            "register_shutdown_function",
            "php_fatal_error",
        ):
            self.assertIn(needle, oracle_text)

        for ev_type in ("post_deleted", "mail_dispatched", "php_fatal_error"):
            self.assertIn(ev_type, _WP_ORACLE_MUTATION_EVENTS)

        nonce = "0123456789abcdef0123456789abcdef"
        for ev_type, sym in (
            ("post_deleted", "delete_entry"),
            ("mail_dispatched", "send_notification"),
            ("php_fatal_error", "handle_import"),
        ):
            line = json.dumps(
                {
                    "schema": WP_ORACLE_SCHEMA,
                    "nonce": nonce,
                    "event_type": ev_type,
                    "plugin_frames": [{"file": "weforms/includes/handler.php", "line": 42, "symbol": sym}],
                }
            )
            ok, reason = check_reached_sink_evidence(
                output="HTTP/1.1 200 OK",
                exit_code=0,
                sink_symbol=sym,
                expected_nonce=nonce,
                oracle_content=line,
            )
            self.assertTrue(ok, f"{ev_type} should be accepted: {reason}")

            # Fail closed on wrong nonce
            bad_ok, _ = check_reached_sink_evidence(
                output="HTTP/1.1 200 OK",
                exit_code=0,
                sink_symbol=sym,
                expected_nonce="ffffffffffffffffffffffffffffffff",
                oracle_content=line,
            )
            self.assertFalse(bad_ok)

    def test_postmortem_fix3_read_file_strips_duplicate_target_basename(self) -> None:
        import asyncio
        from core.context import current_run_context
        from tools.research_tools import read_file

        with tempfile.TemporaryDirectory() as tmp:
            outside = Path(tmp) / "secret.php"
            outside.write_text("<?php // TOP_SECRET_MARKER\n", encoding="utf-8")
            plugin_dir = Path(tmp) / "weforms"
            (plugin_dir / "includes").mkdir(parents=True)
            real_php = plugin_dir / "includes" / "foo.php"
            real_php.write_text("<?php\nfunction weforms_demo() { return 1; }\n", encoding="utf-8")
            sym_php = plugin_dir / "includes" / "link.php"
            os.symlink(outside, sym_php)

            ctx = SimpleNamespace(
                db_path="",
                run_id="rf-run",
                target_file=str(plugin_dir),
                jail_dir=str(plugin_dir),
                path_root="",
                sandbox=None,
                active_node="reproducer",
                verification_finding_id=1,
            )
            tok = current_run_context.set(ctx)
            try:
                ok_res = asyncio.run(read_file("weforms/includes/foo.php"))
                self.assertIn("weforms_demo", ok_res)

                trav_res = asyncio.run(read_file("weforms/../secret.php"))
                self.assertNotIn("TOP_SECRET_MARKER", trav_res)
                self.assertTrue(trav_res.startswith("Error:"))

                sym_res = asyncio.run(read_file("weforms/includes/link.php"))
                self.assertNotIn("TOP_SECRET_MARKER", sym_res)
                self.assertTrue(sym_res.startswith("Error:"))
            finally:
                current_run_context.reset(tok)

    def test_postmortem_fix4_pending_risk_tiers_and_manifest_exact_dedup(self) -> None:
        from core.report_export import _wordpress_coverage_summary

        cov = _wordpress_coverage_summary(
            [
                {
                    "resource": "plugin-a",
                    "payload": {
                        "units": [
                            {"unit_id": "u1", "status": "not_started", "priority_tier": "P0_unauth_sink"},
                            {"unit_id": "u2", "status": "unresolved", "priority_tier": "P1_low_priv_sink"},
                            {"unit_id": "u3", "status": "reviewed_no_candidate", "priority_tier": "P0_unauth_sink"},
                            {"unit_id": "u4", "status": "not_started"},
                        ]
                    },
                }
            ]
        )
        self.assertEqual(
            cov["pending_risk_tier_counts"],
            {"P0_unauth_sink": 1, "P1_low_priv_sink": 1, "unknown": 1},
        )
        self.assertEqual(
            cov["resources"][0]["pending_risk_tier_counts"],
            {"P0_unauth_sink": 1, "P1_low_priv_sink": 1, "unknown": 1},
        )

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "weforms"
            root.mkdir()
            (root / "a.php").write_text("<?php // a\n", encoding="utf-8")
            db_path = str(Path(tmp) / "static.db")
            init_db(db_path)
            run_id = "dedup-run"
            write_findings(
                db_path,
                str(root),
                [
                    {
                        "title": "SQLi in `handle_submit` (Campaign 1)",
                        "severity": "HIGH",
                        "filepath": "a.php",
                        "line_numbers": [10, 12],
                        "description": "first",
                        "cwe": "CWE-89",
                    },
                    {
                        "title": "SQLi in `handle_submit` (Campaign 2)",
                        "severity": "MEDIUM",
                        "filepath": "a.php",
                        "line_numbers": [12, 10],
                        "description": "second",
                        "cwe": "cwe-89",
                    },
                    {
                        "title": "SQLi Different Line",
                        "severity": "HIGH",
                        "filepath": "a.php",
                        "line_numbers": [99],
                        "description": "distinct",
                        "cwe": "CWE-89",
                    },
                ],
                status="static_confirmed",
                run_id=run_id,
            )
            manifest = build_candidate_manifest(db_path, run_id, str(root), "completed")
            self.assertEqual(manifest["deduplicated_count"], 1)
            self.assertEqual(len(manifest["candidates"]), 2)
            deduped_entry = next(c for c in manifest["candidates"] if c["line_numbers"] == [10, 12])
            self.assertEqual(deduped_entry["severity"], "HIGH")
            self.assertEqual(len(deduped_entry["deduplicated_source_ids"]), 1)

    def test_postmortem_fix5_policy_to_submission_end_to_end_ready_and_blocker_split(self) -> None:
        from core.patchstack_submission import build_patchstack_submission_packet
        from core.schemas import WordPressPolicyCandidateInput
        from tools.wordpress_policy_tools import _evaluate, _policy

        policy = _policy()
        ready_candidate = WordPressPolicyCandidateInput(
            finding_id=501,
            vulnerability_class="sqli",
            attacker_role="unauthenticated",
            prerequisite_access="public",
            confidentiality_impact="high",
            integrity_impact="none",
            availability_impact="none",
            component_publicly_distributed="yes",
            component_source_unmodified="yes",
            component_latest_stable="yes",
            component_updated_within_3_years="yes",
            wordpress_latest_stable_tested="yes",
            active_installs=50000,
            cvss_base_score=9.8,
            uniqueness_status="unique",
            attack_complexity="low",
            near_default_configuration="yes",
            requires_privileged_nondefault_configuration="no",
            impact_statement="Unauthenticated SQL injection extracts arbitrary rows.",
            source_refs=["includes/query.php:44"],
            evidence_refs=["workspace/.structured/evidence_501.json:1"],
        )
        ready_decision = _evaluate(ready_candidate, policy)
        self.assertEqual(ready_decision["program_eligibility"], "candidate_for_manual_triage")

        admin_candidate = WordPressPolicyCandidateInput(
            finding_id=502,
            vulnerability_class="arbitrary_delete",
            attacker_role="administrator",
            prerequisite_access="low_cost_discoverable",
            confidentiality_impact="none",
            integrity_impact="moderate",
            availability_impact="none",
            impact_statement="Admin can delete non-form posts.",
            source_refs=["includes/class-ajax.php:325-339"],
            evidence_refs=["workspace/.structured/evidence_502.json:1"],
        )
        admin_decision = _evaluate(admin_candidate, policy)
        self.assertEqual(admin_decision["program_eligibility"], "out_of_scope")
        self.assertTrue(admin_decision["program_eligibility_blockers"])
        self.assertTrue(admin_decision["program_eligibility_missing"])
        for reason in admin_decision["program_eligibility_reasons"]:
            self.assertNotIn("active installs", reason)

        packet = build_patchstack_submission_packet(
            run_id="run-e2e-policy",
            target="/tmp/demo-plugin",
            findings=[
                {
                    "id": 501,
                    "title": "Unauthenticated SQLi",
                    "severity": "CRITICAL",
                    "status": "dynamic_confirmed",
                    "cwe": "CWE-89",
                    "filepath": "includes/query.php",
                    "line_numbers": [44],
                },
                {
                    "id": 502,
                    "title": "Admin Post Delete",
                    "severity": "MEDIUM",
                    "status": "dynamic_confirmed",
                    "cwe": "CWE-639",
                    "filepath": "includes/class-ajax.php",
                    "line_numbers": [325],
                },
            ],
            evidence_by_finding={
                501: {
                    "dynamic_confirmed": True,
                    "evidence_state": "evidence_present",
                    "output_observed": True,
                    "observed_state_changes": [{"section": "database"}],
                },
                502: {
                    "dynamic_confirmed": True,
                    "evidence_state": "evidence_present",
                    "output_observed": True,
                    "observed_state_changes": [{"section": "database"}],
                },
            },
            wordpress_policy_focuses=[
                {
                    "resource": "plugin",
                    "payload": {"pass_index": 1, "decisions": [ready_decision, admin_decision]},
                }
            ],
        )
        by_id = {row["finding_id"]: row for row in packet["submissions"]}
        self.assertEqual(packet["summary"]["ready_to_submit"], 1)
        self.assertEqual(by_id[501]["readiness_status"], "ready_to_submit")
        self.assertTrue(by_id[501]["checklist"]["patchstack_scope_eligible"])
        self.assertEqual(by_id[502]["readiness_status"], "do_not_submit")
        blocker_msg = by_id[502]["blockers"][0]["message"]
        self.assertNotIn("active installs", blocker_msg)

    def test_postmortem_fix6_annotated_line_refs_advance_coverage_progress(self) -> None:
        from core.context import current_run_context
        from core.schemas import WordPressEntrypointMatrixInput
        from tools.wordpress_audit_tools import (
            WordPressAuditCoverageBatch,
            get_wordpress_coverage_progress,
            record_wordpress_audit_coverage,
        )
        from tools.wordpress_entrypoint_tools import record_wordpress_entrypoints

        with tempfile.TemporaryDirectory() as tmp:
            plugin_dir = Path(tmp) / "weforms"
            (plugin_dir / "assets" / "js").mkdir(parents=True)
            (plugin_dir / "assets" / "js" / "weforms.js").write_text("// js\n", encoding="utf-8")
            db_path = str(Path(tmp) / "knowledge.db")
            init_db(db_path)
            ctx = SimpleNamespace(
                db_path=db_path,
                run_id="cov-annotated-run",
                target_file=str(plugin_dir),
                artifact_resource=str(plugin_dir),
                jail_dir=str(plugin_dir),
                path_root=str(plugin_dir),
                group_targets=(),
                snapshot_id="",
                active_node="wp_inventory",
            )
            tok = current_run_context.set(ctx)
            try:
                inv_res = record_wordpress_entrypoints(
                    WordPressEntrypointMatrixInput.model_validate(
                        {
                            "plugin_name": "weForms",
                            "entrypoints": [
                                {
                                    "entrypoint_type": "ajax",
                                    "trigger": "wp_ajax_nopriv_weforms_frontend_submit",
                                    "callback": "WeForms_Ajax::handle_frontend_submission",
                                    "source_refs": ["assets/js/weforms.js:408-428 formSubmit() AJAX call"],
                                    "authentication": "public",
                                    "minimum_role": "unauthenticated",
                                }
                            ],
                        }
                    )
                )
                self.assertIn("Recorded 1", inv_res)
                before = get_wordpress_coverage_progress(ctx)
                self.assertEqual(before["pending_count"], 5)

                ctx.active_node = "wordpress_coverage_scheduler"
                ep_id = inv_res.split("IDs: ", 1)[1].split(".")[0].strip()
                upd_res = record_wordpress_audit_coverage(
                    WordPressAuditCoverageBatch.model_validate(
                        {
                            "updates": [
                                {
                                    "entrypoint_id": ep_id,
                                    "attacker_role": "unauthenticated",
                                    "perspective": "wordpress_guard_review",
                                    "status": "reviewed_candidate",
                                    "evidence_refs": [
                                        "assets/js/weforms.js:408-428 formSubmit(): swal html(res.error) / window.location = res.redirect_to",
                                        "`includes/class-form.php:L317-L355` is_submission_open() checks ../ traversal note",
                                    ],
                                    "rationale": "Verified annotated line-range citations do not downgrade to unresolved.",
                                },
                                {
                                    "entrypoint_id": ep_id,
                                    "attacker_role": "unauthenticated",
                                    "perspective": "blind_discovery",
                                    "status": "reviewed_no_candidate",
                                    "evidence_refs": ["assets/js/weforms.js"],
                                    "rationale": "File-only citation without line numbers must remain unresolved.",
                                },
                            ]
                        }
                    )
                )
                self.assertIn("Recorded 2", upd_res)
                self.assertIn("1 update(s) were conservatively left unresolved", upd_res)
                after = get_wordpress_coverage_progress(ctx)
                self.assertEqual(after["pending_count"], 4)
                self.assertEqual(after["reviewed_count"], 1)

                bad_res = record_wordpress_audit_coverage(
                    WordPressAuditCoverageBatch.model_validate(
                        {
                            "updates": [
                                {
                                    "entrypoint_id": ep_id,
                                    "attacker_role": "unauthenticated",
                                    "perspective": "forward_path_review",
                                    "status": "reviewed_no_candidate",
                                    "evidence_refs": ["../secret.php:10 leaked"],
                                    "rationale": "Path traversal citation must be rejected fail-closed.",
                                }
                            ]
                        }
                    )
                )
                self.assertTrue(bad_res.startswith("ERROR:"))
            finally:
                current_run_context.reset(tok)

    def test_postmortem_fix7_channel_c_blocks_core_autodraft_and_benign_upload_misattribution(self) -> None:
        from tools.sandbox_tools import WP_ORACLE_SCHEMA, check_reached_sink_evidence

        nonce = "feedface0123456789abcdef01234567"

        # 1. WordPress Core /wp-admin/post-new.php auto-draft (empty plugin_frames + posts_summary delta)
        core_autodraft = json.dumps(
            {
                "schema": WP_ORACLE_SCHEMA,
                "nonce": nonce,
                "event_type": "post_inserted",
                "target_key": "post:99",
                "plugin_frames": [],
            }
        )
        ok_auto, _ = check_reached_sink_evidence(
            output="HTTP/1.1 200 OK",
            exit_code=0,
            sink_symbol="",
            expected_nonce=nonce,
            oracle_content=core_autodraft,
            observed_state_changes=[{"section": "application_state", "changed_fields": ["posts_summary"]}],
            finding_cwe="CWE-862",
        )
        self.assertFalse(ok_auto)

        # 2. Benign file_uploaded hook during HTML attribute injection check (CWE-79 / CWE-116, empty sink_symbol)
        benign_upload = json.dumps(
            {
                "schema": WP_ORACLE_SCHEMA,
                "nonce": nonce,
                "event_type": "file_uploaded",
                "target_key": "probe.txt",
                "plugin_frames": [
                    {
                        "file": "weforms/includes/api/class-weforms-uploads-controller.php",
                        "line": 210,
                        "symbol": "Weforms_Upload_Controller::upload_file",
                    }
                ],
            }
        )
        ok_xss, _ = check_reached_sink_evidence(
            output='{"success":true,"data":{"html":"<input type=\\"hidden\\">"}}',
            exit_code=0,
            sink_symbol="",
            expected_nonce=nonce,
            oracle_content=benign_upload,
            finding_cwe="CWE-79",
        )
        self.assertFalse(ok_xss)

        # Real file-upload candidate (CWE-434) still confirms on file_uploaded with plugin stack frame
        ok_upload, _ = check_reached_sink_evidence(
            output='{"success":true}',
            exit_code=0,
            sink_symbol="",
            expected_nonce=nonce,
            oracle_content=benign_upload,
            finding_cwe="CWE-434",
        )
        self.assertTrue(ok_upload)

        # 3. Unscoped ajax_dispatch without sink_symbol must not confirm; scoped sink_symbol confirms
        ajax_disp = json.dumps(
            {
                "schema": WP_ORACLE_SCHEMA,
                "nonce": nonce,
                "event_type": "ajax_dispatch",
                "target_key": "demo_action",
                "plugin_frames": [{"file": "demo/plugin.php", "line": 12, "symbol": "Demo::on_admin_init"}],
            }
        )
        ok_unscoped_disp, _ = check_reached_sink_evidence(
            output="HTTP/1.1 200 OK",
            exit_code=0,
            sink_symbol="",
            expected_nonce=nonce,
            oracle_content=ajax_disp,
        )
        self.assertFalse(ok_unscoped_disp)
        ok_scoped_disp, _ = check_reached_sink_evidence(
            output="HTTP/1.1 200 OK",
            exit_code=0,
            sink_symbol="on_admin_init",
            expected_nonce=nonce,
            oracle_content=ajax_disp,
        )
        self.assertTrue(ok_scoped_disp)

        # 4. Verify wp-mantis-oracle.php fatal frame extraction helper is wired into shutdown handler
        oracle_php = (REF_DIR / "scripts" / "wp-mantis-oracle.php").read_text(encoding="utf-8")
        self.assertIn("wp_mantis_oracle_fatal_plugin_frames", oracle_php)
        self.assertIn("$fatal_frames", oracle_php)

    def test_review_p1_canonical_filepath_preserves_subdirs_and_deleted_files_without_path_root(self) -> None:
        from core.database import canonical_filepath, read_risk_scores, record_calibration

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(os.path.realpath(tmp))
            proj = root / "proj"
            file_a = proj / "a" / "module.py"
            file_b = proj / "b" / "module.py"
            file_a.parent.mkdir(parents=True)
            file_b.parent.mkdir(parents=True)
            file_a.write_text("x = 1\n", encoding="utf-8")
            file_b.write_text("x = 2\n", encoding="utf-8")

            # 1. With cwd == proj and no RunContext/path_root: preserve subdirs and keep 2 risk rows
            db_in = str(root / "in_cwd.db")
            init_db(db_in)
            orig_cwd = os.getcwd()
            os.chdir(str(proj))
            try:
                self.assertEqual(canonical_filepath(str(file_a), target_file=str(file_a)), "a/module.py")
                self.assertEqual(canonical_filepath(str(file_b), target_file=str(file_b)), "b/module.py")
                record_calibration(db_in, str(file_a), 8.5, "risk a", run_id="r1")
                record_calibration(db_in, str(file_b), 4.0, "risk b", run_id="r1")
                scores = read_risk_scores(db_in, run_id="r1")
                self.assertEqual({row["filepath"]: row["score"] for row in scores}, {
                    "a/module.py": 8.5,
                    "b/module.py": 4.0,
                })
                file_a.unlink()
                self.assertEqual(canonical_filepath(str(file_a), target_file=str(file_a)), "a/module.py")
            finally:
                os.chdir(orig_cwd)

            # 2. Outside cwd and no RunContext/path_root: keep full distinct paths (never collapse or empty)
            file_a.write_text("x = 1\n", encoding="utf-8")
            other_cwd = root / "elsewhere"
            other_cwd.mkdir()
            db_out = str(root / "out_cwd.db")
            init_db(db_out)
            os.chdir(str(other_cwd))
            try:
                norm_a = canonical_filepath(str(file_a), target_file=str(file_a))
                norm_b = canonical_filepath(str(file_b), target_file=str(file_b))
                self.assertEqual(norm_a, str(file_a).replace("\\", "/"))
                self.assertEqual(norm_b, str(file_b).replace("\\", "/"))
                self.assertNotEqual(norm_a, norm_b)
                record_calibration(db_out, str(file_a), 7.5, "risk a", run_id="r2")
                record_calibration(db_out, str(file_b), 3.0, "risk b", run_id="r2")
                self.assertEqual(len(read_risk_scores(db_out, run_id="r2")), 2)
                file_a.unlink()
                self.assertEqual(
                    canonical_filepath(str(file_a), target_file=str(file_a)),
                    str(file_a).replace("\\", "/"),
                )
                # Relative raw must not be promoted to an un-relativized absolute host target_file
                self.assertEqual(canonical_filepath("module.py", target_file=str(file_b)), "module.py")
                # Virtual directory target_file still relativizes strict descendants
                self.assertEqual(canonical_filepath("/repo/api/app.py", target_file="/repo"), "api/app.py")
            finally:
                os.chdir(orig_cwd)

    def test_review_p2_init_db_creates_missing_parent_dirs_while_connect_stays_fail_closed(self) -> None:
        import sqlite3
        from core.database import connect

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(os.path.realpath(tmp))
            nested_db = root / "runs" / "nested" / "knowledge.db"
            self.assertFalse(nested_db.parent.exists())
            init_db(str(nested_db))
            self.assertTrue(nested_db.is_file())

            # Raw connect() must still fail closed on missing directories (no stray dirs/files)
            absent_db = root / "never_created" / "sub" / "k.db"
            with self.assertRaises(sqlite3.OperationalError):
                connect(str(absent_db))
            self.assertFalse(absent_db.parent.exists())

            # INV-4 symlink check must run before creating any parent directories
            outside = root / "outside"
            outside.mkdir()
            subdir = root / "sub"
            subdir.mkdir()
            link_dir = subdir / "link_escape"
            os.symlink(str(outside), str(link_dir))
            escaped_db = link_dir / "nested_evil" / "k.db"
            with self.assertRaises(PermissionError):
                init_db(str(escaped_db))
            self.assertFalse((outside / "nested_evil").exists())

    def test_review_p3_run_unit_tests_child_path_keeps_active_python_ahead_of_homebrew(self) -> None:
        import importlib.util
        import shutil
        from unittest import mock

        runner_path = REF_DIR / "scripts" / "run_unit_tests.py"
        spec = importlib.util.spec_from_file_location("_test_run_unit_tests_mod", str(runner_path))
        self.assertIsNotNone(spec)
        assert spec is not None and spec.loader is not None
        mod = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = mod
        try:
            spec.loader.exec_module(mod)
        finally:
            sys.modules.pop(spec.name, None)

        with tempfile.TemporaryDirectory() as tmp:
            fake_venv_bin = os.path.join(os.path.realpath(tmp), ".venv", "bin")
            os.makedirs(fake_venv_bin, exist_ok=True)
            fake_py = os.path.join(fake_venv_bin, "python")
            Path(fake_py).write_text("", encoding="utf-8")

            real_isdir = os.path.isdir

            def _fake_isdir(p: str) -> bool:
                return p in (fake_venv_bin, "/opt/homebrew/bin", "/usr/bin") or real_isdir(p)

            def _fake_isfile(p: str) -> bool:
                return p == "/opt/homebrew/bin/git"

            with (
                mock.patch.object(mod.sys, "platform", "darwin"),
                mock.patch.object(mod.sys, "executable", fake_py),
                mock.patch.dict(os.environ, {"PATH": "/custom/bin:/usr/bin:/bin"}, clear=False),
                mock.patch.object(mod.os.path, "isdir", side_effect=_fake_isdir),
                mock.patch.object(mod.os.path, "isfile", side_effect=_fake_isfile),
            ):
                child_env = mod._build_child_env(verified_deps=True)
                parts = child_env["PATH"].split(os.pathsep)
                self.assertIn(fake_venv_bin, parts)
                self.assertIn("/opt/homebrew/bin", parts)
                self.assertIn("/usr/bin", parts)
                self.assertLess(parts.index(fake_venv_bin), parts.index("/opt/homebrew/bin"))
                self.assertLess(parts.index("/opt/homebrew/bin"), parts.index("/usr/bin"))

        if sys.platform == "darwin":
            live_env = mod._build_child_env(verified_deps=True)
            py_bin = os.path.dirname(os.path.abspath(sys.executable))
            if py_bin not in ("/usr/bin", "/bin", "/opt/homebrew/bin", "/usr/local/bin"):
                resolved_py3 = shutil.which("python3", path=live_env["PATH"])
                if resolved_py3 and os.path.exists(os.path.join(py_bin, "python3")):
                    self.assertEqual(os.path.dirname(os.path.abspath(resolved_py3)), py_bin)

    def test_patchstack_upgrade1_forged_wp_create_nonce_rejected_fail_closed(self) -> None:
        import asyncio
        from unittest import mock
        from core.context import RunContext, current_run_context
        from tools.sandbox_tools import (
            WP_ORACLE_SCHEMA,
            _detect_wp_forged_nonce_in_command,
            run_sandbox_with_evidence,
        )

        self.assertEqual(
            _detect_wp_forged_nonce_in_command("wp eval 'echo wp_create_nonce(\"weforms\");'"),
            "wp_create_nonce",
        )
        self.assertEqual(_detect_wp_forged_nonce_in_command("curl -s http://127.0.0.1/"), "")

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(os.path.realpath(tmp))
            db_path = str(root / "verify.db")
            init_db(db_path)
            write_findings(
                db_path,
                str(root),
                [
                    {
                        "title": "Subscriber form creation missing check_admin",
                        "filepath": "includes/class-ajax.php",
                        "line_numbers": [383],
                        "cwe": "CWE-862",
                        "severity": "MEDIUM",
                        "description": "demo",
                    }
                ],
                status="static_confirmed",
                run_id="run-forged-nonce",
            )
            fid = int(read_findings(db_path, run_id="run-forged-nonce")[0]["id"])

            class _FakeDynamicSandbox:
                def __init__(self) -> None:
                    self.exec_env: dict[str, str] = {}

                def set_exec_env(self, env: dict[str, str]) -> None:
                    self.exec_env = dict(env)

                async def read_file(self, path: Path) -> bytes:
                    if "mantis_wp_oracle" in str(path):
                        nonce = self.exec_env.get("MANTIS_SENTINEL_NONCE", "")
                        return (
                            json.dumps(
                                {
                                    "schema": WP_ORACLE_SCHEMA,
                                    "nonce": nonce,
                                    "event_type": "post_inserted",
                                    "target_key": "wpuf_contact_form",
                                    "plugin_frames": [
                                        {
                                            "file": "weforms/includes/class-ajax.php",
                                            "line": 387,
                                            "symbol": "WeForms_Ajax::create_form_from_template",
                                        }
                                    ],
                                }
                            )
                            + "\n"
                        ).encode("utf-8")
                    raise FileNotFoundError(str(path))

                async def reset_for_finding(self, finding_id: int) -> dict[str, Any]:
                    return {"mode": "full-reset-command", "finding_id": finding_id}

                async def write_file(self, path: Path, content: str) -> None:
                    return None

            ctx = RunContext(
                jail_dir=str(root),
                target_file=str(root),
                db_path=db_path,
                run_id="run-forged-nonce",
                sandbox=_FakeDynamicSandbox(),
                wordpress_audit_profile=True,
                active_node="reproducer",
            )
            tok = current_run_context.set(ctx)
            try:
                with mock.patch(
                    "tools.sandbox_tools._run_sandbox_internal",
                    new=mock.AsyncMock(return_value=('exit=0\n{"success":true}', False)),
                ):
                    forged_res = asyncio.run(
                        run_sandbox_with_evidence(
                            command="NONCE=$(wp eval 'echo wp_create_nonce(\"weforms\");'); curl -s http://127.0.0.1/",
                            sink_symbol="create_form_from_template",
                            finding_id=fid,
                        )
                    )
                    self.assertFalse(forged_res["evidence_present"])
                    self.assertIn("EVIDENCE_REJECTED", forged_res["evidence_reason"])
                    self.assertIn("wp_create_nonce", forged_res["evidence_reason"])

                    clean_res = asyncio.run(
                        run_sandbox_with_evidence(
                            command="curl -s -H \"X-Mantis-Nonce: $MANTIS_SENTINEL_NONCE\" http://127.0.0.1/wp-admin/admin-ajax.php",
                            sink_symbol="create_form_from_template",
                            finding_id=fid,
                        )
                    )
                    self.assertTrue(clean_res["evidence_present"])
            finally:
                current_run_context.reset(tok)

    def test_patchstack_upgrade2_history_handoff_policy_hydration_and_triage_write_file(self) -> None:
        from core.context import RunContext, current_run_context
        from core.database import record_artifact
        from core.patchstack_submission import build_patchstack_submission_packet
        from core.report_export import _load_wordpress_histories
        from core.wp_verification import apply_verification_graph
        from tools.wordpress_policy_tools import record_wordpress_policy_decisions

        raw_wf = json.loads((REF_DIR / "workflow.wordpress.json").read_text(encoding="utf-8"))
        verify_wf = apply_verification_graph(raw_wf)
        nodes = {n["id"]: n for n in verify_wf["nodes"]}
        self.assertIn("write_file", nodes["wp_patchstack_triage"]["tools"])
        self.assertNotIn("write_file", nodes["reproducer"]["tools"])

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(os.path.realpath(tmp)) / "demo-plugin"
            root.mkdir()
            (root / "demo-plugin.php").write_text("<?php\n// Version: 2.4.0\n", encoding="utf-8")
            static_db = str(Path(tmp) / "static.db")
            verify_db = str(Path(tmp) / "verify.db")
            init_db(static_db)
            init_db(verify_db)

            write_findings(
                static_db,
                str(root),
                [
                    {
                        "title": "Unauthenticated SQL Injection in lookup_entry",
                        "filepath": "demo-plugin.php",
                        "line_numbers": [2],
                        "cwe": "CWE-89",
                        "severity": "HIGH",
                        "description": "Unauthenticated SQL injection via id param.",
                    }
                ],
                status="static_confirmed",
                run_id="static-hist-run",
            )
            history_payload = {
                "plugin_slug": "demo-plugin",
                "local_version": "2.4.0",
                "collected_at": "2026-12-18T00:00:00+00:00",
                "wordpress_org": {
                    "status": "checked",
                    "latest_version": "2.4.0",
                    "active_installs": 25000,
                    "last_updated": "2026-11-15 3:00pm GMT",
                },
            }
            record_artifact(
                static_db,
                "static-hist-run",
                "wordpress_history",
                "workspace/kb/wordpress/plugin-history/demo-plugin-abc.json",
                json.dumps(history_payload),
                metadata={"resource": str(root), "plugin_slug": "demo-plugin"},
            )

            manifest = build_candidate_manifest(static_db, "static-hist-run", str(root), "completed")
            cloned = clone_manifest_findings(verify_db, manifest, "verify-hist-run", source_db_path=static_db)
            self.assertEqual(len(cloned), 1)
            verify_fid = int(cloned[0]["verification_finding_id"])

            # Cloned history must be visible in verify_db
            histories = _load_wordpress_histories(verify_db, "verify-hist-run")
            self.assertEqual(len(histories), 1)
            self.assertEqual(histories[0]["payload"]["wordpress_org"]["active_installs"], 25000)

            # Policy tool must auto-hydrate WordPress.org facts when agent leaves them unknown/None
            finalize_res = f"{root}#wpverify-finalize"
            ctx = RunContext(
                jail_dir=str(root),
                target_file=str(root),
                artifact_resource=finalize_res,
                db_path=verify_db,
                run_id="verify-hist-run",
                wordpress_audit_profile=True,
            )
            tok = current_run_context.set(ctx)
            try:
                res = record_wordpress_policy_decisions(
                    {
                        "candidates": [
                            {
                                "finding_id": verify_fid,
                                "vulnerability_class": "sqli",
                                "attacker_role": "unauthenticated",
                                "prerequisite_access": "public",
                                "confidentiality_impact": "high",
                                "integrity_impact": "high",
                                "availability_impact": "low",
                                "near_default_configuration": "yes",
                                "requires_privileged_nondefault_configuration": "no",
                                "component_source_unmodified": "yes",
                                "wordpress_latest_stable_tested": "yes",
                                "uniqueness_status": "unique",
                                "source_refs": ["demo-plugin.php:2"],
                                "evidence_refs": [f"workspace/.structured/evidence_{verify_fid}.json"],
                            }
                        ]
                    }
                )
                self.assertTrue(res.startswith("SUCCESS"), res)
            finally:
                current_run_context.reset(tok)

            from core.report_export import _load_wordpress_policy_focuses

            focuses = _load_wordpress_policy_focuses(verify_db, "verify-hist-run")
            decision = focuses[0]["payload"]["decisions"][0]
            self.assertEqual(decision["active_installs"], 25000)
            self.assertEqual(decision["component_publicly_distributed"], "yes")
            self.assertEqual(decision["component_latest_stable"], "yes")
            self.assertEqual(decision["component_updated_within_3_years"], "yes")
            self.assertEqual(decision["program_eligibility"], "candidate_for_manual_triage")

            packet = build_patchstack_submission_packet(
                "verify-hist-run",
                str(root),
                read_findings(verify_db, run_id="verify-hist-run"),
                {verify_fid: {"dynamic_confirmed": True, "evidence_state": "evidence_present", "output_observed": True}},
                focuses,
                wordpress_histories=histories,
            )
            self.assertEqual(packet["plugin_snapshot"]["active_installs"], 25000)
            self.assertEqual(packet["summary"]["ready_to_submit"], 1)
            warn_codes = {w["code"] for w in packet["submissions"][0]["warnings"]}
            self.assertNotIn("history_snapshot_absent", warn_codes)

    def test_patchstack_upgrade3_candidate_priority_ranks_unauth_high_yield_ahead_of_noise_and_admin(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(os.path.realpath(tmp)) / "plug"
            root.mkdir()
            (root / "plug.php").write_text("<?php // demo\n", encoding="utf-8")
            db_path = str(Path(tmp) / "prio.db")
            init_db(db_path)
            write_findings(
                db_path,
                str(root),
                [
                    {
                        "title": "Admin-only Stored XSS in settings",
                        "filepath": "plug.php",
                        "line_numbers": [1],
                        "cwe": "CWE-79",
                        "severity": "MEDIUM",
                        "description": "Requires administrator-only manage_options capability.",
                    },
                    {
                        "title": "Array input triggers PHP 8 TypeError",
                        "filepath": "plug.php",
                        "line_numbers": [1],
                        "cwe": "CWE-704",
                        "severity": "LOW",
                        "description": "Unauthenticated trim(array) fatal error.",
                    },
                    {
                        "title": "Subscriber Stored XSS in profile field",
                        "filepath": "plug.php",
                        "line_numbers": [1],
                        "cwe": "CWE-79",
                        "severity": "MEDIUM",
                        "description": "Subscriber writes unescaped script tag.",
                    },
                    {
                        "title": "Unauthenticated Arbitrary File Deletion via unlink",
                        "filepath": "plug.php",
                        "line_numbers": [1],
                        "cwe": "CWE-22",
                        "severity": "HIGH",
                        "description": "wp_ajax_nopriv_delete_file passes user path directly to unlink.",
                    },
                ],
                status="static_confirmed",
                run_id="run-prio",
            )
            manifest = build_candidate_manifest(db_path, "run-prio", str(root), "completed")
            titles = [c["title"] for c in manifest["candidates"]]
            buckets = [c["priority_bucket"] for c in manifest["candidates"]]
            self.assertEqual(titles[0], "Unauthenticated Arbitrary File Deletion via unlink")
            self.assertEqual(titles[1], "Subscriber Stored XSS in profile field")
            self.assertEqual(buckets[:2], ["patchstack_high_yield", "patchstack_high_yield"])
            self.assertEqual(buckets[2:], ["low_yield_or_admin_only", "low_yield_or_admin_only"])

    def test_patchstack_upgrade4_screener_offline_scoring_and_axp_library(self) -> None:
        import importlib.util

        screener_path = REF_DIR / "scripts" / "wp_patchstack_screener.py"
        spec = importlib.util.spec_from_file_location("_test_wp_patchstack_screener", str(screener_path))
        self.assertIsNotNone(spec)
        assert spec is not None and spec.loader is not None
        mod = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = mod
        try:
            spec.loader.exec_module(mod)
        finally:
            sys.modules.pop(spec.name, None)

        cases = mod.load_axp_cases()
        summary = mod.summarize_axp_library(cases)
        self.assertGreaterEqual(summary["total_cases"], 1000)
        self.assertIn("active_vdp", summary["by_vdp"])

        with tempfile.TemporaryDirectory() as tmp:
            plug = Path(os.path.realpath(tmp)) / "sample-rich-plugin"
            plug.mkdir()
            (plug / "sample-rich-plugin.php").write_text(
                "<?php\n"
                "/*\n"
                " * Plugin Name: Sample Rich Plugin\n"
                " * Version: 1.2.3\n"
                " */\n"
                "add_action('wp_ajax_nopriv_do_thing', 'fn1');\n"
                "add_action('wp_ajax_nopriv_do_other', 'fn2');\n"
                "register_rest_route('demo/v1', '/x', ['permission_callback' => '__return_true']);\n"
                "add_shortcode('demo_box', 'sc1');\n"
                "$obj = maybe_unserialize($_POST['blob']);\n"
                "unlink($_POST['path']);\n"
                "echo $_GET['msg'];\n",
                encoding="utf-8",
            )
            res = mod.screen_plugin_directory(plug, cases=cases, query_wporg=False)
            self.assertEqual(res["local_version"], "1.2.3")
            self.assertEqual(res["verdict"], "recommended_high_surface")
            self.assertEqual(res["surface"]["ajax_nopriv"], 2)
            self.assertEqual(res["surface"]["rest_public_perm"], 1)
            self.assertEqual(res["surface"]["shortcodes"], 1)
            self.assertEqual(res["surface"]["unserialize_sinks"], 1)
            self.assertEqual(res["surface"]["file_write_delete_sinks"], 1)
            self.assertEqual(res["surface"]["raw_echo_input"], 1)

    def test_patchstack_upgrade5_surveyor_wordpress_php_outranks_js_bind(self) -> None:
        from core import surveyor

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(os.path.realpath(tmp)) / "wp-plugin"
            (root / "assets" / "js").mkdir(parents=True)
            (root / "includes" / "api").mkdir(parents=True)

            # Frontend jQuery asset with many .bind() calls must NOT be misclassified
            # as a C network listener outranking PHP REST/AJAX attack surfaces.
            (root / "assets" / "js" / "ui-widget.js").write_text(
                "\n".join(f"jQuery(el).bind('click.{i}', handler);" for i in range(40)) + "\n",
                encoding="utf-8",
            )
            (root / "includes" / "api" / "class-rest-controller.php").write_text(
                "<?php\n"
                "add_action('wp_ajax_nopriv_export_data', 'export_data');\n"
                "register_rest_route('demo/v1', '/items', ['permission_callback' => '__return_true']);\n"
                "function export_data(WP_REST_Request $req) {\n"
                "    global $wpdb;\n"
                "    $id = $_POST['id'];\n"
                "    $row = $wpdb->get_row(\"SELECT * FROM {$wpdb->posts} WHERE ID = \" . $id);\n"
                "    $obj = maybe_unserialize($_POST['blob']);\n"
                "    unlink($_POST['path']);\n"
                "    return $row;\n"
                "}\n",
                encoding="utf-8",
            )

            result = surveyor.survey(str(root), max_slices=4)
            slices = result["slices"]
            self.assertGreaterEqual(len(slices), 2)
            top = slices[0]
            self.assertEqual(top["root_paths"], ["includes/api"])
            self.assertNotEqual(top["domain_archetype"], "memory_safety_audit")
            self.assertNotEqual(top["domain_archetype"], "network_protocol_audit")
            js_slice = next(s for s in slices if s["root_paths"] == ["assets/js"])
            self.assertNotEqual(js_slice["domain_archetype"], "network_protocol_audit")
            self.assertGreater(top["risk_score"], js_slice["risk_score"])

    def test_patchstack_2026_06_01_rules_race_ssrf_and_mvdp_commerce_split(self) -> None:
        from core.schemas import WordPressPolicyCandidateInput
        from tools.wordpress_policy_tools import _evaluate, _policy

        policy = _policy()
        common = dict(
            attacker_role="subscriber",
            prerequisite_access="public",
            confidentiality_impact="moderate",
            integrity_impact="moderate",
            availability_impact="none",
            impact_statement="Verified concrete impact.",
            source_refs=["plugin.php:10"],
            evidence_refs=["http-trace.txt"],
            component_publicly_distributed="yes",
            component_source_unmodified="yes",
            component_latest_stable="yes",
            component_updated_within_3_years="yes",
            wordpress_latest_stable_tested="yes",
            uniqueness_status="unique",
            near_default_configuration="yes",
            requires_privileged_nondefault_configuration="no",
            active_installs=10_000,
            cvss_base_score=7.5,
        )

        # Race condition rejected outside mVDP even with CVSS >= 7.1
        race_non_mvdp = _evaluate(
            WordPressPolicyCandidateInput(
                finding_id=401,
                vulnerability_class="race_condition",
                mvd_program_covered="no",
                **common,
            ),
            policy,
        )
        self.assertEqual(race_non_mvdp["program_eligibility"], "out_of_scope")
        self.assertEqual(race_non_mvdp["focus_decision"], "notes_only")

        # Race condition allowed for mVDP review when CVSS >= 7.1
        race_mvdp = _evaluate(
            WordPressPolicyCandidateInput(
                finding_id=402,
                vulnerability_class="race_condition",
                mvd_program_covered="yes",
                **common,
            ),
            policy,
        )
        self.assertNotEqual(race_mvdp["program_eligibility"], "out_of_scope")

        # Blind SSRF rejected
        blind_ssrf = _evaluate(
            WordPressPolicyCandidateInput(
                finding_id=403,
                vulnerability_class="ssrf",
                mvd_program_covered="no",
                ssrf_high_impact_proven="no",
                **common,
            ),
            policy,
        )
        self.assertEqual(blind_ssrf["program_eligibility"], "out_of_scope")
        self.assertEqual(blind_ssrf["focus_decision"], "notes_only")

        # Non-blind high-impact SSRF remains eligible
        full_ssrf = _evaluate(
            WordPressPolicyCandidateInput(
                finding_id=404,
                vulnerability_class="ssrf",
                mvd_program_covered="no",
                ssrf_high_impact_proven="yes",
                security_assets=["credentials_or_tokens"],
                **common,
            ),
            policy,
        )
        self.assertEqual(full_ssrf["program_eligibility"], "candidate_for_manual_triage")
        self.assertEqual(full_ssrf["focus_decision"], "deep_dive")

        # Order/payment BAC/IDOR rejected outside mVDP, allowed inside mVDP
        order_non_mvdp = _evaluate(
            WordPressPolicyCandidateInput(
                finding_id=405,
                vulnerability_class="bac_idor",
                security_assets=["paid_order"],
                mvd_program_covered="no",
                **common,
            ),
            policy,
        )
        self.assertEqual(order_non_mvdp["program_eligibility"], "out_of_scope")

        order_mvdp = _evaluate(
            WordPressPolicyCandidateInput(
                finding_id=406,
                vulnerability_class="bac_idor",
                security_assets=["paid_order"],
                bac_idor_low_impact_object_only="yes",
                mvd_program_covered="yes",
                **common,
            ),
            policy,
        )
        self.assertNotEqual(order_mvdp["program_eligibility"], "out_of_scope")

    def test_patchstack_2026_submission_cross_file_dedup_wpcli_guard_and_english_draft(self) -> None:
        from core.patchstack_submission import (
            build_patchstack_submission_packet,
            render_patchstack_english_draft,
            render_patchstack_submission_markdown,
        )

        findings = [
            {
                "id": 501,
                "title": "Subscriber Stored XSS via Unescaped mpp_media_title() in Single Photo",
                "severity": "MEDIUM",
                "status": "dynamic_confirmed",
                "cwe": "CWE-79",
                "filepath": "templates/gallery/media/views/photo.php",
                "line_numbers": [14],
            },
            {
                "id": 502,
                "title": "Subscriber Stored XSS via Unescaped mpp_media_title() in Reorder View",
                "severity": "MEDIUM",
                "status": "dynamic_confirmed",
                "cwe": "CWE-79",
                "filepath": "templates/gallery/manage/reorder-media.php",
                "line_numbers": [26],
            },
        ]
        evidence_by_finding = {
            501: {
                "dynamic_confirmed": True,
                "evidence_present": True,
                "evidence_state": "evidence_present",
                "execution_channel": "wp_cli_only",
                "observation_basis": ["wp_cli_only"],
            },
            502: {
                "dynamic_confirmed": True,
                "evidence_present": True,
                "evidence_state": "evidence_present",
                "execution_channel": "remote_http",
                "observation_basis": ["http_response", "browser_execution"],
            },
        }
        policy_focuses = [
            {
                "resource": "mediapress",
                "payload": {
                    "pass_index": 1,
                    "decisions": [
                        {
                            "finding_id": 501,
                            "vulnerability_class": "xss",
                            "attacker_role": "subscriber",
                            "program_eligibility": "candidate_for_manual_triage",
                            "focus_decision": "deep_dive",
                            "source_refs": ["templates/gallery/media/views/photo.php:14", "core/media/mpp-media-hooks.php:42-45"],
                            "impact_statement": "Stored XSS executes on page open.",
                        },
                        {
                            "finding_id": 502,
                            "vulnerability_class": "xss",
                            "attacker_role": "subscriber",
                            "program_eligibility": "candidate_for_manual_triage",
                            "focus_decision": "deep_dive",
                            "source_refs": ["templates/gallery/manage/reorder-media.php:26", "core/media/mpp-media-hooks.php:42-45"],
                            "impact_statement": "Stored XSS executes on page open.",
                        },
                    ],
                },
            }
        ]
        packet = build_patchstack_submission_packet(
            run_id="run-cross-file",
            target="/tmp/mediapress",
            findings=findings,
            evidence_by_finding=evidence_by_finding,
            wordpress_policy_focuses=policy_focuses,
            wordpress_histories=[{"payload": {"plugin_slug": "mediapress", "local_version": "1.6.3", "wordpress_org": {"latest_version": "1.6.3", "active_installs": 3000}}}],
        )
        # Cross-file shared root cause mpp_media_title() / shared source ref must be grouped
        self.assertGreaterEqual(packet["summary"]["potential_duplicate_groups"], 1)
        cross_groups = [
            g for g in packet["potential_duplicate_groups"]
            if g.get("match_basis") == "cross_file_shared_root_cause"
        ]
        self.assertTrue(cross_groups)
        self.assertEqual(cross_groups[0]["finding_ids"], [501, 502])

        by_id = {s["finding_id"]: s for s in packet["submissions"]}
        # WP-CLI-only finding must be blocked from ready_to_submit
        self.assertEqual(by_id[501]["readiness_status"], "needs_verification_or_facts")
        self.assertIn("server_side_only_poc", {b["code"] for b in by_id[501]["blockers"]})
        # Remote HTTP finding passes
        self.assertEqual(by_id[502]["readiness_status"], "ready_to_submit")

        md = render_patchstack_submission_markdown(packet)
        self.assertIn("5 项防封号人工确认", md)
        self.assertIn("unverified AI assumptions", md)

        draft = render_patchstack_english_draft(packet)
        self.assertIn("Finding #502", draft)
        self.assertNotIn("Finding #501", draft)
        self.assertIn("<= 1.6.3", draft)

        # Fail-closed when nothing is ready_to_submit
        blocked_packet = build_patchstack_submission_packet(
            run_id="run-blocked",
            target="/tmp/mediapress",
            findings=[findings[0]],
            evidence_by_finding={501: evidence_by_finding[501]},
            wordpress_policy_focuses=policy_focuses,
        )
        blocked_draft = render_patchstack_english_draft(blocked_packet)
        self.assertIn("Blocked — Fail-Closed", blocked_draft)

    def test_patchstack_screener_attr_mismatch_nonces_and_companion_ecosystem(self) -> None:
        import importlib.util

        screener_path = REF_DIR / "scripts" / "wp_patchstack_screener.py"
        spec = importlib.util.spec_from_file_location("_test_wp_patchstack_screener_v2", str(screener_path))
        self.assertIsNotNone(spec)
        assert spec is not None and spec.loader is not None
        mod = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = mod
        try:
            spec.loader.exec_module(mod)
        finally:
            sys.modules.pop(spec.name, None)

        with tempfile.TemporaryDirectory() as tmp:
            plug = Path(os.path.realpath(tmp)) / "demo-gallery"
            plug.mkdir()
            (plug / "demo-gallery.php").write_text(
                "<?php\n"
                "/*\n"
                " * Plugin Name: Demo Gallery\n"
                " * Version: 2.0.1\n"
                " * Requires Plugins: buddypress\n"
                " */\n"
                "$nonce = wp_create_nonce('demo_upload');\n",
                encoding="utf-8",
            )
            (plug / "readme.txt").write_text(
                "=== Demo Gallery ===\nTags: buddypress, gallery\nStable tag: 2.0.1\n",
                encoding="utf-8",
            )
            (plug / "view.php").write_text(
                '<img src="a.jpg" alt="<?php demo_media_title(); ?>" />\n'
                '<img src="b.jpg" title="<?php echo esc_attr( demo_get_media_title() ); ?>" />\n',
                encoding="utf-8",
            )
            res = mod.screen_plugin_directory(plug, cases=[], query_wporg=False)
            self.assertEqual(res["surface"]["unescaped_attr_template_tags"], 1)
            self.assertEqual(res["surface"]["frontend_nonce_mint"], 1)
            self.assertIn("buddypress", res["companion_ecosystems"])
            self.assertEqual(res["requires_plugins"], ["buddypress"])
            self.assertTrue(any("buddypress" in n for n in res["notes"]))
            self.assertTrue(any("HTML 属性" in n for n in res["notes"]))
            self.assertEqual(mod._install_tier_multiplier(10_000), 1.0)
            self.assertEqual(mod._install_tier_multiplier(3_000), 0.5)
            self.assertEqual(mod._install_tier_multiplier(50), 0.0)

    def test_wp_audit_tools_expanded_sinks_meta_state_and_soft_nonce(self) -> None:
        import asyncio
        from tools.wordpress_audit_tools import (
            _HIGH_RISK_SINK_CLASSES,
            _SINKS,
            _entrypoint_sink_ranks,
            _path_for_resource,
            _PATH_JSON,
            _read_source_observations,
        )

        # Verify expanded high-AXP sink registry
        for expected_fn, expected_cls in (
            ("maybe_unserialize", "deserialization"),
            ("wp_delete_file", "file_delete"),
            ("file_get_contents", "file_read"),
            ("do_shortcode", "shortcode_execution"),
            ("wp_set_auth_cookie", "identity_or_role_change"),
            ("shell_exec", "code_execution"),
        ):
            self.assertEqual(_SINKS.get(expected_fn), expected_cls)
        self.assertIn("shortcode_execution", _HIGH_RISK_SINK_CLASSES)

        php_code = (
            "<?php\n"
            "function save_meta_and_includes($id, $tpl) {\n"
            "    update_post_meta($id, '_custom_tpl', $tpl);\n"
            "    add_user_meta($id, '_profile_note', $_POST['note']);\n"
            "    include_once $tpl;\n"
            "    require $tpl;\n"
            "    require_once $tpl;\n"
            "}\n"
            "function render_meta($id) {\n"
            "    $a = get_post_meta($id, '_custom_tpl', true);\n"
            "    $b = get_user_meta($id, '_profile_note', true);\n"
            "    echo $a . $b;\n"
            "}\n"
            "function ajax_soft_nonce() {\n"
            "    check_ajax_referer('soft_act', 'security', false);\n"
            "    if (!current_user_can('manage_options')) { return; }\n"
            "    update_option('k', 'v');\n"
            "}\n"
            "function ajax_checked_soft_nonce() {\n"
            "    if (!check_ajax_referer('checked_act', 'security', false)) { wp_die(); }\n"
            "    if (!current_user_can('manage_options')) { return; }\n"
            "}\n"
            "function ajax_admin_ref_nocap() {\n"
            "    check_admin_referer('admin_ref_act');\n"
            "    update_option('k2', 'v2');\n"
            "}\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            plugin_dir = Path(os.path.realpath(tmp)) / "audit-upgrade-plugin"
            plugin_dir.mkdir()
            (plugin_dir / "main.php").write_text(php_code, encoding="utf-8")
            symbols = [
                {"symbol_id": "s1", "name": "save_meta_and_includes", "qualified_name": "save_meta_and_includes", "kind": "function", "file_path": "main.php", "start_line": 2, "end_line": 8},
                {"symbol_id": "s2", "name": "render_meta", "qualified_name": "render_meta", "kind": "function", "file_path": "main.php", "start_line": 9, "end_line": 13},
                {"symbol_id": "s3", "name": "ajax_soft_nonce", "qualified_name": "ajax_soft_nonce", "kind": "function", "file_path": "main.php", "start_line": 14, "end_line": 18},
                {"symbol_id": "s4", "name": "ajax_checked_soft_nonce", "qualified_name": "ajax_checked_soft_nonce", "kind": "function", "file_path": "main.php", "start_line": 19, "end_line": 22},
                {"symbol_id": "s5", "name": "ajax_admin_ref_nocap", "qualified_name": "ajax_admin_ref_nocap", "kind": "function", "file_path": "main.php", "start_line": 23, "end_line": 26},
            ]
            ctx = SimpleNamespace(jail_dir=str(plugin_dir), target_file=str(plugin_dir), sandbox=None)
            _obs, stateful, lexical, nonce_leads, _limits = asyncio.run(_read_source_observations(symbols, ctx))

            # Cross-request post_meta and user_meta 2nd-arg tracking
            meta_pairs = {(row["storage_kind"], row["key"]) for row in stateful}
            self.assertIn(("update_post_meta", "_custom_tpl"), meta_pairs)
            self.assertIn(("update_user_meta", "_profile_note"), meta_pairs)

            # Tree-sitter include_once / require / require_once detection
            include_callees = {row["callee_name"] for row in lexical if row["sink_class"] == "php_file_include_candidate"}
            self.assertEqual(include_callees, {"include_once", "require", "require_once"})

            # Soft nonce check sorted first; checked soft nonce excluded; check_admin_referer captured
            self.assertEqual(len(nonce_leads), 2)
            self.assertEqual(nonce_leads[0]["action"], "soft_act")
            self.assertTrue(nonce_leads[0]["soft_nonce_check"])
            self.assertTrue(nonce_leads[0]["has_capability_check"])
            self.assertEqual(nonce_leads[1]["action"], "admin_ref_act")
            self.assertFalse(nonce_leads[1]["soft_nonce_check"])

            # Soft nonce boosts entrypoint sink rank to 0
            db_path = Path(tmp) / "rank.db"
            init_db(str(db_path))
            from core.database import record_artifact

            rank_ctx = SimpleNamespace(
                run_id="run-rank",
                db_path=str(db_path),
                artifact_resource="audit-upgrade-plugin",
                target_file="audit-upgrade-plugin",
            )
            graph_payload = {
                "nonce_guard_leads": nonce_leads,
                "entrypoints": [
                    {
                        "entrypoint_id": "ep-soft",
                        "paths": [{"sink": {"class": "output_xss_candidate"}, "nodes": [{"file_path": "main.php"}]}],
                    },
                ],
            }
            record_artifact(
                str(db_path),
                "run-rank",
                "wordpress_path_candidates",
                _path_for_resource("audit-upgrade-plugin", _PATH_JSON),
                json.dumps(graph_payload),
                metadata={"resource": "audit-upgrade-plugin"},
            )
            ranks = _entrypoint_sink_ranks(rank_ctx)
            self.assertEqual(ranks.get("ep-soft"), 0)

    def test_patchstack_screener_dead_abstract_static_sql_and_high_signal_checks(self) -> None:
        import importlib.util

        screener_path = REF_DIR / "scripts" / "wp_patchstack_screener.py"
        spec = importlib.util.spec_from_file_location("_test_wp_patchstack_screener_v3", str(screener_path))
        self.assertIsNotNone(spec)
        assert spec is not None and spec.loader is not None
        mod = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = mod
        try:
            spec.loader.exec_module(mod)
        finally:
            sys.modules.pop(spec.name, None)

        with tempfile.TemporaryDirectory() as tmp:
            plug = Path(os.path.realpath(tmp)) / "signal-precision-plugin"
            plug.mkdir()
            (plug / "signal-precision-plugin.php").write_text(
                "<?php\n"
                "/*\n"
                " * Plugin Name: Signal Precision Plugin\n"
                " * Version: 3.1.0\n"
                " */\n",
                encoding="utf-8",
            )
            # Dead abstract REST base class (no subclass in plugin) -> filtered out of live surface
            (plug / "abstract-unused-api.php").write_text(
                "<?php\n"
                "abstract class UnusedBaseApi {\n"
                "    public function register() {\n"
                "        register_rest_route('demo/v1', '/unused', ['permission_callback' => '__return_true']);\n"
                "    }\n"
                "}\n",
                encoding="utf-8",
            )
            # Live abstract base class WITH concrete subclass -> counted normally
            (plug / "abstract-used-api.php").write_text(
                "<?php\n"
                "abstract class UsedBaseApi {\n"
                "    public function register() {\n"
                "        register_rest_route('demo/v1', '/live', ['permission_callback' => '__return_true']);\n"
                "    }\n"
                "}\n",
                encoding="utf-8",
            )
            (plug / "concrete-api.php").write_text(
                "<?php\n"
                "class ConcreteUsedApi extends UsedBaseApi {}\n",
                encoding="utf-8",
            )
            # SQL noise filtering: static/prefix/intval queries skipped; dynamic variable query kept
            (plug / "sql.php").write_text(
                "<?php\n"
                "function queries($days, $id, $name) {\n"
                "    global $wpdb;\n"
                "    $wpdb->get_results(\"SELECT * FROM {$wpdb->prefix}items ORDER BY id ASC\");\n"
                "    $wpdb->query('DELETE FROM ' . $wpdb->prefix . 'logs WHERE d < ' . intval($days));\n"
                "    $wpdb->get_row($wpdb->prepare(\"SELECT * FROM {$wpdb->posts} WHERE ID = %d\", $id));\n"
                "    $wpdb->get_results(\"SELECT * FROM {$wpdb->prefix}items WHERE name = '\" . $name . \"'\");\n"
                "}\n",
                encoding="utf-8",
            )
            # High-signal checks: ajax_auth_missing_cap, soft_nonce_checks, jsonp, do_shortcode, constrained upload
            (plug / "handlers.php").write_text(
                "<?php\n"
                "add_action('wp_ajax_sub_open', 'sub_open_cb');\n"
                "add_action('wp_ajax_admin_only', 'admin_only_cb');\n"
                "function sub_open_cb() {\n"
                "    check_ajax_referer('soft_demo', 'security', false);\n"
                "    echo do_shortcode($_POST['sc']);\n"
                "}\n"
                "function admin_only_cb() {\n"
                "    if (!check_ajax_referer('ok_demo', 'security', false)) { wp_die(); }\n"
                "    if (!current_user_can('manage_options')) { wp_die(); }\n"
                "    add_filter('upload_mimes', 'my_mimes');\n"
                "    wp_handle_upload($_FILES['f'], ['test_form' => false]);\n"
                "}\n"
                "function jsonp_endpoint() {\n"
                "    header('Content-Type: application/javascript; charset=utf-8');\n"
                "    echo esc_attr($_GET['callback']) . '({})';\n"
                "}\n",
                encoding="utf-8",
            )

            res = mod.screen_plugin_directory(plug, cases=[], query_wporg=False)
            s = res["surface"]
            self.assertEqual(s["dead_abstract_entries"], 2)  # rest_routes + rest_public_perm in UnusedBaseApi
            self.assertEqual(s["rest_routes"], 1)            # only UsedBaseApi
            self.assertEqual(s["rest_public_perm"], 1)       # only UsedBaseApi
            self.assertEqual(s["raw_wpdb_sinks"], 1)         # only dynamic $name query
            self.assertEqual(s["static_wpdb_skipped"], 2)    # prefix-only + intval-only skipped
            self.assertEqual(s["ajax_auth"], 2)
            self.assertEqual(s["ajax_auth_missing_cap"], 1)  # sub_open_cb only
            self.assertEqual(s["soft_nonce_checks"], 1)      # bare check_ajax_referer(..., false) only
            self.assertEqual(s["jsonp_callback_sinks"], 1)
            self.assertEqual(s["do_shortcode_sinks"], 1)
            self.assertEqual(s["file_write_delete_sinks"], 1)
            self.assertGreaterEqual(s["constrained_file_guards"], 1)
            notes_joined = "\n".join(res["notes"])
            self.assertIn("软 Nonce 校验线索", notes_joined)
            self.assertIn("Subscriber AJAX 权限面", notes_joined)
            self.assertIn("JSONP", notes_joined)
            self.assertIn("Shortcode 执行线索", notes_joined)
            self.assertIn("抽象基类降噪", notes_joined)
            self.assertIn("文件约束提示", notes_joined)

    def test_wordpress_php_focus_batching_excludes_js_html_and_l10n_files(self) -> None:
        from core.depth import count_active_security_files, plan_depth_batches, resolve_depth_profile

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(os.path.realpath(tmp)) / "wp-plugin"
            (root / "includes").mkdir(parents=True)
            (root / "assets" / "js").mkdir(parents=True)
            (root / "themes" / "layouts").mkdir(parents=True)
            (root / "languages").mkdir(parents=True)

            files: list[str] = []
            for idx in range(18):
                p = root / "includes" / f"handler_{idx}.php"
                p.write_text(f"<?php add_action('wp_ajax_nopriv_h{idx}', 'cb{idx}');\n", encoding="utf-8")
                files.append(str(p))
            for idx in range(12):
                js = root / "assets" / "js" / f"widget_{idx}.js"
                js.write_text("fetch('/wp-admin/admin-ajax.php');\n", encoding="utf-8")
                files.append(str(js))
            for idx in range(6):
                html = root / "themes" / "layouts" / f"tpl_{idx}.html"
                html.write_text("<div>{AUTHOR}</div>\n", encoding="utf-8")
                files.append(str(html))
            for lang in ("ar", "de", "fr", "zh"):
                l10n = root / "languages" / f"demo-{lang}.l10n.php"
                l10n.write_text("<?php return ['messages' => ['hi' => 'hi']];\n", encoding="utf-8")
                files.append(str(l10n))

            # languages/*.l10n.php excluded even in default mode
            self.assertEqual(count_active_security_files(root, files, wordpress_php_focus=False), 36)
            # WordPress PHP focus excludes pure JS/HTML assets from standalone campaigns
            self.assertEqual(count_active_security_files(root, files, wordpress_php_focus=True), 18)

            prof = resolve_depth_profile(60)
            batches = plan_depth_batches(root, files, prof, wordpress_php_focus=True)
            self.assertTrue(batches)
            emitted = [Path(fp).name for b in batches for fp in b["targets"]]
            self.assertTrue(all(name.endswith(".php") and not name.endswith(".l10n.php") for name in emitted))
            self.assertFalse(any(name.endswith((".js", ".html")) for name in emitted))

    def test_wp_verification_cross_campaign_semantic_dedup_and_php_promotion(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(os.path.realpath(tmp)) / "wp-dedup-plugin"
            (root / "assets" / "js").mkdir(parents=True)
            (root / "includes").mkdir(parents=True)
            (root / "assets" / "js" / "user.js").write_text("jQuery.post(url, {action: 'wpdDeleteComment'});\n", encoding="utf-8")
            (root / "includes" / "ajax.php").write_text("<?php function deleteComment() {}\n", encoding="utf-8")
            (root / "includes" / "utils.php").write_text("<?php class Utils { static function addUser() {} }\n", encoding="utf-8")
            (root / "includes" / "walker.php").write_text("<?php class Walker { function start_el() {} }\n", encoding="utf-8")

            db_path = Path(tmp) / "dedup.db"
            init_db(str(db_path))
            findings = [
                # Pair 1: JS caller (CRITICAL) vs PHP backend (HIGH) sharing wpdDeleteComment -> merge & promote PHP with CRITICAL
                {
                    "filepath": "assets/js/user.js",
                    "title": "未认证任意评论永久删除（wpdDeleteComment → wp_delete_comment）",
                    "severity": "CRITICAL",
                    "cwe": "CWE-862",
                    "line_numbers": [1],
                    "status": "static_confirmed",
                    "description": "JS caller invoking wpdDeleteComment.",
                },
                {
                    "filepath": "includes/ajax.php",
                    "title": "未认证任意评论永久删除：wpdDeleteComment → wp_delete_comment($id, true)",
                    "severity": "HIGH",
                    "cwe": "CWE-862",
                    "line_numbers": [1],
                    "status": "static_confirmed",
                    "target_symbol": "deleteComment",
                    "description": "PHP handler deleteComment lacks capability and nonce.",
                },
                # Pair 2: Same PHP file + same CWE family (287 vs 289) + overlapping lines + Utils::addUser -> merge
                {
                    "filepath": "includes/utils.php",
                    "title": "社交登录 Utils::addUser 按邮箱自动绑定导致账号接管",
                    "severity": "HIGH",
                    "cwe": "CWE-287",
                    "line_numbers": [44, 45, 46, 52],
                    "status": "static_confirmed",
                    "description": "OAuth email merge without verification.",
                },
                {
                    "filepath": "includes/utils.php",
                    "title": "Utils::addUser() 未校验已绑定社交身份导致账号接管",
                    "severity": "HIGH",
                    "cwe": "CWE-289",
                    "line_numbers": [44, 45, 46, 60],
                    "status": "static_confirmed",
                    "description": "Duplicate from another campaign.",
                },
                # Pair 3: Distinct XSS bugs inside same large start_el() method with disjoint lines -> MUST NOT merge
                {
                    "filepath": "includes/walker.php",
                    "title": "Walker socIcon class 属性未转义 XSS",
                    "severity": "MEDIUM",
                    "cwe": "CWE-79",
                    "line_numbers": [113, 114, 128],
                    "status": "static_confirmed",
                    "qualified_symbol": "Walker.start_el",
                    "description": "socIcon branch.",
                },
                {
                    "filepath": "includes/walker.php",
                    "title": "userMentioning display_name 未转义 XSS",
                    "severity": "MEDIUM",
                    "cwe": "CWE-79",
                    "line_numbers": [474, 512, 541],
                    "status": "static_confirmed",
                    "qualified_symbol": "Walker.start_el",
                    "description": "userMentioning branch.",
                },
            ]
            write_findings(
                str(db_path),
                str(root),
                findings,
                run_id="run-dedup",
                status="static_confirmed",
            )
            manifest = build_candidate_manifest(str(db_path), "run-dedup", str(root), "completed")

            self.assertEqual(manifest["deduplicated_count"], 2)
            self.assertEqual(len(manifest["candidates"]), 4)
            by_fp = {}
            for cand in manifest["candidates"]:
                by_fp.setdefault(cand["filepath"], []).append(cand)

            # JS caller merged into PHP backend and promoted with CRITICAL severity
            self.assertNotIn("assets/js/user.js", by_fp)
            self.assertEqual(len(by_fp["includes/ajax.php"]), 1)
            self.assertEqual(by_fp["includes/ajax.php"][0]["severity"], "CRITICAL")
            self.assertEqual(len(by_fp["includes/ajax.php"][0]["deduplicated_source_ids"]), 1)

            # Utils::addUser CWE-287/289 merged into 1
            self.assertEqual(len(by_fp["includes/utils.php"]), 1)
            self.assertEqual(len(by_fp["includes/utils.php"][0]["deduplicated_source_ids"]), 1)

            # Distinct start_el XSS bugs kept separate (2 entries)
            self.assertEqual(len(by_fp["includes/walker.php"]), 2)

    def test_wordpress_workflow_coverage_tools_and_prompt_guards(self) -> None:
        from core.prompts import WORDPRESS_AUDIT_COMMON, WORDPRESS_STAGE_PROMPTS

        wf = json.loads((REF_DIR / "workflow.wordpress.json").read_text(encoding="utf-8"))
        nodes = {n["id"]: n for n in wf["nodes"]}
        for node_id in ("wordpress_blind_discovery", "wordpress_reverse_sink"):
            self.assertIn("get_wordpress_audit_coverage", nodes[node_id]["tools"])
            self.assertNotIn("get_wordpress_path_candidates", nodes[node_id]["tools"])

        self.assertIn("backend PHP handler or sink file", WORDPRESS_AUDIT_COMMON)
        self.assertIn("<= 50 tool calls", WORDPRESS_STAGE_PROMPTS["wordpress_inventory"])
        self.assertIn("ONLY perspective='forward_path_review'", WORDPRESS_STAGE_PROMPTS["wordpress_explorer"])
        self.assertIn("ONLY perspective='cross_request_state_review'", WORDPRESS_STAGE_PROMPTS["wordpress_researcher"])
        self.assertIn("ALWAYS write under workspace/", WORDPRESS_STAGE_PROMPTS["wordpress_planner"])
        self.assertIn("duplicate_ids=[...]", WORDPRESS_STAGE_PROMPTS["wordpress_deduplicator"])


if __name__ == "__main__":
    unittest.main()
