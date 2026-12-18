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
        self.assertEqual(policy["policy_version"], "2026.12.17")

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

        oracle_no_frames = json.dumps(
            {
                "schema": WP_ORACLE_SCHEMA,
                "nonce": nonce,
                "event": "role_changed",
                "plugin_frames": [],
            }
        )
        ok_delta, reason_delta = check_reached_sink_evidence(
            output="HTTP/1.1 200 OK",
            exit_code=0,
            sink_symbol="",
            expected_nonce=nonce,
            oracle_content=oracle_no_frames,
            observed_state_changes=[{"section": "application_state", "changed_fields": ["user_roles_sha256"]}],
        )
        self.assertTrue(ok_delta)
        self.assertIn("state delta", reason_delta)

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


if __name__ == "__main__":
    unittest.main()
