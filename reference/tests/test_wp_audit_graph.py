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

"""Research-driven WordPress path-map, blind-pass and coverage tests."""

from __future__ import annotations

import asyncio
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core.context import RunContext, current_run_context
from core.database import init_db, read_artifact, read_findings, write_findings
from core.schemas import WordPressEntrypointMatrixInput
from core.schemas import WordPressPolicyCandidateInput
from core.structural_index import build_structural_index, state_dir_for_db
from core.wp_audit_graph import (
    apply_coverage_updates,
    build_candidate_graph,
    initial_worklist,
)
from tools.wordpress_audit_tools import (
    WordPressAuditCoverageBatch,
    build_wordpress_path_candidates,
    get_wordpress_audit_coverage,
    get_wordpress_coverage_progress,
    record_wordpress_audit_coverage,
)
from tools.wordpress_entrypoint_tools import campaign_entrypoint_scope, get_wordpress_entrypoints, record_wordpress_entrypoints
from core.report_export import export_run_artifacts
from core.prompts import get_stage_prompt


class CandidateGraphUnitTests(unittest.TestCase):
    def setUp(self):
        self.entrypoints = [{
            "entrypoint_id": "wp-ep-public-rest",
            "callback": "Plugin::route",
            "source_refs": ["plugin.php:10"],
            "authentication": "public",
            "minimum_role": "none",
        }]
        self.symbols = [
            {"symbol_id": "1", "name": "route", "qualified_name": "Plugin.route", "file_path": "plugin.php", "start_line": 10, "end_line": 20, "kind": "method"},
            {"symbol_id": "2", "name": "dispatch", "qualified_name": "Plugin.dispatch", "file_path": "inc/service.php", "start_line": 4, "end_line": 15, "kind": "method"},
            {"symbol_id": "3", "name": "execute", "qualified_name": "Plugin.execute", "file_path": "inc/store.php", "start_line": 8, "end_line": 19, "kind": "method"},
        ]
        self.edges = [
            {"caller_id": "1", "callee_id": "2", "callee_name": "dispatch", "file_path": "plugin.php", "line": 14},
            {"caller_id": "2", "callee_id": "3", "callee_name": "execute", "file_path": "inc/service.php", "line": 10},
            {"caller_id": "1", "callee_id": None, "callee_name": "call_user_func", "file_path": "plugin.php", "line": 16},
        ]
        self.sinks = [{"caller_id": "3", "callee_name": "query", "sink_class": "sql_candidate", "qualifier": "$wpdb", "file_path": "inc/store.php", "line": 13}]

    def test_multifile_path_is_a_candidate_and_reverse_search_reaches_it(self):
        graph = build_candidate_graph(
            self.entrypoints,
            self.symbols,
            self.edges,
            self.sinks,
            {"1": [{"file_path": "plugin.php", "line": 12, "kind": "request_input"}]},
        )
        row = graph["entrypoints"][0]
        self.assertEqual(row["status"], "candidate_paths_found")
        self.assertEqual(
            [node["symbol"] for node in row["paths"][0]["nodes"]],
            ["Plugin.route", "Plugin.dispatch", "Plugin.execute"],
        )
        self.assertFalse(row["paths"][0]["source_sink_dataflow_proven"])
        self.assertIn("wp-ep-public-rest", graph["reverse_sink_matches"])
        self.assertEqual(row["unresolved_dispatch"][0]["kind"], "dynamic_dispatch_or_framework_callback")

    def test_unresolved_callback_and_missing_path_are_not_safe_verdicts(self):
        graph = build_candidate_graph(
            [{**self.entrypoints[0], "callback": "Missing::handler"}],
            self.symbols,
            self.edges,
            self.sinks,
            {},
        )
        row = graph["entrypoints"][0]
        self.assertEqual(row["status"], "callback_unresolved")
        self.assertIn("not evidence of safety", row["interpretation"])

    def test_keeps_distinct_call_paths_that_converge_on_one_sink(self):
        symbols = [
            {"symbol_id": str(index), "name": name, "qualified_name": f"Plugin.{name}",
             "file_path": "plugin.php", "start_line": index * 10, "end_line": index * 10 + 5,
             "kind": "method"}
            for index, name in enumerate(("route", "via_a", "via_b", "store"), 1)
        ]
        graph = build_candidate_graph(
            self.entrypoints,
            symbols,
            [
                {"caller_id": "1", "callee_id": "2", "callee_name": "via_a"},
                {"caller_id": "1", "callee_id": "3", "callee_name": "via_b"},
                {"caller_id": "2", "callee_id": "4", "callee_name": "store"},
                {"caller_id": "3", "callee_id": "4", "callee_name": "store"},
            ],
            [{"caller_id": "4", "callee_name": "query", "sink_class": "sql_candidate",
              "file_path": "store.php", "line": 9}],
            {},
        )
        row = graph["entrypoints"][0]
        self.assertEqual(len(row["paths"]), 2)
        self.assertEqual(
            {tuple(node["symbol"] for node in path["nodes"]) for path in row["paths"]},
            {
                ("Plugin.route", "Plugin.via_a", "Plugin.store"),
                ("Plugin.route", "Plugin.via_b", "Plugin.store"),
            },
        )

    def test_depth_cap_keeps_dynamic_edge_unresolved(self):
        graph = build_candidate_graph(
            self.entrypoints, self.symbols, self.edges, self.sinks, {}, max_depth=1
        )
        row = graph["entrypoints"][0]
        self.assertEqual(row["status"], "unresolved_dynamic_or_framework_edges")
        self.assertIn("not evidence of safety", row["interpretation"])

    def test_coverage_worklist_is_entry_role_perspective_and_fail_closed(self):
        worklist = initial_worklist([{
            "entrypoint_id": "ep-public",
            "authentication": "public",
            "minimum_role": "none",
        }])
        self.assertEqual(len(worklist["units"]), 5)
        self.assertTrue(all(row["unit_id"].startswith("wp-unit-") for row in worklist["units"]))
        update = {
            "entrypoint_id": "ep-public",
            "attacker_role": "unauthenticated",
            "perspective": "blind_discovery",
            "status": "reviewed_candidate",
            "evidence_refs": ["plugin.php:12"],
            "rationale": "Request-derived value is used in the response path.",
        }
        result = apply_coverage_updates(
            worklist, [update], allowed_perspective="blind_discovery",
            stage_id="wordpress_blind_discovery",
        )
        self.assertEqual(result["units"][0]["status"], "reviewed_candidate")
        self.assertEqual(result["units"][0]["history"][0]["from"], "not_started")

        # A stable unit ID makes updates independent of model paraphrasing the
        # human-readable role label.
        role_mismatch = {
            **update,
            "attacker_role": "a long, model-generated description of the effective role",
            "unit_id": worklist["units"][0]["unit_id"],
        }
        by_id = apply_coverage_updates(
            worklist, [role_mismatch], allowed_perspective="blind_discovery",
            stage_id="wordpress_blind_discovery",
        )
        self.assertEqual(by_id["units"][0]["status"], "reviewed_candidate")
        with self.assertRaises(ValueError):
            apply_coverage_updates(
                worklist, [update], allowed_perspective="reverse_sink_review",
                stage_id="wordpress_blind_discovery",
            )
        with self.assertRaises(ValueError):
            apply_coverage_updates(
                worklist, [{**update, "evidence_refs": []}],
                allowed_perspective="blind_discovery",
                stage_id="wordpress_blind_discovery",
            )

    def test_campaign_scope_selects_only_source_anchored_entries(self):
        root = str((ROOT / "tests" / "fixtures" / "wp-audit-lab").resolve())
        ctx = RunContext(
            jail_dir=root,
            path_root=root,
            target_file=root,
            db_path="",
            group_targets=(str(Path(root) / "includes"),),
            scan_mode="cross-functional",
        )
        selected, scope = campaign_entrypoint_scope(ctx, [
            {"entrypoint_id": "inside", "source_refs": ["includes/store.php:8"]},
            {"entrypoint_id": "outside", "source_refs": ["wp-mantis-audit-lab.php:29"]},
        ])
        self.assertEqual([row["entrypoint_id"] for row in selected], ["inside"])
        self.assertEqual(scope["mode"], "campaign_slice")
        self.assertEqual(scope["out_of_scope_entrypoints"], 1)


class WordPressAuditToolIntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.plugin_root = Path(__file__).parent / "fixtures" / "wp-audit-lab"

    def setUp(self):
        from core.environments.static_env import StaticOnlyEnvironment

        self.temp = tempfile.TemporaryDirectory(prefix="wp-mantis-path-map-")
        self.addCleanup(self.temp.cleanup)
        self.temp_root = Path(self.temp.name)
        self.db_path = str(self.temp_root / "knowledge.db")
        init_db(self.db_path)
        self.run_id = "run-wp-path-map"
        self.resource = str(self.plugin_root.resolve())
        self.ctx = RunContext(
            jail_dir=self.resource,
            target_file=self.resource,
            artifact_resource=self.resource,
            db_path=self.db_path,
            run_id=self.run_id,
            snapshot_id="wp-audit-fixture-v1",
            active_node="wp_inventory",
            sandbox=StaticOnlyEnvironment(target_path=self.resource),
        )
        self.context_token = current_run_context.set(self.ctx)
        self.addCleanup(current_run_context.reset, self.context_token)

    def _record_matrix(self):
        matrix = WordPressEntrypointMatrixInput.model_validate({
            "plugin_name": "WP-Mantis Audit Lab Fixture",
            "plugin_version": "0.1.0",
            "entrypoints": [
                {
                    "entrypoint_type": "rest", "trigger": "GET /search",
                    "callback": "WP_Mantis_Audit_Lab_Fixture::search",
                    "source_refs": ["wp-mantis-audit-lab.php:29"], "methods": ["GET"],
                    "authentication": "public", "minimum_role": "none",
                    "capability_check": "missing", "nonce_check": "not_applicable",
                    "object_scope": "not_applicable", "input_sources": ["RESTRequest.get_param"],
                    "sinks": ["wpdb.get_results"],
                },
                {
                    "entrypoint_type": "rest", "trigger": "POST /note",
                    "callback": "WP_Mantis_Audit_Lab_Fixture::save_note",
                    "source_refs": ["wp-mantis-audit-lab.php:34"], "methods": ["POST"],
                    "authentication": "public", "minimum_role": "none",
                    "capability_check": "missing", "nonce_check": "not_applicable",
                    "object_scope": "not_applicable", "input_sources": ["RESTRequest.get_param"],
                    "sinks": ["update_option"],
                },
                {
                    "entrypoint_type": "settings", "trigger": "admin page render",
                    "callback": "WP_Mantis_Audit_Lab_Fixture::render_admin",
                    "source_refs": ["wp-mantis-audit-lab.php:85"], "methods": ["GET"],
                    "authentication": "authenticated", "minimum_role": "Administrator",
                    "capability_check": "present", "nonce_check": "not_applicable",
                    "object_scope": "not_applicable", "input_sources": ["get_option"],
                    "sinks": ["echo"],
                },
                {
                    "entrypoint_type": "rest", "trigger": "POST /dispatch",
                    "callback": "WP_Mantis_Audit_Lab_Fixture::dispatch",
                    "source_refs": ["wp-mantis-audit-lab.php:39"], "methods": ["POST"],
                    "authentication": "public", "minimum_role": "none",
                    "capability_check": "missing", "nonce_check": "not_applicable",
                    "object_scope": "not_applicable", "input_sources": ["RESTRequest.get_param"],
                    "sinks": ["call_user_func", "unserialize"],
                },
                {
                    "entrypoint_type": "upload_import", "trigger": "POST /upload",
                    "callback": "WP_Mantis_Audit_Lab_Fixture::upload",
                    "source_refs": ["wp-mantis-audit-lab.php:44"], "methods": ["POST"],
                    "authentication": "public", "minimum_role": "none",
                    "capability_check": "missing", "nonce_check": "not_applicable",
                    "object_scope": "not_applicable", "input_sources": ["$_FILES"],
                    "sinks": ["wp_handle_upload"],
                },
            ],
            "completeness_notes": ["Fixture includes a deliberately indirect callback and a stored cross-request flow."],
            "unexamined_surfaces": [],
        })
        return record_wordpress_entrypoints(matrix)

    def test_scoped_entrypoint_and_coverage_views_and_write_boundary(self):
        matrix = WordPressEntrypointMatrixInput.model_validate({
            "plugin_name": "Scoped Fixture",
            "plugin_version": "0.1",
            "entrypoints": [
                {
                    "entrypoint_type": "rest", "trigger": "GET /inside",
                    "callback": "Plugin::inside", "source_refs": ["includes/store.php:8"],
                    "authentication": "public", "minimum_role": "none",
                },
                {
                    "entrypoint_type": "rest", "trigger": "GET /outside",
                    "callback": "Plugin::outside", "source_refs": ["wp-mantis-audit-lab.php:29"],
                    "authentication": "public", "minimum_role": "none",
                },
            ],
        })
        self.ctx.scan_mode = "cross-functional"
        self.ctx.group_targets = (str(self.plugin_root / "includes"),)
        self.assertIn("Recorded 2", record_wordpress_entrypoints(matrix))

        scoped_entries = get_wordpress_entrypoints(scope_only=True)
        self.assertIn('"callback": "Plugin::inside"', scoped_entries)
        self.assertNotIn('"callback": "Plugin::outside"', scoped_entries)
        self.assertIn('"out_of_scope_entrypoints": 1', scoped_entries)

        scoped_coverage = get_wordpress_audit_coverage(scope_only=True)
        self.assertIn('"unit_count": 5', scoped_coverage)
        self.assertIn('"campaign_unit_count": 5', scoped_coverage)
        self.assertIn('"out_of_scope_entrypoints": 1', scoped_coverage)

        from core.database import read_artifact
        suffix = __import__("hashlib").sha256(self.resource.encode()).hexdigest()[:12]
        saved = read_artifact(
            self.db_path,
            filepath=f"workspace/kb/wordpress/entrypoint-matrix-{suffix}.json",
            artifact_type="wordpress_entrypoint_matrix",
            run_id=self.run_id,
            resource=self.resource,
        )
        outside_id = json.loads(saved)["entrypoints"][1]["entrypoint_id"]
        self.ctx.active_node = "wordpress_blind_discovery"
        result = record_wordpress_audit_coverage(WordPressAuditCoverageBatch.model_validate({
            "updates": [{
                "entrypoint_id": outside_id,
                "attacker_role": "unauthenticated",
                "perspective": "blind_discovery",
                "status": "reviewed_no_candidate",
                "evidence_refs": ["wp-mantis-audit-lab.php:29"],
                "rationale": "This entry belongs to another subsystem campaign.",
            }],
        }))
        self.assertIn("outside this campaign", result)

    def test_fixture_builds_php_index_and_candidate_map_with_explicit_gaps(self):
        state_dir = state_dir_for_db(self.db_path, self.resource)
        manifest = build_structural_index(self.resource, state_dir, self.ctx.snapshot_id)
        if manifest.get("failed_grammars", {}).get("php"):
            self.skipTest("PHP Tree-sitter grammar unavailable")
        self.assertEqual(manifest["status"], "complete")
        self.assertIn("2", self._record_matrix())

        result = asyncio.run(build_wordpress_path_candidates())
        self.assertIn("Built", result)
        suffix = __import__("hashlib").sha256(self.resource.encode()).hexdigest()[:12]
        path = f"workspace/kb/wordpress/entry-to-sink-candidates-{suffix}.json"
        saved = json.loads(read_artifact(
            self.db_path, filepath=path, artifact_type="wordpress_path_candidates",
            run_id=self.run_id, resource=self.resource,
        ))
        search = next(row for row in saved["entrypoints"] if row["callback"].endswith("::search"))
        self.assertEqual(search["status"], "candidate_paths_found")
        self.assertTrue(any(
            path_row["sink"]["name"] == "get_results"
            and len(path_row["nodes"]) >= 2
            and not path_row["source_sink_dataflow_proven"]
            for path_row in search["paths"]
        ))
        dispatch = next(row for row in saved["entrypoints"] if row["callback"].endswith("::dispatch"))
        self.assertEqual(dispatch["status"], "unresolved_dynamic_or_framework_edges")
        self.assertTrue(any("call_user_func" == row["callee_name"] for row in dispatch["unresolved_dispatch"]))
        self.assertTrue(any(
            item["key"] == "wp_mantis_audit_lab_note"
            for item in saved["persistent_state_leads"]
        ))
        save_note = next(row for row in saved["entrypoints"] if row["callback"].endswith("::save_note"))
        self.assertTrue(any(
            path_row["sink"]["name"] == "update_option"
            and path_row["sink"]["class"] == "persistent_state_write"
            for path_row in save_note["paths"]
        ))
        render = next(row for row in saved["entrypoints"] if row["callback"].endswith("::render_admin"))
        self.assertTrue(any(
            path_row["sink"]["name"] == "echo"
            and path_row["sink"]["class"] == "output_xss_candidate"
            and path_row["sink"]["detector"] == "tree_sitter_php_construct"
            for path_row in render["paths"]
        ))
        upload = next(row for row in saved["entrypoints"] if row["callback"].endswith("::upload"))
        self.assertTrue(any(
            path_row["sink"]["name"] == "wp_handle_upload"
            and path_row["sink"]["class"] == "wordpress_upload_api"
            for path_row in upload["paths"]
        ))
        self.assertIn("not evidence of safety", saved["coverage_boundary"])

    def test_entrypoint_registration_creates_pending_worklist_and_stage_scoped_updates(self):
        self._record_matrix()
        suffix = __import__("hashlib").sha256(self.resource.encode()).hexdigest()[:12]
        coverage_path = f"workspace/kb/wordpress/audit-coverage-{suffix}.json"
        before = json.loads(read_artifact(
            self.db_path, filepath=coverage_path, artifact_type="wordpress_audit_coverage",
            run_id=self.run_id, resource=self.resource,
        ))
        self.assertEqual(len(before["units"]), 25)
        self.assertEqual({row["status"] for row in before["units"]}, {"not_started"})
        matrix_path = f"workspace/kb/wordpress/entrypoint-matrix-{suffix}.json"
        matrix = json.loads(read_artifact(
            self.db_path, filepath=matrix_path, artifact_type="wordpress_entrypoint_matrix",
            run_id=self.run_id, resource=self.resource,
        ))
        entry = matrix["entrypoints"][0]
        self.ctx.active_node = "wordpress_blind_discovery"
        result = record_wordpress_audit_coverage(WordPressAuditCoverageBatch.model_validate({
            "updates": [{
                "entrypoint_id": entry["entrypoint_id"],
                "attacker_role": "unauthenticated",
                "perspective": "blind_discovery",
                "status": "reviewed_candidate",
                "evidence_refs": ["wp-mantis-audit-lab.php:53"],
                "rationale": "Independently traced a request field into a cross-file helper.",
            }]
        }))
        self.assertIn("Recorded 1", result)
        self.ctx.active_node = "wordpress_reverse_sink"
        rejected = record_wordpress_audit_coverage(WordPressAuditCoverageBatch.model_validate({
            "updates": [{
                "entrypoint_id": entry["entrypoint_id"],
                "attacker_role": "unauthenticated",
                "perspective": "blind_discovery",
                "status": "reviewed_no_candidate",
                "evidence_refs": ["wp-mantis-audit-lab.php:53"],
                "rationale": "wrong stage perspective should fail closed",
            }]
        }))
        self.assertIn("may update only perspective", rejected)
        self.ctx.active_node = "wordpress_blind_discovery"
        self.assertIn("status_counts", get_wordpress_audit_coverage())

    def test_coverage_corrects_single_character_entrypoint_typo_only_with_matching_source(self):
        self._record_matrix()
        suffix = __import__("hashlib").sha256(self.resource.encode()).hexdigest()[:12]
        matrix_path = f"workspace/kb/wordpress/entrypoint-matrix-{suffix}.json"
        worklist_path = f"workspace/kb/wordpress/audit-coverage-{suffix}.json"
        saved_matrix = json.loads(read_artifact(
            self.db_path, filepath=matrix_path, artifact_type="wordpress_entrypoint_matrix",
            run_id=self.run_id, resource=self.resource,
        ))
        worklist = json.loads(read_artifact(
            self.db_path, filepath=worklist_path, artifact_type="wordpress_audit_coverage",
            run_id=self.run_id, resource=self.resource,
        ))
        entry = saved_matrix["entrypoints"][0]
        unit = next(row for row in worklist["units"]
                    if row["entrypoint_id"] == entry["entrypoint_id"]
                    and row["perspective"] == "blind_discovery")
        typo_id = entry["entrypoint_id"][:-1] + ("0" if entry["entrypoint_id"][-1] != "0" else "1")
        self.ctx.active_node = "wordpress_blind_discovery"
        result = record_wordpress_audit_coverage(WordPressAuditCoverageBatch.model_validate({
            "updates": [{
                "entrypoint_id": typo_id,
                "unit_id": unit["unit_id"],
                "attacker_role": unit["attacker_role"],
                "perspective": "blind_discovery",
                "status": "reviewed_candidate",
                "evidence_refs": [entry["source_refs"][0]],
                "rationale": "The cited source belongs to the uniquely matched entrypoint.",
            }],
        }))
        self.assertIn("Corrected one-character ID typo", result)
        updated = json.loads(read_artifact(
            self.db_path, filepath=worklist_path, artifact_type="wordpress_audit_coverage",
            run_id=self.run_id, resource=self.resource,
        ))
        saved_unit = next(row for row in updated["units"] if row["unit_id"] == unit["unit_id"])
        self.assertEqual(saved_unit["entrypoint_id"], entry["entrypoint_id"])
        self.assertEqual(saved_unit["status"], "reviewed_candidate")

    def test_invalid_entrypoint_matrix_returns_field_level_validation_error(self):
        result = record_wordpress_entrypoints({
            "plugin_name": "Too-long field fixture",
            "entrypoints": [{
                "entrypoint_type": "rest",
                "trigger": "x" * 2001,
                "callback": "Plugin::route",
                "source_refs": ["plugin.php:1"],
            }],
        })
        self.assertIn("Invalid WordPress entrypoint matrix", result)
        self.assertIn("trigger", result)
        self.assertIn("2000", result)

    def test_actual_workflow_node_ids_are_authorized_and_file_only_refs_stay_unresolved(self):
        matrix = WordPressEntrypointMatrixInput.model_validate({
            "plugin_name": "Lifecycle fixture",
            "entrypoints": [{
                "entrypoint_type": "lifecycle", "trigger": "activation hook",
                "callback": "plugin_activate", "source_refs": ["plugin.php"],
                "authentication": "not_applicable",
            }],
        })
        self.ctx.active_node = "wp_inventory"
        self.assertIn("Recorded 1", record_wordpress_entrypoints(matrix))
        suffix = __import__("hashlib").sha256(self.resource.encode()).hexdigest()[:12]
        matrix_path = f"workspace/kb/wordpress/entrypoint-matrix-{suffix}.json"
        saved_matrix = json.loads(read_artifact(
            self.db_path, filepath=matrix_path, artifact_type="wordpress_entrypoint_matrix",
            run_id=self.run_id, resource=self.resource,
        ))
        self.assertEqual(saved_matrix["entrypoints"][0]["authentication"], "unknown")
        self.assertIn("没有行号", saved_matrix["entrypoints"][0]["limitations"][0])
        coverage_path = f"workspace/kb/wordpress/audit-coverage-{suffix}.json"
        before = json.loads(read_artifact(
            self.db_path, filepath=coverage_path, artifact_type="wordpress_audit_coverage",
            run_id=self.run_id, resource=self.resource,
        ))
        unit = next(row for row in before["units"] if row["perspective"] == "forward_path_review")
        self.assertEqual(unit["attacker_role"], "subscriber_or_unknown")

        self.ctx.active_node = "explorer"
        result = record_wordpress_audit_coverage(WordPressAuditCoverageBatch.model_validate({
            "updates": [{
                "entrypoint_id": unit["entrypoint_id"], "unit_id": unit["unit_id"],
                "attacker_role": "subscriber", "perspective": "forward_path_review",
                "status": "reviewed_candidate", "evidence_refs": ["plugin.php"],
                "rationale": "Inspected the lifecycle callback and its state changes.",
            }],
        }))
        self.assertIn("left unresolved", result)
        saved = json.loads(read_artifact(
            self.db_path, filepath=coverage_path, artifact_type="wordpress_audit_coverage",
            run_id=self.run_id, resource=self.resource,
        ))
        updated = next(row for row in saved["units"] if row["unit_id"] == unit["unit_id"])
        self.assertEqual(updated["status"], "unresolved")

    def test_active_threat_modeler_and_researcher_ids_can_write_their_own_coverage(self):
        self._record_matrix()
        suffix = __import__("hashlib").sha256(self.resource.encode()).hexdigest()[:12]
        coverage_path = f"workspace/kb/wordpress/audit-coverage-{suffix}.json"
        saved = json.loads(read_artifact(
            self.db_path, filepath=coverage_path, artifact_type="wordpress_audit_coverage",
            run_id=self.run_id, resource=self.resource,
        ))
        for stage_id, perspective in (
            ("threat_modeler", "wordpress_guard_review"),
            ("researcher", "cross_request_state_review"),
        ):
            unit = next(row for row in saved["units"] if row["perspective"] == perspective)
            self.ctx.active_node = stage_id
            result = record_wordpress_audit_coverage(WordPressAuditCoverageBatch.model_validate({
                "updates": [{
                    "entrypoint_id": unit["entrypoint_id"], "unit_id": unit["unit_id"],
                    "attacker_role": unit["attacker_role"], "perspective": perspective,
                    "status": "reviewed_no_candidate", "evidence_refs": ["wp-mantis-audit-lab.php:29"],
                    "rationale": "Reviewed the callback under this stage-specific audit perspective.",
                }],
            }))
            self.assertIn("Recorded 1", result)
            saved = json.loads(read_artifact(
                self.db_path, filepath=coverage_path, artifact_type="wordpress_audit_coverage",
                run_id=self.run_id, resource=self.resource,
            ))

    def test_coverage_pagination_keeps_full_counts_and_returns_stable_ids(self):
        self._record_matrix()
        first = get_wordpress_audit_coverage(offset=0, limit=3)
        second = get_wordpress_audit_coverage(offset=3, limit=3)
        self.assertIn('"unit_count": 25', first)
        self.assertIn('"has_more": true', first)
        self.assertIn('"has_more": true', second)
        self.assertEqual(first.count('"unit_id"'), 3)

    def test_pending_only_coverage_page_prioritizes_incomplete_units(self):
        self._record_matrix()
        suffix = __import__("hashlib").sha256(self.resource.encode()).hexdigest()[:12]
        saved = json.loads(read_artifact(
            self.db_path,
            filepath=f"workspace/kb/wordpress/audit-coverage-{suffix}.json",
            artifact_type="wordpress_audit_coverage",
            run_id=self.run_id,
            resource=self.resource,
        ))
        first_unit = saved["units"][0]
        self.ctx.active_node = "wordpress_blind_discovery"
        record_wordpress_audit_coverage(WordPressAuditCoverageBatch.model_validate({
            "updates": [{
                "entrypoint_id": first_unit["entrypoint_id"],
                "unit_id": first_unit["unit_id"],
                "attacker_role": first_unit["attacker_role"],
                "perspective": first_unit["perspective"],
                "status": "reviewed_no_candidate",
                "evidence_refs": ["wp-mantis-audit-lab.php:29"],
                "rationale": "Reviewed the selected entrypoint and found no candidate.",
            }],
        }))
        pending = get_wordpress_audit_coverage(offset=0, limit=3, pending_only=True)
        self.assertIn('"pending_only": true', pending)
        self.assertNotIn(f'"unit_id": "{first_unit["unit_id"]}"', pending)
        progress = get_wordpress_coverage_progress(self.ctx)
        self.assertEqual(progress["unit_count"], 25)
        self.assertEqual(progress["reviewed_count"], 1)
        self.assertEqual(progress["pending_count"], 24)

    def test_coverage_gate_repeats_on_progress_and_stops_on_stall(self):
        from core.graph_loader import create_classifier

        node = create_classifier(
            "wordpress_coverage_gate", ["more", "done", "exceeded"], max_visits=40,
        )
        fn = node.__pydantic_private__["_func"]
        ctx = SimpleNamespace(state={})

        def run_gate():
            event = asyncio.run(fn(ctx, "scheduler pass completed"))
            state = getattr(event, "state", None) or {}
            route = getattr(event, "route", None)
            if route is None:
                actions = getattr(event, "actions", None)
                route = getattr(actions, "route", None)
                state = getattr(actions, "state_delta", None) or state
            ctx.state.update(state)
            return route

        with mock.patch(
            "tools.wordpress_audit_tools.get_wordpress_coverage_progress",
            side_effect=[
                {"status": "partial", "unit_count": 25, "reviewed_count": 1, "pending_count": 24},
                {"status": "partial", "unit_count": 25, "reviewed_count": 5, "pending_count": 20},
                {"status": "partial", "unit_count": 25, "reviewed_count": 5, "pending_count": 20},
            ],
        ):
            self.assertEqual(run_gate(), "more")
            self.assertEqual(run_gate(), "more")
            self.assertEqual(run_gate(), "done")
        self.assertEqual(ctx.state["wordpress_coverage_pending"], 20)

    def test_missing_role_is_recovered_from_unique_unit(self):
        self._record_matrix()
        suffix = __import__("hashlib").sha256(self.resource.encode()).hexdigest()[:12]
        saved = json.loads(read_artifact(
            self.db_path,
            filepath=f"workspace/kb/wordpress/audit-coverage-{suffix}.json",
            artifact_type="wordpress_audit_coverage",
            run_id=self.run_id,
            resource=self.resource,
        ))
        unit = saved["units"][0]
        self.ctx.active_node = "wordpress_blind_discovery"
        result = record_wordpress_audit_coverage(WordPressAuditCoverageBatch.model_validate({
            "updates": [{
                "entrypoint_id": unit["entrypoint_id"],
                "unit_id": unit["unit_id"],
                "perspective": unit["perspective"],
                "status": "reviewed_no_candidate",
                "evidence_refs": ["wp-mantis-audit-lab.php:29"],
                "rationale": "The stable unit identity supplies the saved attacker role.",
            }],
        }))
        self.assertIn("Recorded 1", result)
        updated = json.loads(read_artifact(
            self.db_path,
            filepath=f"workspace/kb/wordpress/audit-coverage-{suffix}.json",
            artifact_type="wordpress_audit_coverage",
            run_id=self.run_id,
            resource=self.resource,
        ))
        saved_unit = next(row for row in updated["units"] if row["unit_id"] == unit["unit_id"])
        self.assertEqual(saved_unit["attacker_role"], unit["attacker_role"])

    def test_policy_schema_accepts_not_applicable_for_non_high_complexity(self):
        candidate = WordPressPolicyCandidateInput.model_validate({
            "finding_id": 1,
            "attack_complexity": "low",
            "high_complexity_prerequisite_realistic": "not_applicable",
        })
        self.assertEqual(candidate.high_complexity_prerequisite_realistic, "not_applicable")

    def test_patchstack_scope_assessment_has_no_dynamic_execution_gate(self):
        from tools.wordpress_policy_tools import _evaluate, _policy

        candidate = WordPressPolicyCandidateInput.model_validate({
            "finding_id": 42,
            "vulnerability_class": "bac_idor",
            "attacker_role": "administrator",
            "prerequisite_access": "public",
            "confidentiality_impact": "moderate",
            "impact_statement": "A technical access-control claim retained for review.",
            "source_refs": ["plugin.php:20"],
        })
        decision = _evaluate(candidate, _policy())
        self.assertEqual(decision["focus_decision"], "notes_only")
        self.assertNotIn("reproduction_allowed", decision)
        self.assertNotIn("reproduction_block_reason", decision)

    def test_workflow_separates_static_discovery_from_dynamic_verification(self):
        from core.graph_loader import _wants_operator_steering
        from core.wp_verification import apply_verification_graph

        workflow_path = ROOT / "workflow.wordpress.json"
        workflow = json.loads(workflow_path.read_text(encoding="utf-8"))
        nodes = {row["id"]: row for row in workflow["nodes"]}
        edges = {(edge["from"], edge["to"]) for edge in workflow["edges"]}
        self.assertEqual(workflow["config"]["sandbox"]["type"], "static-only")
        self.assertIn(("wp_inventory", "wordpress_blind_discovery"), edges)
        self.assertIn(("wordpress_blind_discovery", "wordpress_reverse_sink"), edges)
        self.assertIn(("wordpress_reverse_sink", "wordpress_path_mapper"), edges)
        self.assertIn(("wordpress_path_mapper", "architect"), edges)
        self.assertIn(("researcher", "wordpress_coverage_scheduler"), edges)
        self.assertIn(("wordpress_coverage_scheduler", "wordpress_coverage_gate"), edges)
        self.assertIn(("wordpress_coverage_gate", "wordpress_coverage_scheduler"), edges)
        self.assertIn(("wordpress_coverage_gate", "findings_gate"), edges)
        self.assertIn(("findings_gate", "reporter"), edges)
        self.assertNotIn("reproducer", nodes)
        self.assertNotIn("wp_patchstack_focus", nodes)
        self.assertNotIn("wp_patchstack_triage", nodes)
        self.assertNotIn("patcher", nodes)
        self.assertNotIn("get_wordpress_policy_decisions", nodes["reviewer"]["tools"])
        self.assertNotIn("get_wordpress_policy_decisions", nodes["critic"]["tools"])
        self.assertNotIn("get_wordpress_path_candidates", nodes["wordpress_blind_discovery"]["tools"])
        self.assertNotIn("get_wordpress_path_candidates", nodes["wordpress_reverse_sink"]["tools"])

        verification = apply_verification_graph(workflow)
        verify_nodes = {row["id"]: row for row in verification["nodes"]}
        verify_edges = {(edge["from"], edge["to"]) for edge in verification["edges"]}
        self.assertIn(("wp_verification_dispatcher", "reproducer"), verify_edges)
        self.assertIn(("wp_verification_dispatcher", "wp_patchstack_focus"), verify_edges)
        self.assertIn(("wp_patchstack_triage", "reporter"), verify_edges)
        self.assertIn("wp_patchstack_focus", verify_nodes)
        self.assertIn("wp_patchstack_triage", verify_nodes)
        self.assertNotIn("write_file", verify_nodes["reproducer"]["tools"])
        self.assertNotIn("patcher", verify_nodes)
        self.assertTrue(_wants_operator_steering("wordpress_blind_discovery"))
        self.assertTrue(_wants_operator_steering("wordpress_reverse_sink"))
        self.assertTrue(_wants_operator_steering("wordpress_coverage_scheduler"))
        for node in workflow["nodes"]:
            for tool in node.get("tools", []):
                self.assertIn(tool, __import__("tools").TOOLS, f"{node['id']} references unknown tool {tool}")
        blind_prompt = get_stage_prompt("wordpress_blind_discovery", "wordpress-blind-discovery")
        self.assertIn("before the program-generated", blind_prompt)
        self.assertIn("coverage", blind_prompt.lower())
        self.assertIn("scope_only=true", blind_prompt)
        self.assertIn("function-level retrieval", blind_prompt)
        reporter_prompt = get_stage_prompt("wordpress_reporter", "wordpress-reporter")
        self.assertNotIn("reportability.json if present", reporter_prompt)
        self.assertIn("do not probe for a reportability.json", reporter_prompt)
        triage_prompt = get_stage_prompt("wordpress_patchstack_triage", "wordpress-patchstack-triage")
        self.assertIn("workspace/kb/wordpress/patchstack-triage.md", triage_prompt)
        self.assertIn("regardless of Patchstack focus", get_stage_prompt("wordpress_reviewer", "wordpress-reviewer"))
        self.assertIn("without consulting Patchstack priority", get_stage_prompt("wordpress_reproducer", "wordpress-reproducer"))

    def test_patchstack_labels_do_not_filter_candidates_or_gate_status_updates(self):
        from core.graph_loader import _persist_finding_dismissals, _persist_finding_promotions
        from tools.research_tools import get_findings

        self.ctx.wordpress_audit_profile = True
        write_findings(
            self.db_path,
            self.resource,
            [
                {"title": "ordinary PII candidate", "description": "Review this observation.",
                 "code_paths": ["wp-mantis-audit-lab.php:29"]},
                {"title": "access-control candidate", "description": "Review this separate observation.",
                 "code_paths": ["wp-mantis-audit-lab.php:34"]},
            ],
            run_id=self.run_id,
            status="reported",
        )
        rows = read_findings(self.db_path, run_id=self.run_id, campaign=self.resource)
        self.assertEqual(len(rows), 2)
        first_id, second_id = (int(row["id"]) for row in rows)

        # No Patchstack artifact exists. Both findings must still be visible to
        # technical reviewers, and their evidence-based status changes persist.
        self.ctx.active_node = "reviewer"
        visible = get_findings()
        self.assertIn("ordinary PII candidate", visible)
        self.assertIn("access-control candidate", visible)

        _persist_finding_promotions(
            "reviewer_classifier",
            [{"finding_id": first_id, "route": "confirmed", "reason": "source evidence reviewed"}],
            "confirmed",
            {"reason": "per-finding review"},
        )
        _persist_finding_dismissals(
            "reviewer_classifier",
            [{"finding_id": second_id, "route": "false_positive", "reason": "guard blocks the path"}],
        )
        after = {int(row["id"]): row["status"] for row in read_findings(self.db_path, run_id=self.run_id)}
        self.assertEqual(after[first_id], "confirmed")
        self.assertEqual(after[second_id], "false_positive")

    def test_dynamic_evidence_tool_does_not_require_patchstack_artifact(self):
        from tools.sandbox_tools import run_sandbox_with_evidence

        self.ctx.wordpress_audit_profile = True
        self.ctx.active_node = "reproducer"
        write_findings(
            self.db_path,
            self.resource,
            [{"title": "notes-only Patchstack candidate", "description": "Still technically reviewed.",
              "code_paths": ["wp-mantis-audit-lab.php:29"]}],
            run_id=self.run_id,
            status="reported",
        )
        finding_id = int(read_findings(self.db_path, run_id=self.run_id, campaign=self.resource)[0]["id"])

        with mock.patch(
            "tools.sandbox_tools._run_sandbox_internal",
            new=mock.AsyncMock(return_value=("exit=0\nfixture execution", False)),
        ) as sandbox_run:
            result = asyncio.run(run_sandbox_with_evidence(
                command="printf fixture",
                finding_id=finding_id,
                sentinel_path=f"sentinel_{finding_id}",
            ))

        sandbox_run.assert_awaited_once()
        self.assertEqual(result["finding_id"], finding_id)
        self.assertFalse(result["evidence_present"])
        self.assertEqual(result["ran"], True)

    def test_wordpress_deduplication_does_not_require_patchstack_decisions(self):
        from tools.research_tools import dedupe_findings

        self.ctx.wordpress_audit_profile = True
        write_findings(
            self.db_path,
            self.resource,
            [
                {"title": "Same root cause", "description": "First report.",
                 "code_paths": ["wp-mantis-audit-lab.php:29"]},
                {"title": "Duplicate wording", "description": "Second report of the same cause.",
                 "code_paths": ["wp-mantis-audit-lab.php:29"]},
            ],
            run_id=self.run_id,
            status="reported",
        )
        rows = read_findings(self.db_path, run_id=self.run_id, campaign=self.resource)
        result = dedupe_findings(
            primary_title=rows[0]["title"],
            primary_id=int(rows[0]["id"]),
            duplicate_ids=[int(rows[1]["id"])],
            reason="Same technical root cause and location.",
        )
        self.assertIn("SUCCESS", result)

    def test_mantis_loader_accepts_the_updated_wordpress_workflow_without_cloud_credentials(self):
        from core.graph_loader import load_workflow_from_json

        with mock.patch.dict(
            os.environ,
            {"OPENAI_API_KEY": "sk-test-only", "MANTIS_LLM_STREAM": "0"},
            clear=True,
        ):
            workflow, config = load_workflow_from_json(
                str(ROOT / "workflow.wordpress.json"),
                model_override="openai/gpt-4o",
                load_local=False,
            )
        self.assertEqual(config.get("resolved_node_models"), ["openai/gpt-4o"])
        loaded_names = {
            getattr(node, "name", "")
            for edge in workflow.edges
            for node in (edge.from_node, edge.to_node)
        }
        self.assertIn("wordpress_blind_discovery", loaded_names)
        self.assertIn("wordpress_path_mapper", loaded_names)
        self.assertIn("wordpress_coverage_scheduler", loaded_names)

    def test_deterministic_report_exports_path_and_coverage_summaries(self):
        state_dir = state_dir_for_db(self.db_path, self.resource)
        manifest = build_structural_index(self.resource, state_dir, self.ctx.snapshot_id)
        if manifest.get("failed_grammars", {}).get("php"):
            self.skipTest("PHP Tree-sitter grammar unavailable")
        self._record_matrix()
        asyncio.run(build_wordpress_path_candidates())
        result = export_run_artifacts(self.db_path, self.run_id, self.resource)
        self.assertEqual(result.get("report_artifact"), "workspace/review_packet-latest.md")
        report = read_artifact(
            self.db_path,
            filepath="workspace/review_packet-latest.md",
            artifact_type="report",
            run_id=self.run_id,
            resource="",
        )
        self.assertIn("PHP 调用图候选与覆盖调度", report)
        self.assertIn("Tree-sitter", report)
        self.assertIn("audit-coverage-summary.md", report)
        coverage_summary = read_artifact(
            self.db_path,
            filepath="workspace/kb/wordpress/audit-coverage-summary.json",
            artifact_type="wordpress_audit_coverage_summary",
            run_id=self.run_id,
            resource="",
        )
        self.assertEqual(json.loads(coverage_summary)["unit_count"], 25)


if __name__ == "__main__":
    unittest.main()
