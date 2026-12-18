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

from __future__ import annotations

import json
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core.config import get_llm_kwargs
from core.context import RunContext, current_run_context
from core.database import (
    init_db,
    consolidate_duplicate_findings,
    merge_findings,
    read_artifacts_like,
    read_finding_evidence,
    read_findings,
    record_artifact,
    write_findings,
)
from core.environments.static_env import StaticOnlyEnvironment
from core.graph_loader import _make_static_skip_before_agent_callback
from core.report_export import export_run_artifacts
from tools.sandbox_tools import _record_finding_evidence


class WPSecondUpgradeTest(unittest.TestCase):
    def _db_with_finding(self, directory: str) -> tuple[str, str]:
        db = str(Path(directory) / "knowledge.db")
        init_db(db)
        run_id = "run-wp-second-upgrade"
        with sqlite3.connect(db) as conn:
            conn.execute(
                "INSERT INTO findings "
                "(run_id, filepath, title, severity, description, line_numbers, status, code_paths, campaign, pass_index) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (run_id, "plugin.php", "test finding", "high", "desc", "[1]", "static_confirmed", "[]", "plugin.php", 1),
            )
        return db, run_id

    def test_finding_entrypoint_and_history_references_survive_rereport(self):
        with tempfile.TemporaryDirectory() as td:
            db = str(Path(td) / "knowledge.db")
            init_db(db)
            finding = {
                "filepath": "plugin.php",
                "title": "reference persistence regression",
                "description": "test only",
                "line_numbers": [10],
                "severity": "HIGH",
                "entrypoint_ids": ["wp-ep-example"],
                "history_lead_ids": ["hld-example"],
            }

            write_findings(db, "plugin.php", [finding], run_id="run-refs", status="reported")
            first = read_findings(db, run_id="run-refs")
            self.assertEqual(first[0]["entrypoint_ids"], ["wp-ep-example"])
            self.assertEqual(first[0]["history_lead_ids"], ["hld-example"])

            write_findings(
                db,
                "plugin.php",
                [{**finding, "entrypoint_ids": [], "history_lead_ids": []}],
                run_id="run-refs",
                status="reported",
            )
            rereported = read_findings(db, run_id="run-refs")
            self.assertEqual(len(rereported), 1)
            self.assertEqual(rereported[0]["entrypoint_ids"], ["wp-ep-example"])
            self.assertEqual(rereported[0]["history_lead_ids"], ["hld-example"])

    def test_additive_migration_preserves_existing_findings(self):
        with tempfile.TemporaryDirectory() as td:
            db = str(Path(td) / "knowledge.db")
            init_db(db)
            with sqlite3.connect(db) as conn:
                conn.execute(
                    "INSERT INTO findings (run_id, filepath, title, severity, description) "
                    "VALUES (?, ?, ?, ?, ?)",
                    ("run-old", "plugin.php", "old row", "MEDIUM", "preserve me"),
                )
                conn.execute("ALTER TABLE findings DROP COLUMN entrypoint_ids")
                conn.execute("ALTER TABLE findings DROP COLUMN history_lead_ids")

            init_db(db)
            row = read_findings(db, run_id="run-old")[0]
            self.assertEqual(row["title"], "old row")
            self.assertEqual(row["entrypoint_ids"], [])
            self.assertEqual(row["history_lead_ids"], [])

    def test_entrypoint_report_links_persisted_finding_references(self):
        with tempfile.TemporaryDirectory() as td:
            db, run_id = self._db_with_finding(td)
            with sqlite3.connect(db) as conn:
                conn.execute(
                    "UPDATE findings SET entrypoint_ids = ? WHERE id = 1",
                    (json.dumps(["wp-ep-example"]),),
                )
            record_artifact(
                db,
                run_id,
                "wordpress_entrypoint_matrix",
                "workspace/kb/wordpress/entrypoint-matrix-example.json",
                json.dumps({"entrypoints": [{"entrypoint_id": "wp-ep-example", "trigger": "shortcode"}]}),
                metadata={"resource": "plugin.php"},
            )
            record_artifact(
                db,
                run_id,
                "plan",
                "workspace/.structured/plan.json",
                json.dumps({"investigations": [{"title": "Review shortcode", "entrypoint_ids": ["wp-ep-example"]}]}),
                metadata={"resource": "plugin.php"},
            )

            result = export_run_artifacts(db, run_id, "plugin.php")
            trace = json.loads(
                next(
                    row["content"]
                    for row in read_artifacts_like(
                        db, run_id, "workspace/kb/wordpress/entrypoint-audit-trace.json",
                        artifact_type="wordpress_entrypoint_trace",
                    )
                )
            )
            entry = trace["entrypoints"][0]
            self.assertEqual(entry["followup_status"], "finding_linked")
            self.assertEqual(entry["linked_findings"][0]["finding_id"], 1)
            self.assertEqual(entry["linked_findings"][0]["evidence_state"], "not_attempted")
            self.assertEqual(result["timeline_info"]["scope"], "disabled")

    def test_deduplication_unions_wordpress_provenance(self):
        with tempfile.TemporaryDirectory() as td:
            db = str(Path(td) / "knowledge.db")
            init_db(db)
            run_id = "run-dedupe-refs"
            write_findings(
                db,
                "plugin.php",
                [
                    {
                        "filepath": "plugin.php",
                        "title": "primary candidate",
                        "description": "same root cause",
                        "line_numbers": [10],
                        "severity": "HIGH",
                        "entrypoint_ids": ["wp-ep-primary"],
                        "history_lead_ids": ["hld-primary"],
                    },
                    {
                        "filepath": "plugin.php",
                        "title": "duplicate candidate",
                        "description": "same root cause",
                        "line_numbers": [20],
                        "severity": "HIGH",
                        "entrypoint_ids": ["wp-ep-duplicate"],
                        "history_lead_ids": ["hld-duplicate"],
                    },
                ],
                run_id=run_id,
                status="reported",
            )
            rows = read_findings(db, run_id=run_id)
            primary = next(row for row in rows if row["title"] == "primary candidate")
            duplicate = next(row for row in rows if row["title"] == "duplicate candidate")

            merged = merge_findings(
                db,
                primary_title=primary["title"],
                primary_id=primary["id"],
                duplicate_ids=[duplicate["id"]],
                reason="same callback and root cause",
                run_id=run_id,
                pass_index=1,
            )

            self.assertEqual(merged, 1)
            survivor = next(
                row for row in read_findings(db, run_id=run_id) if row["id"] == primary["id"]
            )
            self.assertEqual(
                survivor["entrypoint_ids"], ["wp-ep-primary", "wp-ep-duplicate"]
            )
            self.assertEqual(
                survivor["history_lead_ids"], ["hld-primary", "hld-duplicate"]
            )

    def test_cross_pass_consolidation_unions_wordpress_provenance(self):
        with tempfile.TemporaryDirectory() as td:
            db = str(Path(td) / "knowledge.db")
            init_db(db)
            run_id = "run-consolidate-refs"
            with sqlite3.connect(db) as conn:
                ids = []
                for title, status, entrypoint, history in (
                    ("lower assurance", "static_confirmed", "wp-ep-static", "hld-static"),
                    ("higher assurance", "dynamic_confirmed", "wp-ep-dynamic", "hld-dynamic"),
                ):
                    cursor = conn.execute(
                        "INSERT INTO findings "
                        "(run_id, filepath, title, severity, description, status, "
                        "entrypoint_ids, history_lead_ids, campaign, pass_index) "
                        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                        (
                            run_id,
                            "plugin.php",
                            title,
                            "HIGH",
                            "same root cause",
                            status,
                            json.dumps([entrypoint]),
                            json.dumps([history]),
                            "plugin.php",
                            1,
                        ),
                    )
                    ids.append(cursor.lastrowid)

            winner_id, merged = consolidate_duplicate_findings(db, run_id, ids[0], [ids[1]])
            self.assertEqual(winner_id, ids[1])
            self.assertEqual(merged, 1)
            winner = next(
                row for row in read_findings(db, run_id=run_id) if row["id"] == winner_id
            )
            self.assertEqual(
                set(winner["entrypoint_ids"]), {"wp-ep-static", "wp-ep-dynamic"}
            )
            self.assertEqual(
                set(winner["history_lead_ids"]), {"hld-static", "hld-dynamic"}
            )

    def test_absent_evidence_is_persisted_without_dynamic_confirmation(self):
        with tempfile.TemporaryDirectory() as td:
            db, run_id = self._db_with_finding(td)
            ctx = RunContext(
                jail_dir=td,
                db_path=db,
                run_id=run_id,
                target_file="plugin.php",
                artifact_resource="plugin.php",
                finding_evidence={},
            )
            token = current_run_context.set(ctx)
            try:
                _record_finding_evidence(
                    ctx,
                    1,
                    False,
                    "HTTP request completed but the target sink sentinel was absent",
                    ran=True,
                    command="curl http://wordpress.test/wp-json/example",
                    exit_code=0,
                    output="HTTP/1.1 200 OK",
                )
            finally:
                current_run_context.reset(token)
            rows = read_finding_evidence(db, run_id)
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["evidence_state"], "output_observed")
            self.assertTrue(rows[0]["output_observed"])
            self.assertFalse(rows[0]["reproduced"])
            self.assertTrue(rows[0]["target_behavior_observed"])
            self.assertIn("http_response", rows[0]["observation_basis"])

    def test_state_delta_is_reported_as_effect_not_reached_sink_proof(self):
        with tempfile.TemporaryDirectory() as td:
            db, run_id = self._db_with_finding(td)
            ctx = RunContext(
                jail_dir=td, db_path=db, run_id=run_id,
                target_file="plugin.php", artifact_resource="plugin.php",
                finding_evidence={},
            )
            token = current_run_context.set(ctx)
            try:
                _record_finding_evidence(
                    ctx, 1, False,
                    "A request completed and changed target state, but no sink sentinel was observed.",
                    ran=True, command="curl http://wordpress.test/wp-json/example", exit_code=0,
                    observed_state_changes=[{
                        "section": "database",
                        "before_sha256": "a" * 64,
                        "after_sha256": "b" * 64,
                    }],
                )
            finally:
                current_run_context.reset(token)
            rows = read_finding_evidence(db, run_id)
            self.assertEqual(rows[0]["evidence_state"], "effect_observed")
            self.assertFalse(rows[0]["reproduced"])
            self.assertTrue(rows[0]["target_behavior_observed"])
            self.assertIn("structured_state_delta", rows[0]["observation_basis"])
            self.assertEqual(rows[0]["observed_state_changes"][0]["section"], "database")
            report = export_run_artifacts(
                db, run_id, "plugin.php", transcript_path=str(Path(td) / "transcript.jsonl")
            )
            text = Path(report["sidecar_report"]).read_text(encoding="utf-8")
            self.assertIn("effect_observed", text)
            self.assertIn("结构化状态变化（哈希摘要；不是漏洞确认）", text)
            self.assertIn("a" * 64, text)

    def test_captured_response_is_not_reported_as_absent_or_confirmed(self):
        import hashlib

        with tempfile.TemporaryDirectory() as td:
            db, run_id = self._db_with_finding(td)
            response = '{"success":true,"data":{"entry_id":17}}'
            ctx = RunContext(
                jail_dir=td, db_path=db, run_id=run_id,
                target_file="plugin.php", artifact_resource="plugin.php",
                finding_evidence={},
            )
            token = current_run_context.set(ctx)
            try:
                _record_finding_evidence(
                    ctx, 1, False,
                    "No sink sentinel was found; a structured action response was captured.",
                    ran=True, command="curl http://wordpress.test/wp-json/example", exit_code=0,
                    output=response,
                )
            finally:
                current_run_context.reset(token)
            rows = read_finding_evidence(db, run_id)
            self.assertEqual(rows[0]["evidence_state"], "output_observed")
            self.assertTrue(rows[0]["output_observed"])
            self.assertEqual(rows[0]["output_sha256"], hashlib.sha256(response.encode()).hexdigest())
            self.assertFalse(rows[0]["reproduced"])
            self.assertTrue(rows[0]["target_behavior_observed"])
            self.assertEqual(rows[0]["dynamic_confirmed"], False)
            report = export_run_artifacts(
                db, run_id, "plugin.php", transcript_path=str(Path(td) / "transcript.jsonl")
            )
            text = Path(report["sidecar_report"]).read_text(encoding="utf-8")
            self.assertIn("output_observed", text)
            self.assertIn("目标行为观察：`True`", text)
            self.assertIn("输出采集：`是`", text)

    def test_deterministic_report_and_timeline_are_written(self):
        with tempfile.TemporaryDirectory() as td:
            db, run_id = self._db_with_finding(td)
            transcript = Path(td) / "transcript.jsonl"
            transcript.write_text(
                "\n".join([
                    json.dumps({"node": "reproducer", "type": "error", "name": "RECOVERABLE", "text": "retry"}),
                    json.dumps({"node": "reporter", "type": "tool_response", "name": "read_file", "response": "Error: File not found: workspace/reportability.json"}),
                ]) + "\n",
                encoding="utf-8",
            )
            result = export_run_artifacts(db, run_id, "plugin.php", str(transcript))
            self.assertTrue(Path(result["sidecar_report"]).exists())
            self.assertTrue(Path(result["sidecar_timeline"]).exists())
            self.assertTrue(Path(result["sidecar_errors"]).exists())
            report = Path(result["sidecar_report"]).read_text(encoding="utf-8")
            self.assertIn("evidence_absent", report)
            self.assertIn("可恢复错误", report)
            self.assertIn("read_file", report)
            errors = [json.loads(row) for row in Path(result["sidecar_errors"]).read_text(encoding="utf-8").splitlines()]
            self.assertEqual(len(errors), 2)
            self.assertEqual(errors[1]["source"], "tool_response")
            self.assertIn("not_attempted", report)

    def test_markdown_only_patchstack_triage_is_not_reported_as_json_validation_failure(self):
        with tempfile.TemporaryDirectory() as td:
            db, run_id = self._db_with_finding(td)
            resource = "plugin.php"
            record_artifact(
                db, run_id, "wordpress_entrypoint_matrix",
                "workspace/kb/wordpress/entrypoint-matrix-example.json",
                json.dumps({"entrypoints": []}), metadata={"resource": resource},
            )
            record_artifact(
                db, run_id, "workspace_file",
                "workspace/kb/wordpress/patchstack-triage.md",
                "Patchstack triage markdown only", metadata={"resource": resource},
            )
            transcript = Path(td) / "transcript.jsonl"
            result = export_run_artifacts(db, run_id, resource, str(transcript))
            report = Path(result["sidecar_report"]).read_text(encoding="utf-8")
            self.assertIn("仅找到 Patchstack triage Markdown", report)
            self.assertNotIn("invalid_reportability_json", report)

    def test_timeline_marks_stage_rows_without_visit_ids_as_incomplete(self):
        with tempfile.TemporaryDirectory() as td:
            db, run_id = self._db_with_finding(td)
            transcript = Path(td) / "transcript.jsonl"
            transcript.write_text(
                "\n".join([
                    json.dumps({"type": "stage_enter", "node": "researcher"}),
                    json.dumps({"type": "stage_exit", "node": "researcher"}),
                ]) + "\n",
                encoding="utf-8",
            )

            result = export_run_artifacts(db, run_id, "plugin.php", str(transcript))
            report = Path(result["sidecar_report"]).read_text(encoding="utf-8")

            self.assertEqual(result["timeline_info"]["missing_stage_id"], 2)
            self.assertIn("阶段事件缺少访问 ID 2 条", report)

    def test_report_reconciles_patchstack_facts_and_preserves_agent_notes(self):
        with tempfile.TemporaryDirectory() as td:
            db, run_id = self._db_with_finding(td)
            resource = "plugin.php"
            record_artifact(
                db,
                run_id,
                "wordpress_history",
                "workspace/kb/wordpress/plugin-history/demo.json",
                json.dumps({
                    "plugin_slug": "demo",
                    "local_version": "1.2.3",
                    "collected_at": "2026-12-13T00:00:00Z",
                    "wordpress_org": {"active_installs": 1000},
                }),
                metadata={"resource": resource},
            )
            record_artifact(
                db,
                run_id,
                "workspace_file",
                "workspace/kb/wordpress/reportability.json",
                json.dumps({
                    "policy": {"source": "Patchstack", "checked_on": "2026-12-13"},
                    "global_facts": [
                        {"id": "G5_active_installs", "state": "UNKNOWN", "basis": "not checked"}
                    ],
                    "summary": {"eligible": 0, "needs_review": 1, "out_of_scope": 0},
                    "findings": [{
                        "finding_id": 1,
                        "verdict": "needs_review",
                        "ledger": {
                            "status": "static_confirmed",
                            "evidence_state": "evidence_present",
                            "evidence_present": True,
                            "exit_code": 0,
                        },
                        "missing_evidence": [],
                    }],
                }),
                metadata={"resource": resource, "agent_authored": True},
            )
            record_artifact(
                db,
                run_id,
                "workspace_file",
                "workspace/kb/wordpress/patchstack-triage.md",
                "patchstack model analysis",
                metadata={"resource": resource, "agent_authored": True},
            )
            record_artifact(
                db,
                run_id,
                "workspace_file",
                "workspace/review_packet-latest.md",
                "REPORTER_AGENT_NOTES_SENTINEL",
                metadata={"resource": resource, "agent_authored": True},
            )

            transcript = Path(td) / "transcript.jsonl"
            result = export_run_artifacts(db, run_id, "plugin.php", str(transcript))
            report = Path(result["sidecar_report"]).read_text(encoding="utf-8")

            self.assertIn("REPORTER_AGENT_NOTES_SENTINEL", report)
            self.assertIn("active_installs=1000", report)
            self.assertIn("wordpress_org_install_snapshot_ignored", report)
            self.assertIn("evidence_ledger_mismatch", report)
            self.assertTrue(Path(result["sidecar_agent_review_notes_1"]).exists())
            self.assertTrue(Path(result["sidecar_wordpress_patchstack_triage_1_json"]).exists())

    def test_non_reasoning_deepseek_omits_reasoning_effort(self):
        _, kwargs = get_llm_kwargs(
            model_id="deepseek/deepseek-v4.1-flash-1017",
            default_model="deepseek/deepseek-v4.1-flash-1017",
            default_reasoning_effort="medium",
            default_timeout=10,
        )
        self.assertNotIn("reasoning_effort", kwargs)

    def test_remote_history_is_not_treated_as_static_only(self):
        class RemoteStub:
            backend_name = "remote"

        remote_ctx = RunContext(jail_dir="/tmp", db_path="", sandbox=RemoteStub())
        token = current_run_context.set(remote_ctx)
        try:
            self.assertIsNone(_make_static_skip_before_agent_callback("history")())
        finally:
            current_run_context.reset(token)

        static_ctx = RunContext(jail_dir="/tmp", db_path="", sandbox=StaticOnlyEnvironment(target_path="/tmp"))
        token = current_run_context.set(static_ctx)
        try:
            self.assertIsNotNone(_make_static_skip_before_agent_callback("history")())
        finally:
            current_run_context.reset(token)


if __name__ == "__main__":
    unittest.main()
