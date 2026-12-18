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

"""Completion, scoped counters and task attribution without live agents."""

import asyncio
import contextlib
import io
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from core.budget import BudgetExceededError
from core.context import RunContext, current_run_context
from core.database import init_db, read_artifact, record_artifact, write_findings
from core.report_export import _run_timeline, _timeline_summary, _wordpress_coverage_summary, export_run_artifacts
from core.run_status import completion_summary
from core.transcript import TranscriptWriter


def coverage(units, resource="task"):
    return {"resource": resource, "payload": {"units": units}}


class CompletionCountsTest(unittest.TestCase):
    def test_historical_325_units_are_partial_even_with_successful_execution(self):
        units = [{"unit_id": str(i), "status": "not_started" if i < 302 else "reviewed_no_candidate"} for i in range(325)]
        summary = _wordpress_coverage_summary([coverage(units)])
        result = completion_summary([{"status": "reported"}] * 7, summary, "completed")
        self.assertEqual(result["execution_status"], "completed")
        self.assertEqual(result["audit_status"], "partial")
        self.assertEqual(result["coverage"]["pending_count"], 302)
        self.assertEqual(result["coverage"]["reviewed_count"], 23)
        self.assertEqual(result["finding_review"]["pending_count"], 7)
        self.assertAlmostEqual(result["coverage"]["reviewed_fraction"], 23 / 325)
        self.assertNotIn("resources", result["coverage"])

    def test_empty_and_unrecognized_data_are_not_complete(self):
        empty = _wordpress_coverage_summary([])
        self.assertEqual(completion_summary([], empty, "completed")["audit_status"], "unknown")
        self.assertIsNone(empty["reviewed_fraction"])
        invalid = _wordpress_coverage_summary([coverage([{"status": "unexpected"}, None, {"status": []}])])
        self.assertEqual(invalid["pending_count"], 3)
        self.assertEqual(invalid["status_counts"], {"unknown": 3})
        self.assertEqual(completion_summary([{"status": "unexpected"}], empty)["finding_review"]["unknown_status_count"], 1)

    def test_duplicates_count_once_and_conflicts_remain_pending(self):
        unit = {"unit_id": "same-unit", "status": "reviewed_no_candidate"}
        summary = _wordpress_coverage_summary([
            coverage([unit, {**unit, "rationale": "Same disposition, additional review notes"}]),
            coverage([unit], "other-task"),
        ])
        self.assertEqual(summary["unit_count"], 2)
        self.assertEqual(summary["resource_count"], 2)
        self.assertEqual(summary["duplicate_units"], 1)
        self.assertEqual(summary["status"], "complete")
        conflict = _wordpress_coverage_summary([coverage([unit, {**unit, "status": "not_started"}])])
        self.assertEqual(conflict["unit_count"], 1)
        self.assertEqual(conflict["pending_count"], 1)
        self.assertEqual(conflict["conflicting_units"], 1)

    def test_paused_execution_stays_partial_with_reviewed_units(self):
        summary = _wordpress_coverage_summary([coverage([{"status": "reviewed_candidate"}])])
        self.assertEqual(completion_summary([], summary, "paused")["audit_status"], "partial")
        self.assertEqual(completion_summary([], summary, "completed")["audit_status"], "complete")

    def test_legacy_unit_identity_uses_role_and_perspective(self):
        unit = {"entrypoint_id": "entry", "attacker_role": "guest", "perspective": "forward", "status": "not_started"}
        summary = _wordpress_coverage_summary([coverage([unit]), coverage([dict(unit)])])
        self.assertEqual(summary["unit_count"], 1)


class SerialAttributionTest(unittest.TestCase):
    def test_every_event_identifies_serial_task_and_pass(self):
        import main as M
        from google.genai import types

        class Runner:
            agent = None

            async def run_async(self, **kwargs):
                yield SimpleNamespace(
                    node_info=SimpleNamespace(path="workflow/runtime_check"), actions=None,
                    content=None, partial=False, error_code="TEST_ERROR", error_message="Synthetic transient error", usage_metadata=None,
                )
                yield SimpleNamespace(
                    node_info=SimpleNamespace(path="workflow/runtime_check"), actions=None,
                    content=types.Content(role="model", parts=[
                        types.Part.from_text(text="done"),
                        types.Part(function_call=types.FunctionCall(name="test_echo", args={})),
                        types.Part(function_response=types.FunctionResponse(name="test_echo", response={"result": "ok"})),
                    ]),
                    partial=False, error_code=None, usage_metadata=None,
                )

        with tempfile.TemporaryDirectory() as td:
            path = Path(td, "transcript.jsonl")
            writer = TranscriptWriter(path, run_id="run")
            for target, pass_index in (("/a/same.php", 1), ("/b/same.php", 1), ("/a/same.php", 2)):
                resource = target if pass_index == 1 else target + "#pass2"
                ctx = RunContext(jail_dir="/", db_path="", target_file=target, artifact_resource=resource, pass_index=pass_index)
                token = current_run_context.set(ctx)
                try:
                    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                        self.assertFalse(asyncio.run(M._drive_campaign(
                            Runner(), "s", None, None, filepath=target, run_id="run", db_path="",
                            status_map=None, budget_controller=None, transcript=writer,
                        )))
                finally:
                    current_run_context.reset(token)
            writer.close()
            rows, info = _run_timeline(str(path), "run")
            self.assertEqual(info["missing_campaign"], 0)
            self.assertEqual(info["missing_pass_index"], 0)
            self.assertTrue({"text", "tool_call", "tool_response", "error"}.issubset({r["type"] for r in rows}))
            self.assertEqual({(r["campaign"], r["pass_index"]) for r in rows}, {
                ("/a/same.php", 1), ("/b/same.php", 1), ("/a/same.php#pass2", 2),
            })
            summary = "\n".join(_timeline_summary(rows, info))
            self.assertIn("/b/same.php", summary)
            self.assertIn("/a/same.php#pass2", summary)


class PipelineCompletionTest(unittest.TestCase):
    def run_pipeline(self, *, pause_second=False):
        import main as M
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        root = Path(td.name).resolve()
        repo = root / "repo"
        repo.mkdir()
        (repo / "arithmetic.py").write_text("def add(a, b):\n    return a + b\n")
        db = str(root / "knowledge.db")
        init_db(db)
        saved = dict(M._SPEND_REPORT)
        self.addCleanup(lambda: (M._SPEND_REPORT.clear(), M._SPEND_REPORT.update(saved)))
        M._SPEND_REPORT.update({"nodes": ["stale-node"], "campaigns": {"old-run": {}}, "path": ""})
        original_export = M._export_run_report
        exported_after_aggregate = []

        async def fake_exec(_runner, _service, filepath, run_id, **kwargs):
            ctx = current_run_context.get()
            if pause_second and ctx.pass_index == 2:
                raise BudgetExceededError(trigger="token_budget", current_value=2, limit_value=1, run_id=run_id, details="synthetic pause")
            kwargs["budget_controller"].audit_code_reads += 1
            write_findings(db, filepath, [{"title": "Synthetic item", "description": "Review bookkeeping fixture", "line_numbers": [1], "severity": "LOW"}], run_id=run_id, status="reported")
            record_artifact(db, run_id, "wordpress_audit_coverage", "workspace/kb/wordpress/audit-coverage-fixture.json",
                            json.dumps({"units": [{"unit_id": str(i), "status": "reviewed_no_candidate" if i == 0 else "not_started"} for i in range(5)]}), metadata={"resource": filepath})
            return False

        async def aggregate(db_path, run_id, *args, **kwargs):
            record_artifact(db_path, run_id, "workspace_file", "workspace/post-run-marker.txt", "aggregate complete")

        def checked_export(db_path, run_id, *args, **kwargs):
            if pause_second:
                exported_after_aggregate.append(read_artifact(db_path, filepath="workspace/post-run-marker.txt", run_id=run_id))
            return original_export(db_path, run_id, *args, **kwargs)

        output = io.StringIO()
        with mock.patch.dict(os.environ, {"OPENAI_API_KEY": "dummy"}), \
             mock.patch.object(M, "execute_sub_task", side_effect=fake_exec), \
             mock.patch.object(M, "_export_run_report", side_effect=checked_export), \
             mock.patch("core.consolidator.consolidate_run_findings", new=mock.AsyncMock(return_value={})), \
             mock.patch("core.consolidator.synthesize_aggregate_report", side_effect=aggregate), \
             contextlib.redirect_stdout(output), contextlib.redirect_stderr(io.StringIO()):
            code = asyncio.run(M.pipeline(
                scan_target=str(repo), db_override=db, model_override="openai/nonexistent",
                api_base_override="http://127.0.0.1:9", sandbox_override="static-only",
                auto_configure=False, load_local=False, assume_yes=True, scan_mode_override="whole",
                no_memory=True, enable_replan=False, enable_compaction=False, enable_context_cache=False,
                passes=2 if pause_second else 1, passes_explicit=True,
                transcript_out=str(root / "transcript.jsonl"),
            ))
        report = json.loads((root / "run-completion.json").read_text())
        M.write_spend_report(str(root / "spend.json"), code)
        spend = json.loads((root / "spend.json").read_text())
        return code, report, spend, output.getvalue(), exported_after_aggregate

    def test_successful_process_reports_pending_review_and_coverage(self):
        code, report, spend, output, _ = self.run_pipeline()
        self.assertEqual(code, 0)
        self.assertEqual(report["execution_status"], "completed")
        self.assertEqual(report["audit_status"], "partial")
        self.assertEqual(report["coverage"]["pending_count"], 4)
        self.assertEqual(report["finding_review"]["pending_count"], 1)
        self.assertIn("awaiting review", output)
        self.assertEqual(spend["completion"], report)
        self.assertTrue(Path(spend["knowledge_db_path"]).is_absolute())
        self.assertTrue(Path(spend["sessions_db_path"]).is_absolute())
        self.assertTrue(Path(spend["transcript_path"]).is_absolute())
        self.assertEqual(spend["runtime_config"]["sandbox_type"], "static-only")
        self.assertFalse(spend["runtime_config"]["reset_configured"])
        self.assertIn("openai/nonexistent", spend["runtime_config"]["resolved_node_models"])
        self.assertNotIn("api_key", spend["runtime_config"])
        self.assertNotIn("reset_cmd", spend["runtime_config"]["sandbox_options"])
        self.assertNotIn("stale-node", spend["nodes"])
        self.assertTrue(all(c["target"] != "old-run" for c in spend["campaigns"]))

    def test_second_pass_pause_is_retained_and_export_follows_aggregate(self):
        code, report, spend, _, markers = self.run_pipeline(pause_second=True)
        self.assertEqual(code, 2)
        self.assertEqual(report["execution_status"], "paused")
        self.assertEqual(report["audit_status"], "partial")
        self.assertEqual([c["status"] for c in spend["campaigns"]], ["done", "paused"])
        self.assertTrue(spend["campaigns"][1]["target"].endswith("#pass2"))
        self.assertEqual(markers, ["aggregate complete"])


if __name__ == "__main__":
    unittest.main()
