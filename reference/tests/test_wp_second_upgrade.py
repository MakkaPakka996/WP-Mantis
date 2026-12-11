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
from core.database import init_db, read_finding_evidence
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
            self.assertEqual(rows[0]["evidence_state"], "evidence_absent")
            self.assertFalse(rows[0]["reproduced"])

    def test_deterministic_report_and_timeline_are_written(self):
        with tempfile.TemporaryDirectory() as td:
            db, run_id = self._db_with_finding(td)
            transcript = Path(td) / "transcript.jsonl"
            transcript.write_text(
                json.dumps({"node": "reproducer", "type": "error", "name": "RECOVERABLE", "text": "retry"}) + "\n",
                encoding="utf-8",
            )
            result = export_run_artifacts(db, run_id, "plugin.php", str(transcript))
            self.assertTrue(Path(result["sidecar_report"]).exists())
            self.assertTrue(Path(result["sidecar_timeline"]).exists())
            report = Path(result["sidecar_report"]).read_text(encoding="utf-8")
            self.assertIn("evidence_absent", report)
            self.assertIn("可恢复错误", report)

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
