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

"""Diagnostic collection preserves evidence without executing a workflow."""

import json
import sqlite3
import sys
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from core.transcript import TranscriptWriter, capture_text, validate_full_text
from scripts import collect_run_artifacts as C


class CollectRunArtifactsTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.run = self.root / "run"
        self.run.mkdir()
        self.output = self.root / "package"
        patch = mock.patch.object(C, "source_version", return_value={"kind": "test checkout"})
        patch.start()
        self.addCleanup(patch.stop)
        (self.run / "spend-report.json").write_text(json.dumps({"run_id": "run-1"}))
        (self.run / "run-completion.json").write_text('{"execution_status":"completed"}')
        (self.run / "console.log").write_text("ordinary runtime log\n")
        with closing(TranscriptWriter(self.run / "transcript.jsonl", run_id="run-1")) as writer:
            writer.write([{"type": "text", "text": "recorded result"}])
        self.knowledge = self.run / "knowledge.db"
        with sqlite3.connect(self.knowledge) as conn:
            conn.executescript("CREATE TABLE findings(run_id TEXT, title TEXT);"
                               "INSERT INTO findings VALUES('run-1', 'this run'), ('other', 'unrelated');"
                               "CREATE TABLE global_history(note TEXT);"
                               "INSERT INTO global_history VALUES('do not export');")
        with sqlite3.connect(self.run / "sessions.db") as conn:
            conn.executescript("CREATE TABLE sessions(id TEXT, state TEXT);"
                               "CREATE TABLE events(session_id TEXT, event_data TEXT);")
            for session_id in ("session_run_run-1_abcdef", "session_run_run-10_abcdef", "prefix_run-1_suffix"):
                conn.execute("INSERT INTO sessions VALUES (?, 'state')", (session_id,))
                conn.execute("INSERT INTO events VALUES (?, 'event')", (session_id,))

    def test_scoped_snapshot_preserves_source_and_hashes(self):
        before = {p.name: C.digest(p) for p in self.run.iterdir() if p.is_file()}
        result = C.collect(self.run, self.output)
        self.assertEqual(result["collection_status"], "complete")
        self.assertEqual(result["missing_primary_files"], [])
        self.assertEqual(result["databases"]["knowledge"]["tables"]["findings"]["rows"], 1)
        self.assertEqual(result["databases"]["knowledge"]["omitted_tables"], ["global_history"])
        for table in result["databases"]["sessions"]["tables"].values():
            self.assertEqual(table["rows"], 1)
        self.assertEqual(before, {p.name: C.digest(p) for p in self.run.iterdir() if p.name in before})
        for entry in result["files"]:
            self.assertEqual(entry["sha256"], C.digest(self.output / entry["path"]))
        self.assertFalse(list(self.output.glob("*.db")))

    def test_long_text_survives_copy_and_missing_payload_is_partial(self):
        path = self.run / "transcript.jsonl"
        with closing(TranscriptWriter(path, run_id="run-1")) as writer:
            row = {"type": "text"}
            row["text"] = capture_text(row, "text", "可见正文" * 5000, 100, writer.store_text)
            writer.write([row])
        result = C.collect(self.run, self.output)
        copied = [json.loads(line) for line in (self.output / "transcript.jsonl").read_text().splitlines()]
        self.assertTrue(validate_full_text(copied[-1], self.output / "transcript.jsonl"))
        self.assertEqual(result["timeline"]["unrecoverable_clipped"], 0)
        for payload in (self.run / "transcript.jsonl.payloads").iterdir():
            payload.unlink()
        missing = C.collect(self.run, self.root / "missing")
        self.assertEqual(missing["collection_status"], "partial")
        self.assertGreater(missing["timeline"]["unrecoverable_clipped"], 0)

    def test_damaged_reports_and_interrupted_jsonl_remain_available(self):
        (self.run / "spend-report.json").write_text('{"run_id":')
        with (self.run / "transcript.jsonl").open("a") as stream:
            stream.write('{"interrupted"')
        result = C.collect(self.run, self.output)
        self.assertEqual(result["run_id"], "run-1")
        self.assertEqual(result["collection_status"], "partial")
        self.assertEqual(result["timeline"]["malformed"], 1)
        self.assertEqual((self.output / "spend-report.json").read_bytes(), (self.run / "spend-report.json").read_bytes())

    def test_missing_files_and_ambiguous_run_are_not_claimed_complete(self):
        (self.run / "spend-report.json").unlink()
        with closing(TranscriptWriter(self.run / "transcript.jsonl", run_id="other")) as writer:
            writer.write([{"type": "text", "text": "different run"}])
        result = C.collect(self.run, self.output)
        self.assertIsNone(result["run_id"])
        self.assertEqual(result["collection_status"], "partial")
        self.assertFalse(result["databases"])
        self.assertIn("spend-report.json or spend.json", result["missing_primary_files"])
        scoped = C.collect(self.run, self.root / "explicit", run_id="run-1")
        self.assertEqual(scoped["timeline"]["excluded"], 1)
        self.assertEqual(scoped["databases"]["knowledge"]["tables"]["findings"]["rows"], 1)

    def test_configuration_is_sanitized_without_changing_original_logs(self):
        workflow = self.root / "workflow.json"
        workflow.write_text(json.dumps({"config": {"api_key": "fixture-secret", "max_tokens": 123,
                                                    "sandbox": {"options": {"container": "wordpress-lab-wp"}}}}))
        workflow.with_name("workflow.local.json").write_text('{"config":{"password":"fixture-password"}}')
        result = C.collect(self.run, self.output, workflow=workflow)
        config = json.loads((self.output / "workflow-current.sanitized.json").read_text())["workflow"]["config"]
        self.assertEqual(config["api_key"], "[REDACTED]")
        self.assertEqual(config["password"], "[REDACTED]")
        self.assertEqual(config["max_tokens"], 123)
        self.assertEqual(result["collection_status"], "complete")
        self.assertEqual((self.run / "console.log").read_bytes(), (self.output / "console.log").read_bytes())
        unavailable = C.collect(self.run, self.root / "bad-config", workflow=self.root / "absent.json")
        self.assertEqual(unavailable["collection_status"], "partial")
        self.assertFalse((self.root / "bad-config" / "workflow-current.sanitized.json").exists())

    def test_symlinks_are_skipped_and_existing_output_is_never_overwritten(self):
        secret = self.root / "secret"
        secret.write_text("not a run artifact")
        (self.run / "errors.jsonl").symlink_to(secret)
        result = C.collect(self.run, self.output)
        self.assertEqual(result["collection_status"], "partial")
        self.assertFalse((self.output / "errors.jsonl").exists())
        manifest = (self.output / "manifest.json").read_bytes()
        with self.assertRaises(ValueError):
            C.collect(self.run, self.output)
        self.assertEqual(manifest, (self.output / "manifest.json").read_bytes())

    def test_docker_operation_is_only_filtered_inspect(self):
        inspected = {"name": "/wordpress-lab-wp", "image": "sha256:fixture", "running": True, "mounts": []}
        with mock.patch.object(C.subprocess, "run", return_value=SimpleNamespace(returncode=0, stdout=json.dumps(inspected))) as execute:
            C.collect(self.run, self.output, container="wordpress-lab-wp")
        command = execute.call_args.args[0]
        self.assertEqual(command[:3], ["docker", "inspect", "--format"])
        self.assertEqual(command[-1], "wordpress-lab-wp")
        self.assertNotIn(".Config.Env", command[3])
        with self.assertRaises(ValueError):
            C.collect(self.run, self.root / "invalid", container="name; arbitrary command")
        self.assertFalse((self.root / "invalid").exists())

    def test_wal_snapshot_includes_committed_rows_without_checkpointing(self):
        with sqlite3.connect(self.knowledge) as writer:
            writer.execute("PRAGMA journal_mode=WAL")
            writer.execute("PRAGMA wal_autocheckpoint=0")
            writer.execute("INSERT INTO findings VALUES ('run-1', 'committed in WAL')")
            writer.commit()
            before = C.digest(self.knowledge)
            wal = C.digest(Path(str(self.knowledge) + "-wal"))
            result = C.collect(self.run, self.output)
            self.assertEqual(result["databases"]["knowledge"]["tables"]["findings"]["rows"], 2)
            self.assertEqual(C.digest(self.knowledge), before)
            self.assertEqual(C.digest(Path(str(self.knowledge) + "-wal")), wal)


if __name__ == "__main__":
    unittest.main()
