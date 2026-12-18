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

"""Complete visible text remains available independently of bounded previews."""

import asyncio
import contextlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace as NS
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from core.context import RunContext, current_run_context
from core.database import init_db
from core.report_export import _run_timeline
from core.transcript import TranscriptWriter, event_transcript_rows, validate_full_text


def text_part(value, thought=False):
    return NS(text=value, thought=thought, function_call=None, function_response=None)


def event(*parts):
    return NS(author="runtime_check", partial=False, content=NS(parts=list(parts)))


class FullTextTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.path = self.root / "transcript.jsonl"
        self.writer = TranscriptWriter(self.path, run_id="run")
        self.addCleanup(self.writer.close)

    def rows(self, ev):
        return event_transcript_rows(ev, full_text_sink=self.writer.store_text)

    def test_unicode_round_trip_and_thoughts_are_not_archived(self):
        body = "普通长正文🌿" * 3000 + "FINAL_SENTINEL"
        rows = self.rows(event(text_part("PRIVATE_THOUGHT" * 4000, thought=True), text_part(body)))
        self.assertEqual(len(rows), 1)
        self.assertTrue(validate_full_text(rows[0], self.path))
        ref = rows[0]["full_text"]["text"]
        self.assertEqual((self.root / ref["path"]).read_text(), body)
        self.assertGreater(ref["bytes"], ref["chars"])
        self.assertNotIn("PRIVATE_THOUGHT", "".join(p.read_text() for p in self.writer.payloads.directory.iterdir()))

    def test_long_tool_arguments_and_responses_have_full_values(self):
        value = "tool-text " * 3000 + "END"
        ev = event(
            NS(text=None, thought=False, function_call=NS(name="example", args={"value": value}), function_response=None),
            NS(text=None, thought=False, function_call=None, function_response=NS(name="example", response={"result": value})),
        )
        rows = self.rows(ev)
        self.assertEqual([r["type"] for r in rows], ["tool_call", "tool_response"])
        self.assertTrue(all(validate_full_text(r, self.path) for r in rows))
        self.assertEqual((self.root / rows[1]["full_text"]["response"]["path"]).read_text(), value)

    def test_duplicate_content_and_resumed_writer_reuse_files(self):
        body = "same content " * 3000
        first = self.rows(event(text_part(body)))[0]
        self.writer.write([first])
        self.writer.close()
        resumed = TranscriptWriter(self.path, run_id="run")
        self.addCleanup(resumed.close)
        second = event_transcript_rows(event(text_part(body)), full_text_sink=resumed.store_text)[0]
        resumed.write([second])
        self.assertEqual(first["full_text"], second["full_text"])
        self.assertEqual(len(list(resumed.payloads.directory.glob("*.txt"))), 1)

    def test_error_payloads_are_redacted_before_archiving(self):
        body = "password=fixture-secret " + "detail " * 4000
        ev = event(text_part(body), NS(text=None, thought=False, function_call=NS(name="example", args={"token": "fixture-secret", "note": body}), function_response=None))
        ev.error_code = "EXAMPLE_ERROR"
        ev.error_message = body
        rows = self.rows(ev)
        self.assertTrue(validate_full_text(rows[0], self.path))
        contents = "".join(p.read_text() for p in self.writer.payloads.directory.glob("*.txt"))
        self.assertNotIn("fixture-secret", contents)
        self.assertIn("[REDACTED]", contents)

    def test_missing_or_corrupt_file_and_outside_path_fail_validation(self):
        row = self.rows(event(text_part("original text " * 2000)))[0]
        ref = row["full_text"]["text"]
        target = self.root / ref["path"]
        target.write_text("corrupt")
        self.assertFalse(validate_full_text(row, self.path))
        target.unlink()
        self.assertFalse(validate_full_text(row, self.path))
        ref["path"] = "../outside.txt"
        self.assertFalse(validate_full_text(row, self.path))

    def test_storage_failure_keeps_primary_log_writable(self):
        with mock.patch("core.transcript.os.replace", side_effect=OSError("disk unavailable")):
            rows = self.rows(event(text_part("long text " * 2000)))
        self.writer.write(rows)
        self.writer.write(self.rows(event(text_part("short message"))))
        self.assertEqual(self.writer.rows, 2)
        self.assertEqual(self.writer.write_error, "")
        self.assertEqual(self.writer.payloads.error, "OSError")
        self.assertFalse(validate_full_text(rows[0], self.path))

    def test_symlink_directory_is_not_followed(self):
        outside = self.root / "outside"
        outside.mkdir()
        self.writer.payloads.directory.symlink_to(outside, target_is_directory=True)
        rows = self.rows(event(text_part("long text " * 2000)))
        self.assertFalse(validate_full_text(rows[0], self.path))
        self.assertEqual(list(outside.iterdir()), [])

    def test_archiving_an_already_cut_value_does_not_restore_missing_text(self):
        row = self.rows(event(text_part("prefix " * 3000 + "... [clipped 100 chars]")))[0]
        self.assertTrue((self.root / row["full_text"]["text"]["path"]).exists())
        self.assertFalse(validate_full_text(row, self.path))

    def test_valid_reference_does_not_hide_a_different_legacy_cut(self):
        row = self.rows(event(text_part("ordinary text " * 2000)))[0]
        row["response"] = "legacy value... [clipped 100 chars]"
        self.assertFalse(validate_full_text(row, self.path))


class PipelineTextTest(unittest.TestCase):
    def test_long_stage_output_exports_complete_then_detects_missing_body(self):
        import main as M
        from google.genai import types
        body = "Runtime log content without attack logic. " * 800 + "FINAL_SENTINEL"

        class Runner:
            agent = None

            async def run_async(self, **kwargs):
                yield NS(
                    author="runtime_check", node_info=NS(path="workflow/runtime_check"),
                    content=types.Content(role="model", parts=[types.Part.from_text(text=body)]),
                    actions=None, partial=False, error_code=None, usage_metadata=None,
                )

        with tempfile.TemporaryDirectory() as td, mock.patch.dict(M._SPEND_REPORT, {}, clear=True):
            root = Path(td)
            db = str(root / "knowledge.db")
            init_db(db)
            path = root / "transcript.jsonl"
            writer = TranscriptWriter(path, run_id="run")
            ctx = RunContext(jail_dir=td, db_path=db, target_file="arithmetic.py")
            token = current_run_context.set(ctx)
            try:
                with contextlib.redirect_stdout(io.StringIO()):
                    self.assertFalse(asyncio.run(M._drive_campaign(
                        Runner(), "session", None, None, filepath="arithmetic.py", run_id="run", db_path=db,
                        status_map=None, budget_controller=None, transcript=writer,
                    )))
            finally:
                writer.close()
                current_run_context.reset(token)
            rows, info = _run_timeline(str(path), "run")
            self.assertEqual(info["clipped"], 2)
            self.assertEqual(info["recovered_clipped"], 2)
            self.assertEqual(info["unrecoverable_clipped"], 0)
            with mock.patch.dict(M._SPEND_REPORT, {"execution_status": "completed"}, clear=True), contextlib.redirect_stdout(io.StringIO()):
                M._export_run_report(db, "run", td, str(path), writer)
                self.assertEqual(M._SPEND_REPORT["report_export"]["status"], "complete")
                report = (root / "review-packet.md").read_text()
                self.assertIn("完整长文本", report)
                self.assertIn("[完整正文](transcript.jsonl.payloads/", report)
                manifest = json.loads((root / "transcript-payloads.json").read_text())
                self.assertTrue(all(item["verified"] for item in manifest))
                ref = next(r for r in rows if r["type"] == "text")["full_text"]["text"]
                (root / ref["path"]).unlink()
                with contextlib.redirect_stderr(io.StringIO()):
                    M._export_run_report(db, "run", td, str(path), writer)
                self.assertEqual(M._SPEND_REPORT["report_export"]["status"], "partial")

    def test_legacy_cut_has_no_implicit_recovery(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td, "old.jsonl")
            path.write_text(json.dumps({"type": "text", "text": "old... [clipped 100 chars]"}) + "\n")
            _, info = _run_timeline(str(path), "")
            self.assertEqual(info["recovered_clipped"], 0)
            self.assertEqual(info["unrecoverable_clipped"], 1)


if __name__ == "__main__":
    unittest.main()
