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

"""An empty STOP turn is retried like a 429, and charged like the call it was.

ADK reports a non-streaming turn that finishes with STOP and no parts as
MODEL_RETURNED_NO_CONTENT and the campaign is marked failed over one empty
sample. The model layer now catches that turn before ADK sees it, meters its
usage against the run budget, and sends it back through the same backoff
loop as a rate limit. Past the patience window the empty turn is passed on
as a harness note. The workflow remains incomplete and exits with a failure.
"""

from __future__ import annotations

import asyncio
import contextlib
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

_REF_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_REF_ROOT))

from google.adk.models.lite_llm import LiteLlm  # noqa: E402
from google.adk.models.llm_request import LlmRequest  # noqa: E402
from google.adk.models.llm_response import LlmResponse  # noqa: E402
from google.genai import types  # noqa: E402

from core.budget import BudgetConfig, BudgetController, BudgetExceededError  # noqa: E402
from core import config as C  # noqa: E402
from core.config import (  # noqa: E402
    MALFORMED_TOOL_CALL_FINAL_TEXT,
    MantisEmptyResponseError,
    ResilientLiteLlm,
    is_empty_stop_response,
    is_retryable_llm_error,
)
from core.context import RunContext, current_run_context  # noqa: E402

_FAST = {
    "MANTIS_LLM_RETRY_INITIAL_DELAY": "0",
    "MANTIS_LLM_MIN_OFFSET": "0",
    "MANTIS_LLM_RETRY_MAX_DELAY": "0",
    "MANTIS_LLM_MAX_PATIENCE_SECONDS": "60",
}


def _usage(total: int) -> types.GenerateContentResponseUsageMetadata:
    return types.GenerateContentResponseUsageMetadata(
        prompt_token_count=total - 1, candidates_token_count=1, total_token_count=total,
    )


def empty(total: int = 1000) -> LlmResponse:
    """What ADK's litellm adapter builds from a choice with no message."""
    return LlmResponse(
        content=types.Content(role="model", parts=[]),
        finish_reason=types.FinishReason.STOP,
        usage_metadata=_usage(total),
    )


def good(text: str = "done", total: int = 500, partial: bool = False) -> LlmResponse:
    return LlmResponse(
        content=types.Content(role="model", parts=[types.Part.from_text(text=text)]),
        finish_reason=types.FinishReason.STOP,
        partial=partial,
        usage_metadata=_usage(total),
    )


def malformed_tool_call(total: int = 800) -> LlmResponse:
    return LlmResponse(
        content=types.Content(role="model", parts=[]),
        finish_reason="MALFORMED_FUNCTION_CALL",
        usage_metadata=_usage(total),
    )


class ScriptedUpstream:
    """Stands in for LiteLlm.generate_content_async: one scripted response
    list per call, in order."""

    def __init__(self, calls):
        self.calls = [list(c) for c in calls]
        self.seen = []

    def __call__(self):
        async def generate_content_async(_self, llm_request, stream=False):
            self.seen.append(stream)
            for response in self.calls.pop(0):
                if isinstance(response, Exception):
                    raise response  # a failure part-way through a streamed turn
                yield response
        return generate_content_async


class EmptyTurnRetryTest(unittest.TestCase):
    def setUp(self):
        self.env = mock.patch.dict(os.environ, _FAST)
        self.env.start()
        self.addCleanup(self.env.stop)
        self.llm = ResilientLiteLlm(model="openai/fake")
        self.request = LlmRequest(
            model="openai/fake",
            contents=[types.Content(role="user", parts=[types.Part.from_text(text="look at this")])],
        )

    def with_budget(self, max_tokens=0):
        controller = BudgetController(BudgetConfig(max_tokens=max_tokens), run_id="r")
        token = current_run_context.set(RunContext(jail_dir="", db_path="", budget_controller=controller))
        self.addCleanup(current_run_context.reset, token)
        return controller

    def run_turn(self, upstream, stream=False):
        async def go():
            out = []
            async for r in self.llm.generate_content_async(self.request, stream=stream):
                out.append(r)
            return out

        err = io.StringIO()
        with mock.patch.object(LiteLlm, "generate_content_async", upstream()), contextlib.redirect_stderr(err):
            return asyncio.run(go()), err.getvalue()

    def test_the_condition_is_adk_s(self):
        self.assertTrue(is_empty_stop_response(empty()))
        self.assertTrue(is_empty_stop_response(LlmResponse(finish_reason=types.FinishReason.STOP)))
        self.assertFalse(is_empty_stop_response(good()))
        self.assertFalse(is_empty_stop_response(good(partial=True)))
        blocked = empty()
        blocked.finish_reason = types.FinishReason.SAFETY
        self.assertFalse(is_empty_stop_response(blocked), "a different finish reason is a different problem")
        errored = empty()
        errored.error_code = "SOMETHING"
        self.assertFalse(is_empty_stop_response(errored))
        self.assertTrue(is_retryable_llm_error(MantisEmptyResponseError("x")))

    def test_an_empty_turn_is_retried_and_charged(self):
        controller = self.with_budget()
        upstream = ScriptedUpstream([[empty(1000)], [empty(1000)], [good()]])
        out, err = self.run_turn(upstream)
        self.assertEqual([r.content.parts[0].text for r in out], ["done"])
        self.assertEqual(len(upstream.seen), 3, "two empty turns, one answer")
        self.assertEqual(controller.accumulated_tokens, 2000, "both empty turns were billed, so both are charged")
        self.assertEqual(controller.llm_calls, 2)
        self.assertEqual(err.count("[LLM RETRY]"), 2)
        self.assertIn("returned no content", err)
        self.assertNotIn("stage marked incomplete", err)
        # The first retry re-sends the request as it was; from the second
        # empty turn it carries the nudge, appended, once.
        nudges = [p.text for c in self.request.contents for p in (c.parts or []) if p.text == C.EMPTY_TURN_NUDGE]
        self.assertEqual(len(nudges), 1)
        self.assertEqual(self.request.contents[0].parts[0].text, "look at this", "the prefix is untouched")

    def test_out_of_patience_ends_the_stage_with_a_note(self):
        """Measured: a model that ended its turn silently after saving its
        findings had its campaign marked failed and re-run on every resume.
        ADK sees a final harness response, while the run ledger marks the
        stage incomplete instead of declaring the campaign complete."""
        self.with_budget()
        ctx = current_run_context.get()
        ctx.active_node = "threat_modeler"
        with mock.patch.dict(os.environ, {"MANTIS_LLM_MAX_PATIENCE_SECONDS": "0"}):
            upstream = ScriptedUpstream([[empty()], [good()]])
            out, err = self.run_turn(upstream)
        self.assertEqual(len(upstream.seen), 1, "no patience, no retry")
        self.assertEqual(len(out), 1)
        self.assertFalse(is_empty_stop_response(out[0]), "ADK gets a completed turn, not MODEL_RETURNED_NO_CONTENT")
        self.assertEqual(out[0].content.parts[0].text, C.EMPTY_TURN_FINAL_TEXT)
        self.assertIsNone(getattr(out[0], "error_code", None))
        self.assertIn("stage marked incomplete", err)
        self.assertTrue(ctx.stage_incomplete_reasons["threat_modeler"])

    def test_a_verdict_stage_ends_on_its_fail_closed_verdict(self):
        from core.schemas import ReproVerdict

        self.with_budget()
        self.request.append_tools([__import__("google.adk.tools.set_model_response_tool", fromlist=["SetModelResponseTool"]).SetModelResponseTool(ReproVerdict)])
        with mock.patch.dict(os.environ, {"MANTIS_LLM_MAX_PATIENCE_SECONDS": "0"}):
            upstream = ScriptedUpstream([[empty()], [good()]])
            out, _err = self.run_turn(upstream)
        text = out[0].content.parts[0].text
        self.assertIn('"route": "failed_repro"', text, "the sanitizer's fail-closed verdict, as before")

    def test_a_request_the_model_keeps_answering_with_nothing_ends_before_patience_runs_out(self):
        # Patience is an hour; the cap on empty turns per request is what ends this.
        controller = self.with_budget()
        with mock.patch.dict(os.environ, {"MANTIS_LLM_MAX_PATIENCE_SECONDS": "3600",
                                          "MANTIS_LLM_EMPTY_TURN_MAX_ATTEMPTS": "3"}):
            upstream = ScriptedUpstream([[empty(1000)], [empty(1000)], [empty(1000)], [good()]])
            out, err = self.run_turn(upstream)
        self.assertEqual(len(upstream.seen), 3, "three empty turns, then the stage ends")
        self.assertEqual(out[0].content.parts[0].text, C.EMPTY_TURN_FINAL_TEXT)
        self.assertIn("3 empty turn(s) in a row on this request (cap 3); stage marked incomplete", err)
        self.assertEqual(controller.accumulated_tokens, 3000, "every empty turn was billed, so every one is charged")
        self.assertEqual(err.count("[LLM RETRY] Transient error"), 2, "two backoffs, not three")
        self.assertEqual(controller.spend_snapshot()["requests"]["empty_turn_ends"], 1)

    def test_the_default_cap_is_small_enough_to_matter(self):
        from core.config import DEFAULT_EMPTY_TURN_MAX_ATTEMPTS
        self.assertLessEqual(DEFAULT_EMPTY_TURN_MAX_ATTEMPTS, 10)
        self.assertGreaterEqual(DEFAULT_EMPTY_TURN_MAX_ATTEMPTS, 3, "a single empty turn is still transient")

    def test_the_budget_ceiling_stops_the_retries(self):
        controller = self.with_budget(max_tokens=1500)
        upstream = ScriptedUpstream([[empty(1000)], [empty(1000)], [good()]])
        with self.assertRaises(BudgetExceededError):
            self.run_turn(upstream)
        self.assertEqual(len(upstream.seen), 2, "the second empty turn crossed the ceiling")
        self.assertEqual(controller.accumulated_tokens, 2000)

    def test_no_budget_in_context_still_retries(self):
        upstream = ScriptedUpstream([[empty()], [good()]])
        out, _err = self.run_turn(upstream)
        self.assertEqual(len(out), 1)
        self.assertEqual(len(upstream.seen), 2)

    def test_malformed_tool_call_retries_once_as_non_streaming_and_recovers(self):
        ctx = RunContext(jail_dir="", db_path="", active_node="planner")
        token = current_run_context.set(ctx)
        try:
            upstream = ScriptedUpstream([[malformed_tool_call()], [good()]])
            out, _err = self.run_turn(upstream, stream=True)
            self.assertEqual([r.content.parts[0].text for r in out], ["done"])
            self.assertEqual(upstream.seen, [True, False])
            self.assertEqual(ctx.stage_incomplete_reasons.get("planner", []), [])
        finally:
            current_run_context.reset(token)

    def test_thought_only_stop_before_malformed_tool_call_gets_bounded_repair(self):
        """A provider may emit an empty thought-only STOP before reporting
        that the same streamed turn's tool-call arguments were malformed.
        The empty fragment must not be committed to ADK as a completed turn,
        or it prevents the existing bounded non-stream retry from running."""
        ctx = RunContext(jail_dir="", db_path="", active_node="threat_modeler")
        controller = BudgetController(BudgetConfig(), run_id="r")
        ctx.budget_controller = controller
        token = current_run_context.set(ctx)
        try:
            thought_only_stop = LlmResponse(
                content=types.Content(
                    role="model", parts=[types.Part(text="Analyzing", thought=True)]
                ),
                finish_reason=types.FinishReason.STOP,
                usage_metadata=_usage(300),
            )
            upstream = ScriptedUpstream([
                [thought_only_stop, malformed_tool_call(800)],
                [malformed_tool_call(800)],
                [good("stage recovered")],
            ])
            out, _err = self.run_turn(upstream, stream=True)
            self.assertEqual(upstream.seen, [True, False, False])
            self.assertEqual([r.content.parts[0].text for r in out], ["stage recovered"])
            self.assertEqual(ctx.stage_incomplete_reasons.get("threat_modeler", []), [])
            self.assertEqual(controller.accumulated_tokens, 1900)
        finally:
            current_run_context.reset(token)

    def test_repeated_malformed_tool_call_marks_stage_incomplete(self):
        ctx = RunContext(jail_dir="", db_path="", active_node="architect")
        token = current_run_context.set(ctx)
        try:
            upstream = ScriptedUpstream([
                [malformed_tool_call()],
                [malformed_tool_call()],
                [malformed_tool_call()],
            ])
            out, _err = self.run_turn(upstream, stream=True)
            self.assertEqual(upstream.seen, [True, False, False])
            self.assertTrue(ctx.stage_incomplete_reasons["architect"])
            reason = ctx.stage_incomplete_reasons["architect"][0]
            self.assertIn("malformed function-call arguments", reason)
            self.assertIn("2 bounded non-stream retries", reason)
            self.assertEqual(len(out), 1)
            self.assertEqual(out[0].content.parts[0].text, MALFORMED_TOOL_CALL_FINAL_TEXT)
            self.assertIsNone(getattr(out[0], "error_code", None))
        finally:
            current_run_context.reset(token)

    def test_exhausted_malformed_call_routes_verdict_and_keeps_incomplete_marker(self):
        from core.schemas import ReviewVerdict

        ctx = RunContext(jail_dir="", db_path="", active_node="reviewer")
        token = current_run_context.set(ctx)
        try:
            self.request.append_tools([
                __import__(
                    "google.adk.tools.set_model_response_tool",
                    fromlist=["SetModelResponseTool"],
                ).SetModelResponseTool(ReviewVerdict)
            ])
            upstream = ScriptedUpstream([
                [malformed_tool_call()],
                [malformed_tool_call()],
                [malformed_tool_call()],
            ])
            out, _err = self.run_turn(upstream, stream=True)
            self.assertEqual(upstream.seen, [True, False, False])
            self.assertEqual(len(out), 1)
            self.assertIn('"route": "false_positive"', out[0].content.parts[0].text)
            self.assertTrue(ctx.stage_incomplete_reasons["reviewer"])
        finally:
            current_run_context.reset(token)

    def test_streaming_is_left_alone(self):
        self.with_budget()
        final = LlmResponse(content=types.Content(role="model", parts=[]), finish_reason=types.FinishReason.STOP)
        upstream = ScriptedUpstream([[good("chunk", partial=True), final]])
        out, err = self.run_turn(upstream, stream=True)
        self.assertEqual(len(out), 2, "a finish-only chunk after streamed content is normal")
        self.assertEqual(len(upstream.seen), 1)
        self.assertNotIn("[LLM RETRY]", err)

    def test_a_streamed_turn_that_is_empty_throughout_is_an_empty_turn(self):
        # Production streams. ADK ends a streamed turn with one final,
        # non-partial response; when nothing at all was produced, that final
        # is the same empty STOP the unstreamed path retries, and it is
        # retried the same way.
        controller = self.with_budget()
        upstream = ScriptedUpstream([[empty(1000)], [good("chunk", partial=True), good("done")]])
        out, err = self.run_turn(upstream, stream=True)
        self.assertEqual([r.content.parts[0].text for r in out], ["chunk", "done"])
        self.assertEqual(len(upstream.seen), 2, "one empty streamed turn, then the answer")
        self.assertEqual(controller.accumulated_tokens, 1000, "the empty turn was billed, so charged")
        self.assertEqual(err.count("[LLM RETRY]"), 1)

    def test_a_streamed_turn_of_thoughts_with_no_answer_is_an_empty_turn(self):
        """Measured: a researcher streamed its reasoning for a whole turn and
        ended without a tool call or a word of text. ADK calls that
        MODEL_RETURNED_NO_CONTENT (thought-only parts) and failed the stage;
        it is the empty turn the unstreamed path already retries."""
        controller = self.with_budget()
        thought = lambda text: LlmResponse(  # noqa: E731
            content=types.Content(role="model", parts=[types.Part(text=text, thought=True)]), partial=True)
        thoughts_only_final = LlmResponse(
            content=types.Content(role="model", parts=[types.Part(text="Analyzing...", thought=True)]),
            finish_reason=types.FinishReason.STOP, usage_metadata=_usage(2000),
        )
        upstream = ScriptedUpstream([
            [thought("Analyzing"), thought(" findings"), thoughts_only_final],
            [thought("Reporting"), good("report")],
        ])
        out, err = self.run_turn(upstream, stream=True)
        self.assertEqual(out[-1].content.parts[0].text, "report")
        self.assertEqual(len(upstream.seen), 2, "the thought-only turn was retried")
        self.assertEqual(controller.accumulated_tokens, 2000, "and charged")
        self.assertIn("[LLM RETRY]", err)
        self.assertTrue(all(not is_empty_stop_response(r) for r in out),
                        "nothing ADK would flag reaches it")

    def test_a_thought_only_final_followed_by_a_tool_call_is_not_an_empty_turn(self):
        # An aggregator may emit a thought-only final ahead of the tool call
        # that ends the turn. The final is held until the stream shows what
        # follows, then passed on as it came.
        self.with_budget()
        thoughts_final = LlmResponse(
            content=types.Content(role="model", parts=[types.Part(text="Thinking", thought=True)]),
            finish_reason=types.FinishReason.STOP,
        )
        call = LlmResponse(content=types.Content(role="model", parts=[
            types.Part(function_call=types.FunctionCall(name="read_file", args={"filepath": "a.py"}))]))
        upstream = ScriptedUpstream([[thoughts_final, call]])
        out, err = self.run_turn(upstream, stream=True)
        self.assertEqual(len(out), 2, "both passed on, in order")
        self.assertIsNotNone(out[1].content.parts[0].function_call)
        self.assertEqual(len(upstream.seen), 1)
        self.assertNotIn("[LLM RETRY]", err)

    def test_a_stream_cut_after_its_first_chunk_is_retried_as_a_whole_turn(self):
        # The client layer refuses to splice two samplings; the model layer
        # may re-issue the turn because the chunks it forwarded were partial
        # events, which ADK does not persist.
        self.with_budget()
        self.assertTrue(is_retryable_llm_error(C.MantisStreamInterruptedError("cut", chunks_yielded=3)))
        cut = C.MantisStreamInterruptedError("stream interrupted after 3 chunk(s)", chunks_yielded=3)
        upstream = ScriptedUpstream([[good("chu", partial=True), cut], [good("chunk", partial=True), good("done")]])
        out, err = self.run_turn(upstream, stream=True)
        self.assertEqual([r.content.parts[0].text for r in out][-2:], ["chunk", "done"])
        self.assertEqual(len(upstream.seen), 2)
        self.assertIn("[LLM RETRY]", err)

    def test_a_zero_chunk_stream_is_retried_as_an_empty_turn(self):
        """A saturated endpoint closing an SSE stream with zero chunks is retried
        instead of silently ending the model turn with 0 tokens."""
        self.with_budget()
        upstream = ScriptedUpstream([[], [good("chunk", partial=True), good("done")]])
        out, err = self.run_turn(upstream, stream=True)
        self.assertEqual([r.content.parts[0].text for r in out], ["chunk", "done"])
        self.assertEqual(len(upstream.seen), 2)
        self.assertIn("[LLM RETRY]", err)


class StageCompletionTest(unittest.TestCase):
    """Completion is tracked even when transcript export is disabled."""

    def drive(self, *, incomplete=False, transcript=False, recover=False, interrupt=False):
        import main as M

        ctx = RunContext(jail_dir="", db_path="")
        rows = []
        writer = SimpleNamespace(write=lambda batch: rows.extend(batch)) if transcript else None

        def event(node, error=None):
            return SimpleNamespace(
                node_info=SimpleNamespace(path="workflow/" + node),
                content=types.Content(role="model", parts=[types.Part.from_text(text="done")]),
                partial=False, actions=None, error_code=error, usage_metadata=None,
            )

        class Runner:
            agent = None

            async def run_async(self, **kwargs):
                if incomplete:
                    ctx.stage_incomplete_reasons["planner"] = ["No usable model output"]
                yield event("planner", error="MODEL_RETURNED_NO_CONTENT" if recover else None)
                if recover:
                    yield event("planner")
                if interrupt:
                    raise RuntimeError("Test workflow interruption")
                yield event("reporter")

        token = current_run_context.set(ctx)
        try:
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                task = M._drive_campaign(
                    Runner(), "s", None, None, filepath="a.py", run_id="r", db_path="",
                    status_map=None, budget_controller=None, transcript=writer,
                )
                if interrupt:
                    with self.assertRaisesRegex(RuntimeError, "Test workflow interruption"):
                        asyncio.run(task)
                    failed = True
                else:
                    failed = asyncio.run(task)
        finally:
            current_run_context.reset(token)
        return failed, ctx, rows

    def test_incomplete_stage_fails_without_transcript(self):
        failed, ctx, _ = self.drive(incomplete=True)
        self.assertTrue(failed)
        self.assertEqual(ctx.incomplete_stages, ["planner"])
        self.assertEqual(ctx.stage_incomplete_reasons["planner"], [])

    def test_later_completed_stage_preserves_earlier_gap(self):
        failed, ctx, rows = self.drive(incomplete=True, transcript=True)
        self.assertTrue(failed)
        exits = {row["node"]: row["completion"] for row in rows if row["type"] == "stage_exit"}
        self.assertEqual(exits, {"planner": "incomplete", "reporter": "completed"})
        self.assertTrue(all(row["completion"] == "running" for row in rows if row["type"] == "stage_enter"))
        self.assertEqual(ctx.incomplete_stages, ["planner"])

    def test_successful_workflow_has_no_completion_gaps(self):
        failed, ctx, _ = self.drive()
        self.assertFalse(failed)
        self.assertEqual(ctx.incomplete_stages, [])

    def test_error_recovered_in_same_visit_does_not_fail_workflow(self):
        failed, ctx, rows = self.drive(recover=True, transcript=True)
        self.assertFalse(failed)
        self.assertEqual(ctx.incomplete_stages, [])
        exits = [row for row in rows if row["type"] == "stage_exit"]
        self.assertTrue(all(row["completion"] == "completed" for row in exits))

    def test_interruption_keeps_exception_and_marks_last_stage_incomplete(self):
        _, ctx, rows = self.drive(interrupt=True, transcript=True)
        self.assertEqual(ctx.incomplete_stages, ["planner"])
        exit_row = next(row for row in rows if row["type"] == "stage_exit")
        self.assertEqual(exit_row["completion"], "incomplete")
        self.assertIn("interrupted", exit_row["incomplete_reasons"][0])

    def test_legacy_stage_exit_has_unknown_completion(self):
        from core.report_export import _run_timeline, _timeline_summary

        with tempfile.TemporaryDirectory() as td:
            path = Path(td, "legacy.jsonl")
            path.write_text(json.dumps({
                "run_id": "r", "type": "stage_exit", "node": "planner", "stage_id": "old-visit",
            }) + "\n")
            timeline, info = _run_timeline(str(path), "r")
        summary = "\n".join(_timeline_summary(timeline, info))
        self.assertIn("| unknown |", summary)
        self.assertNotIn("| completed |", summary)


class _EmptyTurnServer:
    """An OpenAI-compatible endpoint whose every answer is an empty STOP turn
    billed at 1000 tokens. What the bug report's model did, on demand."""

    def __init__(self):
        import threading
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

        server = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_a):
                pass

            def do_POST(self):
                raw = self.rfile.read(int(self.headers.get("Content-Length", 0)))
                server.requests += 1
                try:
                    wants_stream = bool(json.loads(raw or b"{}").get("stream"))
                except ValueError:
                    wants_stream = False
                server.streamed += int(wants_stream)
                usage = {"prompt_tokens": 999, "completion_tokens": 1, "total_tokens": 1000}
                if wants_stream:
                    # The streamed shape of the same empty turn: one chunk with
                    # an empty delta and finish_reason, then the usage chunk
                    # include_usage asks for, then the terminator.
                    chunks = [
                        {"id": "x", "object": "chat.completion.chunk", "created": 0, "model": "fake",
                         "choices": [{"index": 0, "delta": {"role": "assistant", "content": ""}, "finish_reason": "stop"}]},
                        {"id": "x", "object": "chat.completion.chunk", "created": 0, "model": "fake",
                         "choices": [], "usage": usage},
                    ]
                    body = "".join(f"data: {json.dumps(c)}\n\n" for c in chunks).encode() + b"data: [DONE]\n\n"
                    self.send_response(200)
                    self.send_header("Content-Type", "text/event-stream")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                body = json.dumps({
                    "id": "x", "object": "chat.completion", "created": 0, "model": "fake",
                    "choices": [{"index": 0, "message": {"role": "assistant", "content": ""}, "finish_reason": "stop"}],
                    "usage": usage,
                }).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        self.requests = 0
        self.streamed = 0
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.httpd.server_address[1]}"
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

    def close(self):
        self.httpd.shutdown()
        self.httpd.server_close()


class EndToEndTest(unittest.TestCase):
    """Through ADK, litellm and HTTP: what the pipeline does with a model
    that never says anything."""

    def setUp(self):
        self.server = _EmptyTurnServer()
        self.addCleanup(self.server.close)
        self.tmp = tempfile.mkdtemp(prefix="mantis_empty_e2e_")
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.repo = os.path.realpath(os.path.join(self.tmp, "repo"))
        os.makedirs(self.repo)
        self.target = os.path.join(self.repo, "a.py")
        Path(self.target).write_text("def a():\n    return 1\n")
        self.db = os.path.join(self.tmp, "m.db")

    def run_main(self, patience, *extra):
        env = {k: v for k, v in os.environ.items() if k != "GEMINI_API_KEY"}
        env.update(_FAST)
        env.update({
            "OPENAI_API_KEY": "dummy", "LLM_TIMEOUT": "10",
            "MANTIS_LLM_MAX_PATIENCE_SECONDS": str(patience),
            "MANTIS_LLM_RETRY_INITIAL_DELAY": "0.2", "MANTIS_LLM_MIN_OFFSET": "0.2", "MANTIS_LLM_RETRY_MAX_DELAY": "0.5",
        })
        proc = subprocess.run(
            [sys.executable, str(_REF_ROOT / "main.py"), self.repo, "--scan-mode", "file-by-file", "--yes",
             "--sandbox", "static-only", "--model", "openai/fake", "--api-base", self.server.url,
             "--max-llm-calls", "30", "--db", self.db, *extra],
            capture_output=True, text=True, timeout=300, env=env, cwd=str(_REF_ROOT))
        return proc.returncode, proc.stdout + proc.stderr

    def ledger(self):
        import sqlite3

        if not os.path.exists(self.db):
            return []
        conn = sqlite3.connect(self.db)
        try:
            return conn.execute("SELECT tokens, llm_calls, metadata_json FROM campaign_spend").fetchall()
        except sqlite3.OperationalError:
            return []
        finally:
            conn.close()

    def test_past_patience_the_campaign_fails_and_every_turn_is_charged(self):
        """A model that answers every prompt with nothing: the stages end on
        an incomplete harness note, ADK receives no MODEL_RETURNED_NO_CONTENT,
        but the audit report must not claim that those stages finished. No code
        is credited as examined, since no source was read."""
        transcript_path = os.path.join(self.tmp, "transcript.jsonl")
        spend_path = os.path.join(self.tmp, "spend.json")
        sarif_path = os.path.join(self.tmp, "results.sarif")
        wf = json.loads(Path(_REF_ROOT, "workflow.json").read_text())
        wf["config"]["sarif_output"] = sarif_path
        wf_path = os.path.join(self.tmp, "wf.json")
        Path(wf_path).write_text(json.dumps(wf))
        code, out = self.run_main(
            2, "--workflow", wf_path, "--transcript-out", transcript_path, "--spend-report", spend_path,
        )
        self.assertIn("[MantisEmptyResponseError: The model returned no content", out)
        self.assertIn("stage marked incomplete", out)
        self.assertIn("INCOMPLETE: the model returned no usable content", out)
        self.assertNotIn("[EVENT ERROR MODEL_RETURNED_NO_CONTENT]", out, "a completed turn, not an error event")
        self.assertNotIn("BUDGET PAUSE", out)
        self.assertEqual(code, 1, out[-2000:])
        self.assertIn("[WORKFLOW INCOMPLETE]", out)
        self.assertNotIn("Pipeline Execution Completed", out)
        rows = self.ledger()
        self.assertEqual(len(rows), 1, out[-2000:])
        tokens, calls, meta = rows[0]
        parsed_meta = json.loads(meta)
        self.assertTrue(parsed_meta.get("failed"), "a stage with no usable output is a workflow failure")
        self.assertTrue(parsed_meta.get("unexamined"))
        self.assertTrue({"explorer", "researcher"}.issubset(parsed_meta["incomplete_stages"]))
        spend = json.loads(Path(spend_path).read_text())
        self.assertEqual(spend["exit_code"], 1)
        self.assertEqual(spend["campaigns"][0]["status"], "incomplete")
        self.assertEqual(spend["campaigns"][0]["incomplete_stages"], parsed_meta["incomplete_stages"])
        sarif = json.loads(Path(sarif_path).read_text())
        self.assertTrue(sarif["runs"][0]["properties"]["partial"])
        summary = Path(self.tmp, "review-packet.md").read_text().split("## 状态来源")[0]
        self.assertIn("完成状态", summary)
        self.assertIn("| incomplete |", summary)
        import sqlite3
        with sqlite3.connect(self.db) as conn:
            run_meta = json.loads(conn.execute("SELECT metadata_json FROM runs").fetchone()[0])
        self.assertFalse(run_meta.get("finalized", False))
        from core.cost import uncovered_files
        self.assertEqual(uncovered_files(self.db, [self.target]), [self.target],
                         "unexamined campaign does not stamp target as covered for future auto runs")
        self.assertGreater(self.server.requests, 6, "retried, not just passed on")
        self.assertEqual(self.server.streamed, self.server.requests, "the default path streams every turn")
        self.assertEqual((tokens, calls), (1000 * self.server.requests, self.server.requests),
                         "every request the server saw is on the ledger: swallowed turns charged, none twice")
        self.assertIn("stage(s) ended on empty model turns", out)
        with open(transcript_path, encoding="utf-8") as handle:
            transcript_rows = [json.loads(line) for line in handle if line.strip()]
        incomplete_exits = {
            row.get("node") for row in transcript_rows
            if row.get("type") == "stage_exit" and row.get("completion") == "incomplete"
        }
        self.assertTrue({"explorer", "researcher"}.issubset(incomplete_exits), incomplete_exits)

    def test_empty_model_fails_without_transcript_export(self):
        spend_path = os.path.join(self.tmp, "spend.json")
        code, out = self.run_main(2, "--spend-report", spend_path)
        self.assertEqual(code, 1, out[-2000:])
        self.assertIn("[WORKFLOW INCOMPLETE]", out)
        spend = json.loads(Path(spend_path).read_text())
        self.assertEqual(spend["campaigns"][0]["status"], "incomplete")
        self.assertIn("researcher", spend["campaigns"][0]["incomplete_stages"])

    def test_the_token_budget_pauses_the_run_before_patience_does(self):
        wf = json.loads(Path(_REF_ROOT, "workflow.json").read_text())
        wf["budget"]["max_tokens"] = 2500
        wf_path = os.path.join(self.tmp, "wf.json")
        Path(wf_path).write_text(json.dumps(wf))
        code, out = self.run_main(60, "--workflow", wf_path)
        self.assertEqual(code, 2, out[-2000:])
        self.assertIn("BUDGET PAUSE", out)
        self.assertIn("Accumulated tokens 3,000 reached ceiling of 2,500", out)
        self.assertIn("--resume", out)
        self.assertNotIn("MODEL_RETURNED_NO_CONTENT", out, "the budget spoke first")
        self.assertEqual(self.server.requests, 3, "the third empty turn crossed the ceiling; nothing after it")
        self.assertEqual(self.ledger(), [], "a paused campaign records no spend row, as before")


if __name__ == "__main__":
    unittest.main()
