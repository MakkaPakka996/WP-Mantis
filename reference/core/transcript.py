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

"""A structured transcript of a run: one JSONL row per prose, tool call, tool response, or error.

Shared by the researcher eval (``evals/research_eval.py --transcript-out``)
and the pipeline (``main.py --transcript-out``) so a reader -- a person, or
the Harness2 proposer reading ``context/rollouts/`` -- sees the same shape
either way: which stage spoke, which tools it called with what arguments,
and what came back, in order. The console stream is for a human watching
the run; it clips tool responses to a few hundred characters and is not a
record.

Rows keep bounded previews. The pipeline and researcher eval preserve complete
visible values in content-addressed files beside the transcript. Reference
validation distinguishes a bounded preview from missing text. Callers without
a payload store retain the legacy clipping behaviour.
"""

from __future__ import annotations

import json
import hashlib
import os
import re
from tempfile import NamedTemporaryFile
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

TRANSCRIPT_TEXT_LIMIT = 8_000
TRANSCRIPT_PAYLOAD_LIMIT = 20_000
_SECRET_KEY_PARTS = (
    "apikey", "token", "password", "secret", "authorization", "cookie",
    "credential",
)
_SECRET_MULTIPART_TEXT_RE = re.compile(
    r"(?i)([\"']?(?:authorization|cookie|credential)[\"']?\s*[:=]\s*[\"']?)"
    r"([^\"'}]+)"
)
_SECRET_TEXT_RE = re.compile(
    r"(?i)([\"']?(?:api[_-]?key|access[_-]?token|refresh[_-]?token|token|"
    r"password|secret)[\"']?\s*[:=]\s*[\"']?)"
    r"([^\"'\s,}]+)"
)
_TOOL_ERROR_PREFIX_RE = re.compile(r"^\s*(?:ERROR(?:\b|:)|Error:|SANDBOX-ERROR:)", re.IGNORECASE)


def is_tool_error_response(value: Any) -> bool:
    """Recognize conventional tool-error envelopes after ADK unwraps them."""
    if isinstance(value, Mapping):
        if value.get("error") or value.get("exception"):
            return True
        for key in ("result", "response", "output", "content"):
            if key in value and is_tool_error_response(value[key]):
                return True
        return False
    if isinstance(value, (list, tuple)):
        return any(is_tool_error_response(item) for item in value)
    if not isinstance(value, str):
        return False
    text = value.strip()
    if _TOOL_ERROR_PREFIX_RE.match(text):
        return True
    if text.startswith(("{", "[")):
        try:
            return is_tool_error_response(json.loads(text))
        except (ValueError, TypeError):
            pass
    return False


def _diagnostic_value(value: Any) -> Any:
    """Make error details JSON-safe and mask common credential fields."""
    if isinstance(value, Mapping):
        result = {}
        for key, item in value.items():
            key_text = str(key)
            normalized_key = re.sub(r"[^a-z0-9]", "", key_text.lower())
            result[key_text] = (
                "[REDACTED]"
                if any(part in normalized_key for part in _SECRET_KEY_PARTS)
                else _diagnostic_value(item)
            )
        return result
    if isinstance(value, (list, tuple)):
        return [_diagnostic_value(item) for item in value]
    if isinstance(value, str):
        text = _SECRET_MULTIPART_TEXT_RE.sub(r"\1[REDACTED]", value)
        return _SECRET_TEXT_RE.sub(r"\1[REDACTED]", text)
    if value is None or isinstance(value, (bool, int, float)):
        return value
    try:
        return _diagnostic_value(dict(value))
    except (TypeError, ValueError):
        text = str(value)
        text = _SECRET_MULTIPART_TEXT_RE.sub(r"\1[REDACTED]", text)
        return _SECRET_TEXT_RE.sub(r"\1[REDACTED]", text)


def _label(value: Any) -> Optional[str]:
    if value is None:
        return None
    return str(getattr(value, "name", None) or value)


def clip(value: Any, limit: int) -> str:
    text = str(value)
    if len(text) > limit:
        return text[:limit] + f"... [clipped {len(text) - limit} chars]"
    return text


def capture_text(row: dict, field: str, value: Any, limit: int,
                 sink: Optional[Callable[[str], dict]] = None) -> str:
    """Keep a bounded preview and optionally archive the complete visible value."""
    text = str(value)
    if len(text) > limit and sink is not None:
        ref = dict(sink(text))
        ref["preview_limit"] = limit
        row.setdefault("full_text", {})[field] = ref
        row.setdefault("clipped_fields", []).append(field)
    return clip(text, limit)


class TranscriptPayloadStore:
    """Content-addressed text files beside an operator-selected transcript."""

    def __init__(self, transcript_path: Path | str):
        self.path = Path(transcript_path)
        self.directory = self.path.with_name(self.path.name + ".payloads")
        self.error = ""

    def save(self, text: str) -> dict:
        temporary = None
        try:
            data = text.encode("utf-8")
            digest = hashlib.sha256(data).hexdigest()
            if self.directory.is_symlink():
                raise OSError("Payload directory is a symlink")
            self.directory.mkdir(parents=True, exist_ok=True, mode=0o700)
            target = self.directory / (digest + ".txt")
            if target.is_symlink():
                raise OSError("Payload file is a symlink")
            if target.exists():
                if target.read_bytes() != data:
                    raise OSError("Existing payload checksum mismatch")
            else:
                with NamedTemporaryFile(dir=self.directory, delete=False) as stream:
                    temporary = Path(stream.name)
                    stream.write(data)
                os.replace(temporary, target)
                temporary = None
            return {"path": self.directory.name + "/" + target.name, "sha256": digest,
                    "chars": len(text), "bytes": len(data)}
        except (OSError, UnicodeError) as exc:
            self.error = type(exc).__name__
            return {"error": self.error}
        finally:
            if temporary is not None:
                try:
                    temporary.unlink(missing_ok=True)
                except OSError:
                    pass


def _field_value(row: dict, field: str) -> Any:
    value: Any = row
    for component in field.split("."):
        if isinstance(value, list) and component.isdecimal():
            value = value[int(component)]
        elif isinstance(value, dict):
            value = value[component]
        else:
            raise KeyError(field)
    return value


def validate_full_text(row: dict, transcript_path: Path | str) -> bool:
    """Validate every archived field without following arbitrary log-supplied paths."""
    refs, fields = row.get("full_text"), row.get("clipped_fields")
    if not isinstance(refs, dict) or not isinstance(fields, list) or not fields:
        return False
    path = Path(transcript_path)
    directory = path.with_name(path.name + ".payloads")
    try:
        if directory.is_symlink() or set(fields) != set(refs):
            return False
        if row.get("preview_clipped") and not ({"transition", "output_preview"} & set(fields)):
            return False
        for field in fields:
            ref = refs[field]
            digest = ref.get("sha256", "")
            limit = ref.get("preview_limit")
            if not re.fullmatch(r"[0-9a-f]{64}", digest) or type(limit) is not int or limit < 0:
                return False
            expected = directory.name + "/" + digest + ".txt"
            if ref.get("path") != expected:
                return False
            target = directory / (digest + ".txt")
            if target.is_symlink():
                return False
            data = target.read_bytes()
            text = data.decode("utf-8")
            if _CLIP_MARKER.search(text):
                return False
            if (hashlib.sha256(data).hexdigest() != digest or len(data) != ref.get("bytes")
                    or len(text) != ref.get("chars") or len(text) <= limit
                    or _field_value(row, field) != clip(text, limit)):
                return False
        # A legacy cut elsewhere must not be hidden by an unrelated valid reference.
        for field, value in row.items():
            if isinstance(value, str) and _CLIP_MARKER.search(value) and field not in refs:
                return False
        return True
    except (OSError, UnicodeError, KeyError, TypeError, ValueError, AttributeError, IndexError):
        return False


def event_transcript_rows(event: Any, *, node: str = "",
                          campaign: str = "",
                          text_limit: int = TRANSCRIPT_TEXT_LIMIT,
                          payload_limit: int = TRANSCRIPT_PAYLOAD_LIMIT,
                          full_text_sink: Optional[Callable[[str], dict]] = None) -> List[Dict[str, Any]]:
    """Flattens one ADK event into ordered transcript rows. Never raises."""
    rows: List[Dict[str, Any]] = []
    try:
        author = str(getattr(event, "author", None) or "")
        if getattr(event, "partial", False):
            return rows
        base = {"author": author}
        if node:
            base["node"] = node
        if campaign:
            base["campaign"] = campaign
        error_row = {**base, "type": "error"}
        error_code = getattr(event, "error_code", None)
        if error_code:
            details: Dict[str, Any] = {}
            if getattr(event, "partial", False):
                details["partial"] = True
            for attr in ("finish_reason", "id", "invocation_id", "branch"):
                value = _label(getattr(event, attr, None))
                if value:
                    details["event_id" if attr == "id" else attr] = value

            parts = getattr(getattr(event, "content", None), "parts", None) or []
            visible_text: List[str] = []
            calls: List[Dict[str, str]] = []
            for part in parts:
                if getattr(part, "thought", False):
                    continue
                text = getattr(part, "text", None)
                if text:
                    visible_text.append(_diagnostic_value(str(text)))
                call = getattr(part, "function_call", None)
                if call is not None:
                    args = _diagnostic_value(getattr(call, "args", None))
                    calls.append({
                        "name": str(getattr(call, "name", "")),
                        "args": capture_text(error_row, f"details.function_calls.{len(calls)}.args",
                                             json.dumps(args, ensure_ascii=False, default=str), payload_limit, full_text_sink),
                    })
            if visible_text:
                details["response_text"] = capture_text(error_row, "details.response_text", "\n".join(visible_text), text_limit, full_text_sink)
            if calls:
                details["function_calls"] = calls

            error_row["name"] = _label(error_code) or str(error_code)
            error_row["text"] = capture_text(error_row, "text", _diagnostic_value(getattr(event, "error_message", None) or ""), text_limit, full_text_sink)
            if details:
                error_row["details"] = details
            rows.append(error_row)
            return rows
        parts = getattr(getattr(event, "content", None), "parts", None) or []
        for part in parts:
            if getattr(part, "thought", False):
                continue
            text = getattr(part, "text", None)
            call = getattr(part, "function_call", None)
            resp = getattr(part, "function_response", None)
            if text:
                row = {**base, "type": "text"}
                row["text"] = capture_text(row, "text", text, text_limit, full_text_sink)
                rows.append(row)
            if call is not None:
                row = {**base, "type": "tool_call", "name": str(getattr(call, "name", ""))}
                row["args"] = capture_text(row, "args", getattr(call, "args", None), payload_limit, full_text_sink)
                rows.append(row)
            if resp is not None:
                payload = getattr(resp, "response", None)
                if isinstance(payload, dict):
                    if "evidence_present" in payload and isinstance(payload.get("output"), str):
                        payload = (
                            f"[evidence_present={payload.get('evidence_present')} "
                            f"reason={payload.get('evidence_reason', '')}]\n{payload['output']}"
                        )
                    else:
                        inner = payload.get("result", payload.get("response", payload.get("output")))
                        payload = inner if isinstance(inner, str) else json.dumps(payload, default=str)
                response_row = {
                    **base,
                    "type": "tool_response",
                    "name": str(getattr(resp, "name", "")),
                }
                response_row["response"] = capture_text(response_row, "response", payload, payload_limit, full_text_sink)
                if is_tool_error_response(payload):
                    response_row["is_error"] = True
                rows.append(response_row)
    except Exception:  # pragma: no cover - transcripts must never sink a run
        return rows
    return rows


class TranscriptWriter:
    """Appends rows to a JSONL file as they arrive; a crash loses at most the last row."""

    def __init__(self, path: Optional[Path | str], *, run_id: str = ""):
        self.path = Path(path) if path else None
        self.run_id = run_id
        self.write_error = ""
        self.payloads = TranscriptPayloadStore(self.path) if self.path is not None else None
        self._fh = None
        self.rows = 0
        self._sequence = 0
        if self.path is not None:
            try:
                self.path.parent.mkdir(parents=True, exist_ok=True)
                # A resumed run may share the file with earlier invocations.
                # Keep the row count local and sequence numbers file-wide.
                torn_end = False
                if self.path.is_file():
                    with self.path.open("rb") as existing:
                        for number, line in enumerate(existing, 1):
                            torn_end = not line.endswith(b"\n")
                            self._sequence = max(number, self._sequence)
                            try:
                                item = json.loads(line)
                            except ValueError:
                                continue
                            seq = item.get("sequence") if isinstance(item, dict) else None
                            if type(seq) is int:
                                self._sequence = max(self._sequence, seq)
                self._fh = self.path.open("a", encoding="utf-8")
                if torn_end:
                    self._fh.write("\n")
            except OSError as exc:
                self.write_error = type(exc).__name__
                self.close()

    def store_text(self, text: str) -> dict:
        return self.payloads.save(text) if self.payloads is not None else {"error": "Disabled"}

    def preview(self, row: dict, field: str, value: Any, limit: int) -> str:
        return capture_text(row, field, value, limit, self.store_text)

    def write(self, rows: List[Dict[str, Any]]) -> None:
        if self._fh is None or not rows:
            return
        try:
            for row in rows:
                item = dict(row)
                if self.run_id:
                    item["run_id"] = self.run_id
                requested = item.get("sequence")
                self._sequence += 1
                if type(requested) is int and requested > self._sequence:
                    self._sequence = requested
                item["sequence"] = self._sequence
                item.setdefault("recorded_at", datetime.now(timezone.utc).isoformat())
                self._fh.write(json.dumps(item, sort_keys=True, default=str) + "\n")
                self.rows += 1
            self._fh.flush()
        except OSError as exc:
            self.write_error = type(exc).__name__
            self.close()

    def close(self) -> None:
        if self._fh is not None:
            try:
                self._fh.close()
            except OSError as exc:
                self.write_error = type(exc).__name__
            finally:
                self._fh = None


@dataclass
class TranscriptRead:
    rows: list[dict[str, Any]] = field(default_factory=list)
    malformed: int = 0
    error: str = ""


def load_transcript(path: Path | str) -> TranscriptRead:
    """Keep valid events even if the last append was interrupted."""
    result = TranscriptRead()
    try:
        with Path(path).open("rb") as stream:
            for line in stream:
                if not line.strip():
                    continue
                try:
                    row = json.loads(line)
                except ValueError:
                    row = None
                if isinstance(row, dict):
                    result.rows.append(row)
                else:
                    result.malformed += 1
    except OSError as exc:
        result.error = type(exc).__name__
    return result


def read_transcript(path: Path | str) -> List[Dict[str, Any]]:
    return load_transcript(path).rows


_CLIP_MARKER = re.compile(r"\[clipped \d+ chars\]")


def has_clipped_text(row: dict[str, Any]) -> bool:
    return bool(row.get("preview_clipped")) or any(
        isinstance(value, str) and _CLIP_MARKER.search(value) for value in row.values()
    )
