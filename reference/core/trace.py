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

"""Small, deterministic run trace helpers.

The LLM transcript explains what an agent said. This module records what the
harness observed around a tool call: the tool, its arguments, the sandbox
state before/after execution, and the returned evidence summary. Target data
is clipped and stored as an artifact so the trace cannot make a run fail.
"""

from __future__ import annotations

import json
import time
import uuid
from typing import Any, Optional


MAX_TRACE_TEXT = 12_000


def _clip(value: Any, limit: int = MAX_TRACE_TEXT) -> str:
    text = str(value if value is not None else "")
    if len(text) <= limit:
        return text
    return text[:limit] + f"... [clipped {len(text) - limit} chars]"


def record_tool_trace(
    ctx: Any,
    *,
    node: str,
    tool: str,
    args: Optional[dict[str, Any]] = None,
    before: Any = None,
    after: Any = None,
    response: Any = None,
    finding_id: Optional[int] = None,
) -> None:
    """Persist one deterministic tool observation, best effort only."""
    if ctx is None or not getattr(ctx, "db_path", None) or not getattr(ctx, "run_id", None):
        return
    try:
        seq = int(getattr(ctx, "tool_trace_sequence", 0) or 0) + 1
        ctx.tool_trace_sequence = seq
        scope = str(getattr(ctx, "tool_trace_scope", "") or "")
        if not scope:
            scope = uuid.uuid4().hex[:8]
            setattr(ctx, "tool_trace_scope", scope)
        payload: dict[str, Any] = {
            "sequence": seq,
            "timestamp": time.time(),
            "node": str(node or getattr(ctx, "active_node", "") or "unknown"),
            "tool": str(tool or "unknown"),
            "args": args or {},
            "before": before,
            "after": after,
            "finding_id": finding_id,
            "response": _clip(response),
        }
        from core.database import record_artifact

        resource = str(getattr(ctx, "artifact_resource", "") or getattr(ctx, "target_file", "") or "")
        prefix = f"finding_{int(finding_id)}_" if finding_id is not None else ""
        record_artifact(
            ctx.db_path,
            ctx.run_id,
            "tool_trace",
            f"workspace/.structured/tool_trace/{prefix}{scope}_{seq:06d}.json",
            json.dumps(payload, ensure_ascii=False, sort_keys=True, default=str),
            metadata={
                "resource": resource,
                "snapshot_id": str(getattr(ctx, "snapshot_id", "") or ""),
                "node": payload["node"],
                "tool": payload["tool"],
                "finding_id": finding_id,
            },
        )
    except Exception:
        # Tracing is observability. It must never turn a valid audit result into
        # a failed run when SQLite or a remote telemetry probe is unavailable.
        return
