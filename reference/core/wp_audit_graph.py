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

"""Small, deterministic PHP call-reachability candidate engine.

This module deliberately does not claim taint analysis. It joins a parsed call
graph with entrypoint callbacks, observed source markers, and sink call sites.
"""

from __future__ import annotations

import hashlib
import re
from collections import deque
from typing import Any


def _node_key(row: dict[str, Any]) -> str:
    return str(row.get("symbol_id") or "")


def _callback_names(value: str) -> set[str]:
    text = str(value or "").strip().replace("->", "::")
    return {
        part.lstrip("\\")
        for part in re.findall(r"[A-Za-z_\\][A-Za-z0-9_\\]*", text)
        if part.lower() not in {"array", "static", "this", "self", "parent"}
    }


def _resolve_callbacks(entry: dict[str, Any], symbols: list[dict[str, Any]]) -> list[dict[str, Any]]:
    names = _callback_names(str(entry.get("callback") or ""))
    refs = [str(ref).split(":", 1)[0].replace("\\", "/") for ref in entry.get("source_refs", [])]
    candidates = []
    for symbol in symbols:
        if symbol.get("kind") not in {"function", "method"}:
            continue
        name = str(symbol.get("name") or "")
        qualified = str(symbol.get("qualified_name") or "")
        if not any(item.lower() in {name.lower(), qualified.lower()} or qualified.lower().endswith("." + item.lower()) for item in names):
            continue
        if refs and not any(str(symbol.get("file_path") or "").endswith(ref) or ref.endswith(str(symbol.get("file_path") or "")) for ref in refs):
            # Callback refs can point at a registration line in a different file.
            # Keep name matches, but callers will see ambiguity explicitly.
            pass
        candidates.append(symbol)
    if refs:
        path_matches = [
            row for row in candidates
            if any(
                str(row.get("file_path") or "").endswith(ref)
                or ref.endswith(str(row.get("file_path") or ""))
                for ref in refs
            )
        ]
        if path_matches:
            candidates = path_matches
    unique = {_node_key(row): row for row in candidates if _node_key(row)}
    return list(unique.values())


def _path_id(entrypoint_id: str, nodes: list[dict[str, Any]], sink: dict[str, Any]) -> str:
    identity = "\0".join([
        entrypoint_id,
        *(str(node.get("symbol_id") or "") for node in nodes),
        str(sink.get("file_path") or ""),
        str(sink.get("line") or ""),
        str(sink.get("callee_name") or ""),
    ])
    return "wp-path-" + hashlib.sha256(identity.encode("utf-8", "replace")).hexdigest()[:14]


def build_candidate_graph(
    entrypoints: list[dict[str, Any]],
    symbols: list[dict[str, Any]],
    edges: list[dict[str, Any]],
    sinks: list[dict[str, Any]],
    source_observations: dict[str, list[dict[str, Any]]],
    *,
    max_depth: int = 12,
    max_paths_per_entrypoint: int = 40,
    max_states_per_entrypoint: int = 10_000,
) -> dict[str, Any]:
    """Find callback-to-sink call-reachability candidates and unresolved edges."""
    symbol_by_id = {_node_key(row): row for row in symbols if _node_key(row)}
    outgoing: dict[str, list[dict[str, Any]]] = {}
    incoming: dict[str, list[dict[str, Any]]] = {}
    for edge in edges:
        caller = str(edge.get("caller_id") or "")
        if not caller:
            continue
        outgoing.setdefault(caller, []).append(edge)
        callee = str(edge.get("callee_id") or "")
        if callee:
            incoming.setdefault(callee, []).append(edge)

    sink_by_caller: dict[str, list[dict[str, Any]]] = {}
    for sink in sinks:
        caller = str(sink.get("caller_id") or "")
        if caller:
            sink_by_caller.setdefault(caller, []).append(sink)

    result_rows = []
    all_candidate_ids: set[str] = set()
    for entry in entrypoints:
        entry_id = str(entry.get("entrypoint_id") or "")
        roots = _resolve_callbacks(entry, symbols)
        if not roots:
            result_rows.append({
                "entrypoint_id": entry_id,
                "callback": entry.get("callback", ""),
                "status": "callback_unresolved",
                "paths": [],
                "unresolved_dispatch": [],
                "interpretation": "No callback symbol matched the parsed index; this is an unresolved coverage item, not evidence of safety.",
            })
            continue

        paths = []
        unresolved = []
        truncated_paths = False
        explored_states = 0
        for root in roots:
            root_id = _node_key(root)
            queue = deque([(root_id, [root_id])])
            while queue:
                current, chain = queue.popleft()
                explored_states += 1
                if explored_states > max_states_per_entrypoint:
                    truncated_paths = True
                    break
                depth = len(chain) - 1
                for sink in sink_by_caller.get(current, []):
                    nodes = [symbol_by_id[item] for item in chain if item in symbol_by_id]
                    path = {
                        "path_id": _path_id(entry_id, nodes, sink),
                        "entrypoint_id": entry_id,
                        "callback_symbol": root.get("qualified_name") or root.get("name"),
                        "nodes": [{
                            "symbol": node.get("qualified_name") or node.get("name"),
                            "file_path": node.get("file_path"),
                            "start_line": node.get("start_line"),
                            "end_line": node.get("end_line"),
                        } for node in nodes],
                        "sink": {
                            "name": sink.get("callee_name"),
                            "class": sink.get("sink_class", "unknown"),
                            "qualifier": sink.get("qualifier", ""),
                            "file_path": sink.get("file_path"),
                            "line": sink.get("line"),
                            **({"detector": sink["detector"]} if sink.get("detector") else {}),
                            **({"source_excerpt": sink["source_excerpt"]} if sink.get("source_excerpt") else {}),
                        },
                        "source_observations": [
                            hit
                            for node in nodes
                            for hit in source_observations.get(_node_key(node), [])
                        ],
                        "source_sink_dataflow_proven": False,
                        "review_required": [
                            "argument and variable flow",
                            "WordPress authorization, nonce and object scope",
                            "sanitization or contextual escaping",
                            "persistent-state and cross-request transitions",
                            "runtime impact",
                        ],
                    }
                    if path["path_id"] not in all_candidate_ids:
                        all_candidate_ids.add(path["path_id"])
                        paths.append(path)
                    if len(paths) >= max_paths_per_entrypoint:
                        truncated_paths = True
                        break
                if truncated_paths:
                    break
                if depth >= max_depth:
                    continue
                for edge in outgoing.get(current, []):
                    next_id = str(edge.get("callee_id") or "")
                    callee_name = str(edge.get("callee_name") or "")
                    if not next_id:
                        if callee_name.lower() in {
                            "call_user_func", "call_user_func_array", "forward_static_call",
                            "forward_static_call_array", "is_callable", "apply_filters",
                            "do_action",
                        } or edge.get("dynamic_dispatch"):
                            unresolved.append({
                                "from_symbol": symbol_by_id.get(current, {}).get("qualified_name", current),
                                "callee_name": callee_name,
                                "file_path": edge.get("file_path"),
                                "line": edge.get("line"),
                                "kind": "dynamic_dispatch_or_framework_callback",
                            })
                        continue
                    if next_id in chain:
                        continue
                    queue.append((next_id, chain + [next_id]))
                if truncated_paths:
                    break
            if truncated_paths:
                break

        if paths:
            status = "candidate_paths_found"
        elif unresolved:
            status = "unresolved_dynamic_or_framework_edges"
        else:
            status = "no_candidate_in_index"
        result_rows.append({
            "entrypoint_id": entry_id,
            "callback": entry.get("callback", ""),
            "status": status,
            "paths": paths,
            "path_enumeration_truncated": truncated_paths,
            "explored_path_states": explored_states,
            "unresolved_dispatch": unresolved[:100],
            "interpretation": "Call reachability only. A candidate is not taint proof or a vulnerability; no candidate is not evidence of safety.",
        })

    sink_nodes = sorted(sink_by_caller)
    reverse_reachable = {}
    roots_by_entry = {
        str(row.get("entrypoint_id") or ""): [_node_key(s) for s in _resolve_callbacks(row, symbols)]
        for row in entrypoints
    }
    for entry_id, roots in roots_by_entry.items():
        root_set = set(roots)
        for sink_node in sink_nodes:
            queue = deque([sink_node])
            visited = {sink_node}
            depth = {sink_node: 0}
            found = False
            while queue and not found:
                current = queue.popleft()
                if current in root_set:
                    found = True
                    break
                if depth[current] >= max_depth:
                    continue
                for edge in incoming.get(current, []):
                    caller = str(edge.get("caller_id") or "")
                    if caller and caller not in visited:
                        visited.add(caller)
                        depth[caller] = depth[current] + 1
                        queue.append(caller)
            if found:
                reverse_reachable.setdefault(entry_id, []).append(sink_node)

    return {
        "schema_version": 1,
        "entrypoint_count": len(entrypoints),
        "candidate_path_count": len(all_candidate_ids),
        "symbol_count": len(symbols),
        "call_edge_count": len(edges),
        "sink_callsite_count": len(sinks),
        "entrypoints": result_rows,
        "reverse_sink_matches": reverse_reachable,
        "coverage_boundary": "Static call reachability candidates only. Dynamic dispatch, framework callbacks, argument/data flow, persistent state, guards and runtime impact require Agent review or dynamic validation. No candidate or empty result is not evidence of safety.",
    }


PERSPECTIVES = (
    "blind_discovery",
    "forward_path_review",
    "reverse_sink_review",
    "wordpress_guard_review",
    "cross_request_state_review",
)

REVIEW_STATUSES = {"reviewed_candidate", "reviewed_no_candidate", "unresolved"}


def initial_worklist(entrypoints: list[dict[str, Any]]) -> dict[str, Any]:
    import hashlib

    units = []
    for entry in entrypoints:
        ep_id = str(entry.get("entrypoint_id") or "")
        authentication = str(entry.get("authentication") or "unknown")
        min_role = str(entry.get("minimum_role") or "unknown")
        roles = ["unauthenticated"] if authentication == "public" else []
        if authentication in {"authenticated", "conditional", "unknown"}:
            roles.append(min_role if min_role != "unknown" else "subscriber_or_unknown")
        if not roles:
            roles = ["role_unknown"]
        for role in roles:
            for perspective in PERSPECTIVES:
                unit_id = "wp-unit-" + hashlib.sha256(
                    f"{ep_id}\0{role}\0{perspective}".encode("utf-8", "replace")
                ).hexdigest()[:14]
                units.append({
                    "unit_id": unit_id,
                    "entrypoint_id": ep_id,
                    "attacker_role": role,
                    "perspective": perspective,
                    "status": "not_started",
                    "agent_reported": False,
                    "evidence_refs": [],
                    "rationale": "",
                    "history": [],
                    "interpretation": "Coverage state is workflow bookkeeping, not proof that the code is safe.",
                })
    return {"schema_version": 1, "units": units, "perspectives": list(PERSPECTIVES)}


def apply_coverage_updates(
    worklist: dict[str, Any],
    updates: list[dict[str, Any]],
    *,
    allowed_perspective: str,
    stage_id: str,
) -> dict[str, Any]:
    units = list(worklist.get("units") or [])
    index = {
        (row.get("entrypoint_id"), row.get("attacker_role"), row.get("perspective")): i
        for i, row in enumerate(units)
    }
    by_unit_id = {
        str(row.get("unit_id")): i
        for i, row in enumerate(units)
        if row.get("unit_id")
    }
    for update in updates:
        if allowed_perspective != "*" and update.get("perspective") != allowed_perspective:
            raise ValueError("stage cannot update another audit perspective")
        status = str(update.get("status") or "")
        if status not in REVIEW_STATUSES:
            raise ValueError("invalid coverage status")
        if not update.get("evidence_refs") or not str(update.get("rationale") or "").strip():
            raise ValueError("coverage updates require source references and rationale")
        unit_id = str(update.get("unit_id") or "")
        if unit_id and unit_id in by_unit_id:
            unit_index = by_unit_id[unit_id]
        elif unit_id:
            # Recover a typoed unit_id ONLY when the full (entrypoint_id,
            # attacker_role, perspective) triple matches an exact worklist unit.
            key = (update.get("entrypoint_id"), update.get("attacker_role"), update.get("perspective"))
            unit_index = index.get(key)
            if unit_index is None:
                raise ValueError(f"coverage unit_id '{unit_id}' does not match this worklist")
        else:
            key = (update.get("entrypoint_id"), update.get("attacker_role"), update.get("perspective"))
            unit_index = index.get(key)
            if unit_index is None:
                # Older agents may paraphrase the role label. Permit the
                # update only when entrypoint + perspective identify exactly
                # one unit; ambiguous updates must use the stable unit_id.
                matches = [
                    i for i, candidate in enumerate(units)
                    if candidate.get("entrypoint_id") == update.get("entrypoint_id")
                    and candidate.get("perspective") == update.get("perspective")
                ]
                if len(matches) == 1:
                    unit_index = matches[0]
                elif len(matches) > 1:
                    raise ValueError("coverage role label is ambiguous; use the unit_id from the worklist")
                else:
                    raise ValueError("coverage update does not match a worklist unit")
        row = units[unit_index]
        if update.get("entrypoint_id") != row.get("entrypoint_id") or update.get("perspective") != row.get("perspective"):
            raise ValueError("coverage unit_id does not match the supplied entrypoint_id and perspective")
        row["history"].append({
            "from": row["status"],
            "to": status,
            "stage_id": stage_id,
            "evidence_refs": list(update["evidence_refs"]),
            "rationale": str(update["rationale"])[:2000],
        })
        row.update({
            "status": status,
            "agent_reported": True,
            "evidence_refs": list(update["evidence_refs"]),
            "rationale": str(update["rationale"])[:2000],
            "last_stage": stage_id,
        })
    return {**worklist, "units": units}
