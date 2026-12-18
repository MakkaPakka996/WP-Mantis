#!/usr/bin/env python3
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

"""Collect existing run artifacts without launching a workflow or resetting a site."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import shutil
import sqlite3
import subprocess
import sys
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path

REF = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REF))
NAMES = {
    "spend-report.json", "spend.json", "transcript.jsonl", "timeline.jsonl", "errors.jsonl",
    "run-completion.json", "review-packet.md", "environment-cleanup.md", "exit-code.txt",
    "console.log", "run.log", "run-info.txt", "command.txt", "transcript-payloads.json",
    "runtime.sarif", "mantis.sarif",
}
PREFIXES = ("entrypoint-", "entry-to-sink-", "audit-coverage-", "path-candidate-", "patchstack-",
            "history-audit-", "history-diff-", "plugin-history-", "plugin-release-", "agent-review-notes-")


def digest(path: Path) -> str:
    value = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            value.update(block)
    return value.hexdigest()


def scrub(value):
    """Sanitize configuration snapshots, preserving numerical spend limits."""
    if isinstance(value, dict):
        result = {}
        for key, item in value.items():
            normalized = re.sub("[^a-z0-9]", "", str(key).lower())
            sensitive = any(part in normalized for part in ("apikey", "password", "secret", "credential", "authorization", "cookie"))
            sensitive = sensitive or normalized in {"token", "accesstoken", "refreshtoken"}
            result[str(key)] = "[REDACTED]" if sensitive else scrub(item)
        return result
    if isinstance(value, list):
        return [scrub(item) for item in value]
    if isinstance(value, str):
        from core.transcript import _diagnostic_value
        return _diagnostic_value(value)
    return value


def export_database(source: Path, destination: Path, run_id: str) -> dict:
    """Export run-scoped rows from one read-only SQLite transaction."""
    destination.mkdir(parents=True)
    result = {"source": str(source.resolve()), "tables": {}, "omitted_tables": []}
    with closing(sqlite3.connect(source.resolve().as_uri() + "?mode=ro", uri=True, timeout=10)) as conn:
        conn.row_factory = sqlite3.Row
        conn.execute("BEGIN")
        tables = [r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name")]
        for index, name in enumerate(tables):
            quoted = '"' + name.replace('"', '""') + '"'
            columns = [r[1] for r in conn.execute("PRAGMA table_info(" + quoted + ")")]
            if "run_id" in columns:
                where, params = '"run_id" = ?', (run_id,)
            elif "session_id" in columns or (name == "sessions" and "id" in columns):
                column = '"session_id"' if "session_id" in columns else '"id"'
                prefix = f"session_run_{run_id}_"
                where = f"({column} = ? OR substr({column}, 1, ?) = ?)"
                params = (run_id, len(prefix), prefix)
            else:
                result["omitted_tables"].append(name)
                continue
            filename = f"table-{index:02d}.jsonl"
            count = 0
            with (destination / filename).open("w", encoding="utf-8") as stream:
                for row in conn.execute("SELECT * FROM " + quoted + " WHERE " + where, params):
                    stream.write(json.dumps(dict(row), ensure_ascii=False, default=lambda x: {"bytes_hex": bytes(x).hex()}) + "\n")
                    count += 1
            result["tables"][name] = {"file": filename, "rows": count}
    return result


def source_version() -> dict:
    """Identify the collecting checkout; do not claim this was the run's version."""
    result = {"kind": "checkout at collection time; may differ from run time", "files": {}}
    for name in ("main.py", "core/transcript.py", "core/report_export.py", "core/run_status.py", "scripts/collect_run_artifacts.py"):
        path = REF / name
        if path.is_file():
            result["files"][name] = digest(path)
    for key, command in (("git_head", ["git", "rev-parse", "HEAD"]), ("git_status", ["git", "status", "--short"])):
        try:
            proc = subprocess.run(command, cwd=REF.parent, capture_output=True, text=True, timeout=10)
            if proc.returncode == 0:
                result[key] = proc.stdout.strip()
        except (OSError, subprocess.TimeoutExpired):
            pass
    return result


def collect(run_dir: Path, output: Path, *, database: Path | None = None,
            sessions: Path | None = None, run_id: str = "", workflow: Path | None = None,
            container: str = "") -> dict:
    run_dir = run_dir.resolve()
    if not run_dir.is_dir():
        raise ValueError("Run directory does not exist")
    if output.exists():
        raise ValueError("Output already exists; choose a new directory")
    if container and not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*", container):
        raise ValueError("Invalid container name")
    output.mkdir(parents=True, mode=0o700)
    manifest = {"scope": "existing run artifacts only; no workflow execution", "source_run_dir": str(run_dir),
                "collected_at": datetime.now(timezone.utc).isoformat(), "notes": [], "databases": {}}
    for source in sorted(run_dir.iterdir()):
        if source.is_symlink():
            manifest["notes"].append("Skipped symlink " + source.name)
            continue
        if source.is_file() and (source.name in NAMES or source.name.startswith(PREFIXES)):
            shutil.copyfile(source, output / source.name)
        elif source.is_dir() and source.name.endswith(".payloads"):
            dest = output / source.name
            dest.mkdir(mode=0o700)
            for payload in source.iterdir():
                if payload.is_file() and not payload.is_symlink() and re.fullmatch(r"[0-9a-f]{64}\.txt", payload.name):
                    shutil.copyfile(payload, dest / payload.name)
                else:
                    manifest["notes"].append("Skipped unexpected payload entry " + source.name + "/" + payload.name)
    spend_path = next((p for p in (output / "spend-report.json", output / "spend.json") if p.exists()), None)
    spend = {}
    if spend_path:
        try:
            spend = json.loads(spend_path.read_text(encoding="utf-8"))
            if not isinstance(spend, dict):
                raise ValueError("spend report is not an object")
        except (OSError, ValueError, UnicodeError):
            spend = {}
            manifest["notes"].append("Spend report unreadable; original file preserved")
    run_id = run_id or str(spend.get("run_id") or "")
    if not run_id and (output / "transcript.jsonl").exists():
        from core.transcript import load_transcript
        identifiers = {str(row["run_id"]) for row in load_transcript(output / "transcript.jsonl").rows if row.get("run_id")}
        if len(identifiers) == 1:
            run_id = identifiers.pop()
        elif len(identifiers) > 1:
            manifest["notes"].append("Multiple transcript run IDs; specify --run-id to scope database exports")
    manifest["run_id"] = run_id or None
    knowledge_path = database or (Path(spend["knowledge_db_path"]) if spend.get("knowledge_db_path") else run_dir / "knowledge.db")
    for label, explicit, recorded, default in (
        ("knowledge", database, spend.get("knowledge_db_path"), knowledge_path),
        ("sessions", sessions, spend.get("sessions_db_path"), knowledge_path.parent / "sessions.db"),
    ):
        source = explicit or (Path(recorded) if recorded else default)
        if not run_id or not source.is_file():
            manifest["notes"].append(f"{label} database unavailable or run_id unknown")
            continue
        try:
            snapshot = export_database(source, output / (label + "-rows"), run_id)
            manifest["databases"][label] = snapshot
            if not any(table["rows"] for table in snapshot["tables"].values()):
                manifest["notes"].append(f"{label} database contains no matching run rows")
        except (sqlite3.Error, OSError) as exc:
            manifest["notes"].append(f"{label} database export failed ({type(exc).__name__})")
    if (output / "transcript.jsonl").exists():
        from core.report_export import _run_timeline
        _, manifest["timeline"] = _run_timeline(str(output / "transcript.jsonl"), run_id, require_run_id=bool(run_id))
        for key in ("malformed", "read_error", "unrecoverable_clipped"):
            if manifest["timeline"].get(key):
                manifest["notes"].append(f"Transcript {key}={manifest['timeline'][key]}")
    if workflow is not None:
        from scripts.configure import load_workflow_dict
        try:
            # The application loader falls back to a template on bad JSON. Verify
            # the requested source first so the snapshot cannot invent evidence.
            if not isinstance(json.loads(workflow.read_text(encoding="utf-8")), dict):
                raise ValueError("workflow is not an object")
            snapshot = {"kind": "current disk configuration; CLI overrides may differ",
                        "workflow": scrub(load_workflow_dict(str(workflow)))}
            (output / "workflow-current.sanitized.json").write_text(json.dumps(snapshot, ensure_ascii=False, indent=2), encoding="utf-8")
        except (ValueError, OSError, UnicodeError):
            manifest["notes"].append("Current workflow snapshot unavailable")
    if container:
        try:
            template = '{"name":{{json .Name}},"image":{{json .Image}},"status":{{json .State.Status}},"running":{{json .State.Running}},"mounts":{{json .Mounts}}}'
            result = subprocess.run(["docker", "inspect", "--format", template, container], capture_output=True, text=True, timeout=15)
            if result.returncode == 0:
                info = {"kind": "container at collection time; may differ from run time",
                        "container": json.loads(result.stdout)}
                (output / "container-current.json").write_text(json.dumps(info, indent=2), encoding="utf-8")
            else:
                manifest["notes"].append("Container inspection unavailable")
        except (OSError, ValueError, subprocess.TimeoutExpired):
            manifest["notes"].append("Docker inspection unavailable")
    manifest["collector_version"] = source_version()
    manifest["raw_logs_preserved"] = True
    manifest["privacy"] = "Configuration snapshots are sanitized. Raw logs, payloads and database rows are preserved and may contain recorded source or sensitive data."
    manifest["database_scope"] = "matching run rows only; global and unrelated history excluded"
    manifest["files"] = [{"path": str(p.relative_to(output)), "bytes": p.stat().st_size, "sha256": digest(p)}
                         for p in sorted(output.rglob("*")) if p.is_file()]
    manifest["missing_primary_files"] = [name for name in ("transcript.jsonl", "run-completion.json") if not (output / name).exists()]
    if not spend_path:
        manifest["missing_primary_files"].append("spend-report.json or spend.json")
    if not any((output / name).is_file() for name in ("console.log", "run.log")):
        manifest["missing_primary_files"].append("console.log or run.log")
    manifest["collection_status"] = "partial" if manifest["notes"] or manifest["missing_primary_files"] else "complete"
    (output / "manifest.json").write_text(json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8")
    return manifest


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run-dir", required=True, type=Path)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--db", type=Path)
    parser.add_argument("--sessions-db", type=Path)
    parser.add_argument("--run-id", default="")
    parser.add_argument("--workflow", type=Path)
    parser.add_argument("--container", default="")
    args = parser.parse_args()
    output = args.output or REF / "static" / "analysis-packages" / datetime.now().strftime("%Y%m%d-%H%M%S-%f")
    try:
        result = collect(args.run_dir, output, database=args.db, sessions=args.sessions_db, run_id=args.run_id,
                         workflow=args.workflow, container=args.container)
    except (ValueError, OSError, json.JSONDecodeError) as exc:
        print(f"Collection failed ({type(exc).__name__}): {exc}", file=sys.stderr)
        return 1
    print("Analysis package " + str(output.resolve()))
    print(f"Collected {len(result['files'])} files, run_id={result['run_id'] or 'unknown'}, collection_status={result['collection_status']}")
    for name in result["missing_primary_files"]:
        print("Missing " + name)
    for note in result["notes"]:
        print(note)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
