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

"""Read-only WordPress runtime state probe for WP-Mantis dynamic verification.

Emits a single deterministic JSON object containing SHA-256 digests of:
  - ``database``: full SQL dump hash (backward-compatible with existing probes)
  - ``uploads``: ``wp-content/uploads`` file manifest hash and count
  - ``application_state``: fine-grained hashes of critical WordPress options,
    user roles/capabilities, post counts, uploads manifest, and read-only
    MU-plugin oracle telemetry log.

This script is strictly read-only: it never modifies WordPress files, options,
or database tables, and never outputs raw sensitive database values.
"""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

WP_PATH = os.environ.get("WP_MANTIS_WP_PATH", "/var/www/html")
ORACLE_LOG = os.environ.get(
    "WP_MANTIS_ORACLE_LOG",
    os.path.join(WP_PATH, "workspace", ".mantis_wp_oracle.jsonl"),
)
CRITICAL_OPTIONS = (
    "users_can_register",
    "default_role",
    "admin_email",
    "siteurl",
    "home",
    "active_plugins",
    "template",
    "stylesheet",
)


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _run_wp(args: list[str], timeout: int = 30) -> tuple[int, bytes]:
    cmd = ["wp", f"--path={WP_PATH}", "--skip-plugins", "--skip-themes", *args]
    try:
        proc = subprocess.run(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=timeout,
            check=False,
        )
        return proc.returncode, proc.stdout
    except Exception:
        return 1, b""


def _probe_database_dump() -> dict[str, object]:
    rc, out = _run_wp(["db", "export", "-", "--skip-dump-date"], timeout=45)
    if rc != 0 or not out:
        return {"status": "error", "reason": f"wp db export failed (exit={rc})"}
    return {"dump_sha256": _sha256_bytes(out)}


def _probe_uploads(uploads_dir: Path) -> dict[str, object]:
    if not uploads_dir.is_dir():
        return {"manifest_sha256": _sha256_bytes(b""), "file_count": 0}
    rows: list[str] = []
    for root, dirs, files in os.walk(uploads_dir, followlinks=False):
        dirs.sort()
        for name in sorted(files):
            fp = Path(root) / name
            if fp.is_symlink() or not fp.is_file():
                continue
            rel = fp.relative_to(uploads_dir).as_posix()
            digest = hashlib.sha256()
            try:
                with fp.open("rb") as fh:
                    for chunk in iter(lambda: fh.read(65536), b""):
                        digest.update(chunk)
                rows.append(f"{rel}\t{digest.hexdigest()}")
            except OSError:
                rows.append(f"{rel}\tUNREADABLE")
    manifest = "\n".join(rows).encode("utf-8")
    return {"manifest_sha256": _sha256_bytes(manifest), "file_count": len(rows)}


def _probe_sql_query(sql: str) -> tuple[bool, bytes]:
    rc, out = _run_wp(["db", "query", sql, "--skip-column-names"], timeout=20)
    return (rc == 0), out


def _probe_application_state(uploads_info: dict[str, object]) -> dict[str, object]:
    opt_list = ",".join(f"'{name}'" for name in CRITICAL_OPTIONS)
    ok_opt, opt_bytes = _probe_sql_query(
        f"SELECT option_name, option_value FROM wp_options "
        f"WHERE option_name IN ({opt_list}) ORDER BY option_name;"
    )
    ok_roles, roles_bytes = _probe_sql_query(
        "SELECT user_id, meta_key, meta_value FROM wp_usermeta "
        "WHERE meta_key LIKE '%capabilities' OR meta_key LIKE '%user_level' "
        "ORDER BY user_id, meta_key;"
    )
    ok_posts, posts_bytes = _probe_sql_query(
        "SELECT COUNT(*), COALESCE(MAX(ID), 0) FROM wp_posts;"
    )

    posts_summary: dict[str, object] = {"status": "unknown"}
    if ok_posts:
        parts = posts_bytes.decode("utf-8", errors="replace").strip().split()
        if len(parts) >= 2 and parts[0].isdigit() and parts[1].isdigit():
            posts_summary = {"count": int(parts[0]), "max_id": int(parts[1])}

    oracle_path = Path(ORACLE_LOG)
    oracle_sha = _sha256_bytes(b"")
    oracle_count = 0
    if oracle_path.is_file() and not oracle_path.is_symlink():
        try:
            raw = oracle_path.read_bytes()
            oracle_sha = _sha256_bytes(raw)
            oracle_count = sum(1 for line in raw.splitlines() if line.strip())
        except OSError:
            pass

    return {
        "critical_options_sha256": _sha256_bytes(opt_bytes) if ok_opt else "unknown",
        "user_roles_sha256": _sha256_bytes(roles_bytes) if ok_roles else "unknown",
        "posts_summary": posts_summary,
        "uploads_manifest_sha256": uploads_info.get("manifest_sha256", ""),
        "uploads_file_count": uploads_info.get("file_count", 0),
        "oracle_events_sha256": oracle_sha,
        "oracle_event_count": oracle_count,
    }


def main() -> int:
    uploads_dir = Path(WP_PATH) / "wp-content" / "uploads"
    uploads_info = _probe_uploads(uploads_dir)
    payload = {
        "database": _probe_database_dump(),
        "uploads": uploads_info,
        "application_state": _probe_application_state(uploads_info),
    }
    sys.stdout.write(json.dumps(payload, ensure_ascii=False, sort_keys=True) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
