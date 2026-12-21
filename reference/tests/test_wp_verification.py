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

"""Two-phase static-to-dynamic WordPress verification handoff tests."""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core.database import init_db, read_findings, record_run, write_findings
from core.context import RunContext, current_run_context
from core.environments.remote_env import RemoteTargetEnvironment
from core.graph_loader import WorkflowSpec, validate_workflow_topology
from core.report_export import export_run_artifacts
from core.wp_verification import (
    VerificationManifestError,
    apply_verification_graph,
    build_verification_candidate_directive,
    build_candidate_manifest,
    clone_manifest_findings,
    fingerprint_source_tree,
    load_and_validate_manifest,
    require_readonly_runtime_target,
)
from tools.sandbox_tools import run_sandbox_with_evidence


class WordPressVerificationGraphTests(unittest.TestCase):
    def test_checked_in_workflow_is_static_only_and_verify_graph_is_separate(self):
        raw = json.loads((ROOT / "workflow.wordpress.json").read_text(encoding="utf-8"))
        static_ids = {node["id"] for node in raw["nodes"]}
        self.assertNotIn("reproducer", static_ids)
        self.assertNotIn("wp_patchstack_focus", static_ids)
        self.assertNotIn("wp_patchstack_triage", static_ids)
        static_spec = WorkflowSpec.model_validate(raw)
        errors, _ = validate_workflow_topology(static_spec)
        self.assertEqual(errors, [])

        verification = apply_verification_graph(raw)
        verify_ids = {node["id"] for node in verification["nodes"]}
        self.assertIn("reproducer", verify_ids)
        self.assertIn("wp_patchstack_focus", verify_ids)
        self.assertIn("wp_patchstack_triage", verify_ids)
        verify_spec = WorkflowSpec.model_validate(verification)
        errors, warnings = validate_workflow_topology(verify_spec)
        self.assertEqual(errors, [])
        self.assertEqual(warnings, [])

    def test_dynamic_candidate_instruction_includes_reachable_test_url(self):
        text = build_verification_candidate_directive(
            priority=1,
            verification_finding_id=41,
            source_finding_id=7,
            description="Verify the unauthenticated REST route.",
            base_url="http://127.0.0.1:8089/",
        )
        self.assertIn("http://127.0.0.1:8089", text)
        self.assertIn("reachable from inside the configured verification container", text)
        self.assertIn("finding ID: #41", text)
        self.assertIn("finding ID: #7", text)
        self.assertIn("hypothesis to test", text)

    def test_partial_static_source_is_marked_in_candidate_instruction(self):
        text = build_verification_candidate_directive(
            priority=1,
            verification_finding_id=41,
            source_finding_id=7,
            description="candidate",
            source_execution_status="failed",
        )
        self.assertIn("source static run was partial", text)
        self.assertIn("unlisted entrypoints", text)

    def test_dynamic_candidate_instruction_rejects_malformed_url(self):
        with self.assertRaisesRegex(ValueError, r"valid http\(s\) URL"):
            build_verification_candidate_directive(
                priority=1,
                verification_finding_id=41,
                source_finding_id=7,
                description="candidate",
                base_url="javascript:alert(1)",
            )


class WordPressManifestTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="wp_verify_")
        self.root = Path(self.temp.name) / "plugin"
        self.root.mkdir()
        (self.root / "plugin.php").write_text("<?php\n// fixed version\n", encoding="utf-8")
        self.db = str(Path(self.temp.name) / "knowledge.db")
        init_db(self.db)
        record_run(self.db, "static-run", "test/model", metadata={
            "target_root": str(self.root.resolve()), "target": str(self.root.resolve()),
            "finalized": True, "run_mode": "wordpress_static_discovery",
        })
        write_findings(self.db, str(self.root), [{
            "filepath": str(self.root / "plugin.php"),
            "title": "Unauthenticated SQL injection",
            "description": "A request parameter reaches a database query without preparation.",
            "severity": "HIGH",
            "cwe": "CWE-89",
            "line_numbers": [2],
            "code_paths": ["plugin.php:2"],
            "entrypoint_ids": ["wp-ep-rest-1"],
        }], run_id="static-run", status="static_confirmed")
        self.static_finding = read_findings(self.db, run_id="static-run")[0]
        self.manifest = build_candidate_manifest(self.db, "static-run", str(self.root), "completed")
        self.manifest_path = Path(self.temp.name) / "verification-candidates.json"
        self.manifest_path.write_text(json.dumps(self.manifest), encoding="utf-8")

    def tearDown(self):
        self.temp.cleanup()

    def test_manifest_is_bound_to_source_tree_and_can_be_rehydrated(self):
        checked = load_and_validate_manifest(str(self.manifest_path), str(self.root))
        rows = clone_manifest_findings(self.db, checked, "verify-run")
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["source_finding_id"], self.static_finding["id"])
        self.assertNotEqual(rows[0]["verification_finding_id"], self.static_finding["id"])
        self.assertEqual(rows[0]["filepath"], str((self.root / "plugin.php").resolve()))
        self.assertEqual(read_findings(self.db, run_id="static-run")[0]["status"], "static_confirmed")
        cloned = read_findings(self.db, run_id="verify-run")
        self.assertEqual(len(cloned), 1)
        self.assertEqual(cloned[0]["status"], "static_confirmed")

    def test_manifest_findings_can_be_cloned_from_separate_source_db(self):
        destination = str(Path(self.temp.name) / "dynamic-knowledge.db")
        init_db(destination)
        record_run(destination, "verify-run", "test/model", metadata={
            "target_root": str(self.root.resolve()),
            "target": str(self.root.resolve()),
            "finalized": False,
            "run_mode": "wordpress_dynamic_verification",
        })
        checked = load_and_validate_manifest(str(self.manifest_path), str(self.root))

        rows = clone_manifest_findings(
            destination,
            checked,
            "verify-run",
            source_db_path=self.db,
        )

        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["source_finding_id"], self.static_finding["id"])
        self.assertEqual(len(read_findings(destination, run_id="verify-run")), 1)
        self.assertEqual(len(read_findings(destination, run_id="static-run")), 0)

    def test_modified_source_invalidates_manifest(self):
        (self.root / "plugin.php").write_text("<?php\n// edited after audit\n", encoding="utf-8")
        with self.assertRaisesRegex(VerificationManifestError, "源码快照已变化"):
            load_and_validate_manifest(str(self.manifest_path), str(self.root))

    def test_manifest_hash_is_checked(self):
        damaged = json.loads(self.manifest_path.read_text(encoding="utf-8"))
        damaged["candidates"][0]["title"] = "forged title"
        self.manifest_path.write_text(json.dumps(damaged), encoding="utf-8")
        with self.assertRaisesRegex(VerificationManifestError, "完整性校验失败"):
            load_and_validate_manifest(str(self.manifest_path), str(self.root))

    def test_partial_static_run_can_verify_listed_candidates(self):
        failed = build_candidate_manifest(self.db, "static-run", str(self.root), "failed")
        self.manifest_path.write_text(json.dumps(failed), encoding="utf-8")
        checked = load_and_validate_manifest(str(self.manifest_path), str(self.root))
        self.assertEqual(checked["source_execution_status"], "failed")
        self.assertEqual(checked["source_scope_status"], "partial")

    def test_unknown_static_run_status_cannot_start_verification(self):
        unknown = build_candidate_manifest(self.db, "static-run", str(self.root), "running")
        self.manifest_path.write_text(json.dumps(unknown), encoding="utf-8")
        with self.assertRaisesRegex(VerificationManifestError, "状态无效"):
            load_and_validate_manifest(str(self.manifest_path), str(self.root))

    def test_empty_candidate_list_cannot_start_verification(self):
        record_run(self.db, "empty-static-run", "test/model", metadata={
            "target_root": str(self.root.resolve()), "target": str(self.root.resolve()),
            "finalized": True, "run_mode": "wordpress_static_discovery",
        })
        empty = build_candidate_manifest(self.db, "empty-static-run", str(self.root), "completed")
        self.manifest_path.write_text(json.dumps(empty), encoding="utf-8")
        with self.assertRaisesRegex(VerificationManifestError, "没有可供动态验证的"):
            load_and_validate_manifest(str(self.manifest_path), str(self.root))

    def test_candidates_are_sorted_by_security_priority(self):
        write_findings(self.db, str(self.root), [
            {
                "filepath": str(self.root / "plugin.php"), "title": "Low impact note",
                "description": "General candidate.", "severity": "LOW", "line_numbers": [2],
            },
            {
                "filepath": str(self.root / "plugin.php"), "title": "Stored XSS",
                "description": "Cross-site scripting candidate.", "severity": "HIGH", "line_numbers": [2],
            },
            {
                "filepath": str(self.root / "plugin.php"), "title": "SQL injection",
                "description": "Database injection candidate.", "severity": "MEDIUM", "line_numbers": [2],
            },
        ], run_id="static-run", status="static_confirmed")
        manifest = build_candidate_manifest(self.db, "static-run", str(self.root), "completed")
        titles = [row["title"] for row in manifest["candidates"]]
        self.assertEqual(titles, ["Unauthenticated SQL injection", "SQL injection", "Stored XSS", "Low impact note"])

    def test_snapshot_is_deterministic(self):
        first = fingerprint_source_tree(self.root)
        second = fingerprint_source_tree(self.root)
        self.assertEqual(first["sha256"], second["sha256"])
        self.assertEqual(first["file_count"], 1)

    def test_static_report_export_writes_candidate_handoff(self):
        exported = export_run_artifacts(
            self.db, "static-run", str(self.root), execution_status="completed",
            include_wp_verification_manifest=True,
        )
        manifest_path = Path(exported["wp_verification_manifest"])
        self.assertTrue(manifest_path.is_file())
        saved = json.loads(manifest_path.read_text(encoding="utf-8"))
        self.assertEqual(saved["source_run_id"], "static-run")
        self.assertEqual(len(saved["candidates"]), 1)


class RuntimeSnapshotTests(unittest.IsolatedAsyncioTestCase):
    async def test_php_runtime_fingerprint_matches_host_snapshot(self):
        php = shutil.which("php")
        if not php:
            self.skipTest("PHP CLI is not installed")
        if not Path("/proc/self/mountinfo").is_file():
            self.skipTest("runtime mount inspection requires Linux /proc/self/mountinfo")
        with tempfile.TemporaryDirectory(prefix="wp plugin snapshot ") as temp:
            root = Path(temp)
            (root / "plugin.php").write_text("<?php\n// same bytes\n", encoding="utf-8")
            (root / "inc").mkdir()
            (root / "inc" / "安全.php").write_text("<?php\n", encoding="utf-8")
            (root / ".git").mkdir()
            (root / ".git" / "config").write_text("ignored vcs metadata", encoding="utf-8")
            env = RemoteTargetEnvironment(
                str(root), transport="exec", exec_argv=["sh"], workdir="/",
                runtime_target_path=str(root),
            )

            async def execute_locally(command, *, timeout=None):
                completed = subprocess.run(command, shell=True, capture_output=True, text=True, timeout=10)
                return SimpleNamespace(
                    stdout=completed.stdout, stderr=completed.stderr,
                    exit_code=completed.returncode, timed_out=False,
                )

            env.execute = execute_locally
            runtime = await env.fingerprint_runtime_target()
            source = fingerprint_source_tree(root)
            self.assertEqual(runtime["sha256"], source["sha256"])
            self.assertEqual(runtime["file_count"], source["file_count"])
            self.assertIsInstance(runtime.get("read_only"), bool)
            self.assertTrue(runtime.get("mount_point"))

    def test_writable_runtime_target_is_rejected(self):
        with self.assertRaisesRegex(VerificationManifestError, "必须位于只读挂载"):
            require_readonly_runtime_target({
                "read_only": False, "mount_point": "/var/www/html/plugins/example",
                "mount_options": ["rw", "relatime"],
            })
        require_readonly_runtime_target({
            "read_only": True, "mount_point": "/var/www/html/plugins/example",
            "mount_options": ["ro", "relatime"],
        })


class CandidateEvidenceScopeTests(unittest.IsolatedAsyncioTestCase):
    async def test_candidate_campaign_refuses_another_finding_id_before_execution(self):
        ctx = RunContext(
            jail_dir="/tmp", db_path="", run_id="verification-run",
            wordpress_audit_profile=True, verification_finding_id=41,
        )
        token = current_run_context.set(ctx)
        try:
            result = await run_sandbox_with_evidence("this must not execute", finding_id=42)
        finally:
            current_run_context.reset(token)
        self.assertFalse(result["ran"])
        self.assertFalse(result["evidence_present"])
        self.assertIn("scoped to finding #41", result["evidence_reason"])


if __name__ == "__main__":
    unittest.main()
