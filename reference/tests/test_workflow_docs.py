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

"""Keep the published diagram synchronized with the actual JSON graph."""

import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


class WorkflowDocumentationTest(unittest.TestCase):
    def test_generated_workflow_document_matches_json(self):
        result = subprocess.run(
            [sys.executable, "-B", str(ROOT / "reference/scripts/render_wordpress_workflow.py"), "--check"],
            capture_output=True, text=True, timeout=30,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_current_guides_describe_policy_as_independent_of_technical_review(self):
        quickstart = (ROOT / "WP-MANTIS.md").read_text()
        policy = (ROOT / "docs/wp-mantis-patchstack-rules.md").read_text()
        history = (ROOT / "docs/wp-mantis-history-sources.md").read_text()
        self.assertIn("docs/wp-mantis-workflow.md", quickstart)
        self.assertNotIn("notes-only finding 不进入 reviewer", quickstart)
        self.assertNotIn("notes-only finding 不会进入动态复现", policy)
        self.assertIn("当前默认工作流不采集历史情报", policy)
        self.assertIn("默认运行不会自动进行历史查询", history)


if __name__ == "__main__":
    unittest.main()
