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

"""Unit tests for the WP-Mantis v2 deterministic PHP extractor and fast workflow."""

from __future__ import annotations

import asyncio
import json
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core.context import RunContext, current_run_context
from core.database import init_db, write_findings
from core.environments.static_env import StaticOnlyEnvironment
from core.graph_loader import create_classifier, load_workflow_from_json
from core.prompts import get_stage_prompt
from core.report_export import export_run_artifacts
from core.structural_index import build_structural_index, state_dir_for_db
from core.wp_fast_extractor import (
    extract_and_persist_wordpress_fast_surface,
    extract_wordpress_surface_from_dir,
)
from tools.wordpress_audit_tools import (
    WordPressAuditCoverageBatch,
    get_wordpress_audit_coverage,
    get_wordpress_fast_audit_bundle,
    get_wordpress_fast_cluster_progress,
    get_wordpress_path_candidates,
    record_wordpress_audit_coverage,
)
from tools.wordpress_entrypoint_tools import get_wordpress_entrypoints


def _write_demo_plugin(plugin_root: Path) -> None:
    """Create a realistic synthetic WordPress plugin exercising WP-Mantis v2 patterns."""
    (plugin_root / "demo-plugin.php").write_text(
        """<?php
/**
 * Plugin Name: Demo Fast Audit Plugin
 * Version: 2.3.1
 */
if (!defined('ABSPATH')) {
    exit;
}

interface DemoConstants {
    const ACT_UPLOAD = 'demo_upload';
}

abstract class ProOnlyBaseRest {
    public function register_routes() {
        register_rest_route('demo-pro/v1', '/dead', [
            'methods' => 'POST',
            'callback' => [$this, 'dead_handler'],
            'permission_callback' => '__return_true',
        ]);
    }
    public function dead_handler() {
        unlink($_POST['dead_path']);
    }
}

class DemoHelper {
    public function upload_file() {
        if (current_user_can('manage_options')) {
            $limit = 999999;
        }
        $dst = WP_CONTENT_DIR . '/uploads/' . $_FILES['f']['name'];
        move_uploaded_file($_FILES['f']['tmp_name'], $dst);
    }

    public function soft_nonce_handler() {
        check_ajax_referer('demo_sec', 'nonce', false);
        update_option('demo_flag', $_POST['v']);
    }

    public function run_queries($raw_id) {
        global $wpdb;
        $static_rows = $wpdb->get_results("SELECT * FROM {$wpdb->prefix}items WHERE id = " . absint($raw_id));
        $dyn_rows = $wpdb->get_results("SELECT * FROM {$wpdb->prefix}items WHERE slug = '" . $raw_id . "'");
        return [$static_rows, $dyn_rows];
    }
}

class DemoPlugin implements DemoConstants {
    private $helper;
    protected $namespace;
    protected $resource_name;

    public function __construct() {
        $this->helper = new DemoHelper();
        $this->namespace = 'demo/v1';
        $this->resource_name = 'items';

        add_action('wp_ajax_nopriv_' . self::ACT_UPLOAD, [&$this->helper, 'upload_file']);
        add_action('wp_ajax_' . self::ACT_UPLOAD, [&$this->helper, 'upload_file']);
        add_action('wp_ajax_demo_soft', [$this->helper, 'soft_nonce_handler']);
        add_action('wp_ajax_demo_admin_only', [$this, 'admin_save']);
        add_action('wp_enqueue_scripts', [$this, 'enqueue_frontend']);
        add_action('rest_api_init', [$this, 'register_rest']);
        add_shortcode('demo_box', [$this, 'render_box']);
        register_block_type('demo/card', [
            'render_callback' => [$this, 'render_card_block'],
        ]);
        add_filter('the_content', [$this, 'filter_content_xss']);
    }

    public function enqueue_frontend() {
        wp_localize_script('demo-js', 'demoVars', [
            'nonce' => wp_create_nonce('demo_sec'),
        ]);
    }

    public function register_rest() {
        register_rest_route($this->namespace, '/' . $this->resource_name, [
            'methods' => 'GET',
            'callback' => [$this, 'rest_items'],
            'permission_callback' => '__return_true',
        ]);
    }

    public function rest_items($request) {
        $status = current_user_can('moderate_comments') ? 'all' : 'approved';
        return $this->helper->run_queries($request->get_param('slug'));
    }

    public function admin_save() {
        if (!current_user_can('manage_options')) {
            wp_die('forbidden');
        }
        check_ajax_referer('demo_admin_sec', 'nonce');
        update_option('demo_admin_opt', sanitize_text_field($_POST['opt']));
    }

    public function render_box($atts) {
        $title = $atts['title'] ?? '';
        ?>
        <img alt="<?php echo $title; ?>" src="x.png" />
        <?php
    }

    public function render_card_block($attributes) {
        $label = $attributes['label'] ?? '';
        $opt = $_POST['opt_name'] ?? '';
        update_option($opt, $_POST['opt_val'] ?? '');
        ?>
        <div title="<?php echo wp_kses_post($label); ?>"></div>
        <?php
    }

    public function filter_content_xss($content) {
        echo add_query_arg('tab', $_GET['tab'] ?? '');
        return $content;
    }
}
""",
        encoding="utf-8",
    )
    (plugin_root / "direct-ajax.php").write_text(
        """<?php
// Direct access endpoint missing ABSPATH guard
$id = $_POST['id'] ?? '';
if ($id) {
    echo $_GET['cb'];
}
""",
        encoding="utf-8",
    )


class FastExtractorUnitTests(unittest.TestCase):
    def test_deterministic_extractor_covers_ajax_rest_shortcode_direct_dead_abstract_and_soft_nonce(self):
        with tempfile.TemporaryDirectory(prefix="wp-fast-ext-") as tmp:
            plugin_dir = Path(tmp) / "demo-plugin"
            plugin_dir.mkdir()
            _write_demo_plugin(plugin_dir)

            res = extract_wordpress_surface_from_dir(plugin_dir)
            stats = res["stats"]
            matrix = res["matrix_input"]
            self.assertEqual(matrix["plugin_name"], "Demo Fast Audit Plugin")
            self.assertEqual(matrix["plugin_version"], "2.3.1")
            self.assertIn("ProOnlyBaseRest", stats["dead_abstract_classes"])

            by_cb: dict[str, dict] = {}
            for cl in res["clusters"]:
                if cl["cluster_kind"] != "entrypoints":
                    continue
                for item in cl["items"]:
                    by_cb[item["callback"]] = item

            # Dead abstract class route must NOT appear in extracted entrypoints
            self.assertNotIn("ProOnlyBaseRest::dead_handler", by_cb)

            # Paired nopriv+auth upload handler merged via interface constant & $this->helper binding
            # Must stay public/none P0 despite positive if(current_user_can('manage_options')) branch
            up = by_cb["DemoHelper::upload_file"]
            self.assertEqual(up["authentication"], "public")
            self.assertEqual(up["minimum_role"], "none")
            self.assertEqual(up["priority_tier"], "P0_CRITICAL_SURFACE")
            self.assertIn("wp_ajax_nopriv_demo_upload", up["trigger"])
            self.assertIn("wp_ajax_demo_upload", up["trigger"])
            self.assertTrue(any(s["class"] == "file_upload" for s in up["sinks"]))

            # Public REST route resolved from __construct properties; stays public/none despite ternary cap
            rest = by_cb["DemoPlugin::rest_items"]
            self.assertEqual(rest["trigger"], "GET /demo/v1/items")
            self.assertEqual(rest["authentication"], "public")
            self.assertEqual(rest["minimum_role"], "none")
            self.assertEqual(rest["priority_tier"], "P0_CRITICAL_SURFACE")
            # Reached 1-hop callee DemoHelper::run_queries dynamic $wpdb->get_results (not static absint line)
            sql_sinks = [s for s in rest["sinks"] if s["class"] == "sql_query_or_read"]
            self.assertEqual(len(sql_sinks), 1)
            self.assertEqual(sql_sinks[0]["via_symbol"], "DemoHelper::run_queries")

            # Soft unchecked check_ajax_referer(..., false); + frontend nonce minting correlation
            soft = by_cb["DemoHelper::soft_nonce_handler"]
            self.assertEqual(soft["nonce_check"], "missing")
            self.assertIn("demo_sec", soft["soft_nonce_actions"])
            self.assertTrue(soft["unguarded_nonce_creators"])
            self.assertEqual(soft["priority_tier"], "P0_CRITICAL_SURFACE")

            # Properly hardened admin handler with negated !current_user_can + terminating nonce -> P3
            admin = by_cb["DemoPlugin::admin_save"]
            self.assertEqual(admin["minimum_role"], "administrator")
            self.assertEqual(admin["capability_check"], "present")
            self.assertEqual(admin["nonce_check"], "present")
            self.assertEqual(admin["priority_tier"], "P3_ADMIN_OR_HARDENED")

            # Shortcode with unescaped attribute echo extracted cleanly
            sc = by_cb["DemoPlugin::render_box"]
            self.assertEqual(sc["trigger"], "[demo_box]")
            self.assertTrue(any(s["name"] == "unescaped_html_attr" for s in sc["sinks"]))

            # Gutenberg block render_callback with wp_kses_post in attribute & dynamic update_option
            blk = by_cb["DemoPlugin::render_card_block"]
            self.assertEqual(blk["entrypoint_type"], "block")
            self.assertEqual(blk["trigger"], "block:demo/card")
            blk_classes = {s["class"] for s in blk["sinks"]}
            self.assertIn("attr_context_mismatch_xss", blk_classes)
            self.assertIn("critical_option_write", blk_classes)

            # Render filter hook (the_content) with unescaped add_query_arg reflected XSS sink
            flt = by_cb["DemoPlugin::filter_content_xss"]
            self.assertEqual(flt["trigger"], "the_content")
            self.assertTrue(any(s["class"] == "reflected_xss_candidate" for s in flt["sinks"]))

            # Direct-access PHP script lacking ABSPATH guard extracted as public frontend
            direct = by_cb["<top-level>@direct-ajax.php"]
            self.assertEqual(direct["authentication"], "public")
            self.assertEqual(direct["trigger"], "direct_php:direct-ajax.php")


class FastPipelineIntegrationTests(unittest.TestCase):
    def test_fast_extract_persists_canonical_artifacts_and_bundle_dispatch_progress(self):
        with tempfile.TemporaryDirectory(prefix="wp-fast-pipe-") as tmp:
            tmp_path = Path(tmp)
            plugin_dir = tmp_path / "demo-plugin"
            plugin_dir.mkdir()
            _write_demo_plugin(plugin_dir)
            db_path = str(tmp_path / "knowledge.db")
            init_db(db_path)

            res_path = str(plugin_dir.resolve())
            build_structural_index(res_path, state_dir_for_db(db_path, res_path), "snap-demo")
            ctx = RunContext(
                jail_dir=res_path,
                path_root=res_path,
                target_file=res_path,
                artifact_resource=res_path,
                db_path=db_path,
                run_id="run-fast-demo",
                snapshot_id="snap-demo",
                active_node="wp_fast_extract",
                sandbox=StaticOnlyEnvironment(target_path=res_path),
            )
            tok = current_run_context.set(ctx)
            try:
                out = asyncio.run(extract_and_persist_wordpress_fast_surface(ctx))
                self.assertEqual(out["status"], "ok")
                self.assertGreaterEqual(out["stats"]["scoped_priority_clusters"], 1)

                # Existing canonical tools work unchanged
                eps_text = get_wordpress_entrypoints()
                cov_text = get_wordpress_audit_coverage(offset=0, limit=20)
                paths_text = get_wordpress_path_candidates()
                self.assertIn("wp-ep-", eps_text)
                self.assertIn("wp-unit-", cov_text)
                self.assertIn("candidate_path_count", paths_text)

                # Fast bundle summary + sequential cluster dispatch
                ctx.active_node = "wp_deep_auditor"
                summary_text = get_wordpress_fast_audit_bundle(summary_only=True)
                self.assertIn("Demo Fast Audit Plugin", summary_text)

                prog_start = get_wordpress_fast_cluster_progress(ctx)
                total_pri = prog_start["priority_clusters"]
                self.assertGreaterEqual(total_pri, 1)

                first_bundle_raw = get_wordpress_fast_audit_bundle()
                self.assertIn("entrypoint_id", first_bundle_raw)
                self.assertIn("primary_unit", first_bundle_raw)
                self.assertIn("callback_excerpt", first_bundle_raw)

                # Calling a second time in the SAME wp_deep_auditor visit must NOT pop cluster #1
                locked_msg = get_wordpress_fast_audit_bundle()
                self.assertIn("CLUSTER_ALREADY_DISPATCHED_THIS_VISIT", locked_msg)

                # Extract JSON inside untrusted fence to test recording coverage via wp_deep_auditor
                start_brace = first_bundle_raw.index("{")
                end_brace = first_bundle_raw.rindex("}") + 1
                first_bundle = json.loads(first_bundle_raw[start_brace:end_brace])
                ep_item = next(
                    it for it in first_bundle["items"]
                    if it.get("entrypoint_id") and it.get("primary_unit")
                )
                pu = ep_item["primary_unit"]
                rec_cov = record_wordpress_audit_coverage(
                    WordPressAuditCoverageBatch.model_validate({
                        "updates": [{
                            "entrypoint_id": ep_item["entrypoint_id"],
                            "unit_id": pu["unit_id"],
                            "attacker_role": pu["attacker_role"],
                            "perspective": pu["perspective"],
                            "status": "reviewed_candidate",
                            "evidence_refs": [ep_item["source_refs"][0]],
                            "rationale": "Audited bundled PHP source and confirmed unguarded sink path.",
                        }]
                    })
                )
                self.assertTrue(rec_cov.startswith("SUCCESS:"), rec_cov)

                # Exact (entrypoint_id, attacker_role, perspective) recovers a typoed unit_id cleanly
                rec_typo = record_wordpress_audit_coverage(
                    WordPressAuditCoverageBatch.model_validate({
                        "updates": [{
                            "entrypoint_id": ep_item["entrypoint_id"],
                            "unit_id": "wp-unit-00000000000000",
                            "attacker_role": pu["attacker_role"],
                            "perspective": pu["perspective"],
                            "status": "reviewed_candidate",
                            "evidence_refs": [ep_item["source_refs"][0]],
                            "rationale": "Exact entrypoint/role/perspective recovers typoed unit_id.",
                        }]
                    })
                )
                self.assertTrue(rec_typo.startswith("SUCCESS:"), rec_typo)

                # Verbose >2000-char model rationale is clipped safely instead of rejecting the batch
                rec_long = record_wordpress_audit_coverage(
                    WordPressAuditCoverageBatch.model_validate({
                        "updates": [{
                            "entrypoint_id": ep_item["entrypoint_id"],
                            "unit_id": pu["unit_id"],
                            "attacker_role": pu["attacker_role"],
                            "perspective": pu["perspective"],
                            "status": "reviewed_candidate",
                            "evidence_refs": [ep_item["source_refs"][0]],
                            "rationale": "Verified guard chain: " + ("x" * 2400),
                        }]
                    })
                )
                self.assertTrue(rec_long.startswith("SUCCESS:"), rec_long)

                # Drain remaining priority clusters across separate visits (resetting per-visit lock)
                for _ in range(total_pri - 1):
                    ctx.wp_fast_visit_cluster_index = None
                    nxt = get_wordpress_fast_audit_bundle()
                    self.assertNotIn("ERROR:", nxt)
                    self.assertNotIn("CLUSTER_ALREADY_DISPATCHED_THIS_VISIT", nxt)
                ctx.wp_fast_visit_cluster_index = None
                done_msg = get_wordpress_fast_audit_bundle()
                self.assertIn("ALL_PRIORITY_CLUSTERS_COMPLETE", done_msg)
                prog_end = get_wordpress_fast_cluster_progress(ctx)
                self.assertEqual(prog_end["pending_priority_count"], 0)
                self.assertEqual(prog_end["status"], "complete")

                # Verify report_export produces verification-candidates.json seamlessly
                write_findings(
                    db_path,
                    res_path,
                    [{
                        "title": "Unauthenticated Arbitrary File Upload in DemoHelper::upload_file",
                        "severity": "CRITICAL",
                        "filepath": "demo-plugin.php",
                        "line_numbers": [33],
                        "cwe": "CWE-434",
                        "description": "Public wp_ajax_nopriv_demo_upload writes uploaded file directly.",
                        "status": "static_confirmed",
                    }],
                    run_id=ctx.run_id,
                )
                out_dir = tmp_path / "out"
                out_dir.mkdir(exist_ok=True)
                exported = export_run_artifacts(
                    db_path=db_path,
                    run_id=ctx.run_id,
                    target=res_path,
                    transcript_path=str(out_dir / "transcript.jsonl"),
                    execution_status="completed",
                    include_wp_verification_manifest=True,
                )
                manifest_path = out_dir / "verification-candidates.json"
                self.assertTrue(manifest_path.is_file(), exported)
                manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
                self.assertEqual(len(manifest["candidates"]), 1)
            finally:
                current_run_context.reset(tok)

    def test_wp_cluster_gate_routes_more_done_stall_and_exceeded(self):
        with tempfile.TemporaryDirectory(prefix="wp-cluster-gate-") as tmp:
            tmp_path = Path(tmp)
            plugin_dir = tmp_path / "demo-plugin"
            plugin_dir.mkdir()
            _write_demo_plugin(plugin_dir)
            db_path = str(tmp_path / "knowledge.db")
            init_db(db_path)
            res_path = str(plugin_dir.resolve())
            ctx = RunContext(
                jail_dir=res_path,
                path_root=res_path,
                target_file=res_path,
                artifact_resource=res_path,
                db_path=db_path,
                run_id="run-gate-test",
                snapshot_id="snap-gate",
                active_node="wp_fast_extract",
                sandbox=StaticOnlyEnvironment(target_path=res_path),
            )
            tok = current_run_context.set(ctx)
            try:
                asyncio.run(extract_and_persist_wordpress_fast_surface(ctx))
                gate = create_classifier("wp_cluster_gate", ["more", "done", "exceeded"], max_visits=2)
                gate_fn = gate.__pydantic_private__["_func"]

                def _run_gate(adk_ctx):
                    ev = asyncio.run(gate_fn(adk_ctx, None))
                    state = getattr(ev, "state", None) or {}
                    route = getattr(ev, "route", None)
                    if route is None:
                        actions = getattr(ev, "actions", None)
                        route = getattr(actions, "route", None)
                        state = getattr(actions, "state_delta", None) or state
                    adk_ctx.state.update(state)
                    return route

                adk_ctx = SimpleNamespace(state={})
                # Visit 1: pending > 0, first visit -> "more"
                self.assertEqual(_run_gate(adk_ctx), "more")

                # Visit 2 without any progress -> stalled -> "done"
                self.assertEqual(_run_gate(adk_ctx), "done")

                # Reset state, dispatch 1 cluster, and hit max_visits=2 -> "done" or "exceeded"
                adk_ctx2 = SimpleNamespace(state={})
                self.assertEqual(_run_gate(adk_ctx2), "more")
                get_wordpress_fast_audit_bundle()
                self.assertIn(_run_gate(adk_ctx2), ("done", "exceeded"))
                # wp_cluster_gate must reset per-visit cluster lock & exploration counter
                self.assertIsNone(ctx.wp_fast_visit_cluster_index)
                self.assertEqual(ctx.wp_fast_visit_tool_calls, 0)
            finally:
                current_run_context.reset(tok)

    def test_wp_deep_auditor_exploration_cap_blocks_runaway_reads_but_allows_reporting(self):
        from core.graph_loader import (
            _WP_FAST_EXPLORATION_CAP,
            _make_active_node_before_tool_callback,
        )

        ctx = RunContext(jail_dir="/tmp", db_path="")
        tok = current_run_context.set(ctx)
        try:
            cb = _make_active_node_before_tool_callback("wp_deep_auditor")
            read_tool = SimpleNamespace(name="read_file")
            report_tool = SimpleNamespace(name="report_findings")
            cov_tool = SimpleNamespace(name="record_wordpress_audit_coverage")

            for _ in range(_WP_FAST_EXPLORATION_CAP):
                self.assertIsNone(cb(tool=read_tool, args={"filepath": "a.php"}))
            capped = cb(tool=read_tool, args={"filepath": "b.php"})
            self.assertIsInstance(capped, dict)
            self.assertIn("CLUSTER_EXPLORATION_CAP_REACHED", capped["result"])

            # Reporting findings and coverage MUST remain unblocked past the exploration cap
            self.assertIsNone(cb(tool=report_tool, args={}))
            self.assertIsNone(cb(tool=cov_tool, args={}))
        finally:
            current_run_context.reset(tok)

    def test_fast_workflow_json_loads_cleanly_without_fork_snowball_or_private_urls(self):
        wf_path = ROOT / "workflow.wordpress.fast.json"
        raw = json.loads(wf_path.read_text(encoding="utf-8"))
        self.assertTrue(raw["config"]["wordpress_audit_profile"])
        self.assertEqual(raw["config"]["scan_mode"], "whole")
        self.assertEqual(raw["config"]["sandbox"]["type"], "static-only")
        self.assertNotIn("api_base", raw["config"])
        self.assertTrue(all("fork_from" not in n for n in raw["nodes"]))

        node_map = {n["id"]: n for n in raw["nodes"]}
        for required_id in ("structural_index", "wp_fast_extract", "wp_deep_auditor", "wp_cluster_gate", "reviewer", "critic"):
            self.assertIn(required_id, node_map)
        # Lean fast reviewer & critic must NOT load giant path/coverage JSONs (prevents 128K exhaustion)
        for judge_id in ("reviewer", "critic"):
            j_tools = set(node_map[judge_id].get("tools") or [])
            self.assertNotIn("get_wordpress_path_candidates", j_tools)
            self.assertNotIn("get_wordpress_audit_coverage", j_tools)

        prompt = get_stage_prompt("wp_deep_auditor", "wordpress-deep-auditor")
        self.assertIn("get_wordpress_fast_audit_bundle", prompt)
        self.assertIn("SINGLE CLUSTER", prompt)
        self.assertIn("ANTI-NOISE", prompt)
        rev_prompt = get_stage_prompt("reviewer", "wordpress-fast-reviewer")
        self.assertIn("Do NOT dump full entrypoint matrices", rev_prompt)
        crit_prompt = get_stage_prompt("critic", "wordpress-fast-critic")
        self.assertIn("DISPROVE", crit_prompt)

        wf, cfg = load_workflow_from_json(
            str(wf_path),
            model_override="openai/test-model",
            load_local=False,
        )
        self.assertIsNotNone(wf)
        self.assertTrue(cfg.get("wordpress_audit_profile"))
        self.assertEqual(cfg.get("scan_mode"), "whole")

    def test_local_overlay_node_models_hybrid_override(self):
        from core.graph_loader import load_raw_workflow_with_overlay

        with tempfile.TemporaryDirectory(prefix="wp-hybrid-ov-") as tmp:
            tmp_path = Path(tmp)
            base_wf = tmp_path / "workflow.wordpress.fast.json"
            base_wf.write_text((ROOT / "workflow.wordpress.fast.json").read_text(encoding="utf-8"), encoding="utf-8")
            local_ov = tmp_path / "workflow.wordpress.fast.local.json"
            local_ov.write_text(
                json.dumps({
                    "config": {
                        "default_model": "openai/deepseek-v4.1-flash",
                        "api_base": "https://example.invalid/v1",
                        "node_models": {
                            "wp_deep_auditor": "openai/deepseek-v4-pro",
                            "reviewer": "openai/deepseek-v4-pro",
                            "critic": "openai/deepseek-v4-pro",
                        },
                    }
                }),
                encoding="utf-8",
            )
            merged, _ = load_raw_workflow_with_overlay(str(base_wf), load_local=True)
            by_id = {n["id"]: n for n in merged["nodes"]}
            self.assertEqual(by_id["wp_deep_auditor"]["model"], "openai/deepseek-v4-pro")
            self.assertEqual(by_id["reviewer"]["model"], "openai/deepseek-v4-pro")
            self.assertEqual(by_id["critic"]["model"], "openai/deepseek-v4-pro")
            self.assertNotIn("model", by_id["deduplicator"])

    def test_deepseek_v4_1_reasoning_effort_and_node_reasoning_overlay(self):
        from core.config import get_llm_kwargs, is_deepseek_v4_1_model, is_non_reasoning_deepseek_model
        from core.graph_loader import load_workflow_from_json
        from core.prompts import get_stage_prompt

        self.assertTrue(is_deepseek_v4_1_model("openai/deepseekV4.1-flash"))
        self.assertTrue(is_deepseek_v4_1_model("openai/deepseek-v4.1-flash"))
        self.assertFalse(is_non_reasoning_deepseek_model("openai/deepseekV4.1-flash"))
        self.assertTrue(is_non_reasoning_deepseek_model("deepseek/deepseek-v4.1-flash-1017"))

        # medium -> low (DeepSeek V4.1 rejects "medium" with HTTP 400)
        _, kw_med = get_llm_kwargs(
            model_id="openai/deepseekV4.1-flash",
            default_model="openai/deepseekV4.1-flash",
            default_reasoning_effort="medium",
            default_timeout=10,
        )
        self.assertEqual(kw_med.get("reasoning_effort"), "low")
        self.assertEqual(kw_med.get("allowed_openai_params"), ["reasoning_effort"])

        # high stays high; none omits reasoning_effort
        _, kw_high = get_llm_kwargs(
            model_id="openai/deepseekV4.1-flash",
            default_model="openai/deepseekV4.1-flash",
            reasoning_effort="high",
            default_timeout=10,
        )
        self.assertEqual(kw_high.get("reasoning_effort"), "high")
        self.assertEqual(kw_high.get("allowed_openai_params"), ["reasoning_effort"])

        _, kw_none = get_llm_kwargs(
            model_id="openai/deepseekV4.1-flash",
            default_model="openai/deepseekV4.1-flash",
            reasoning_effort="none",
            default_timeout=10,
        )
        self.assertNotIn("reasoning_effort", kw_none)

        # Per-node local overlay config.node_reasoning_effort overrides blanket local reasoning_effort
        with tempfile.TemporaryDirectory(prefix="wp-effort-ov-") as tmp:
            tmp_path = Path(tmp)
            base_wf = tmp_path / "workflow.wordpress.fast.json"
            base_wf.write_text((ROOT / "workflow.wordpress.fast.json").read_text(encoding="utf-8"), encoding="utf-8")
            local_ov = tmp_path / "workflow.wordpress.fast.local.json"
            local_ov.write_text(
                json.dumps({
                    "config": {
                        "default_model": "openai/deepseekV4.1-flash",
                        "api_base": "https://example.invalid/v1",
                        "reasoning_effort": "low",
                        "node_reasoning_effort": {
                            "wp_deep_auditor": "low",
                            "reviewer": "high",
                            "critic": "high",
                            "deduplicator": "none",
                            "calibrator": "none",
                            "reporter": "none",
                        },
                    }
                }),
                encoding="utf-8",
            )
            def _agents_of(workflow):
                out = {}
                for e in workflow.edges:
                    for end in (e.from_node, e.to_node):
                        ag = getattr(end, "agent", end)
                        if ag is not None and hasattr(ag, "model"):
                            out[ag.name] = ag
                return out

            wf, _ = load_workflow_from_json(str(base_wf), load_local=True)
            agents = _agents_of(wf)
            self.assertEqual(agents["wp_deep_auditor"].model._additional_args.get("reasoning_effort"), "low")
            self.assertEqual(agents["reviewer"].model._additional_args.get("reasoning_effort"), "high")
            self.assertEqual(agents["critic"].model._additional_args.get("reasoning_effort"), "high")
            self.assertNotIn("reasoning_effort", agents["deduplicator"].model._additional_args)
            self.assertNotIn("reasoning_effort", agents["reporter"].model._additional_args)

            # CLI --reasoning-effort still wins over local node_reasoning_effort
            wf_cli, _ = load_workflow_from_json(
                str(base_wf),
                load_local=True,
                reasoning_effort_override="high",
            )
            agents_cli = _agents_of(wf_cli)
            self.assertEqual(agents_cli["deduplicator"].model._additional_args.get("reasoning_effort"), "high")

        # Anti-FP critic prompt rules present
        crit_prompt = get_stage_prompt("critic", "wordpress-fast-critic")
        self.assertIn("session_token", crit_prompt)
        self.assertIn("plugin_prefix_", crit_prompt)
        self.assertIn("one-time transient token", crit_prompt)


if __name__ == "__main__":
    unittest.main()
