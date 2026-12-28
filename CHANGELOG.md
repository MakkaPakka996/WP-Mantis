# WP-Mantis 更新日志

本文记录 WP-Mantis 每个版本对使用者可见的变化。版本号遵循
[语义化版本规范](https://semver.org/lang/zh-CN/)。GitHub 正式版本见
[Releases 页面](https://github.com/MakkaPakka996/WP-Mantis/releases)。

## [Unreleased]

### DeepSeek V4.1 混合思考支持、按节点推理力度与 Fast Critic 反误报加固（2026-12-28）

- **修复 OpenAI 兼容网关下 DeepSeek V4.1 混合思考被静默关闭的问题（`reference/core/config.py`）**：
  - 新增 `is_deepseek_v4_1_model()` 识别 `openai/deepseekV4.1-flash` /
    `openai/deepseek-v4.1-flash` / `dsv41` 等混合思考模型，不再将其误判为非思考 DeepSeek 端点而清空
    `reasoning_effort`，同时保留原生 `deepseek/*` 非思考端点的向后兼容。
  - 针对 DeepSeek V4.1 服务端仅接受 `{low, high, xhigh, max}`（发送 `medium` 或 `none` 会报
    HTTP 400）的接口契约，自动将 `medium` 规范为 `low`、`none`/`off`/`disabled`
    省略该参数以启用纯非思考快模式，并显式下发 `allowed_openai_params=["reasoning_effort"]` 避免被
    LiteLLM `drop_params=True` 静默丢弃。
- **本地覆写支持按节点推理力度
  `config.node_reasoning_effort`（`reference/core/graph_loader.py`）**：
  - 与 `config.node_models` 对称，可在 `workflow.*.local.json` 中为单模型按节点分配不同思考档位（例如
    `wp_deep_auditor` 用 `low` 控时、`reviewer`/`critic` 用 `high`
    深度反证、`deduplicator`/`calibrator`/`reporter` 用 `none` 极速收尾），CLI
    `--reasoning-effort` 与环境变量 `REASONING_EFFORT` 仍具最高优先级。
- **`wordpress-fast-critic` / `wordpress-fast-reviewer`
  反误报规则加固（`reference/core/prompts.py`）**：
  - 针对真实插件审计中出现的典型误报新增 3 条硬规则：驳回「低权限用户拿自己 `wp_create_nonce()` 跨用户 CSRF 管理员」（WP
    Nonce 绑定 `user_id` + `session_token`）、驳回「仅凭固定前缀
    `do_action('plugin_prefix_' . $action)` 路由即宣称 RCE 而无具体高危注册回调」、驳回「带 Nonce /
    一次性 Transient 令牌 / 状态白名单的公开日志或遥测上报端点」。

### WP-Mantis v2 高速入口中心化审计架构：`workflow.wordpress.fast.json` 与零 Token 确定性 PHP 提取器（2026-12-26）

- **零 LLM Token 确定性 PHP 攻击面提取与风险分层打包（`reference/core/wp_fast_extractor.py`）**：
  - 使用 Tree-sitter PHP 确定性提取 `wp_ajax_nopriv_*`、`wp_ajax_*`、自定义 `*_nopriv_*`、
    `admin_post_nopriv_*`、`admin_post_*`、`register_rest_route()`（解析构造函数属性与
    `permission_callback` 源码）、`add_shortcode()`、读取请求超全局变量的生命周期 Hook
    （`init`/`admin_init`/`template_redirect` 等）以及缺少 `ABSPATH` 保护的直接访问 PHP 脚本。
  - 支持接口/Trait 常量解析、`$this->helper = new ClassName()` 属性到类绑定、同回调多 Hook 自动合并、 未继承
    `abstract class` 自动剔除、`wp_create_nonce` 暴露关联、软 Nonce 校验检测、1–3 跳高危 Sink
    追踪，且绝不因 `nopriv`/公开 REST 函数内部存在正向 `if (current_user_can(...))`
    分支而将其误降级为高权限入口。
  - 将入口按 Patchstack 2026 风险分层（`P0_CRITICAL_SURFACE` / `P1_HIGH_SIGNAL` /
    `P2_MEDIUM_LOW_PRIV` / `P1_ORPHAN_SINK_SWEEP` /
    `P3_ADMIN_OR_HARDENED`）打包为紧凑源码簇 （`wordpress_fast_bundles`），内嵌带行号的回调与共享
    callee 源码片段及显式截断标记，同时完整写入规范的
    `wordpress_entrypoint_matrix`、`wordpress_audit_coverage` 与
    `wordpress_path_candidates` 工件，无缝兼容现有报告导出与二阶段动态验证清单。
- **新增精简独立上下文工作流（`reference/workflow.wordpress.fast.json`）与内置工具**：
  - `reference/core/graph_loader.py` 新增零 Token 确定性节点 `wp_fast_extract` 与防死循环的
    `wp_cluster_gate` 分类器，并在 `wp_deep_auditor` 上增加单次访问单簇锁
    （`CLUSTER_ALREADY_DISPATCHED_THIS_VISIT`）与只读探索软上限（26 次提示收口、40 次拦截额外读码但始终放行
    `report_findings` / `record_wordpress_audit_coverage`），避免单簇追查过多辅助函数触发
    `node_tool_calls_ceiling` 暂停整轮扫描；`wp_fast_extractor.py` 同步预打包 1 跳权限/Nonce
    校验辅助函数（如 `validateNonce`/`validatePostAccess`）并将回调预览提升至 180
    行；`wp_audit_graph.py` 在 `unit_id` 笔误但
    `(entrypoint_id, attacker_role, perspective)`
    完全匹配时自动恢复；`reference/tools/wordpress_audit_tools.py` 新增内置工具
    `get_wordpress_fast_audit_bundle`（总内置工具数 46 → 47，同步更新
    `reference/README.md`）。
  - 默认 `scan_mode: "whole"` 整插件单次跑通，彻底去除 6 层 `fork_from` 上下文雪球与冗余文书阶段
    （`architect`/`threat_modeler`/`planner`/`explorer`/`wp_inventory`
    等）；`wp_deep_auditor` 每次访问以全新干净上下文审计一个预打包高危簇，有效规避 128K 窗口
    `NodeContextExhausted`，下游
    `deduplicator → reviewer → critic → calibrator → reporter`
    全部独立上下文评审，显著压缩运行耗时与 Token 消耗。
  - `wp_fast_extractor.py` 扩展支持 Gutenberg `register_block_type` /
    `register_block_type_from_metadata` 的 `render_callback`、带高危 XSS/注入 Sink
    的前后台渲染钩子（`the_content`/`comment_text`/`wp_footer`/`admin_notices`
    等）、属性上下文错配（`wp_kses_post`/`wptexturize` 进 HTML 属性）、未转义 `add_query_arg`
    反射、关键/动态 `update_option` 及动态 `call_user_func($var)`；同步在
    `wp_patchstack_screener.py` 补充区块渲染回调与关键选项写入统计。
  - `workflow.wordpress.fast.json` 的 `reviewer` / `critic` / `reporter`
    切换为轻量源码优先 Prompt（`wordpress-fast-reviewer` / `wordpress-fast-critic` /
    `wordpress-fast-reporter`），移除 60K+ 路径候选与覆盖率大 JSON 注入以消除 128K
    上下文耗尽；`wp_deep_auditor` 聚焦 Patchstack 2026
    七类可接收硬洞并屏蔽限流/枚举/纯管理员等低危噪声；`graph_loader.py` 新增 `config.node_models` 支持本地
    overlay 无需复制节点数组即可配置强/快模型混搭。
  - `WordPressAuditCoverageUpdate.rationale` 对超过 2000 字符的详尽模型说明自动安全截断为
    `1997 + "..."`，避免强推理模型因说明偏长触发整批覆盖率校验失败。
  - **真机实跑验证**：使用 `workflow.wordpress.fast.json` + 强/快模型混搭（`qwen3.8-max` 深审/评审 +
    `deepseek-v4.1-flash` 汇总）在真实插件 `booking-activities 1.19.11` 与
    `wpDiscuz 7.8.1` 上完成全量实测：`booking-activities` 24/24 优先簇与 `reviewer`/`critic`
    全部 **0 次 `NodeContextExhausted`**、**`exit_code = 0`** 正常完成并发现深层 `CWE-327`
    弱熵密钥缺陷；`wpDiscuz 7.8.1` 耗时由旧版 8 小时 14 分钟降至 37 分钟（提速 13.1 倍，Prompt Token 减少
    94.7%）。
- **测试与文档**：新增 `reference/tests/test_wp_fast_pipeline.py`（覆盖确定性提取、规范工件兼容、
  `wp_cluster_gate` 路由及快速工作流加载导出），更新 `WP-MANTIS.md` 补充快速工作流用法。

### WordPress 大插件实跑复盘优化：PHP 切片过滤、跨 Campaign 去重与高频工具报错消除（2026-12-26）

- **WordPress `--scan-mode auto` 聚焦后端 PHP 切片**：`reference/core/depth.py` 在
  `count_active_security_files()` 与 `plan_depth_batches()` 中新增
  `wordpress_php_focus` 开关（默认 `False` 保持通用仓库行为不变，`reference/main.py` 在
  `wordpress_audit_profile` 开启时传入 `True`），避免纯前端 `.js`/`.html` 静态资源单独切出 campaign
  引发整站重复扫描，同时将 WordPress `languages/` 目录与 `*.l10n.php` 翻译文件纳入低噪声过滤。
- **跨 Campaign 同根因语义去重与 PHP 路径提升**：`reference/core/wp_verification.py` 的
  `build_candidate_manifest()` 在保留精确去重的基础上，新增两类保守合并规则：（1）同文件 + 同 CWE 族 +
  强行号重叠（且符号不冲突）合并；（2）前端 `.js`/`.html` 调用方候选与后端 `.php` 处理器候选命中同一 WordPress
  action/handler 符号时合并，并自动以 `.php` 后端路径作为规范主条目、保留最高严重度，同时通过排除 `__construct` /
  `start_el` 等通用方法名与强行号重叠约束防止同文件不同漏洞误合并。
- **消除实跑高频工具报错与 `wp_inventory` 失控**：
  - `reference/workflow.wordpress.json` 为 `wordpress_blind_discovery` 与
    `wordpress_reverse_sink` 开放只读 `get_wordpress_audit_coverage`（继续保持与
    `get_wordpress_path_candidates` 隔离），便于直接复制稳定 `unit_id`。
  - `reference/core/prompts.py` 强化服务端 PHP 漏洞 `filepath` 锚定后端 PHP
    文件、`wp_inventory` 切片收口与工具调用收敛、各阶段 `record_wordpress_audit_coverage` 唯一允许的
    `perspective` 明确提示、`planner` 的 `workspace/` 路径约束以及 `deduplicator` 显式
    `duplicate_ids` 约束。
- **回归测试**：在 `reference/tests/test_wp_mantis_fixes.py` 新增 3 组单元测试覆盖上述改动。

### 源码审计与初筛信号精炼：软 Nonce 校验、Meta 跨请求流、LFI AST 全覆盖与静态降噪（2026-12-21）

- **补齐 `wordpress_audit_tools.py` 关键高危 Sink 与跨请求状态盲区**：
  - Tree-sitter PHP 词法 Sink 补齐 `include_once_expression`、`require_expression` 与
    `require_once_expression`（此前仅识别 `include_expression`）；`_SINKS` 扩展覆盖
    `maybe_unserialize`、`wp_delete_file`、`file_get_contents`、`do_shortcode`（Patchstack
    2026 明确接收 Unauthenticated/Subscriber/Customer 短代码执行）、`wp_insert_user` /
    `wp_create_user` / `wp_set_auth_cookie` / `wp_signon` 以及命令执行函数。
  - 修复 `update_user_meta` / `add_user_meta` / `update_post_meta` /
    `add_post_meta` 与 `get_user_meta` / `get_post_meta` 的第二参数键名匹配（此前仅匹配第一参数且缺失
    meta 读取正则，导致跨请求存储型流漏报）。
  - Nonce 线索识别新增 `check_admin_referer()` 缺权检测及裸调用
    `check_ajax_referer(..., false)`（`$die=false` 且返回值未检查）的软校验检测，并在
    `_entrypoint_sink_ranks()` 中将软校验文件提升至最高优先级（`rank=0`）。
- **精炼 `wp_patchstack_screener.py` 降噪与高信噪比特征**：
  - 自动过滤无具体子类继承的 `abstract class` 中的 REST/AJAX 注册（常见于免费版遗留的 Pro 基类），单独计入
    `dead_abstract_entries` 避免拉高攻击面评分。
  - 过滤仅含静态表前缀（`$wpdb->prefix`/`$wpdb->posts` 等）或 `intval()`/`absint()` 强转的
    `$wpdb` 查询，减少 `raw_wpdb_sinks` 静态误报噪声。
  - 新增 `ajax_auth_missing_cap`（Subscriber AJAX 缺权回调计数）、`soft_nonce_checks`、
    `jsonp_callback_sinks`（`application/javascript` 响应直接输出请求参数）、
    `do_shortcode_sinks` 及文件约束提示（`upload_mimes` / `sanitize_file_name` /
    `basename`）。
- **同步强化 `reference/core/prompts.py` 审计提示与回归测试**：在盲审、逆向 Sink、研究员与对抗评审 Prompt
  中补充软 Nonce 校验、JSONP JS 上下文转义错配、无子类抽象基类排错、上游 SQL `prepare()` 与文件路径/扩展名约束核查要求，并在
  `reference/tests/test_wp_mantis_fixes.py` 新增 2 组单元测试。

### weForms 1.6.31 全量静动态复盘修复：remote 沙箱参数保留、验证库路径丢失、Channel C 探针扩展与覆盖/去重强化（2026-12-18）

- **保留 `--sandbox remote` 覆盖时的本地配置**：`reference/scripts/configure.py` 的
  `_apply_config_updates_to_dict()` 将字符串形式的 `sandbox` 覆盖（如命令行
  `--sandbox remote`）规范化为 `{"type": "remote"}`，在类型未切换时保留
  `workflow.wordpress.local.json` 中已配置的 `sandbox.options`（容器名、复位命令、探针与
  `runtime_target_path`）；切换至 `static-only` 或其他沙箱类型时仍按原逻辑清空不兼容选项。
- **修复动态验证库 `verify.db` `filepath` 置空**：`reference/core/database.py` 的
  `canonical_filepath()` 在 `target_file` 为单个文件路径时不再将自身路径误缩为
  `""`；`reference/core/wp_verification.py` 的 `clone_manifest_findings()`
  改为传入插件根目录 `manifest["target_root"]` 与相对路径 `rel_filepath`，避免动态验证克隆的 finding
  丢失文件路径与同文件同根因分组能力。
- **扩展 Channel C 运行时探针 Hook**：`reference/scripts/wp-mantis-oracle.php` 新增
  `before_delete_post` / `delete_attachment`（事件 `post_deleted`）、`wp_mail`（事件
  `mail_dispatched`，仅记录收件人数与主题哈希，不记录邮件正文或 PII）及 PHP 致命错误 shutdown hook（事件
  `php_fatal_error`），全部继续受合法 16–64 位十六进制 `X-Mantis-Nonce`
  门控；`reference/tools/sandbox_tools.py` 同步将三类事件纳入 `_WP_ORACLE_MUTATION_EVENTS`。
- **消除 `read_file` 重复插件根目录前缀误报**：`reference/tools/research_tools.py` 的
  `read_file()` 在原始相对路径不存在且以 `<basename(jail_dir)>/` 开头时安全剥离该重复前缀，同时保持
  `jail_dir` 越界/符号链接隔离与单文件模式守卫不变。
- **补充未审计风险分层汇总与候选清单精确去重**：`reference/core/report_export.py` 的
  `_wordpress_coverage_summary()` 汇总逐资源与全局
  `pending_risk_tier_counts`；`reference/core/wp_verification.py` 的
  `build_candidate_manifest()` 在写入候选清单前合并跨 campaign 的精确重复项（同文件、同
  CWE、同行号且同签名/同标题，保留更高优先级条目并在 `deduplicated_source_ids` 与 `deduplicated_count`
  中留痕）。
- **回归测试与验证**：在 `reference/tests/test_wp_mantis_fixes.py` 新增 5 项回归测试（覆盖
  `--sandbox remote` 选项保留与上述 4 项修复）。全部 7 个改动 Python 文件 `py_compile` 与
  `git diff --check` 通过；项目 `.venv` 运行
  `test_wp_mantis_fixes`、`test_wp_verification`、`test_run_completion`、`test_wp_audit_graph`、`test_wp_second_upgrade`、`test_cl5_sandbox_gates`
  共 113 项回归全部通过（3 项环境跳过）；历史运行目录 `runs/weforms-full-20261217-191520/` 与只读插件源码未修改。

### 批次 C：Patchstack 2026 提交就绪报告包导出与拒稿风险预检清单（2026-12-17）

- 新增确定性导出模块
  `reference/core/patchstack_submission.py`（`schema: "wp-mantis-patchstack-submission/v1"`），关联
  finding、独立动态证据账本、最新 `wp_patchstack_focus` 决策、历史快照与一致性冲突，逐条输出 fail-closed
  提交就绪状态（`ready_to_submit` / `needs_verification_or_facts` /
  `do_not_submit`）、阻塞项（未动态确认、命中排除项、策略缺项、账本冲突）、预警项（规则 14.1 XP
  折减、同文件同类别疑似同根因分组、缺少历史快照）及面向 Patchstack 2026 提交表单的逐项核对清单。
- 接入 `reference/core/report_export.py`：`export_run_artifacts()` 自动持久化
  `workspace/kb/wordpress/patchstack-submission-packet.json/.md` 工件并输出运行目录
  sidecar，在 `review-packet.md` 中新增「Patchstack 2026
  提交就绪度与拒稿风险预检」汇总，同时在证据与策略表中联动展示批次 A 的 `xp_penalty` 与批次 B 的 `changed_fields`。
- 同步更新 `docs/wp-mantis-patchstack-rules.md`，并在
  `reference/tests/test_wp_mantis_fixes.py` 中新增 4 项批次 C 单元测试（纯合成模拟数据），覆盖
  `ready_to_submit` 正向判定、`do_not_submit`/`needs_verification_or_facts`
  fail-closed 拦截、同根因分组提示以及 `export_run_artifacts()` 端到端 sidecar 导出。

### 批次 B：只读挂载下的 WordPress 运行时可观测性、结构化状态差异与 Channel C 证据门禁（2026-12-17）

- 新增只读状态探针脚本 `reference/scripts/wp-mantis-state-probe.py`，在保持 `database` 与
  `uploads` 摘要兼容的同时，输出 `application_state`（关键 WordPress options
  哈希、用户角色哈希、文章统计、上传文件计数与 oracle 事件摘要）。
- 新增严格被动只读的 WordPress MU-Plugin 观测探针
  `reference/scripts/wp-mantis-oracle.php`：仅在请求携带合法 `X-Mantis-Nonce`（16–64
  位十六进制）时，于
  `updated_option`、`added_option`、`set_user_role`、`wp_handle_upload`、`wp_insert_post`、`rest_post_dispatch`
  及 AJAX `admin_init` 处采集 `WP_PLUGIN_DIR` 相对调用栈并追加脱敏
  JSONL（`wp-mantis-oracle/v1`）至
  `workspace/.mantis_wp_oracle.jsonl`，不修改任何插件源码或运行时行为。
- `reference/tools/sandbox_tools.py` 升级 `_observed_state_changes()`：在
  `application_state` 发生变化时附带脱敏字段列表 `changed_fields`（仅记录键名，不保存原始值）；新增
  fail-closed 的 Channel C 校验 `_verify_wp_oracle_evidence()` 并向后兼容地接入
  `check_reached_sink_evidence()`、`_note_dynamic_evidence()` 与
  `_run_sandbox_with_evidence_unlocked()`（仅在动态沙箱中读取容器内 oracle 日志，导出
  `WP_MANTIS_ORACLE_LOG`，并在证据判定前采集 `after_state` 与结构化状态变化）。
- `reference/core/wp_verification.py` 的
  `build_verification_candidate_directive()` 补充说明：启用只读 MU-Plugin 观测探针时，可在 HTTP
  验证请求中携带 `X-Mantis-Nonce: $MANTIS_SENTINEL_NONCE` 请求头用于运行时关联。
- 同步更新 `docs/wp-mantis-patchstack-rules.md`，并在
  `reference/tests/test_wp_mantis_fixes.py` 中新增 4 项批次 B 单元测试（均使用纯合成良性模拟数据），覆盖
  `application_state` `changed_fields`、Channel C 正向确认、fail-closed 拒绝（错误/缺失
  nonce、畸形 JSON、静态环境、不匹配 `sink_symbol`）以及探针脚本与验证指令检查。

### 批次 A：对齐 Patchstack 2026 规则（XP 扣分与排除项）、覆盖队列风险排序与 Nonce 静态交叉线索（2026-12-17）

- `reference/policies/patchstack-2026-focus.json` 更新至 `2026.12.17`，新增规则 14.1 的
  `patchstack_xp_penalty_rules`（满足 1 项条件 `x0.5`、满足 ≥2 项 `x0.25`：需用户交互
  `UI:R`、mVDP 高复杂度 `AC:H`、无自有 POP 链的 PHP 对象注入）。
- `reference/core/schemas.py` 在 `WordPressPolicyCandidateInput` 中向后兼容地新增 6
  个字段：`csrf_multi_step`、`bac_idor_low_impact_object_only`、`discloses_private_content_only`、`file_upload_legacy_extension_only`、`user_interaction_required`、`poi_has_own_pop_chain`。
- `reference/tools/wordpress_policy_tools.py` 新增 `_xp_penalty_multiplier()` 并接入
  `_patchstack_factor_fields()` 与 `_priority()`；在 `_program_eligibility()` 与
  `_evaluate()` 中显式落地 Patchstack 2026 规则 3.9（低影响 IDOR 对象）、规则 4.4（非 mVDP
  私密/草稿/受限内容泄露）、规则 4.7（多步 CSRF）与规则 4.8（`.phtml` 等遗留扩展名上传）排除检查；保持
  `patchstack_axp_library.py` 仅作为历史参照（`gate_effect: "none"`）的边界不变。
- `reference/tools/wordpress_audit_tools.py` 在 `get_wordpress_audit_coverage()`
  中新增确定性风险优先级排序（`unresolved` > `not_started`，未认证 > Subscriber/Customer >
  Contributor > 高权限，高危 sink/nonce 线索优先），输出逐单元
  `priority_tier`（`P0_unauth_sink`～`P4_high_priv`）及
  `pending_risk_tier_counts`；`_read_source_observations()` 新增静态
  `nonce_guard_leads` 交叉分析，识别调用 `wp_verify_nonce`/`check_ajax_referer` 但同函数未见
  `current_user_can`/`user_can`/`is_super_admin` 的函数并关联 `wp_create_nonce` 点，写入
  `entry-to-sink-candidates.json/.md`。
- 同步 `docs/wp-mantis-patchstack-rules.md` 核对日期至 `2026-12-17`，补充规则 14.1 XP
  扣分、覆盖队列风险排序说明，并将本地实验容器说明同步为 `wp-mantis-weforms-latest-wp`（WordPress 7.2 /
  weForms 1.6.31、`127.0.0.1:8089`、`reset-wp-mantis-state.py`）。
- 在 `reference/tests/test_wp_mantis_fixes.py` 中新增 4 项批次 A 单元测试，覆盖规则 14.1 XP
  扣分、规则 3.9/4.4/4.7/4.8 排除判定、覆盖队列风险排序以及静态 `nonce_guard_leads` 交叉分析。

### 修复动态验证跨文件读取、Trace 覆盖、证据账本单调性与调度器上下文膨胀（2026-12-17）

- 动态验证模式（存在 `verification_finding_id`）下放行 `read_file`、`list_files` 与
  `get_function_boundary` 对同插件目录内其他源文件的只读访问（保持 `jail_dir` 越界隔离），并清理
  `apply_verification_graph` 中 `reproducer` 的工具列表：移除仅适用于 `--scan-mode changed` 的
  `get_prior_poc`、`record_regression_check`、`list_prior_findings`，补齐
  `list_files`、`find_symbol`、`find_callees`。
- `record_tool_trace` 增加 `finding_<id>_` 与上下文 `tool_trace_scope` 前缀，修复多候选验证中
  `workspace/.structured/tool_trace/000001.json`
  互相覆盖的问题；`report_export._load_tool_traces` 改按
  `(timestamp, finding_id, sequence)` 排序，使 `environment-cleanup.md`
  按真实时间线展示全部候选轨迹。
- `_record_finding_evidence` 引入证据状态等级
  `_EVIDENCE_STATE_RANK`（`not_attempted < evidence_absent < output_observed < effect_observed < evidence_present`）：非
  `patcher` 阶段保留已观察到的更高等级证据与状态变化，同时记录 `last_attempt_state` 与
  `last_attempt_reason` 供审计回溯；`patcher` 维持以最后一次复测为准的语义。
- 新增 `resolve_verification_source_db()` 并接入 `main.py`：`--verify-manifest` 在未显式传
  `--verification-source-db` 且目标库无 `source_run_id` 时，自动查找清单同目录的
  `knowledge.db`；缺失时给出明确的参数提示。
- 移除 `reference/workflow.wordpress.json` 中 `wordpress_coverage_scheduler` 的
  `fork_from: "explorer"` 与
  `prefix_group: "audit_stem"`，消除多轮覆盖调度循环反复继承前置长上下文的开销，并重新生成
  `docs/wp-mantis-workflow.md`。
- `completion_summary()` 支持 `evidence_by_finding`：在 `run-completion.json` 中输出
  `dynamic_verification`
  汇总（`dynamic_confirmed`、`target_behavior_observed`、`evidence_state_counts`），无静态覆盖单元且运行完成时将
  `audit_status` 标为 `verified`、`partial_verified` 或 `unconfirmed`，并在
  `review-packet.md` 中同步展示动态验证汇总。
- 新增回归测试 `reference/tests/test_wp_mantis_fixes.py`（6 项用例）；原有静动态运行日志未修改。
- 验证：全部 8 个修改的 Python 文件 `py_compile`
  通过；`render_wordpress_workflow.py --check`、`test_skills_integrity.py`（7 项）与
  `git diff --check` 通过；项目 `.venv` 运行
  `test_wp_mantis_fixes`、`test_wp_verification`、`test_run_completion`、`test_wp_audit_graph`、`test_wp_second_upgrade`、`test_cl5_sandbox_gates`
  共 95 项回归全部通过（3 项环境跳过），另完成 WeForms 历史库副本离线重导出校验；未对真实 Docker 容器或线上模型 API 执行实弹运行。

### 串行化动态验证并区分目标行为观察与动态确认（2026-12-17）

- 动态验证的复位、PoC、哨兵读取、状态探针和证据账本写入现在属于一个运行级事务；并行模型工具调用不会再同时复位同一个 WordPress 容器。
- 普通 `run_sandbox` 也进入同一事务锁，避免准备 PoC 时撞上其他 finding 的复位。每次调用记录是否等待锁和等待时长，方便在
  `transcript.jsonl`、工具轨迹和证据账本中复盘。
- Finding 证据新增 `target_behavior_observed`、`observation_basis`、`evidence_present`
  和明确的 `dynamic_confirmed` 字段。HTTP/WordPress
  响应或数据库/应用状态变化只能说明观察到目标行为，不能单独升级为动态确认。
- Reporter、`get_evidence_ledger()` 和中文复盘报告现在同时展示两种状态，避免把“有响应/有状态变化”误读成“漏洞已复现”。
- Patchstack triage 的阶段提示同步要求模型区分 `target_behavior_observed` 与
  `dynamic_confirmed`，不会因为目标返回了成功响应就直接写成已确认。
- 新增并发复位回归测试、状态变化观察测试和 WordPress 响应观察测试。
- 修正运行完成回归测试的导出包装器，使其透传新增的验证清单参数，避免正常报告导出被测试替身误报失败。
- 验证：沙箱门禁、逐 finding 证据和 WP 第二轮升级回归共 70 项通过。

### 修复模型流中空结束片段与畸形工具参数的重试

- `ResilientLiteLlm` 收到 thought-only/空 `STOP` 后紧接 `MALFORMED_FUNCTION_CALL`
  时，不再先把空片段交给 ADK 并锁定为已完成回合；空片段的 token 用量仍计入运行账本。
- 畸形工具调用最多进行两次有界非流式修正。只有模型重新给出可解析的工具参数并由工具成功执行，阶段才继续；重试耗尽仍将阶段标记为不完整，不能把已写入的部分覆盖记成完整审计。
- 未修改 finding 证据门槛、覆盖完成条件、动态复现策略或报告状态。
- 验证：模型响应、WordPress 审计图、finding 证据与结果完整性回归共 89 项通过；包含正常工具调用保持原样、畸形调用可恢复、重试耗尽后
  fail-closed。另做 DeepSeek Flash 小型 API
  canary：基础工具往返、流式/非流式适配器及合成威胁模型结构校验通过；未执行插件审计或漏洞测试，详见开发报告。

### 让不可修复的模型格式错误继续工作流

- 畸形工具调用达到修正上限后，Mantis 生成零成本的内部“不完整”结束响应，让 ADK 进入后续节点。
- 错误、已写入的工具结果和阶段未完成标记继续保留。后续节点可以读取已有材料，但不会把当前阶段计为完成。
- Reviewer、Critic 和 Reproducer 等判定节点继续使用原有的 fail-closed fallback，格式错误不能升级为确认漏洞。
- 阶段存在未完成标记时，完成状态回调不会写入 `static_confirmed`、`dynamic_confirmed` 或
  `patch_verified`。
- 新增格式恢复和状态门禁回归，验证普通节点可继续、判定节点安全路由、未完成阶段不产生完成状态。

### 允许部分静态结果交接到动态验证

- `failed` 或 `paused` 的静态运行只要生成了有效候选清单，就可以用 `--verify-manifest` 验证清单中的候选。
- 动态任务指令会明确告知 Agent 静态覆盖不完整，未列出的入口不能视为已审计。
- 完整性校验、源码快照、Docker 插件哈希、只读挂载和逐候选复位门禁保持不变。
- 未知的静态运行状态和空候选清单仍然拒绝进入动态阶段。

### 修复动态验证的静态数据库交接

- 新增 `--verification-source-db`，动态验证可以从静态运行的 `knowledge.db` 读取
  finding，同时把验证结果写入独立数据库。
- 修复使用新的动态数据库时找不到静态 finding 的问题。
- 增加静态数据库与动态数据库隔离的回归测试。

### 让覆盖台账成为可继续派发的队列

- 新增程序控制的 `wordpress_coverage_gate`。覆盖调度器每次只处理有界批次，程序在批次结束后重新读取待处理单元，有进展就继续派发。
- 覆盖读取工具支持 `pending_only=true`，优先返回 `not_started` 和 `unresolved`
  单元；覆盖完成条件改为待处理数为 0，而不是调度器 Agent 返回一次结果就结束。
- 覆盖门设置 40 次访问上限，并在连续批次没有进展时保守结束。此时报告保留 `partial` 和剩余单元，不把不完整审计伪装成完成。
- 覆盖记录缺少 `attacker_role` 时，若带有稳定 `unit_id`，程序从当前 worklist
  恢复真实角色；无法唯一恢复的更新单独跳过，不再让同批有效更新全部失败。
- 验证：WordPress 审计图、验证图、文档、空响应恢复、证据账本和结果完整性回归共 112 项通过，1 项 Linux mountinfo 测试因当前
  macOS 环境跳过。

### 将 WordPress 审计拆成静态发现和独立动态验证

- `workflow.wordpress.json` 现在只执行静态发现、Reviewer/Critic 技术审查、校准与静态报告； 同轮
  `reproducer`、Patchstack focus/triage 已从静态主图移除。
- 静态运行生成 `verification-candidates.json`：包含源运行 ID、finding ID、优先级与源码文件树 SHA-256；
  报告同时给出清单位置。只有静态运行完整结束后，清单才允许进入动态阶段。
- 新增 `--verify-manifest` 独立运行入口。运行器从数据库按清单 ID 重新读取静态候选，复制到新的验证 run， 保留静态 finding
  ↔ 验证 finding 的映射，按优先级串行测试；每轮只允许访问并记录当前 finding 的证据。
- 动态阶段通过 `--verification-source-db` 读取第一阶段的 SQLite 知识库；动态阶段的 `--db`
  可使用独立数据库，transcript、spend report、日志和退出码仍使用单独运行目录。
- 动态开始前重新计算宿主源码哈希，并通过 PHP CLI 对 Docker 中明确配置的 `runtime_target_path` 做同算法哈希；
  并确认插件目录所在挂载为只读。代码不一致、清单损坏、源码挂载可写或静态运行不完整时，在 PoC 执行前拒绝运行。
- 每个候选必须配置成功的 `reset_cmd`/`reset_argv`。全部候选处理后才进入一次 Patchstack focus、triage 与最终
  Reporter； 动态验证不记作静态代码覆盖，也不包含 patcher。
- 本机 overlay 已补齐专用 WeForms 容器、只读插件目录、逐候选复位和状态探针；真实运行前仍须先生成完整静态候选清单。
- 专用 Apache 增加容器内 `8089` 监听别名；静态 finding 的动态验证指令会读取 sandbox 配置中的
  `wordpress_base_url`，明确告诉 Agent 应访问
  `http://127.0.0.1:8089`。宿主机和容器内请求使用同一地址，避免访问 8088 后被重定向到容器不可达的宿主映射端口。
- 新增动态任务指令测试：确认候选优先级、两侧 finding ID、假设属性和可访问的测试 URL 会一同传给 Agent；非法 URL 会在构造指令时拒绝。
- 验证：候选清单、源码变更拦截、独立 finding 克隆、静态/动态图拓扑、PHP 容器哈希算法一致性、 finding ID
  越界拒绝、空候选/未完成清单拒绝、优先级排序和可写挂载拒绝通过。共运行 82 项测试，81 项通过，1 项因 macOS 没有 Linux
  `/proc/self/mountinfo` 而跳过。 两种工作流使用 DeepSeek 参数本地编译通过。未对真实容器运行 PoC。

### 配置并验证独立 WeForms 动态实验环境

- `reference/workflow.wordpress.local.json` 现在指向专用容器
  `wp-mantis-weforms-latest-wp`，固定 WordPress 7.2.0 / weForms 1.6.31；审计目标使用
  `targets/weforms-latest/weforms`，与容器挂载源码逐文件哈希一致（368 个文件），挂载状态为只读。
- WeForms 实验 Compose 增加只读挂载的 `reset-wp-mantis-state.py`。复位会先安全恢复可写 WordPress
  文档根目录，再清空该专用数据库的现有表、导入私有 SQL 基线，检查版本和 HTTP 服务，最后再次导入 SQL
  基线以清除健康检查可能产生的临时数据；WeForms 只读源码挂载不参与清理。
- 每次 finding 前记录 SQL 转储哈希和 `wp-content/uploads` 文件清单哈希。健康检查使用静态 WordPress 资源与只读
  `SELECT 1`，避免健康探测改写数据库。
- Docker 周期健康检查也使用静态资源与只读 `SELECT 1`，不再访问会启动 WordPress 并写入 transient 的登录页。
- 验证：连续复位后版本为 WordPress 7.2 / weForms 1.6.31；临时改写数据库 option、写入 uploads
  文件和站点根目录文件后，复位使数据库/上传摘要回到原值并清除两个文件；健康检查前后状态摘要相同；Mantis 自身 remote preflight
  通过；运行时源码指纹与本机源码相同且 `read_only=true`；宿主机 REST `/wp-json/` 返回 HTTP 200。
- 同一 WeForms REST 地址现可从容器内部 `127.0.0.1:8089` 和宿主机 `127.0.0.1:8089` 访问，均返回 HTTP
  200；原容器内端口 8088 会按 WordPress 规范地址重定向至 8089。
- 项目 `.venv` 已按带哈希的 `requirements.txt` 安装锁定依赖（含
  `google-adk 2.14.1`、`litellm 1.110.1`）；`pip check` 无冲突，依赖 preflight 与 sandbox
  preflight 均通过。
- 更新后运行 84 项针对性回归，83 项通过、1 项因 macOS 不提供 Linux `/proc/self/mountinfo` 而跳过；Python
  编译、JSON/Compose 配置及 `git diff --check` 通过。
- 未运行模型、静态审计或漏洞 PoC；验证的是容器配置、逐项复位、版本一致性与运行器门禁。

### 保存完整长文本并同步工作流文档

- JSONL 保留短预览，完整可见正文另存到 `<transcript文件名>.payloads/`， 按内容 SHA-256 去重。模型的 thought
  部分不进入正文文件，错误详情保持脱敏。
- 模型输出、工具参数与响应、错误详情和阶段预览均可关联完整文件。 报告新增全文链接，`transcript-payloads.json`
  保存长度、校验值和校验结果。
- 正文完整且引用校验通过时，预览截断不会单独使导出变成 `partial`。 文件缺失、损坏、写入失败或上游内容已截断时，仍保留不完整状态。
- 新增工作流图生成脚本及 `--check` 检查。使用说明、历史来源和 Patchstack 集成说明同步当前节点与分支，保留开发日志的历史记录。
- 验证通过 338 项相关回归，包含 13 项新增测试，以及历史会话可见正文的副本回放。 原始数据库和日志未修改，没有重新调用模型或运行动态审计。

### 区分执行、审计完成性与串行任务归属

- 新增 `run-completion.json`、spend report 的 `completion` 字段和数据库工件，
  分别展示执行结果、已记录范围的覆盖进度及待审查候选。
- `reported` 候选明确显示待审查；退出码 0 不再被报告文案等同于审计完成。 保留原退出码和 `runs.finalized` 的程序流程语义。
- 覆盖统计对同一任务内的规范单元去重，未知或冲突状态保守计入待处理， 没有数据时显示 `unknown`，不推断插件整体覆盖率。
- 串行和并行的阶段、文本、工具及错误日志均记录完整任务身份和轮次。 多轮任务的暂停和失败路径使用相同的轮次键，避免被第一轮完成记录遮盖。
- 在收尾汇总后导出最终报告，重复调用 pipeline 时清理上次运行的统计状态。
- 验证通过 285 项回归、三份历史数据库副本的离线重导出，以及当前模型的一次 只读运行。新增 8 项专项测试，未修改原始历史数据库。

### 新增自建 WordPress 插件功能测试

- 新增 `reference/tests/fixtures/wp-runtime-smoke/`，覆盖 REST、设置权限、文本校验、
  短代码和插件生命周期，没有刻意植入漏洞。
- 新增 `reference/scripts/test_wp_runtime.py`，使用临时数据库和独立容器，通过 Apache 的 HTTP
  入口验证功能，结束后清理容器和网络。
- 测试脚本支持 `--http-port`，兼容本机实验镜像监听 `8088` 的配置。
- WordPress 6.9.4 / PHP 8.2.31 环境中的 21 项检查通过，包含参数类型、短代码转义、 源码未变化和资源清理。

### 修复未完成阶段被当作成功运行

- 持续空响应或未恢复的阶段错误现在使运行返回 `1`，并保留未完成阶段名称。
- 运行统计与数据库记录新增 `incomplete_stages`；没有开启 transcript 时也会记录。
- 阶段进入记录标为 `running`；复盘报告的阶段表展示完成状态，旧日志显示 `unknown`。
- 失败或审查未完成的运行导出 SARIF 时标为 `partial`。预算暂停继续返回 `2`。
- 每个 campaign 使用独立的阶段状态容器，避免不同任务之间共享未完成标记。
- 异常或预算中断时，最后一个已进入的阶段会标为 `incomplete`。
- 验证通过 117 项离线回归与 7 项仓库完整性测试，覆盖本地模拟模型、退出码、 消耗统计、完成状态及报告导出。未调用付费模型或运行真实插件审计。

### 修复 WP 阶段数据、模型错误、证据账本与动态复位

- 入口矩阵校验错误现在返回具体字段与原因；当入口 ID 仅有一个字符差异、且源码引用能唯一对应时，审计工具会将其映射回规范 ID，否则列出可选规范 ID
  并要求重新读取矩阵。
- 缺失源码路径时只建议目标目录内的近似路径，排除符号链接和大型目录，并明确要求重新读取实际文件；不存在的路径不再被当作已审查内容。
- 模型返回格式错误的函数调用参数时，最多追加一次非流式、带 schema 提醒的重试；重试仍失败或模型持续返回空内容时，transcript 将该阶段标为
  `incomplete` 并保留原因，不再显示成正常完成。
- 证据账本区分 `effect_observed`、`output_observed` 与到达 sink
  的动态证据：数据库/应用状态哈希变化和实际命令输出都会留痕，但单独都不会把 finding 标为已复现；输出保存脱敏文本和
  SHA-256，每次工具调用覆盖旧状态，避免沿用上次 PoC 的证据。
- WordPress 动态复现在执行前要求完整复位命令；复位未配置时 fail-closed。远程沙箱可用受信任的 root 身份复位，同时以
  `www-data` 执行 PoC；健康检查失败时先尝试一次显式复位，再重试健康检查。
- WeForms 本地 Docker 配置现使用受 root 保护的数据库和可写 WordPress 文档根目录快照，复位时保留只读挂载的 WeForms
  源码并重新创建空 workspace；健康检查跟随 HTTP 重定向且要求 REST 响应正文非空。
- 实测在 Docker 中创建临时数据库 option、uploads 文件、文档根目录文件和 workspace
  文件，复位后四者均消失，状态探针哈希回到同一基线。快照是当前实验容器状态，不是全新 WordPress 安装；WeForms 只读源码挂载不纳入快照。
- 回归验证：WP 入口图 22 项、沙箱与证据 24 项、模型重试 18 项、远程环境 9 项、报告导出 14 项，共 87
  项通过；`compileall`、两个 workflow JSON 解析和 `git diff --check` 通过。没有调用付费模型或运行漏洞 PoC。

### 按 Mantis 上游 campaign 分片运行 WP 审计

- 建议大插件使用 Mantis `--scan-mode auto`，让现有 Surveyor/ campaign runner 按子系统拆分任务；保留单一
  campaign 的 `whole` 用于较小目标或确需全仓上下文的审计。
- WP 盲审、sink-first 和覆盖调度节点现在接收 Mantis 的 campaign 范围、`--focus`
  与深度指令；这些节点优先处理分配的子系统，仍可读取范围外的 caller/callee、共享 helper、Hook 和状态读写代码来理解跨文件路径。
- 入口矩阵仍保留完整插件视图；每个 campaign 的覆盖 worklist 只初始化其分配文件中有源码引用的入口。覆盖读取可选
  `scope_only=true`，登记工具拒绝给其他 campaign 的入口记覆盖。
- 运行报告按 campaign 显示本批入口数与完整矩阵入口数，未分配入口不混入本批 `not_started` 计数。
- 新增测试覆盖 campaign 范围匹配、入口/覆盖分页视图、跨范围覆盖拒绝和 WP 节点接收范围指令。
- 验证：`tests.test_wp_audit_graph` 20 项通过，涉及 Python 文件 `py_compile` 通过；WeForms
  `--scan-mode auto --dry-run` 通过配置解析。dry-run 没有调用模型、没有执行 campaign，也没有动态验证。

### Patchstack 资格与技术审查解耦

- 将 `wp_patchstack_focus` 移到 Reviewer、Critic、动态 Reproducer、校准和反思之后；Patchstack
  规则现在只给最终报告提供资格与研究优先级建议。
- Patchstack 的 `notes_only` / `do_not_submit` 不再从 `get_findings` 隐藏 finding，不再限制
  Reviewer/Critic 状态更新、去重或动态证据工具。
- 动态验证继续要求隔离沙箱和可归因的 `finding_id`；安全边界由沙箱和证据工具独立执行，不读取 Patchstack 决策。
- 技术审计提示要求保留所有合理安全候选；优先级和正式提交资格分开记录。最终 Markdown 不再显示由 Patchstack
  判断生成的动态“允许/阻止”列。
- 新增回归测试覆盖：无 Patchstack 工件时 finding 仍可见、技术状态仍可更新、沙箱证据工具仍执行、去重不依赖资格工件。
- 验证：WordPress 图测试 18 项通过；覆盖图、转录、第二轮升级、ADK 不变量和研究评分的回归集合共 148 项通过。
- 本轮没有调用付费模型审计或真实 Docker 动态 PoC；沙箱回归用 mock 验证调用路径，不代表真实漏洞动态复现。

### WeForms 1.6.31 本轮错误修复

- 修正覆盖登记授权表，使其使用 `workflow.wordpress.json` 的真实节点 ID；覆盖单元新增稳定
  `unit_id`，旧格式仅在入口和视角能唯一定位时兼容匹配。
- 覆盖台账支持分页并返回全量状态计数；文件级引用不会伪装成行级证据，相关更新自动降为 `unresolved` 并保留原因。
- 入口矩阵将 lifecycle 的 `authentication=not_applicable` 规范化为
  `unknown`；安全的文件路径引用可以保存，但会被标注为缺少行号。
- Patchstack focus schema 接受非高复杂度项的
  `not_applicable`；输入校验错误现在返回字段路径和原因，避免模型收到无诊断信息后退回全默认值。
- Reporter 不再读取工作流从未生成的 `reportability.json`；Patchstack triage 明确保存
  Markdown，导出器也不会把 Markdown-only 记录误报成 JSON 校验失败。
- 确定性导出会自动生成运行目录中的 `errors.jsonl`，同时收集模型/运行时错误和以错误响应返回的工具调用；Finding 无独立运行记录时统一显示
  `not_attempted`。
- 使用 WeForms 1.6.31 旧运行记录离线重建后，`errors.jsonl` 捕获 25 条原先容易漏看的工具错误；未重跑模型或动态审计。
- 回归验证：覆盖图/转录/导出/第二轮升级、ADK 不变量和研究评估共 144 项通过；涉及模块 `compileall` 通过。

### 运行诊断

- Console 错误行记录发生错误的节点和错误码；transcript 错误事件在运行库提供相关字段时，额外保存 finish reason、事件
  ID、可见响应片段及工具调用摘要，并遮盖常见密钥字段。
- 如果底层模型 SDK 没有把截断的原始响应交给 Mantis，运行产物无法还原未收到的字节；此时保留错误码、错误消息和阶段上下文。

### WeForms 实验环境

- 审计源码与专用 Docker 只读挂载目录均更新到 WordPress.org 官方 WeForms 1.6.31；专用 WordPress 7.2
  容器已启动并启用该插件，端口为 `8089`。
- 更新前的插件源码备份保存在 `labs/wordpress/backups/`，本次重跑应新建数据库和运行目录，不续跑旧版本记录。

### 暂停

- 暂时从 `workflow.wordpress.json` 的执行图中移除 `wordpress_history` 与
  `wordpress_history_diff` 两个节点；历史采集、WPScan 查询和 WordPress.org SVN diff 的 Python
  工具与提示代码保留，之后可重新接回工作流。
- 本工作流运行期间不再读取历史情报；Patchstack 资格判断中依赖公开版本、安装量、mVDP 和历史重复项的字段会保持未知，不能据此给出最终可提交结论。

### 新增

- 新增离线归档核对脚本 [archive_review.py](docs/archive_review.py)。按事件序号对照原始日志和时间线，
  列出原字段变化、缺失或多出的事件和文本截断标记。独立索引可从 `recorded_at` 读取缺失的时间。
  归档结果仅说明记录的完整程度，系统原判与独立复核情况分开标注。
- WordPress `wordpress_history` 阶段新增插件版本与漏洞情报采集：从 WordPress.org 插件 API
  读取可用版本、当前公开版本、活跃安装量、最近更新时间和 readme changelog。
- 可选调用 Patchstack 和 WPScan 漏洞 API；通过 `PATCHSTACK_API_KEY`、`WPSCAN_API_TOKEN`
  环境变量启用，凭据不写入运行产物。
- 保留 Wordfence Intelligence 插件详情页作为人工复核来源；当前不抓取其分页网页或下载整库。
- Patchstack triage 提示补充 2026 年普通 Bug Bounty 安装量、版本、角色、漏洞类型与复现条件，并新增中文规则摘要。
- history 阶段按 WPScan `introduced_in` / `fixed_in`
  为本地版本做保守范围匹配，并生成受影响发行版到修复发行版的候选对。
- 新增独立 `wordpress_history_diff` Agent：从 WordPress.org SVN 固定修订导出发行版、计算源码
  diff，并对照当前插件代码记录历史修复线索。
- 历史差异审查改为结构化线索：工具校验公告 ID、版本对和改动路径确实来自本次保存的 WPScan/SVN 工件，再生成稳定的
  `history_lead_id`。
- 架构、威胁建模、计划、探索、研究和复核阶段可读取历史线索；调查计划与 finding 可引用线索 ID，report exporter 生成“历史线索 →
  调查 → finding”跟踪表。
- 对未进入计划或没有关联 finding 的历史线索明确标记“未跟进/未关联”，不将其解释成代码安全或漏洞已修复。
- 确定性审计报告增加历史情报摘要；提供 transcript 路径时，同时导出插件历史 Markdown 文件。
- 新增结构化 WordPress 入口台账：为 AJAX、REST、admin-post、shortcode、cron、上传/导入等入口生成稳定 ID，并保存
  JSON 与中文 Markdown。
- 架构、威胁建模、计划、探索、研究、复核、critic、reproducer 和 reporter 阶段读取同一份入口台账；计划调查和 finding 可引用
  `entrypoint_ids`。
- 新增确定性入口覆盖追踪，连接“入口 → 调查计划 → finding → 本 finding 的运行证据账本”，并导出
  `entrypoint-audit-trace.json/.md`。
- 报告把“未计划”“计划但无 finding”“finding 未动态复现”分开显示；不把没有 finding 解释为安全，也不把缺少证据解释为复现成功。
- 最终报告现在保留 Reporter Agent 撰写的原文，并在后处理报告中附上确定性 timeline、证据账本和入口/历史追踪；原文另存为
  sidecar，避免被导出器覆盖丢失。
- Patchstack `reportability.json` 现在与 finding 状态、evidence ledger 和带采集时间的
  WordPress.org 安装量快照做确定性核对；冲突会列入最终报告，并同时导出 triage Markdown/JSON。
- WordPress 去重与跨批次 finding 合并会把被合并项的 `entrypoint_ids`、`history_lead_ids` 并入主
  finding，保留从入口和历史线索到最终报告的来源关系。
- transcript 完整性检查新增缺失 `stage_id` 计数；旧日志没有阶段访问 ID 时会显示无法验证阶段配对，并将报告状态标记为
  partial。
- 新增版本化规则 `reference/policies/patchstack-2026-focus.json` 和
  `wp_patchstack_focus` 主流程阶段：逐 finding 记录
  `deep_dive`、`needs_evidence`、`notes_only`，并保存角色、前提可获得性、C/I/A
  影响、敏感资产、文件路径/扩展名控制、 XSS 触发方式、提权级别、SSRF 影响及历史查询来源。
- 把 WP-Mantis 的审计焦点与 Patchstack 正式项目资格拆开；报告分别记录公开/未修改源码、最新组件与 WordPress 版本、更新时效、
  active installs/CVSS 门槛、mVDP、权限、唯一性、near-default 配置、AC:H 例外和明确排除类型。官方 XP
  类型/角色/安装量乘数按 2026 规则记录；不把乘数产品写成 CVSS 或最终 XP。
- Patchstack focus 工件增加 JSON、中文 Markdown、最终报告段落和 transcript 旁 sidecar；为每次 pass
  分别保存，避免盲测 pass 覆盖前一轮记录。
- WordPress profile 的 reviewer、critic、reproducer、chainer、calibrator、reflector
  只读取深挖/待补证据候选；动态证据工具 对 notes-only 或缺少决策的 finding fail-closed。所有被筛选线索仍保留给
  Patchstack triage 和最终报告。
- 动态复现需要公开可得的利用前提、最低角色、源码和影响锚点，并确认公开未修改的最新组件、近三年更新、最新 WordPress 核心与 安装量/mVDP
  资格；Reproducer 的普通 `run_sandbox` 被移除且 wrapper 会阻止无 finding 命令。去重需要显式 finding
  ID，并拒绝 合并不同类别、焦点或复现资格的线索。
- weForms 复现契约明确要求不能停在 `.txt`：先看路径与扩展名验证逻辑，再在隔离站点用惰性标记内容覆盖有界的扩展名/路径 矩阵；`.txt`
  被接受不等于任意上传、可执行上传或漏洞影响。
- 新建独立 WordPress 7.2.0 + weForms 1.6.31 + PHP 8.2 Docker lab，宿主机端口
  8089、插件源码只读挂载，使用独立 named volumes； 本机 `workflow.wordpress.local.json` 已选择该容器。旧
  Geo Mashup / WordPress 6.9.4 数据卷未更改；当前未运行安全扫描。
- 基于 Patchstack 2026 年 11–12 月 1,118 条正 AXP 报告的详情页复核，给 XSS finding 增加
  stored/reflected/DOM/unknown 子类型、nonce 因果参与和页面打开自动执行证据字段。
- Contributor XSS 只有在 mVDP 已确认时进入条件复核；confirmed Contributor stored
  XSS、nonce-reflected XSS 和需要额外交互的 XSS 被规则门拦截，未知证据标为 `needs_review`。
- WP 专属 researcher、focus、reviewer、reproducer 和 triage 提示要求引用 XSS
  source/sink、nonce 流、触发步骤与 C/I/A 影响；历史 AXP 仅作为研究观察，不参与受理或确认门槛。
- 新增
  [Patchstack 正 AXP 详情页复核报告](docs/patchstack-positive-axp-case-analysis-2026-11-12.md)，逐条
  CSV 将可能规则路径与仍缺的个案证据分列；不把推断写成 Patchstack 内部审核理由。
- 依据现行 Patchstack 报告表单与 mVDP 文档，更正 VDP 标签解释：`Active VDP` / `No VDP`
  是插件披露计划状态，不是报告受理或 AXP 筛选；报告分析只记录标签与样本的关联，不推断提交时通道或积分原因。
- 新增版本化「Patchstack 积分漏洞库」，导入 2026 年 11–12 月截至 12 月 13 日的 1,118 条正 AXP 报告；保存
  AXP/VDP 采集快照、来源哈希与逐案 URL，并提供增量 CSV 导入脚本。
- Patchstack policy gate 在每个 finding 上确定性比较漏洞类型、最低权限与案例库；VDP
  只作为带时间的详情页徽标快照单独呈现。`wp_patchstack_triage` 和最终报告获得逐案匹配及公开来源。
- 案例匹配只作为历史参照，永不更改 `eligible` / `needs_review` /
  `out_of_scope`、动态复现资格或“是否可提交”结论；未命中不代表不符合规则。
- 新增程序调用图生成前的 `wordpress_blind_discovery` 与 `wordpress_reverse_sink`
  Agent；二者不能读取候选图，分别从源码独立发现、从敏感操作反向追入口。
- 复用 Tree-sitter PHP 索引生成有界的入口到 sink 可达路径候选，保留汇合到同一 sink 的多条调用链；补充 AST `echo` /
  `print` / `include` 及持久化写入候选。所有结果明确标为导航线索，不作为污点证明或漏洞结论。
- 新增入口 × 攻击者角色 × 审计视角的覆盖工作清单，记录未开始、已检查候选、未发现候选和未解决状态；最终增加二次覆盖检查 Agent，并把剩余项写入报告和
  sidecar。
- 新增只供静态解析测试的故意脆弱 WordPress 插件 fixture，覆盖跨文件 SQL 路径、跨请求
  option、输出、动态分派、反序列化及上传调用。

### 修复

- 修复调用图序列化时丢失 AST sink 检测来源的问题；报告路径现在保留检测类型及源码片段。
- 修复生成历史追踪表时缺少 `run_id` 导致整批 Markdown 和 JSON 报告中断的问题。已用 Geo Mashup 1.13.28
  的已保存运行记录补导出。
- 修正报告导出参数名，避免 transcript 旁的 review packet、timeline 和 cleanup sidecar
  因参数不匹配而未生成。
- 控制外部响应大小、请求超时并拒绝 HTTP 重定向；将查无记录、未配置凭据和来源错误分开保存。
- 区分未配置、查询为空、来源错误和查无记录，不把请求失败伪装成“查无漏洞”。
- 修正 WPScan 插件响应解析，支持以插件 slug 为顶层键的 `vulnerabilities` 数据结构。
- 历史版本比较只使用明确版本边界和公开 `/tags/<version>`；非数字版本、缺少边界或缺少 tag 时保留未知状态，不猜测影响范围。
- SVN 快照固定仓库修订号、计算 SHA-256、只在临时目录展开并自动清理；diff artifact 不触碰被审计插件目录。
- 修正 WP 专属 history 节点与通用 `history` 静态跳过规则的 ID 冲突：WP workflow 使用
  `wordpress_history`，在 `static-only` 下仍可采集外部版本历史。
- 修复 `WordPressHistoryReviewInput` 中引用不存在字段的 Pydantic validator，避免 Mantis 启动时
  schema 导入失败。
- WP history 采集节点移除无关 Git、summary 和重复写文件工具；差异节点在 WPScan 未配置或没有候选时直接保存空
  review，不再遍历插件源码。
- 有历史 diff 候选时，差异 Agent 只读取 diff 列出的当前源码文件，并限制每轮最多处理五组版本对。
- 补充第三方来源数据会进入本次运行 artifact/session/transcript/report 的说明；凭据不会进入这些产物。
- reproducer 不再拥有 `write_file` 工具；程序只允许明确的 `patcher` 阶段通过文件工具修改目标源码。
- 修复 findings SQLite schema 没有保存 `entrypoint_ids` 与 `history_lead_ids`
  的问题；旧数据库通过 additive migration 新增字段，重复写入时保留已有引用。
- 修复 Deduplicator 及跨批次归并未携带 WordPress 来源 ID 的问题，避免合并 finding 后入口/历史追踪断链。
- 修正 Reporter 阶段提示：timeline、清理报告与最终入口追踪在图结束后才生成，Reporter 不再被要求读取当时尚不存在的文件。
- 只有 Patchstack 类别清单、权限门槛和影响/前提已满足时，策略工具才允许深挖；普通 PII、公开优惠券码、管理员-only 和
  不可公开获得的受害者前提保持 notes-only/DO_NOT_SUBMIT。
- 修正 Contributor+mVDP XSS 的权限系数显示：只有 XSS subtype、nonce 关系和自动执行条件均有证据且无排除项时，才报告
  Contributor 的 mVDP 系数；shortcode 和不完整/被排除的 XSS 不生成该系数。

## [0.1.0] - 2026-12-11

首个公开预览版：在 Mantis 基线上增加 WordPress 插件审计工作流和证据复盘能力。

### 新增

- 新增 WordPress 审计工作流 `reference/workflow.wordpress.json`，增加插件入口清单和 Patchstack
  报告准入核对阶段。
- 新增 WordPress 专属提示词与中文使用说明，复用 Mantis 原有的 Agent 节点和状态机制。
- 新增 finding evidence ledger，让动态复现、Patchstack 核对和最终报告读取同一份证据记录。
- 新增 Markdown 审查报告、按时间排序的 transcript 时间线，以及环境清理报告导出。
- 增加远程沙箱工具调用前后的状态摘要、每个 finding 的重置记录和带随机 nonce 的动态复现 sentinel。

### 变更

- 静态扫描与动态证据状态分开记录。remote sandbox 可以运行 history 和 reproducer 阶段；只有 `static-only`
  才跳过动态阶段。
- transcript 增加序号和 UTC 时间，并记录阶段输入输出摘要、工具调用、错误和恢复结果。
- DeepSeek Flash 不再接收不适用的 reasoning 参数；首次空响应后会提示模型继续生成。

### 修复

- 缺少到达目标的独立证据时，finding 不会从静态确认升级为动态确认。
- 每次复现使用新的 sentinel，旧测试残留不能被下一次运行误认成成功证据。
- ADK 节点重复输出不再因为 `Output already set` 中断整个阶段。
- reporter 和 Patchstack triage 改为读取同一份 finding evidence ledger。

### 已知限制

- 每个 finding 的完整 WordPress 容器和数据库回滚，需要项目自己的 `reset_cmd` 或
  `reset_argv`；未配置时，清理报告会标记为部分清理。
- 数据库变化记录需要项目自己的 `state_probe_cmd`，并由它输出 JSON。
- 本版本是公开预览版；动态验证仍依赖用户配置隔离的 WordPress 测试环境。
