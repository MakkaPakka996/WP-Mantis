# WP-Mantis 开发与研究报告

## 0. 项目定义

目标是把 WordPress 插件审计做成 Mantis 的独立领域 profile，而不是把通用 Mantis 改成只认识 WordPress
的程序。原版基线保留在同一份副本中：

- 通用 workflow：`reference/workflow.json`
- 不自动修复的通用 workflow：`reference/workflow.no-patch.json`
- WordPress profile：`reference/workflow.wordpress.json`
- 项目目录：WP-Mantis checkout 根目录
- 基线：Mantis upstream 项目

本报告是迭代日志。以后每次实现都在末尾新增一节，记录日期、文件、原因、验证、限制和下一步。

## 1. 设计依据

### 1.1 WordPress 官方安全模型

WordPress 官方要求对输入做验证/消毒、在输出时按上下文转义，并强调不要信任用户、数据库或第三方数据。官方还明确区分 nonce 与授权：nonce
用于降低 CSRF 等误用风险，但不能作为认证、授权或访问控制；敏感操作仍要用 `current_user_can()` 等能力检查。

本项目因此把以下内容拆开记录，而不是用一个“有 nonce/无 nonce”字段代替全部安全判断：

1. 输入来源与参数验证；
2. 输出上下文与 escaping；
3. 身份和有效角色；
4. capability、对象归属和多站点边界；
5. nonce/CSRF；
6. 最终敏感 sink 或状态改变。

参考：

- [WordPress Security – Common APIs](https://developer.wordpress.org/apis/security/)
- [WordPress Nonces](https://developer.wordpress.org/apis/security/nonces/)
- [Checking User Capabilities](https://developer.wordpress.org/plugins/security/checking-user-capabilities/)
- [Roles and Capabilities](https://developer.wordpress.org/plugins/users/roles-and-capabilities/)
- [AJAX – Plugin Handbook](https://developer.wordpress.org/plugins/javascript/ajax/)
- [Adding Custom REST Endpoints](https://developer.wordpress.org/rest-api/extending-the-rest-api/adding-custom-endpoints/)

### 1.2 Patchstack：报告准入和证据门槛

Patchstack 规则被作为“报告准入层”，不是漏洞检测器。第一版要求单独记录：组件是否在范围内、是否为最新公开稳定版本、WordPress core
版本、安装量或 mVDP 条件、攻击者角色、漏洞类型、现实且可度量的影响、复现证据和缺失事实。

尤其要避免以下错误：

- 理论上的 SQL/XSS/权限问题直接标记为 confirmed；
- 只有管理员可利用，却按未认证漏洞提交；
- 只有 PII 泄露，却直接当成高影响 IDOR；
- 只有 nonce 问题，却没有可接受的写操作或实际影响；
- XSS 不能在受害者打开页面时自动执行，却仍然按 Patchstack 条件通过；
- 只在旧版本复现，却声称影响最新稳定版。

参考：[Patchstack Bug Bounty Guidelines & Rules](https://patchstack.com/articles/bug-bounty-guidelines-rules/)。规则可能更新，所以
profile 只保存核对结果和证据，不把规则全文硬编码成永远不变的事实。

### 1.3 Wordfence：真实攻击面和经验信号

Wordfence 的漏洞数据库、研究文章和年度报告用于补充真实世界优先级：插件漏洞通常比 WordPress core
更值得优先审计，常见高影响类别包括未认证权限提升、账户接管、SQL 注入、任意文件上传、PHP Object Injection、XSS
和访问控制错误。它们用于排序和威胁建模，不直接替代源码证据或运行时证据。

参考：

- [Wordfence Vulnerability Database](https://www.wordfence.com/threat-intel/vulnerabilities/)
- [2024 Annual WordPress Security Report](https://www.wordfence.com/wp-content/uploads/2025/04/2024-Annual-WordPress-Security-Report-by-Wordfence.pdf)
- [TranslatePress unauthenticated account takeover research](https://www.wordfence.com/blog/2026/08/400000-wordpress-sites-affected-by-account-takeover-vulnerability-in-translatepress-wordpress-plugin/)

### 1.4 为什么不能只依赖 `php-code-audit`

通用 PHP 审计能提供 source/sink、认证授权、反序列化、SSRF 等基础方法，但它不知道 WordPress 的 hook
注册语义、`wp_ajax_nopriv_*`、REST `permission_callback`、nonce 与 capability
的分工、shortcode/cron/CLI 等入口，也不知道 Patchstack 的角色和影响准入规则。因此 WP-Mantis 采用四层结构：

```text
通用 PHP 证据方法
        + WordPress 入口/权限/数据流模型
        + WordPress 官方安全规范
        + Patchstack / Wordfence 的报告与优先级规则
        = WP-Mantis profile
```

## 2. 第一版实现

### 2.1 `reference/core/prompts.py`

新增了 `wordpress-*` skill prompt，并调整 prompt 选择顺序：当 workflow 节点带有 `wordpress-*`
skill 时，优先使用 WordPress prompt，但保留原节点 ID 的 Mantis harness 行为。例如 `reviewer` 仍然使用
`ReviewVerdict`，`reproducer` 仍然使用动态证据 gate，`reporter` 仍然使用原报告工具。

这是一项有意的最小改动：通用 workflow 不变，领域扩展只通过 profile 选择。这样以后可以加入 `woocommerce-*` 或
`drupal-*` profile，而不需要复制整个图执行器。

### 2.2 `reference/workflow.wordpress.json`

从不带 patcher 的基线 workflow 派生，保留 Mantis 的主要阶段和 classifier 路由，并新增两个 WordPress 阶段：

- `wp_inventory`：在结构索引之后生成入口矩阵，覆盖
  AJAX、REST、admin-post、shortcode、block、webhook、cron、WP-CLI、生命周期、导入导出和文件处理。
- `wp_patchstack_triage`：在报告前核对 Patchstack 条件，把
  `eligible`、`needs_review`、`out_of_scope` 和缺失事实写入 workspace，不改变数据库中的 finding
  状态。

现有
`architect`、`threat_modeler`、`planner`、`explorer`、`researcher`、`reviewer`、`critic`、`reproducer`、`calibrator`、`reflector`
和 `reporter` 仍然是 Mantis 的节点，只是通过 WordPress skill 使用了领域契约。

### 2.3 中文报告和原始证据

WordPress reporter 被要求生成中文的 `workspace/review_packet-latest.md`，但保留：

- 原始英文工具输出；
- callback、route、hook、HTTP method、文件路径和行号；
- 请求/响应、日志、数据库/对象/文件变化；
- 静态证据与动态证据的区别；
- Patchstack 缺失事实。

这样中文报告是阅读层，不会覆盖原始证据层。

## 3. 运行方式

```bash
cd reference

./run.sh \
  "/path/to/wordpress-plugin" \
  --workflow "workflow.wordpress.json" \
  --scan-mode whole \
  --depth 30 \
  --parallel 1 \
  --yes \
  --db "static/knowledge.db" \
  --transcript-out "static/transcript.jsonl" \
  --spend-report "static/spend.json" \
  2>&1 | tee "static/run.log"
```

profile 默认 `static-only`，因此不会假定用户的 Docker 名称、账号、WordPress
版本或数据库。动态运行必须在隔离测试站点上显式配置 remote sandbox；健康检查失败时应保持失败，而不是静默退回静态扫描。

## 4. 验证计划

第一版完成后必须执行：

1. JSON 解析和 workflow graph validation；
2. `prompts.py` 编译；
3. Mantis 现有 graph loader 测试；
4. 一个小型 PHP/WordPress fixture，确认入口矩阵文件能生成；
5. Geo Mashup 的静态 profile run，核对节点列表、transcript、spend、DB finding 和中文 report；
6. 在 Docker WordPress 上对一个无破坏性的测试入口做单 finding 动态验证；
7. 明确验证没有调用 patcher、没有修改目标插件源文件。

## 5. 当前限制与下一迭代

当前实现是“领域 workflow + 领域提示词 + 报告准入层”，还不是完整的 WordPress 专用确定性规则引擎。以下内容留给下一迭代：

- 把入口矩阵从模型写文件升级为确定性 AST/索引输出，并保存规则版本；
- 给每个入口生成低权限 HTTP 测试模板，但默认只生成、不自动攻击；
- 从 Docker harness 采集请求/响应/数据库 diff 的结构化事件；
- 把 Patchstack 规则做成版本化 YAML/JSON policy evaluator，而不是只由 agent 解释；
- 在 finding 记录中增加 evidence ledger、role matrix、version facts 和 reportability 字段；
- 将 Wordfence/官方文档作为可更新的参考知识，而不是在 prompt 中永久复制；
- 为每个 finding 提供可重复的 regression command 和环境指纹。

## 6. 迭代记录

### 2026-12-11 / Iteration 3：状态—证据闭环、环境追踪、复盘导出和 DeepSeek 适配

**目标**：修复第一次 remote 运行暴露出的四类问题：reproducer 的静态/动态状态没有明确接线；Patchstack triage 和
reporter 各自猜测证据；Docker 中的测试状态无法按 finding 追踪；DeepSeek Flash 被错误地当成 reasoning 模型。

**P0：状态和证据连接**

- workflow.wordpress.json 的 reproducer 现在明确声明
  skip_when_static=true、on_enter_status=static_confirmed、output_key=verdict；
- reproducer、wp_patchstack_triage 和 reporter 都能调用 get_evidence_ledger；
- database.py 新增按 finding 读取最新证据账本的查询；
- run_sandbox_with_evidence 无论证据存在与否都保存
  workspace/.structured/evidence\_<id>.json；
- 状态模型明确为：candidate -> static_confirmed -> dynamic_confirmed；动态尝试没有独立到达证据时写入
  evidence_state=evidence_absent，保持
  static_confirmed，不把“没有证据”伪装成动态确认。evidence_absent 是证据轴状态，不是漏洞状态。

**P1：环境隔离和可追踪性**

- RemoteTargetEnvironment.reset_for_finding() 在每个 finding 的动态复现前执行项目配置的
  reset_cmd/reset_argv；没有配置时只删除 Mantis 自己的 sentinel、观测和 PoC
  文件，并在报告中明确写出“数据库和应用状态未重置”，不冒充干净快照；
- capture_state() 在工具调用前后记录文件清单哈希，并执行 HTTP healthcheck；项目可通过 state_probe_cmd
  输出包含数据库、文件和 HTTP 摘要的 JSON；
- trace.py 将每次 run_sandbox/run_sandbox_with_evidence 的参数、reset、before、after、响应写入
  workspace/.structured/tool_trace/；
- sentinel 继续使用每次调用的随机 nonce，且旧 sentinel 只在确认含 Mantis token 时清空；旧 sentinel
  不能直接满足当前调用；
- 每次运行结束生成 workspace/environment-cleanup.md，区分 full reset、Mantis-owned
  cleanup、reset failed 和未记录。

**P1：阅读和复盘**

- TranscriptWriter 为每条记录加入 sequence 和 UTC recorded_at；
- main driver 写入 stage_enter/stage_exit，包含节点 input 摘要、output 摘要、工具调用数、错误码和是否恢复；
- report_export.py 在 run 结束时导出
  workspace/review_packet-latest.md、workspace/timeline.jsonl 和
  workspace/environment-cleanup.md；
- 如果指定 --transcript-out static/transcript.jsonl，同时在同一目录写出
  review-packet.md、timeline.jsonl 和 environment-cleanup.md，可以直接用 VS Code
  打开；SQLite 仍保留全部机器可读 artifact；
- graph_loader 只在真正的 static-only sandbox 跳过 history/reproducer；remote 不再显示错误的
  “Skipped stage in static-only sandbox mode”。

**P2：模型和 ADK 适配**

- deepseek/deepseek-flash 及 Flash 版本不再接收 workflow 的
  reasoning_effort=medium，因此不会被 LiteLLM 错误切换到 DeepSeek
  thinking-mode；deepseek-reasoner/deepseek-r1 保留 reasoning 参数；
- 现有 continuation 合并逻辑继续保留 reasoning_content 和 provider_specific_fields；这轮将
  Flash 的错误模型参数从源头去掉；
- 在 ADK NodeRunner 外层安装 write-once 输出保护：同一节点重复发出 final output
  时保留第一份并继续记录第二个事件，避免 Output already set 让整条阶段失败；
- 可恢复错误、MODEL_RETURNED_NO_CONTENT 和恢复结果会出现在 transcript 的 error/stage_exit 记录和最终
  Markdown 报告中。

**主要改动文件**：

```
reference/core/report_export.py
reference/core/trace.py
reference/core/transcript.py
reference/core/context.py
reference/core/database.py
reference/core/environments/remote_env.py
reference/core/graph_loader.py
reference/core/config.py
reference/main.py
reference/tools/sandbox_tools.py
reference/tools/research_tools.py
reference/core/prompts.py
reference/workflow.wordpress.json
reference/tests/test_wp_second_upgrade.py
```

**验证**：

- WP workflow JSON 解析：通过；
- 相关 Python 模块 py_compile：通过；
- tests.test_wp_second_upgrade：3 tests，全部通过；覆盖 evidence_absent
  持久化、Markdown/timeline 导出和 DeepSeek Flash 参数；
- remote 环境和旧测试混合集合中有一组需要 Google ADC 探测的长测试，未把它当作本轮通过依据；新增用例已独立通过。

**仍需项目配置的部分**：代码无法凭空知道 WordPress 数据库如何重置。要得到真正的“每个 finding 干净快照”，需要在
workflow.wordpress.local.json 的 remote options 中提供项目自己的 reset_cmd 或
reset_argv；要记录数据库变化，需要提供返回 JSON 的 state_probe_cmd。未提供时，报告会明确标记为 partial
cleanup/数据库 unknown。

### 2026-12-10 / Iteration 1：建立 WP-Mantis WordPress profile

**目标**：保留 Mantis 基线，在独立桌面副本接入 WordPress 专属审计契约，并避免第一版自动修改目标插件。

**改动**：

- 在独立 checkout 中开发 WP-Mantis，保留 Mantis upstream 基线；
- 新增 `reference/workflow.wordpress.json`；
- 新增 WordPress prompt profile、入口矩阵阶段、Patchstack triage 阶段；
- 让 `wordpress-*` skill 覆盖 generic stage prompt，但不改变原节点的 verdict/evidence
  harness；
- 新增 `WP-MANTIS.md` 使用说明；
- 本报告建立为后续迭代的唯一开发记录。

**依据**：WordPress 官方 Security/Nonces/Capabilities/AJAX/REST 文档，Patchstack
规则，Wordfence 漏洞数据库与研究报告，及通用 PHP evidence-first 审计方法。

**验证状态**：

- `python3 -m json.tool reference/workflow.wordpress.json`：通过；
- `python3 -m py_compile reference/core/prompts.py`：通过；
- `load_workflow_from_json(..., load_local=False)`：通过，能够加载 WordPress profile；
- `get_stage_prompt()`：已确认 `wordpress-*` skill 会覆盖通用提示词，同时保留
  `reviewer`/`critic`/`reproducer`/`reporter` 的原节点行为；
- Mantis 现有 `test_adk_invariants` 与 `test_fork_prefix_envelope`：70 tests，全部通过；
- workflow 中不存在 `patcher` 节点，clean 路径和有 findings 路径都汇聚到
  `wp_patchstack_triage -> reporter`；
- 未执行任何 patcher，未修改目标插件。

**已知限制**：入口矩阵与 Patchstack triage 的首版产出仍由 agent
根据工具观察写入，尚未成为完全确定性的程序规则；动态复现需要单独配置 remote WordPress harness。

### 2026-12-11 / Iteration 2：为 WordPress profile 配置独立 remote overlay

**问题**：运行 `workflow.wordpress.json` 时，Mantis 会按文件名寻找
`workflow.wordpress.local.json`，不会自动把通用的 `workflow.local.json` 当作该 profile 的
overlay。结果是 remote sandbox 未配置，且输出路径变量失效时会误写到 `/run.log` 或 `/spend.json`。

**改动**：

- 新增 `reference/workflow.wordpress.local.json`；
- 只写入 DeepSeek 模型、API base、Docker 容器、工作目录和 WordPress healthcheck；
- 没有复制通用 workflow 的 `nodes`，因此不会覆盖 WP-Mantis 的 WordPress 节点；
- 没有保存 API Key，密钥仍由当前 shell 的环境变量提供。

**验证**：配置的 WordPress 测试容器通过 healthcheck；下一次运行应使用 WP-Mantis profile 的 remote 配置。

### 2026-12-11 / Iteration 4：中文项目说明与首个 GitHub Release

**问题**：此前虽然把 `CHANGELOG.md` 推送到了 GitHub，但它仍是英文的 `[Unreleased]` 草稿；没有创建 Git tag 或
GitHub Release，因此 Releases 页面为空。仓库首页也没有清楚地把中文使用说明放在入口位置。

**改动**：

- 将 `CHANGELOG.md` 改为中文，并把已完成的功能整理为 `0.1.0` 首个公开预览版，列出新增能力、行为变化、修复和已知限制；
- 更新根目录 `README.md`，增加中文使用入口，链接到快速指南、WordPress workflow、开发报告、更新日志和 Releases；
- 在 `WP-MANTIS.md` 增加更新日志与 Releases 的入口；
- 创建 GitHub Release `v0.1.0`，发布中文版本说明，并推送对应 tag；
- 将这次文档与发布流程记录到本报告。

**发布地址**：https://github.com/MakkaPakka996/WP-Mantis/releases/tag/v0.1.0

**验证**：`git diff --check` 通过；确认 GitHub 上出现 `v0.1.0`
Release。此次只修改说明和发布元数据，没有改动程序逻辑，也没有运行软件测试。

**后续约定**：每次升级都同时更新本报告和中文 `CHANGELOG.md`；面向使用者的版本完成后创建 Git tag 与 GitHub
Release。尚未正式发布的变更放在 `[Unreleased]`，不把 changelog 文件本身误当成 Release。

### 2026-12-11 / Iteration 5：WordPress 插件历史与报告导出

**目标**：让 WordPress profile 的 `history` 阶段查插件自己的公开版本和漏洞历史，不把 GitHub/Git commit
当成插件发布记录；同时让运行结果可以直接作为文件查看。

**依据与来源**：

- WordPress.org 的 `plugin_information` API 支持按 slug 查询，并可请求所有公开版本、readme
  sections/changelog、最近更新时间和活跃安装量；官方 Plugin Handbook 也说明 WordPress.org 插件 SVN 的
  `tags/` 目录用于发布版本标签。
- Patchstack Threat Intelligence Standard API 可按 `plugin / slug / version`
  返回适用于指定版本的公告，并使用 `PSKey` 请求头。
- WPScan API 按插件 slug 查询插件漏洞，需要 API token。
- Wordfence Intelligence 维护插件漏洞详情页；其插件详情页按 slug 列出
  CVE、受影响版本、修复状态与修复版本。当前工具保存该页面链接供复核，未抓取分页页或下载完整 feed。

**实现**：

- 新增 `collect_wordpress_plugin_history` 工具。`history` 阶段从插件头部/readme 识别 slug
  与本地版本后调用；本地 Git log/diff 仅保留为可选的开发历史补充，不从 GitHub clone/fetch。
- 自动采集 WordPress.org 版本列表和 changelog；在 `PATCHSTACK_API_KEY` / `WPSCAN_API_TOKEN`
  环境变量存在时，分别查询 Patchstack 当前版本公告和 WPScan 插件公告。
- 区分
  `checked`、`checked_empty`、`not_configured`、`not_found`、`source_error`、`manual_reference`
  等状态。API 密钥不写入 workflow、artifact、日志或报告；拒绝不符合格式的 slug/token、重定向和超限响应。
- 按插件 slug 和 target 生成独立 JSON/Markdown artifact，避免并行 campaign 覆盖彼此的历史结果。
- 确定性复盘报告加入版本/情报查询摘要；当提供 transcript 路径时导出插件历史 JSON/Markdown，并在 console log 列出这些
  sidecar 路径。
- 修复 `main.py` 将 `transcript_out` 传给不支持该关键字的 exporter 导致 sidecar 未输出的问题，改为正确传入
  `transcript_path`。
- 按仓库 pre-commit 规则补齐 `report_export.py`、`trace.py` 和既有 WP 升级检查文件缺失的 Apache
  许可证注释；没有改动检查逻辑。
- 新增 `docs/wp-mantis-history-sources.md`，说明来源、凭据环境变量、状态含义和证据边界；更新 `CHANGELOG.md`
  与 README 中文入口。

**已知限制与下一步**：

- Wordfence 目前是明确标记的 `manual_reference`；要自动化需单独实现并评估其当前需认证的
  feed/API，不下载整库作为每次扫描的默认动作。
- Patchstack/WPScan 没有对应 API key/token 时不会查询；“未配置”不等于“无漏洞”。
- WordPress.org 目录没有该 slug 的私有/付费插件会得到 `not_found`；此时以本地 changelog
  和厂商自己的发布渠道为补充，不能推断插件不存在。
- 这轮未修改 sandbox dynamic-confirm gate、容器回滚或数据库 state probe。

**验证状态**：Python AST 语法检查、WordPress workflow JSON 解析、`git diff --check` 和
`uvx pre-commit run --all-files` 均通过；按本轮要求未运行软件测试。第一次 pre-commit 提示三个既有 Python
文件缺许可证注释，补齐后全仓钩子通过。外部来源参考：[WordPress 插件 API](https://developer.wordpress.org/reference/functions/plugins_api/)、[WordPress.org SVN tags](https://developer.wordpress.org/plugins/wordpress-org/how-to-use-subversion/)、[Patchstack 产品版本查询](https://docs.patchstack.com/api-reference/threat-intelligence-standard/operations/findproductvulnerabilities/)、[WPScan API](https://wpscan.com/docs/api/v3/)
和
[Wordfence Intelligence](https://www.wordfence.com/threat-intel/vulnerabilities/)。
