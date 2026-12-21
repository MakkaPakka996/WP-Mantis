# WP-Mantis 开发与研究报告

本页保留各次迭代的历史状态。当前执行顺序以自动生成的 [工作流图](wp-mantis-workflow.md)和
[WP-MANTIS.md](../WP-MANTIS.md) 为准。

## 0. 项目定义

目标是把 WordPress 插件审计做成 Mantis 的独立领域 profile，而不是把通用 Mantis 改成只认识 WordPress
的程序。原版基线保留在同一份副本中：

- 通用 workflow：`reference/workflow.json`
- 不自动修复的通用 workflow：`reference/workflow.no-patch.json`
- WordPress profile：`reference/workflow.wordpress.json`
- 项目目录：WP-Mantis checkout 根目录
- 基线：Mantis upstream 项目

本报告是迭代日志。以后每次实现都在末尾新增一节，记录日期、文件、原因、验证、限制和下一步。

## 2026-12-16：修复动态验证的静态数据库交接

### 问题

动态验证需要根据 `verification-candidates.json` 中的 `source_finding_id`，从静态运行数据库读取原始
finding。如果动态命令同时指定了一个全新的 `--db`，旧实现会在空的动态数据库中查找静态 finding，导致：

```text
静态 finding #1 不存在或已不再是可验证状态
```

动态阶段会在模型调用前退出，退出码为 64。

### 修复

新增 `--verification-source-db`。它指定静态运行的数据库，动态运行仍然使用 `--db` 指定的独立数据库保存复制后的
finding、证据、工具调用和报告。

```text
静态 knowledge.db ──读取原始 finding──┐
                                      ↓
动态 knowledge.db ──复制 finding 并记录验证证据
```

这样不会把动态验证结果写回静态数据库，也不需要手工复制 SQLite 文件。

### 验证

- 新增静态数据库与动态数据库隔离测试。
- 原有动态验证交接测试继续覆盖同数据库兼容路径。
- 后续动态命令必须同时指定 `--verify-manifest` 和 `--verification-source-db`。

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

### 2026-12-14 / Iteration 7：盲审、多路路径候选与覆盖调度

**目标**：回应“程序生成调用链后，模型只按图检查”的风险。按截至 2026-12-14
可查到的研究信号，把互补的发现路线、程序辅助导航、逐项验证和覆盖记录接入现有 WP-Mantis Agent
图；不把静态图当成唯一清单，也不把未命中路径解释成安全。

**研究依据与设计取舍**：

- [ZIPPER（USENIX Security 2025）](https://www.usenix.org/conference/usenixsecurity25/presentation/wang-xinyi)说明
  PHP 静态污点分析要在调用关系、数据流精度和规模之间取舍；因此本轮只复用 Tree-sitter 索引做可达性候选，不声称已有完整 taint
  analysis。
- [VulAgent（ACL 2026 Findings）](https://aclanthology.org/2026.findings-acl.928/)支持把多视角发现与可检查假设、证据验证拆开；因此加入盲审、反向
  sink 搜索和后续复核路线。
- [ChainAgent（2026-11 arXiv 预印本）](https://arxiv.org/abs/2611.25412)用能力/前置条件线索迭代寻找目标路径，且不同搜索分支能提供互补结果；本轮据此保留多个汇合到同一
  sink 的简单调用路径，并把动态分派作为未解析项。
- [CyberPlayground（2026-12 arXiv 预印本）](https://arxiv.org/html/2612.18102v1)和
  [Hyenas（2026-12 arXiv 预印本）](https://arxiv.org/abs/2612.04546)强调探索不足、视角覆盖和分阶段审计；本轮引入明确的审计工作清单与剩余项报告。两者是预印本，具体收益仍需
  WP-Mantis 基准验证。
- [Plug ’n’ Pray（WordPress 插件专项研究，2026 arXiv 预印本）](https://arxiv.org/abs/2609.17164)展示静态线索、WordPress
  入口/保护分析和隔离动态检查的组合；其研究对象限于日志文件暴露，不能外推为所有插件漏洞类别的有效性证明。
- [2026 WordPress 漏洞检测基准研究](https://www.mdpi.com/2504-2289/10/9/303)报告了动态分派、框架回调和跨文件路径对静态检测的挑战；因此将
  hook、动态调用、状态和未索引代码作为显式缺口，而非静默判安全。

这些研究给出的是架构信号，不是“多加 Agent 就更完整”的保证。本实现让 Agent
的盲审和反向审计先于程序候选图，并用证据/覆盖状态区分发现、未发现、未解析和未开始。

**工作流变化**：

```text
wp_inventory
  → wordpress_blind_discovery（看源码，不可读取候选图）
  → wordpress_reverse_sink（从敏感操作反查入口，不可读取候选图）
  → wordpress_path_mapper（程序生成有限调用可达候选）
  → 原有 architect / threat_modeler / planner / explorer / researcher 等 Agent
  → wordpress_coverage_scheduler（二次检查未完成项）
  → Patchstack focus 与原有 reviewer / critic / reproducer / reporter
```

新阶段仍在 `workflow.wordpress.json` 中，与 Mantis
现有节点和状态机制配合；路径映射是确定性工具阶段，不伪装成一个“负责判漏洞”的 Agent。

**代码改动**：

- 新增 `reference/core/wp_audit_graph.py`：从入口 callback 做有限深度的正向可达搜索，并从 sink
  反向检查入口可达性；每个入口最多 40 条路径、最多 10,000 个搜索状态、最大深度 12。保留汇合到同一 sink
  的不同简单调用链；达到上限时显式标记截断。
- 新增 `reference/tools/wordpress_audit_tools.py`：读取现有 Tree-sitter PHP
  结构索引；识别调用图中的 SQL、文件、上传、远程请求、反序列化、权限变更及持久化写入候选；用 PHP AST 增补
  `echo`、`print`、`include` 等语言结构；为同名 WordPress 持久化键保存跨函数读写线索。不会执行 PHP，也不声称参数污点已从
  source 传播到 sink。
- 新增盲审、sink-first、路径映射与覆盖二次检查 Agent 节点及提示词。盲审和 sink-first
  阶段没有候选图读取工具；之后的阶段能看到图，但必须检查图外入口、未解析边和跨请求状态。
- 为每个已登记入口、由入口矩阵推导的攻击者角色和五类审计视角建立
  worklist：`blind_discovery`、`forward_path_review`、`reverse_sink_review`、`wordpress_guard_review`、`cross_request_state_review`。状态包括
  `not_started`、`reviewed_candidate`、`reviewed_no_candidate`、`unresolved`；更新只能由相应阶段提交，并且必须带源代码引用和理由。此账本是
  Agent 自报的进度，不是独立安全证明。
- `report_export.py` 汇总候选图和 worklist，写出中文报告段落及
  `entry-to-sink-candidates-*.json/.md`、`audit-coverage-*.json/.md`
  sidecar；未开始/未解决项保持可见。
- 新增 `reference/tests/fixtures/wp-audit-lab/` 故意脆弱的测试插件代码，覆盖跨文件 SQL、跨请求 option
  写读、未转义输出、动态分派、反序列化及上传 API 入口。fixture 只供测试解析，文件头明确禁止部署到公开或生产站点。

**验证顺序与结果**：

1. 先在隔离原型目录验证纯图算法和覆盖状态：5 项最小测试通过；其中一次初测暴露“存在 unresolved
   动态边但深度截断时，状态可能误显为无候选”的边界，修正后通过。
2. 并入 WP-Mantis
   后运行核心单元测试：`cd reference && .venv/bin/python -m unittest -v tests.test_wp_audit_graph.CandidateGraphUnitTests`，5
   项通过，包括多条不同调用链汇合到同一 sink。
3. 运行 fixture
   与工作流集成测试：`cd reference && .venv/bin/python -m unittest -v tests.test_wp_audit_graph`，10
   项通过。核实 Tree-sitter 的跨文件 SQL 路径、`update_option`、AST
   `echo`、`wp_handle_upload`、动态回调未解析状态、工作流加载和 Markdown/JSON 报告工件。
4. 运行相关既有回归：`cd reference && .venv/bin/python -m unittest -v tests.test_wp_second_upgrade`，11
   项通过，覆盖现有证据账本、入口来源、报告和 DeepSeek 参数行为。
5. 运行真实 CLI 的无模型
   dry-run：`./run.sh "tests/fixtures/wp-audit-lab" --workflow "workflow.wordpress.json" --sandbox static-only --dry-run --no-auto-configure`，退出码
   0；打印目标路径、WP workflow、模型配置和执行计划。该命令在进入 `pipeline()` 前返回，没有发起 LLM 请求。

**限制与后续**：

- 这次是源码 fixture、结构索引、工作流和报告的测试；没有调用外部 LLM、没有在 Docker/WordPress
  实例发送请求，也没有做真实插件动态复现。因此只能说明接线和候选产物工作，不能说明扫描质量已经超过原版 Mantis或能发现所有漏洞。
- Tree-sitter 调用图不解析完整 PHP 数据流、参数别名、WordPress hook 注册/回调语义、反射与动态方法名，也不计算
  capability/nonce/对象归属；option 同名读写只是一条状态线索。`no_candidate` 仍不是安全结论。
- worklist 角色来自入口矩阵已记录的认证状态和最低角色，不自动穷举 WordPress 全部角色或插件自定义能力；后续需要角色矩阵和有效
  capability 证明。
- `wordpress_coverage_scheduler` 是一轮最终 Agent
  检查，不是会自动创建子任务并循环到全清的运行时调度器。它不能完成的工作会留在报告；引用格式校验也不能证明模型确实阅读了被引用行。下一步应做隐藏路径
  fixture、角色/视角覆盖率和未完成项恢复实验，再决定是否增加真正的可恢复队列。
- 本轮没有运行全仓测试集；日志里的通过数字只对应上述精确命令。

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

### 2026-12-12 / Iteration 6：审计第三方漏洞情报的解析与留存边界

**目标**：查清 WPScan 实测返回 HTTP 200、却被 Mantis 标记 `source_error` 的原因，并审计该集成是否适合进入
Mantis 的长期运行记录。

**审计发现**：

1. **P1：WPScan 响应结构与解析器不匹配。** WP-Mantis 原解析器只接受顶层 `vulnerabilities` 数组；WPScan
   官方插件响应按插件 slug 包装产品对象，漏洞数组在该对象内部。因此这次请求虽然 HTTP 200，Mantis 仍报告
   `invalid_response_schema`。官方示例可见
   [WPScan Enterprise Features](https://wpscan.com/enterprise-customers-features/)。
2. **P1：两个漏洞 API 的数据会被长期保存。** 原实现把完整公告写入 `campaign_artifacts`，再把工具响应送入 ADK
   session；`event_transcript_rows` 还会把工具响应写入 transcript，report exporter 又会导出
   Markdown/JSON。 WPScan 官方条款不允许永久保存/缓存漏洞数据。Patchstack 当前协议也限制本地保存范围；现行 Threat
   Intelligence API 需要申请开通，旧 Standard API
   不再向新用户开放。来源：[WPScan API 条款](https://wpscan.com/api/)、
   [Patchstack API 概览](https://docs.patchstack.com/api-solutions/threat-intelligence-api/overview/)、
   [Patchstack 主服务协议](https://patchstack.com/master-solution-agreement/)。
3. **P2：Patchstack 准入仍由提示词驱动。** `wp_patchstack_triage` 是普通 Agent 节点，没有输出 schema
   或确定性规则 校验器；模型可能漏掉版本更新时间、安装量门槛、漏洞类型限制或 mVDP 例外。该阶段没有修改 finding 状态的工具，
   所以不会直接升级漏洞确认状态，但最终报告里的 `eligible` 仍可能误标。该节点也没有专用的结构化结果校验工具。
4. **P1：无 patcher workflow 不等于文件系统只读。** 原 workflow 的 reproducer 仍能调用
   `write_file`，且 `can_write_sandbox_target` 明确允许 reproducer 对 sandbox 目标目录写入。远程
   `run_sandbox` 还会把模型命令交给 `docker exec ... sh -c`；如果插件目录在容器中可写，shell
   命令仍可能改源码。提示词里的“不要修改”不是强制隔离。

**实现调整**：

- `collect_wordpress_plugin_history` 不再读取 `PATCHSTACK_API_KEY` 或
  `WPSCAN_API_TOKEN`，也不请求这两个漏洞 API。 Patchstack 和 WPScan 改为 `manual_reference`，并在
  JSON、中文 Markdown 和 Agent 提示中说明原因；Wordfence 仍为人工来源。
- 保留 WordPress.org 的版本/changelog 自动查询。
- 调整工具返回文案，明确区分“公开发布历史已采集”和“第三方漏洞库仅提供人工入口”。
- 对照 2026 版 Patchstack Bug Bounty 规则扩充 triage 提示，并新增中文准入摘要；未知事实必须写为
  `needs_review`。
- 在 `WORDPRESS_PATCHSTACK_COMMON` 中补入公开 Bug Bounty 安装量/版本/更新时间/角色门槛、漏洞类型条件、mVDP
  边界、PoC 与去重要求。
- 移除 WordPress reproducer 的 `write_file` 工具，并将 sandbox 目标路径写权限收紧为只允许显式 `patcher`
  节点； reproducer 仍可在 `workspace/` 写入 PoC/证据工件。
- 修订中文使用说明，指出动态复现要有容器级只读源码挂载，Mantis 当前不会自动创建或验证该挂载。
- 更新 history source 文档与 `CHANGELOG.md`。已有数据库、transcript、session 和导出文件没有被本次改动清理；
  操作者需检查旧运行产物是否保存过第三方 API 数据。

**已知限制**：WPScan 的 slug 顶层响应解析尚未修复，因为自动 API 调用在 Mantis 持久化链路内已停用；重新接入前，
需要先取得允许该持久化/集成方式的明确授权，并设计不违反来源条款的数据生命周期。Patchstack 同理。 Patchstack `eligible`
仍不是程序强制结果；下一步需要为 `reportability.json` 定义结构化 schema 和确定性字段校验， 避免只依赖 LLM 提示词。动态
shell 仍可执行任意命令；若插件源码在容器中以读写方式挂载，shell 仍可能修改源码。 要做到强制只读，仍需为测试容器配置插件源码 `:ro`
挂载或等效的文件系统隔离，并在 preflight 中验证。

**验证状态**：Python AST
语法检查通过（`wordpress_history_tools.py`、`prompts.py`、`sandbox_tools.py`）；
`workflow.wordpress.json` 与本地 overlay JSON 解析通过；`git diff --check`
通过。没有运行软件测试或完整插件审计。 WPScan API 的 schema
判断来自官方响应示例与本次最小调用结果；没有把漏洞公告内容写入仓库文件或保留为项目运行产物。

### 2026-12-12 / Iteration 7：恢复可配置的 Patchstack/WPScan 查询

**原因**：Iteration 6 将服务商关于数据留存的限制直接变成“关闭 API 功能”的产品决定，没有先确认 WP-Mantis
维护者希望如何取舍。用户指出后，恢复原先的可选查询能力。服务条款仍作为使用和留存风险说明，但不再充当程序开关。

**实现调整**：

- `collect_wordpress_plugin_history` 重新读取 `PATCHSTACK_API_KEY` 与
  `WPSCAN_API_TOKEN`，存在有效凭据时发起对应查询； 两者独立可选，缺失凭据仍报告 `not_configured`。
- 修复 WPScan 响应解析：除顶层 `vulnerabilities` 数组外，也识别
  `{<plugin_slug>: {vulnerabilities: [...]}}`。
- 保留对无效凭据格式、HTTP 错误、404、空结果和无效响应 schema 的独立状态，不把 API 失败报告成“无漏洞”。
- 工具继续将规范化 API 结果写入运行数据库 artifact；Agent session、transcript 和报告也可能包含结果摘要。
  凭据本身不写入产物或请求异常日志。
- 更新 history Agent 提示、使用说明和 changelog，说明查询行为、凭据配置和数据留存现状。

**留存边界**：当前实现没有自动删除或过期 Patchstack/WPScan 查询结果。文档明确列出数据库、session、transcript 和报告
可能留存结果，并将服务商规则作为运营者的风险与留存决策信息；WP-Mantis 不再静默屏蔽用户配置的集成。

**验证状态**：`wordpress_history_tools.py` 与 `prompts.py` 的 Python AST 解析通过；WordPress
workflow JSON 解析通过；`git diff --check` 通过。使用登录 shell 中已配置的 WPScan token 对
`geo-mashup` 做了一次不落盘的 API 冒烟查询：HTTP 200，slug 包装 schema 解析成功，返回 31 条并规范化 31
条。检查脚本只输出状态和数量，没有将 公告正文写入数据库或文件。当前 Codex 继承环境没有该 token，但登录 shell 有；实际从已配置 token
的终端启动 `run.sh` 时会继承它。未运行软件测试、完整 Mantis 扫描或目标插件动态审计；Patchstack 未配置，因此未请求。

### 2026-12-12 / Iteration 8：WPScan 版本匹配与历史修复 diff

**目标**：让 history 不只收集公告数量和 changelog，还能把公告版本边界映射到 WordPress.org 发行 tag，取得可复核的
修复前后源码差异，并交给独立 Agent 对照当前插件代码。

**实现**：

- WPScan history artifact 保留 `published_date` / `updated_at`，并为每条公告添加
  `local_version_assessment`；纯数字点分 版本按 `introduced_in`（含）到
  `fixed_in`（不含）做保守匹配。只有一个边界时输出 `possible_match`；版本格式或边界无法 解析时输出
  `unknown`，不把它升级为漏洞确认。
- 根据 WordPress.org 可用版本列表和公告边界生成去重的 `release_diff_candidates`，并记录候选对的置信说明和相关公告
  ID。
- 新增 `collect_wordpress_release_diff`。它只接受已保存 history artifact 中的 WPScan
  advisory ID，从其候选对解析版本， 防止 Agent 任意拼接版本路径；通过 `svn info` 固定两个 WordPress.org tag
  的 SVN revision，再用 `svn export` 取快照。
- 对快照计算文件树 SHA-256 与 PHP/JS/模板/配置文本 unified diff。快照只在临时目录中处理并清理；数据库保存差异和来源
  provenance，不写插件目标目录。设置 `--transcript-out` 时，diff JSON/Markdown 会导出为 sidecar。
- 在 `history -> wordpress_history_diff -> structural_index` 间新增独立 WordPress
  Agent 阶段。该阶段最多分析五组不同版本对， 优先处理本地版本可能受影响的公告；写出
  `workspace/kb/wordpress/history-diff-review.md`，包含候选/已分析/延期数量、修订号、哈希、
  变化路径、当前代码对照和缺口。reporter 读取该总结，确定性导出器也汇总并导出 diff artifacts。
- 更新 history 来源说明和 `CHANGELOG.md`，明确 WPScan 版本筛选 API 的套餐边界、SVN tag
  缺失和非数字版本的未知状态。

**限制**：当前只为 WPScan 记录生成版本候选；Patchstack 仍按本地版本查询，但尚未进入发行源码 diff 流程。数字版本比较不覆盖
预发布/自定义版本。每轮最多分析五组 diff，其余作为待跟进项。历史补丁解释仍由 LLM 完成，不能替代独立源码复核或动态复现。

**验证状态**：本轮实现完成后记录 Python AST、JSON、diff 检查和静态代码审阅结果；未运行软件测试、完整 Mantis 扫描或目标插件
动态审计。SVN 网络导出功能未在此次变更后执行端到端验证。

### 2026-12-12 / Iteration 9：把历史差异接入审计计划与 finding

**原因**：Iteration 8 已经能取回历史发行版源码差异，但最近一次运行证明“产出 diff 文件”还不能说明后续 Agent
是否检查了这些改动、是否影响当前代码，或是否形成了 finding。需要让线索经过计划和研究阶段，并能在最终报告中查到去向。

**实现调整**：

- 新增 `WordPressHistoryReviewInput` 结构和 `record_wordpress_history_review`
  工具。工具只接受本次 history artifact 中存在的 advisory/version pair，并核对所选 `changed_paths`
  确实来自对应已保存 SVN diff；它为每条线索生成稳定 ID `hld-<hash>`，并保存 JSON/Markdown 审查工件。
- 新增 `get_wordpress_history_review`，使 architect、threat
  modeler、planner、explorer、researcher、reviewer 和 reporter 能直接读取同一份
  campaign-scoped 历史线索；diff 节点通过结构化记录工具保存结果，不再自行编写不受约束的摘要文件。
- 扩展调查计划和 finding schema 的可选 `history_lead_ids`。planner 应把历史线索绑定到调查；researcher
  只有在 finding 与线索直接相关时才可附加 ID。reviewer 被要求独立比对当前源码，历史记录不能代替
  source-to-guard-to-sink 或动态证据。
- 确定性 report exporter 将历史线索、计划中的调查、finding 状态及其 evidence ledger 连接起来，生成
  `history-audit-trace.json/.md`，并在最终复盘报告中列出未计划、计划但无 finding 关联、已关联 finding 等状态。
  未关联 finding 会明确标注“不能据此认为安全”；无法识别的线索 ID 也会被单独列出。
- 更新 WordPress history 来源说明和 `CHANGELOG.md`，解释线索 ID、后续引用方式、产物位置和证据边界。

**限制**：历史差异解释和当前代码相似度仍由 Agent 给出；记录工具可以核对 advisory、版本对、diff 文件及改动路径， 但不会独立理解 PHP
语义或证明修复成立。报告中的“计划但无 finding 关联”仍不能区分“审过未发现问题”和“计划未执行完”；
后续可增加独立的逐线索审计结论/复核状态。历史线索只用于排序和追踪，不得提升 finding 的确认状态。

**验证状态**：本轮未运行测试、完整审计或动态验证。下一次 WP-Mantis 运行需要检查结构化 history review 是否成功写入、
planner/researcher 是否引用 lead ID，以及确定性跟踪表是否准确反映实际计划和 finding。

### 2026-12-12 / Iteration 9 验证：History 采集、差异和线索读回

**验证目标**：确认 WordPress history 不是只在提示词中存在，而是能从运行图调用采集工具、保存历史工件、读取发行版差异，
并把结构化线索写回同一 campaign。验证使用 Geo Mashup 目标、DeepSeek Flash、临时
workflow/SQLite/transcript/spend 文件； 沙箱设为 `static-only`，不启动
Docker、不执行插件代码，也不写入插件目标目录。

**方案**：

1. 用最小 `wordpress_history → wordpress_history_diff` workflow 检查 Agent 节点、工具调用和
   artifact；
2. 核对 transcript 的节点顺序、工具调用、退出码与 token 使用量；
3. 在另一个临时 SQLite run context 中直接调用 history、release diff、review record/read 工具，区分
   Agent 编排问题和工具本身问题；
4. 删除临时数据库及运行目录，只把验证结论写入本报告。

**本轮修正**：

- 首次最小 workflow 发现基础 `graph_loader` 对名为 `history` 的节点硬编码了 `static-only`
  跳过回调；WordPress history 因复用这个 ID， 即使只做外部版本查询也被跳过。为保留基础 Mantis 行为，只把
  `workflow.wordpress.json` 的节点 ID 和入口边改为 `wordpress_history`，没有修改通用图加载器。
- 启动预检还发现 `WordPressHistoryReviewInput` 的 validator 校验不存在的 `severity` 字段，导致
  Pydantic schema 导入失败； 移除这段误挂的校验器后，schema 导入和 `run.sh --help` 均可通过。

**结果**：

- 修正前：history 节点被静态沙箱短路；后续 diff Agent 因没有 history artifact 继续调用工具，最终在节点工具调用上限退出，
  不能算作有效 history 运行。
- 修正后：`wordpress_history` 实际调用 `collect_wordpress_plugin_history`，并在临时 SQLite
  中写入 JSON/Markdown； WordPress.org 查询状态为 `checked`，返回 93
  个可用版本。`wordpress_history_diff` 成功读回该工件。
- 本次环境没有 WPScan 和 Patchstack token，因此实时采集分别如实记录 `not_configured`；这不是“查无漏洞”。
- 最小 Agent workflow 在差异节点进一步读取目标文件后，触及 30,000 token 上限并以退出码 2 暂停；它没有调用
  `record_wordpress_history_review`。因此，**Agent 编排从采集到 review 的端到端运行尚未通过**。两次
  Agent 试跑合计记录 47,810 tokens；spend report 提供 token 数，没有提供本轮可核对的美元金额。
- 不调用 LLM 的临时工具验证通过：实时 WordPress.org history 采集和 `get_wordpress_history_data`
  读回成功；无候选时， 空 review 可正确记录并读回。随后使用既有本地 WPScan 历史样本中的一个候选对，重新从 WordPress.org SVN
  获取 `1.13.13 → 1.13.14` 差异，状态为 `diff_ready`、有 5 个差异路径；结构化 review 成功写入并读回稳定线索
  ID。 这个样本只用于验证工件连接，不构成漏洞或修复结论，也没有新增 finding。
- 两次 workflow 的临时数据库和运行文件，以及直接工具验证的临时数据库均已删除。插件源码、Docker 容器和既有运行数据库未修改。

**结论与下一步**：history 的外部数据采集、SVN diff 获取、空结果处理、结构化 review 工具和数据库读写可以工作； WP 专属
workflow 的静态跳过冲突已修正。差异 Agent 仍会在无 WPScan 凭据/无候选时额外读取源码并耗尽 token，
下一步应让它在候选为空时立即写入空 review，并限制 history review 阶段不做无关源码遍历；随后用同一最小 workflow 复跑，
确认退出码为 0、两个 JSON/Markdown 工件齐全，再在 WPScan 有配置时检查正向候选路径。

### 2026-12-12 / Iteration 10：History 空候选快速结束

**问题**：Iteration 9 验证发现，WPScan 未配置时 `wordpress_history_diff` 仍会读取多份插件源码，直到 token
ceiling 暂停； 没有候选 diff 时，这些读取不能产生历史差异判断，只增加成本并阻止空 review 落盘。history 采集 Agent 也会调用
Git、summary 和重复写文件工具，造成额外探索。

**改动**：

- `wordpress_history_diff` 先读取上一阶段的 slug/version 和 history artifact。若 WPScan
  不可用或候选版本对为零，立即调用 `record_wordpress_history_review` 保存 `assessments=[]`
  及明确的数据源限制；提示明确禁止此分支调用 `read_file`/`list_files`。
- 有候选时最多审查五组版本对，只允许按保存 diff 中的 `diff_paths` 读取当前源码；无法取得或审查 diff 时记录限制，不猜测修复状态。
- 将 `wordpress_history` 的可用工具缩至
  `list_files`、`read_file`、`collect_wordpress_plugin_history`；提示要求最多定位必要的插件头文件，
  调用一次采集后结束。采集工具本身负责保存 JSON/中文 Markdown，因此不再使用 Git 工具、summary 或重复 `write_file`。

**验证**：使用正式的两个 WP Agent 节点 `wordpress_history → wordpress_history_diff`、Geo
Mashup、DeepSeek Flash、`static-only` 和临时 DB/transcript/spend 文件运行最小
workflow。实际工具序列为：

```text
wordpress_history:      list_files → read_file → collect_wordpress_plugin_history
wordpress_history_diff: get_wordpress_history_data → record_wordpress_history_review
```

差异节点没有调用源码读取工具。运行以退出码 0 结束，2 个图节点完成，7 次 LLM 调用，记录 23,979 tokens；数据库中有 history
JSON/Markdown 和 review JSON/Markdown。WP.org 状态为 `checked`、版本列表 93 项；WPScan 状态为
`not_configured`。review 的候选、已审查、待处理数均为 0， limitations
明确说明这是漏洞情报数据缺失，不代表“没有漏洞”。没有新增 finding 或改变 finding 状态。

本轮诊断共三次 Agent 运行：提示词收紧前一次在 history 采集阶段以退出码 2 暂停，记录 25,114 tokens；隔离差异节点的
空候选验证以退出码 0 结束，记录 9,872 tokens；最终原生双节点验证记录 23,979 tokens。三次合计 58,965
tokens；spend report 没有提供美元金额。

临时运行目录已删除；没有启动 Docker、执行插件代码或写入目标插件目录。`workflow.wordpress.json`/本地 overlay JSON
解析、 schema 导入和 `git diff --check` 通过。

**限制与下一步**：空候选路径的 Agent 编排现已通过。由于本轮没有 WPScan token，正向路径（Agent 取得候选、分析 SVN diff、
生成非空 review）没有用实时服务商数据验证；Iter 9 的直接工具验证曾用已保存样本验证过 SVN diff 和 review 的来源连接，
但不等同于正向 Agent 流程通过。当前成功运行仍记录 23,979 tokens，后续可继续减少大段历史工具响应进入下游上下文的开销。

**后续 WPScan 实时探测（2026-12-12）**：确认 `WPSCAN_API_TOKEN` 已传入当前 Python 子进程后，直接调用
history 采集工具； WPScan 返回 HTTP 200、状态 `checked`，共 31 条公告并生成 17 组发行版差异候选。Geo Mashup
本地版本 `1.13.28` 的 31 条版本匹配结果全部为 `outside_reported_range`，没有命中 WPScan
报告的受影响版本范围。Patchstack 请求在本次探测中关闭， 临时 SQLite 随后删除；没有保存公告正文。该结果证明 WPScan 数据现在可进入
history 工具，但没有验证 Agent 对这 17 组候选的 语义审查，也不能证明当前代码没有漏洞。

### 2026-12-12 / Iteration 11：把 WordPress 入口贯穿到计划和证据

**研究范围与方法**：本轮不是字面意义上抓取互联网上的所有网页，而是优先核对截至 2026-12-12 可访问的 WordPress 官方开发文档、
Patchstack 当前 Bug Bounty 规则与学院漏洞材料、Wordfence 公开研究统计/案例。选择这些来源，是因为它们分别代表插件开发规范、
报告准入条件和实际披露/威胁分布；搜索结果只用来定位原始页面，规则结论以原始页面为准。

参考资料：

- [WordPress 插件开发手册](https://developer.wordpress.org/plugins/) 与
  [插件安全常见问题](https://developer.wordpress.org/plugins/wordpress-org/common-issues/)：
  输入验证、按输出上下文转义、权限检查、插件接口与代码审查关注点。
- [WordPress REST 路由与端点](https://developer.wordpress.org/plugins/rest-api/routes-endpoints/)：
  路由、HTTP 方法、callback 与 `permission_callback` 应一起审计。
- [WordPress capability 检查](https://developer.wordpress.org/plugins/security/checking-user-capabilities/)
  和 [Nonce 安全说明](https://developer.wordpress.org/apis/security/nonces/)：nonce
  解决请求来源/CSRF 问题，不能代替授权和对象所有权检查。
- [WordPress AJAX 手册](https://developer.wordpress.org/plugins/javascript/ajax/)
  与
  [wpdb::prepare()](https://developer.wordpress.org/reference/classes/wpdb/prepare/)：按
  AJAX action 追 callback；SQL 审计要区分值占位符与动态 identifier。
- [Patchstack Bug Bounty 规则](https://patchstack.com/articles/bug-bounty-guidelines-rules/)
  和
  [2026 年规则变化说明](https://patchstack.com/articles/the-future-of-the-patchstack-bug-bounty-program/)：规则要求完整、准确、可复现的逐步
  PoC、原始 HTTP 请求和准确 payload； 2026-06-01
  起，普通项目报告还必须符合低权限角色或指定漏洞类型/影响条件等准入路径。Patchstack 明确警告未经真实插件验证的 AI 假设。
- [Wordfence 2024 年 WordPress 安全报告](https://www.wordfence.com/wp-content/uploads/2025/04/2024-Annual-WordPress-Security-Report-by-Wordfence.pdf)：
  报告显示未授权/Subscriber 级别问题和缺失授权检查值得优先追踪；统计用于安排审计顺序，不作为单个 finding 的证明。
- [Wordfence 2026 TranslatePress account takeover 披露](https://www.wordfence.com/blog/2026/08/400000-wordpress-sites-affected-by-account-takeover-vulnerability-in-translatepress-wordpress-plugin/)：
  未授权攻击者只有在管理员启用已发布的次级语言时才能取得密码重置链接。这个案例说明测试记录要把具体插件配置/对象条件和最终影响一起写清楚，
  “入口公开”本身既不是完整利用链，也不是充分影响证明。

**专家审计流程归纳**：

1. 固定插件来源、slug、当前版本、WordPress/PHP/依赖版本与测试配置；判断报告目标版本和测试实例是否匹配。
2. 从注册点建立入口目录：AJAX（同时区分 `wp_ajax_*` 与 `wp_ajax_nopriv_*`）、REST（方法和
   `permission_callback`）、
   `admin_post`、shortcode/block、cron、webhook、WP-CLI、上传/导入/导出、设置和生命周期回调。
3. 每条入口从 callback 向内追踪攻击者可控输入、校验/净化、身份与
   capability、nonce/CSRF、对象归属/多站点边界、敏感操作和响应输出。 WordPress 中不能把“有
   nonce”当成“有权限”，也不能把 `sanitize_*`、`esc_*`、`$wpdb->prepare()` 混作同一种保护。
4. 按攻击者真实可获得的最低权限与实际影响排序，审查完整路径及相关 caller/callee；历史公告和修复 diff 只是导航线索。
5. 只对可疑路径构造隔离、可重置的最小 PoC；通过真实公开接口和声称的角色测试，保存原始请求/响应、日志和数据库/对象/文件变化。
   区分环境搭建失败、攻击路径不可达、触发但未到达敏感操作、成功到达目标操作。
6. 复核版本范围、漏洞类型影响、角色、重复性、完整安装到利用步骤和报告范围；静态合理性、动态复现、Patchstack 可报告性是三种不同结论。
7. 对修复做独立回归：同一个 finding 以干净环境重复执行，保留修复前后证据；不能从“当前没复现”反推“已经修复”。

**WP-Mantis 对照**：已有
history、`wp_inventory`、architect/threat/planner/explorer/researcher、reviewer/critic/reproducer、
Patchstack triage 和 evidence ledger，阶段顺序本身已覆盖这条工作链。差距在于：旧入口矩阵由 Agent 自由写成
JSONL；后续计划和 finding 没有可验证的入口主键；确定性导出器无法指出某个 REST/AJAX 入口是没计划、计划但没形成 finding，还是已有
finding 但缺动态证据。 因此本轮不再添加泛化 Agent，而是补一条贯穿现有阶段的结构化数据链。

**本轮实现**：

- 新增 `WordPressEntrypointInput` / `WordPressEntrypointMatrixInput` 结构和
  `record_wordpress_entrypoints`、 `get_wordpress_entrypoints`
  工具。矩阵记录触发方式、callback、相对源码位置、HTTP 方法、身份/最低角色、capability、nonce、
  对象范围、输入、敏感操作、运行测试提示和未知项。引用路径必须是相对 `path:line`，入口 ID 由程序按目标与入口身份稳定生成。
- `wp_inventory` 现在必须通过工具保存 JSON 与中文 Markdown；未知权限/边界显式标为
  `unknown`，并记录未检查面，不把词法命中当漏洞。
- 架构、威胁建模、planner、explorer、researcher、reviewer、critic、reproducer、reporter
  都可读同一份入口矩阵。 `record_plan` 的调查条目和 `report_findings` 的 finding 输入增加可选
  `entrypoint_ids`，让下游引用回原始注册点。
- 确定性 exporter 新增 `entrypoint-audit-trace.json/.md`，将入口 ID 与计划、finding、该 finding
  自己的 evidence ledger 连接； 在 transcript 旁导出入口矩阵与覆盖追踪文件。未计划、计划但无 finding、存在
  finding/动态证据状态分别显示。
- 此改动只扩展 WP profile：没有增加或重排 Mantis 通用 workflow 节点，没有触碰目标插件或 Docker，也没有增加“对所有端点盲目
  POST”的自动攻击阶段。

**边界与未解决项**：结构化工具检查输入形状、源码引用格式和 ID 稳定性，但入口是否完整仍依赖静态 Agent 识别；源码引用存在不等于运行时可达。
plan/finding 是否正确引用入口 ID 仍由阶段提示和 reviewer 核对，确定性追踪会暴露漏链/无效 ID，但不能替代人工审计。
动态复现仍按候选 finding 路由，并不会无差别对每个入口生成请求。Patchstack 准入条件当前仍由独立 triage Agent解释；
它尚未成为版本化、强制拒绝 `eligible` 的确定性规则引擎。下一轮优先考虑：将 Patchstack 规则拆成可更新数据与确定性缺项检查，
并为入口调查增加明确的 `reviewed / not_reached / blocked / tested` 结论及证据引用。

**验证状态**：Python `compileall`、WordPress workflow JSON 解析、项目虚拟环境中的 schema/tool
导入、workflow 工具名注册核对、 `git diff --check` 均通过；40 个工具已注册，workflow
引用工具全部可解析。没有运行完整软件测试套件、Mantis 端到端 Agent workflow、 Geo Mashup 审计或动态 HTTP
测试。因此入口矩阵到最终覆盖追踪的端到端行为尚未经过真实 run 验证。首次集成运行应确认 transcript 中
`wp_inventory → record_wordpress_entrypoints` 成功、planner/finding 引用 ID，并检查
sidecar `entrypoint-matrix-1.md`、 `entrypoint-audit-trace.md/.json` 是否生成。

### 2026-12-13 / Iteration 11 首次运行复盘

运行目录为 `reference/static/runs/geo-mashup-entrypoint-20261212/`，插件为 Geo Mashup
1.13.28。对照目录为
`reference/static/runs/wp-history-diff-20261212/`，插件版本相同。以下数据来自本地运行期间保存的记录。

| 核对项         | 实际观察                                                                                                                                                                                                |
| -------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 入口到计划     | 入口台账有 40 个不同的 ID，18 项调查合计引用全部 40 个。这个数字衡量计划覆盖，实际检查深度仍需逐项记录。                                                                                                |
| 计划到候选     | `sessions.db` 的 `events` 表保留了 Researcher 对 `report_findings` 的完整调用。9 个候选都引用了有效入口 ID，共涉及 15 个不同入口。3 个候选还引用了 2 条不同的历史线索。普通 transcript 在此调用处截断。 |
| 候选到最终报告 | 最终 findings 行缺少上述两组引用字段，追踪表从这些行读取引用。40 个入口、5 条历史线索在表里均显示已计划且无关联 finding。此处存在数据传递缺口。                                                         |
| 历史资料       | WPScan 返回 31 条公告，按本次记录的版本区间均未命中本地版本。审查记录了 5 条历史线索，由 4 项调查询问跟进，另有 12 组版本对暂缓。                                                                       |
| 动态证据       | 9 条候选最终标为 6 条动态确认、2 条静态确认、1 条误报。逐条证据强度不同。#3 留有响应中的待审核评论标记，#6 只观察到钩子触发，#8 的外部响应体为空。后两条的证据不足以支持报告所述完整影响。              |
| 资格筛选       | 本次 triage 分为 0 条可提交、7 条待核查、2 条不在范围内。历史快照已有 `active_installs=1000`，triage 却将安装量列为未知。                                                                               |
| 上轮对照       | 上一轮也有 6 条标记为动态确认。本轮调用模型 156 次、耗时 22 分 08 秒，上轮为 192 次、25 分 39 秒。两轮不是受控实验，实际 API 费用需以账单为准。                                                         |

原始扫描退出码为 0，导出时却提示 `name 'run_id' is not defined`。本次修复给历史追踪函数显式传入运行 ID，并按真实数据库和
transcript 的绝对路径补导出 23 个文件。时间线保留了全部 615 个 transcript 事件。此次补导只处理已保存的数据，原始扫描的 9 条
finding 和 6 条动态证据状态沿用原记录。

优先修复项是把候选的入口及历史线索 ID 保存到最终记录，并让报告的安装量字段引用带有采集时间的同轮历史快照。可用本次会话中 9 个候选涉及的 15
个入口检验追踪表。

### 2026-12-13 / Iteration 12 运行记录核对与归档勘误

本次完成了离线记录核对和时间索引。主流程的关联写入、历史数据传递、自动证据判定仍未修复。 原有 6 条 `dynamic_confirmed`
是原系统记录的状态，本轮没有对其作独立确认。

#### 已完成

- 新增 [archive_review.py](archive_review.py)，按序号把 `transcript.jsonl` 与同目录的
  `timeline.jsonl` 对照。它检查原字段是否保留，列出缺失、额外和发生变化的序号。 遇到损坏的
  JSON、重复或无效序号、空记录文件会停止。缺少时间线时显示无法核对。
- 输出 `archive-review.md` 和 `archive-review.json`。后者包含源文件 SHA-256、序号、时间、
  时间来源和截断标记。时间优先取有效的 `timestamp`，其次取 `recorded_at`，两者都缺失时保留空值。
- 在本次运行目录另外保存人工勘误 `archive-notes.md`。它记录了原系统分类及来源、追踪表空关联和
  安装量信息不一致。原表的空引用无法说明此前没有提交记录。安装量 1,000 取自 2026-12-12 20:46:07 UTC
  的同轮快照。勘误只适用于该轮，其他归档不会继承这些结论。

#### 使用已有记录验证

| 目录                             | 事件数 | 带截断标记的事件 | 时间线与原字段对照      | 索引可用时间 |
| -------------------------------- | -----: | ---------------: | ----------------------- | -----------: |
| `geo-mashup-entrypoint-20261212` |    615 |               32 | 缺失、额外、变化均为 0  |          615 |
| `wp-history-diff-20261212`       |    731 |               34 | 缺失、额外、变化均为 0  |          731 |
| `geo-mashup-20261211-171630`     |    722 |               27 | 缺少 timeline，无法核对 |          722 |

三轮共 2,068 条事件，全部可从 `recorded_at` 取得记录时间。两份已有时间线保留了该字段， 另加的 `timestamp`
为空。本轮只在独立索引补齐时间。原文一旦被截断，转存一致也无法恢复被省略的内容。

对最新一轮运行了命令行入口，重新读回 Markdown 和 JSON 与内存结果逐项核对。其余两轮直接读取
归档核对。临时样本另外覆盖空文件、损坏行、重复序号、缺失或多出的事件、字段缺失和类型变化。 最新一轮两份 SQLite 数据库的 quick_check 均返回
ok。两个数据库、原始事件、原时间线、用量与 退出码文件在本次核对前后的摘要一致。

可在项目根目录用以下命令重新生成该轮的离线记录摘要和索引。

```bash
python3 docs/archive_review.py reference/static/runs/geo-mashup-entrypoint-20261212
```

### 2026-12-13 / Iteration 13 主流程交接与最终报告一致性

本轮按“每个 WP 阶段作为一个有明确职责的审计 Agent”整理主流程数据契约，暂不做原版 Mantis
对照。目标不是宣称模型阶段不会出错，而是让阶段引用能落库、去重不丢来源、报告能 把 Agent 判断和程序保存的事实分开核对。

#### 设计决定

1. 入口和历史线索 ID 是贯穿阶段的引用主键：inventory/history-diff 生成，planner 分配， researcher
   提交，reviewer/reproducer/triage/reporter 读取，数据库与最终报告保留。
2. 去重只合并 finding，不应丢掉被合并项的入口和历史引用；主 finding 保存所有来源 ID 的并集。
3. Agent 对漏洞和 Patchstack 的分析仍由模型负责；最终导出器只验证这些结论是否与同轮 finding 状态、evidence ledger
   和历史快照一致，不自行推断漏洞是否成立或是否会被接收。
4. Reporter 运行时拿不到图结束后才生成的 timeline、清理报告和最终覆盖追踪。因此 Reporter 只读取当时已保存的 WP
   工件；后处理阶段将确定性追踪附加到最终报告，并另存 Reporter 原文。

#### 本轮改动

- `findings` 表新增 `entrypoint_ids` 与 `history_lead_ids`；初始化旧数据库时用 additive
  migration 补列，既有 finding 行会保留。新增和重复写入都会读回并合并引用 ID。
- 普通 Deduplicator 合并和跨批次 finding consolidation 都将被合并项的入口/历史引用并入主
  finding。其余评分、补丁信息和更高保障状态的现有合并规则继续保留。
- 确定性报告保留 Agent Reporter 的原始分析，并在其后追加状态/证据、时间线、入口与历史 追踪。Reporter 原文、Patchstack
  triage Markdown/JSON 都同时导出到 transcript 旁边。
- 确定性导出器将 `reportability.json` 中每条 finding 的 lifecycle status、evidence state、
  evidence_present、exit code 与数据库和 evidence ledger 对照；也检查汇总数量、本地版本和
  WordPress.org 活跃安装快照。矛盾显示为“Agent 记录 vs 本轮保存事实”，不会静默选择其中一方。
- Reporter 提示不再要求它读取运行结束后才生成的文件。Chainer、Calibrator、Reflector 可以 读取对应的入口信息或
  evidence ledger，按其职责处理 WP 角色与运行证据。
- 时间线完整性新增缺失 `stage_id` 统计。旧日志含阶段进出但没有访问 ID 时，不再被误解为 已完成阶段配对检查；存在缺失访问 ID 的导出会标为
  partial。

#### 使用已有运行记录验证

回放目标为 `reference/static/runs/geo-mashup-entrypoint-20261212/`，Run ID
`d2467b83-24ae-4d62-a51d-12404dd20d79`。原始 knowledge.db 和 transcript 未写入；将数据库与
transcript 复制到临时目录后，在副本上迁移 schema、从只读 `sessions.db` 的原始 `report_findings` 调用恢复
ID 引用，再运行当前确定性导出器。

| 核对项                            | 回放结果                                                                              |
| --------------------------------- | ------------------------------------------------------------------------------------- |
| Researcher 原始提交与 findings 行 | 原始调用 9 条，数据库保存 9 条；副本能把入口/历史 ID 持久化                           |
| 入口追踪                          | 矩阵 40 个入口，15 个入口关联 finding；9 个 finding 全部可被追到；悬空 ID 为 0        |
| 历史追踪                          | 5 条历史线索，2 条线索被 finding 引用；悬空 ID 为 0                                   |
| Patchstack 一致性                 | 找到 1 项冲突：triage 将 G5 活跃安装量写为 UNKNOWN，但同轮 WordPress.org 快照为 1,000 |
| Reporter 原文                     | 确认保留在最终审计报告，并独立生成原文 sidecar                                        |
| 旧 transcript 完整性              | 纳入 615 条事件；32 条有截断标记；44 条 stage_enter/exit 缺少 `stage_id`              |
| 导出结果                          | sidecar 写入失败 0 项；旧 transcript 被标记为 `legacy_file`，不能按 run_id 精确归属   |

这些关联是在临时副本中从 `sessions.db` 的 Researcher 工具调用恢复出来的。原始 `knowledge.db` 的 findings
行此前没有入口/历史引用；本次回放证明当前数据库写入和导出链 可以保留这些引用，并不改变原运行记录，也不代表重新执行或独立确认了 9 个 finding。

#### 自动验证

- `tests.test_wp_second_upgrade`、`tests.test_transcript`、`tests.test_streaming_turns`：29
  项通过。
- `compileall`：本轮修改的 Python 文件通过。
- `workflow.wordpress.json`：22 个节点，其中 18 个 Agent；工具名全部已注册，每个 Agent 都解析到
  WordPress 专属提示词；workflow topology 错误与警告均为 0。
- `git diff --check`：通过。

没有调用模型，没有对 Docker/WordPress 实例发请求，没有运行新的安全审计。仍需后续一次 真实 WP-Mantis 运行验证 Agent
是否按契约引用入口/历史 ID、是否读取 triage 和 evidence， 以及 runtime evidence 是否覆盖独立角色和数据库变化。若
Agent 漏传引用，导出器可以标出 失联或冲突；它不能代替代码审计专家判断业务语义，也不能保证模型永不犯错。

### 2026-12-13 / Iteration 14：Patchstack 前置焦点门与低权限审计门槛

#### 设计目标

此前的 Patchstack triage 太晚：Researcher 已经完成大部分分析，最后才汇总报告资格；`.txt` 上传成功后也没有继续验证
路径和扩展名限制。此次把“是否值得深挖”放进 WP-Mantis 主图，并把规则决定与模型描述拆开。

#### 主流程调整

```text
entrypoint matrix → plan/explore → Researcher 初筛并报告候选
                                      ↓
                         wp_patchstack_focus
                         ├─ deep_dive
                         ├─ needs_evidence
                         └─ notes_only
                                      ↓
                 reviewer → critic → reproducer → reportability
```

1. 新增
   `reference/policies/patchstack-2026-focus.json`，保存规则版本、默认深挖类别、敏感资产例外和内部队列系数。
   队列系数仅用于排序，不是 Patchstack 分数、CVSS、准入或接收概率。
2. 新增 `WordPressPolicyCandidateInput` 和 `record_wordpress_policy_decisions`。每项
   finding 需提供类别、有效角色、利用 前提可获得性、C/I/A、资产和特殊类别条件；没有提供的事实按 unknown 处理，不由程序猜。
3. 在 `researcher → findings_gate` 之间插入 `wp_patchstack_focus`。该阶段将同一
   campaign/pass 的每个 finding 都写入 JSON 和中文 Markdown；模型漏项会补成
   `needs_evidence`，不会静默丢弃。
4. WP profile 的 reviewer、critic、reproducer、chainer、calibrator、reflector 读取策略
   artifact 后只接收 `deep_dive` / `needs_evidence`
   cohort。`run_sandbox_with_evidence` 再做程序检查；策略 artifact 缺失或 finding 为
   `notes_only` 时不执行动态 PoC。triage 和 reporter 仍读取全部 findings，保留被筛选线索及原因。
5. Patchstack triage 提示读取 focus artifact；报告导出器加入深挖队列汇总，并把每个 pass 的 JSON/Markdown
   导出到 transcript 同目录。
6. Researcher/Reproducer 契约补充“规则初筛后再查历史”的顺序，并区分 Patchstack 公告与 WPScan/Wordfence
   第三方公告； 历史没有命中不代表没有漏洞或 Patchstack 曾接收。
7. 上传复现要求不能止于 `.txt`：先检查源码中的目录/扩展名验证，再对有界的扩展名和路径做隔离测试。文本文件通过只
   证明文本上传可用，不能证明任意上传或代码执行。

#### 焦点规则

- 默认深挖：RCE/代码执行、任意上传/删除/下载、提权、SQLi、PHP Object Injection、LFI/RFI、无需交互的真实 XSS、 高影响
  SSRF。
- 普通 BAC/IDOR/CSRF/race/DoS/业务逻辑/优惠券/订单/报名状态默认 `notes_only`；只有升级到上述类型，或证明账号、凭据、
  付款/真实订单、敏感文件、代码、站点控制权等资产有重大影响，才进入深入审查。
- 普通 PII 和公开活动优惠券码默认 `DO_NOT_SUBMIT`。利用前提若依赖姓名、邮箱、订单号、booking code、token 或内部 ID，
  必须证明低成本公开可得；否则 `DO_NOT_SUBMIT`。
- 自定义角色要有 capability 证据；文件操作/LFI/RFI 要分别核实完整路径与扩展名控制；XSS 要在打开页面时执行；提权达到
  Contributor；SSRF 要证明高影响结果。
- 角色、影响、版本、复现或前提未知时，资格保持 `needs_review`。任何 policy focus 结果都不代表漏洞成立或 Patchstack
  会接收。

#### 版本环境勘误

截至 2026-12-13 查阅官方目录，WordPress 最新稳定版是 7.2（2026-12-08 发布），weForms 官方页列出 1.6.31
（2026-12-01 发布）。用户已有 Docker 运行仍是 WordPress 6.9.4 + weForms
1.6.29；此前没有把运行环境更新到最新， 这是我遗漏了版本准备工作。原 Docker 使用与 Geo Mashup 共用的 external
volumes，原地升级会改变历史复现环境；因此此次创建 独立 volumes 和端口的 weForms 1.6.31 + WordPress 7.2.0
lab，未触碰旧站点数据。

依据：[WordPress Release Archive](https://wordpress.org/download/releases/)、
[weForms WordPress.org 页面](https://wordpress.org/plugins/weforms/) 和
[Patchstack 2026 Bug Bounty Rules](https://patchstack.com/articles/bug-bounty-guidelines-rules/)。

#### 改动文件

- `reference/policies/patchstack-2026-focus.json`
- `reference/core/schemas.py`, `reference/core/context.py`,
  `reference/core/prompts.py`
- `reference/tools/wordpress_policy_tools.py`, `reference/tools/__init__.py`,
  `reference/tools/research_tools.py`, `reference/tools/sandbox_tools.py`
- `reference/core/graph_loader.py`, `reference/core/report_export.py`,
  `reference/main.py`
- `reference/workflow.wordpress.json`
- `docs/wp-mantis-patchstack-rules.md`, `CHANGELOG.md`

#### 验证状态与限制

- 本轮没有运行代码测试、WP-Mantis 工作流或新的动态安全审计；已通过独立 Docker Compose 初始化最新版本学习环境。旧 Geo
  Mashup / WordPress 6.9.4 volumes 未修改。
- 规则工具对模型给出的证据引用、影响描述和角色做确定性分类，但不证明这些事实为真；仍需代码复核和独立动态证据。
- 新 lab 尚未执行上传扩展矩阵或安全 PoC；环境成功启动只证明版本和 HTTP preflight，不证明插件漏洞。

#### Patchstack 规则门与最新 lab 补充

- 将“研究焦点”与“Patchstack 项目资格”拆开：`focus_decision` 决定是否进入 WP-Mantis
  reviewer/critic；`program_eligibility` 单独记录公开发行、源码未修改、组件最新稳定版、近三年更新、最新稳定
  WordPress 核心、安装量/CVSS 门槛、mVDP、角色和唯一性。 前者是 WP-Mantis 的审查投入策略，后者是 Patchstack
  规则映射，两者都不等于最终受理。
- 补充 Patchstack 2026 明列条件：Contributor 普通路径排除、mVDP 可有条件纳入；Contributor stored
  XSS、nonce-reflected XSS 和 shortcode execution 仍排除； CSRF 必须导致规则认可的写操作；DoS
  必须造成全站高影响且不依赖大量输入；多数低于 CVSS 7.1 的 race 不进入提交候选； BAC/IDOR 要有显著安全资产影响；普通项目排除
  AC:H 和仅在管理员特意配置非默认不安全选项时成立的问题；重复项不能升格为独立提交。
- 增加 Patchstack 明确排除项记录：open redirect、clickjacking、CSS/HTML-only injection、full
  path disclosure、缺少 rate limit、 CSV injection、expected-functionality DoS 等默认
  out_of_scope；若影响升级成另一接受类别，必须按新类别重新核验。
- 把 Patchstack 官方类型、角色和 active installs XP 乘数按原数值保存在 policy JSON，并在报告拆栏展示。乘数乘积不含
  CVSS； `priority_weight` 仍是本地队列排序值，不能称为 Patchstack 分数或最终 XP。
- 收紧动态复现：动态工具还要求发现角色与公开前提、源码位置及影响假设，并确认公开且未修改的发行源码、最新插件版本、 近三年更新、最新 WordPress
  核心和安装量/mVDP 范围；已知重复项阻止重复动态复现。无法确定时静态审查和报告保留，动态阶段阻止。
- 移除 WP reproducer 的普通 `run_sandbox` 工具权限；工具包装器也会拒绝复现阶段的无 finding 命令。动态调用必须走
  `run_sandbox_with_evidence(finding_id=...)` 并通过同一策略工件检查。
- WP 去重工具要求显式 ID，并拒绝跨漏洞类别、焦点决定或复现资格合并，避免 notes-only 线索并入深挖项后丢失原判断。
- 初始化独立 lab：WordPress 7.2.0、weForms 1.6.31、PHP 8.2；宿主机 `127.0.0.1:8089`，容器
  `wp-mantis-weforms-latest-wp`， 插件源码只读挂载，独立 named volumes
  `wp_mantis_weforms_latest_*`。审计源位于
  `/Users/she11f/Desktop/Agent 开发/labs/wordpress/targets/weforms-latest/weforms`（official
  1.6.31 zip SHA-256:
  `e2d72124f86eec0e341e3ab59e5d6928dfd16477fc80994bda35ca176a4f8186`）；上传测试页为
  `http://127.0.0.1:8089/weforms-upload-lab/`。旧 `geomashup-lab_*` volumes 未触碰。
- 本机 `reference/workflow.wordpress.local.json` 已指向新容器，并通过 `/wp-json/`
  preflight。该 preflight 不执行安全测试； 本轮没有运行扫描、上传扩展矩阵或动态 PoC。
- lab 中有 Subscriber 测试账号，密码只在本地 `credentials.local.json`（权限 0600）。WP-Mantis
  还没有安全的 HTTP 登录态工具； 因此若某候选只允许 Subscriber 利用，当前 Reproducer 不能自动读取密码并建立 cookie
  session。该路径必须报告为未测试/能力缺口， 不能误写成动态复现失败或漏洞不存在。后续可独立实现按 finding 和角色授权的 HTTP
  request 工具。

依据：[Patchstack 2026 Bug Bounty Rules](https://patchstack.com/articles/bug-bounty-guidelines-rules/)、
[WordPress Release Archive](https://wordpress.org/download/releases/) 和
[weForms 官方插件页](https://wordpress.org/plugins/weforms/)。

## 2026-12-14：基于正 AXP 详情页样本补齐 XSS 准入证据

### 目标与样本

用户要求不只研究 Contributor XSS，而是读取所有 2026 年 11–12 月正 AXP WordPress 插件报告的漏洞详情页，并据此继续增强
WP-Mantis。

- 样本共 1,118 个不同漏洞 URL；12 月数据截至 2026-12-13。
- 详情页串行读取，间隔 3 秒；最终 1,115 页 HTTP 200、3 页 HTTP 403。受限页未重试，状态保存在逐条 CSV 中。
- 可读取页面的 Required privilege、漏洞分类、CVSS 与先前 leaderboard
  数据全部一致；早期唯一空权限记录在本轮重新读取后确认是 Subscriber。
- 当前页面显示 Active VDP 868 条、No VDP 247 条、3 条不可读取。所有 278 条 Contributor 报告页面都显示
  Active VDP；其中 Contributor XSS 为 213 条。
- 504 条 XSS 页面均显示 User Interaction Required；详情页没有公开逐案 PoC。只有 24 条页面有 Patchstack
  Note，内容是 mitigation rule 覆盖说明，不是内部 triage 接收理由。

### 结果解释

- 这批数据中，Contributor 报告与抓取时的 Active VDP 标签完全重合；这只能作为相关性观察，不能证明报告提交时的项目状态、实际受理通道或正
  AXP 的来源。
- Patchstack 当前报告表单将 mVDP 内 Contributor 报告列为条件范围，同时注明其可能不再获得 XP；普通 Bug Bounty
  也可以接收未加入 VDP 的合格报告。因此 No VDP + 正 AXP 并不矛盾，VDP 标签不是受理或 AXP 筛选条件。
- 页面标签是抓取时的状态，详情页也不公开原始请求、利用链、敏感对象或私有 triage 记录，无法仅凭公开页面说明具体报告为什么获分。
- Contributor XSS 仍需分清 stored/reflected/DOM、nonce 是否因果参与、打开页面是否自动执行，以及可衡量 C/I/A
  影响。正 AXP 样本只作为研究观察，不降低任何技术门槛。
- No VDP 的报告都使用 Unauthenticated、Subscriber 或 Customer 权限；但 Content
  Injection、Sensitive Data Exposure 等分类不能仅凭名称映射到普通范围。逐条公开字段和规则缺口见
  [全量案例分析](patchstack-positive-axp-case-analysis-2026-11-12.md) 与 research CSV。

### WP-Mantis 改动

- `reference/core/schemas.py`：为 Patchstack policy candidate 增加 XSS subtype、nonce
  因果参与和页面打开自动执行字段；缺失证据默认 `unknown`。
- `reference/tools/wordpress_policy_tools.py`：Contributor XSS 仅在 mVDP
  确认后进入条件复核；confirmed Contributor stored XSS、nonce-reflected XSS、需要额外交互的 XSS
  被阻止；未知证据保留 `needs_review`。只有有效 mVDP XSS 证据链通过后才显示相应 Contributor 权限系数。
- `reference/core/prompts.py`：更新 Researcher、focus、reviewer、reproducer 与 triage 对
  XSS subtype、nonce、触发和影响证据的采集要求；禁止从历史 AXP 推断受理概率。
- 新增研究数据逐条附带“可能规则路径”和“待补个案证据”，不把推断伪装为 Patchstack 内部接受原因。

### 验证与限制

- 没有运行或新增测试，也没有运行 WP-Mantis 工作流或动态审计。
- 子 agent 对改动执行 Python AST 语法解析；父 agent 对策略分支作代码审阅。Contributor+mVDP XSS
  边界仍需后续测试覆盖。
- Patchstack 公开详情页不足以逐案回答“为什么接受”。若要得到逐条真实 triage
  理由，需要提交者私有报告/沟通记录；在公开字段范围内，报告只给出可支持或无法解释的规则路径。

官方规则复核：[Patchstack 报告提交表单](https://www.patchstack.com/database/report)（2026-12-14
复核）、
[2026 Bug Bounty Rules](https://patchstack.com/articles/bug-bounty-guidelines-rules/)、
[mVDP 定义](https://docs.patchstack.com/vulnerability-disclosure-program/getting-started/)及
[VDP / No VDP 报告处理流程](https://docs.patchstack.com/vulnerability-disclosure-program/faq/how-is-a-vulnerability-processed/)。

### 同日来源更正

- 早先引用的
  [The Future of The Patchstack Bug Bounty Program](https://www.patchstack.com/articles/the-future-of-the-patchstack-bug-bounty-program/)
  发布于 2026-05-29，只保留为历史公告，不再单独作为当前资格依据。
- 当前报告表单写明 Contributor 可在 mVDP 项目范围内提交且可能不再获得 XP；因此“278 条 Contributor 都显示 Active
  VDP”不能解释这 278 条为何出现在正 AXP 样本中。公开数据缺少报告提交时项目状态、逐案 XP 规则和私有 triage 记录，原因保持未知。
- `Active VDP` / `No VDP` 是插件详情页的 VDP 状态标签，与本研究“仅纳入单条 AXP>0 报告”的筛选条件相互独立。非 VDP
  软件也有独立的报告和验证流程。
- 已同步修订
  [全量案例分析报告](patchstack-positive-axp-case-analysis-2026-11-12.md)，避免把标签相关性写成受理或积分因果关系。

## 2026-12-14：建立 Patchstack 积分漏洞库并接入 triage

### 目标

用户希望 finding 进入 Patchstack 审查时，可以与 2026 年 11–12 月正 AXP 报告按漏洞类型、最低权限和 VDP
页面状态对照，并让案例库能持续扩展。

### 设计约束

- 将样本定义为**正 AXP 历史案例库**，不称为“Patchstack 接收规则”或受理概率模型。
- 主要匹配维度是精确规范化漏洞类型和最低攻击者权限；没有无歧义映射的公开分类标为 `unmapped`，不猜测映射。
- `Active VDP` / `No VDP`
  是详情页观察时的插件状态。目标插件的状态和历史案例状态均保存来源/观察时间；两个标签相同只能说明两个观察快照相同，不能证明历史报告提交时走了同一通道。
- 正 AXP 样本没有被拒报告作对照，公开详情页也缺少多数 PoC 和内部 triage 记录。因此案例命中不能修改准入、finding
  状态或动态复现门槛；无匹配也不能当作不符合规则。

### 实现

- 新增 `reference/data/patchstack_points_library/`：首批纳入 1,118 个不同 URL，来自
  2026-11/12 正 AXP 详情页集合；记录报告 AXP、权限/类型原文及规范化值、CVSS、修复版本、详情页 VDP
  徽标快照和采集时间。manifest 保存来源快照、输入 CSV SHA-256、JSONL 数据 SHA-256 与限制。
- 新增 `reference/scripts/import_patchstack_axp_library.py`：可导入后续正 AXP CSV；按规范化
  URL 去重，将新榜单/详情页观测追加到既有报告而不覆盖旧快照；同一 snapshot ID 可幂等重导。
- 新增 `reference/tools/patchstack_axp_library.py`：确定性读取并校验案例库哈希，按类型、权限匹配；VDP
  标签只在目标状态有官方来源且双方有观察时间时比较，并明确标注为徽标快照。
- `reference/tools/wordpress_policy_tools.py`：在每条 finding 的 policy artifact
  中加入独立的 `positive_axp_precedent_lookup`，不写入或修改 `submission_gate`。匹配摘要、案例
  URL、AXP、类型、权限、徽标及观察时间同时进入 JSON/Markdown。
- `reference/core/schemas.py`、`reference/core/prompts.py`：要求 Contributor/mVDP
  范围事实引用官方插件 VDP 页；triage 和 reporter 必须把当前规则判断与正 AXP 历史参照分开叙述。
- `reference/core/report_export.py`：最终报告直接展示类型+权限匹配数量和案例行，注明 VDP
  标签是采集快照、提交时状态未知，且案例不是提交结论。
- 新增案例库 README，记录导入命令、字段语义和使用边界；同步更新 Patchstack 规则摘要与本次正 AXP 详情页分析。

### 数据与验证边界

- 首次导入结果：输入 1,118 行，正 AXP 唯一报告 1,118 条，跳过 0 条。
- 只运行了案例库导入以生成首批数据；本次没有新增或运行测试，也没有运行 WP-Mantis 工作流或真实插件扫描。
- 现有规则网页的 XP 描述与当前报告表单措辞不完全等价；规则准入以现行报告表单为主，案例库不据历史 AXP 推算当前 XP。
- 设计复核由子 agent 只读完成；实现仍需后续在真实 WP-Mantis run 中确认 policy artifact、triage 文本和最终
  Markdown 的端到端呈现。
- 子 agent 指出历史 VDP 徽标不能代表提交时的项目状态；实现据此要求目标状态来源与观察时间，缺少来源时只保留类型/权限匹配、不比较 VDP 徽标。

## 2026-12-14：暂时停用历史情报节点

### 用户目标

- 保留历史情报实现代码，暂时让标准 WordPress 审计工作流不执行历史采集和发行版 diff。
- 确认该模块的数据来源：历史情报节点通过 WPScan 线索筛版本对，并从 WordPress.org SVN 获取发行版代码生成 diff；本次运行的
  Patchstack 状态是 `not_configured`，没有获取 Patchstack 历史 diff。

### 改动

- `reference/workflow.wordpress.json`：移除
  `wordpress_history`、`wordpress_history_diff` 两个节点及其起始边，改为从 `structural_index`
  开始。
- 同一工作流中移除后续节点对历史工件读取工具的依赖；`reference/core/prompts.py`
  中下游阶段会把未查询的历史事实标为未知，不把“未查询”写成“没有历史漏洞”。
- WPScan、WordPress.org SVN、Patchstack 状态查询工具及两个历史阶段的提示代码均保留，后续可重新接入。
- 更新本文件与 `CHANGELOG.md` 记录这次临时停用。

### 影响与验证边界

- 工作流 JSON 可解析，所有边都指向仍存在的节点，入口为 `START → structural_index`；未运行完整审计。
- 因为不再采集公开版本、安装量、mVDP 和历史重复项，Patchstack 最终资格需要保留
  `unknown/needs_review`；现有策略还会因这些信息缺失而阻止动态复现。此改动不会修复上次 `wp_patchstack_focus` 的
  malformed tool call，也不会完成覆盖调度问题。
- 本次只改变工作流接线和提示，不删除历史工具代码，不触碰 Docker 插件或历史运行产物。

## 2026-12-14：更新 WeForms 审计源码并增强错误记录

### 用户目标

- 重跑 WeForms 审计时记录能定位到具体阶段的错误。
- 审计源码与动态验证用 Docker 环境都使用当前最新的 WeForms，不再审计 1.6.29。

### 改动

- 从 WordPress.org 官方下载 `weforms.1.6.31.zip`，SHA-256：
  `e2d72124f86eec0e341e3ab59e5d6928dfd16477fc80994bda35ca176a4f8186`。
- 将审计目标 `labs/wordpress/targets/weforms` 和 Docker 只读挂载目录
  `labs/wordpress/targets/weforms-latest/weforms` 都替换为该官方发行包；插件头与 Stable tag
  均核对为 `1.6.31`，两份 readme 的 SHA-256 相同。
- 更新前备份到 `labs/wordpress/backups/weforms-before-1.6.31-20261214-201015/`。
- `reference/main.py` 的 console 错误行增加节点名；`reference/core/transcript.py`
  的错误事件在运行库提供时保存 finish reason、事件 ID、可见模型响应和工具调用摘要，并遮盖常见凭据字段。

### 已知运行错误与下一步

- 上次 `wp_patchstack_focus` 的 transcript 已记录
  `MALFORMED_FUNCTION_CALL`：模型工具调用参数未能解析为合法
  JSON，消息提示流可能提前结束。旧日志没有保存错误事件中可能附带的响应片段。
- 新诊断只记录 ADK 实际交给 Mantis 的字段；若 SDK 在产生事件前丢弃了残缺的原始响应，不能从 transcript
  还原原始字节，也不启用可能泄露凭据的 HTTP wire dump。
- 专用 compose 已构建并启动 `wp-mantis-weforms-latest-wp` 与数据库容器；两者 health 均为
  `healthy`。WP-CLI 核对核心版本为 7.2、weForms 为 1.6.31 且已启用；插件目录从 1.6.31 源码只读挂载。宿主机端口为
  `127.0.0.1:8089`。
- 未运行自动化测试，也未启动 WP-Mantis 审计调用；Docker 健康检查和容器内版本核对已完成。重跑应使用全新 run 目录和数据库，不加旧运行的
  `--resume`。

## 2026-12-14：修复 WeForms 1.6.31 运行中暴露的工作流错误

### 目标

- 修掉上次运行中已经观察到的工具拒绝和节点授权错误，避免它们原样重现。
- 保留“不确定即未完成”的审计语义，不能为了减少工具报错把弱证据记成已完成。
- 让下一轮自动保存可定位的工具错误记录。

### 已定位的错误

- 入口矩阵：lifecycle 入口把 `authentication` 写成 `not_applicable`，但枚举只接受
  `public/authenticated/conditional/unknown`；一个文件引用没有行号也会使整个矩阵登记失败。
- 覆盖台账：权限表使用了与工作流不一致的阶段名，导致 `threat_modeler`、`explorer`、`researcher`
  无权登记；精确匹配自由文本角色导致合法单元找不到；长角色文本触发字段长度错误；文件名而非 `path:line` 引用让整批更新失败。
- 覆盖读取：工具一次返回完整台账并截断到 40 KB，较大的入口矩阵读不全。
- Patchstack focus：模型对不适用的高复杂度前提字段提交 `not_applicable`，schema 却只允许
  `yes/no/unknown`；工具只返回笼统 ValidationError，模型随后退回默认字段，丢失了候选的漏洞类别和权限判断。
- Reporter：提示要求读取当前工作流没有产出的 `reportability.json`，导致 `read_file` 的确定性文件不存在错误。
- 运行记录：错误提取只检查 ADK `type=error`，漏掉以 `ERROR:` 返回的工具响应，因此原 `errors.jsonl`
  不能代表全程错误。
- 最终 Finding 表在无动态证据行时显示“未记录”，与 evidence ledger 的 `not_attempted` 含义不一致。

### 改动

- `reference/core/wp_audit_graph.py` 为每个入口×角色×视角生成稳定 `unit_id`。登记时首选该
  ID；兼容旧调用时，只有入口与视角唯一定位时才允许角色名称变化，存在歧义会明确要求使用 `unit_id`。
- `reference/tools/wordpress_audit_tools.py` 增加真实工作流节点 ID 的授权映射；覆盖读取改为每页最多 40
  条，并返回全量计数、偏移和 `has_more`。安全的文件级引用可被保存，但会自动标成 `unresolved`，不会冒充完成审查。
- `reference/tools/wordpress_entrypoint_tools.py`
  接受安全的仓库相对文件路径；路径没有行号时将限制写入入口记录。`reference/core/schemas.py` 将 lifecycle 的
  `not_applicable` 归一为 `unknown`，并允许 focus schema 表达“不适用”。
- `record_wordpress_policy_decisions` 对 Pydantic 错误返回字段路径和简要原因，不输出输入内容。
- `reference/core/prompts.py` 指示调度器读取每一页、提交原样 `unit_id`、将 filename-only 证据留在
  unresolved；inventory、Patchstack triage 和 reporter 提示分别改正字段约束与文件读写职责。
- `reference/core/transcript.py` 标记错误工具响应；`reference/core/report_export.py` 兼容旧
  transcript 识别这些错误，在运行目录和 SQLite artifact 自动生成
  `errors.jsonl`，最终报告同步显示；无证据账本行统一显示 `not_attempted`。
- Patchstack triage 阶段现在把中文 Markdown 保存到
  `workspace/kb/wordpress/patchstack-triage.md`。当前没有结构化 `reportability.json`
  writer，因此 reporter 不再探测不存在的 JSON；导出器把 Markdown-only 分诊明确标记为“未进行机器字段核对”。

### 验证

- 在已有 `reference/.venv` 中运行
  `tests.test_wp_audit_graph`、`tests.test_transcript`、`tests.test_wp_second_upgrade`、`tests.test_adk_invariants`、`tests.test_research_eval_scoring`：共
  144 项通过；涉及 Python 文件 `compileall` 通过，`git diff --check` 通过。
- 对 WeForms 1.6.31 run `e1a04e79-d29a-487d-afb6-f62aa2fa5c06` 使用新版确定性 exporter
  离线重建报告，没有再次调用 LLM。新版 `errors.jsonl` 汇总出 25 条此前未被原错误提取逻辑计入的工具错误：20 条覆盖登记、2
  条入口矩阵、2 条 Patchstack focus、1 条 Reporter 文件读取。
- 已修复对应的结构性来源并为其添加回归用例；旧 run 中的错误仍保留为历史事实，离线重导不会改写旧 transcript 或假称旧运行成功。
- `tests.test_adk_invariants` 第一次在无 Google ADC 项目配置时进入 `google.auth.default()`
  元数据探测；随后使用隔离的虚构 `GOOGLE_CLOUD_PROJECT=mantis-test-project` 重跑，67
  项全部通过。该变量只用于构建测试工作流，不调用 Google 服务。
- 将旧 transcript 中 20 条覆盖报错按原因复核：19 条参数可解析并在新 schema、阶段映射和当前 worklist 下重放成功；剩余 1
  条因 transcript 参数截断无法逐字节回放，但它的失败原因为 `explorer` 节点未授权，已修正实际节点映射并由 Explorer
  节点集成测试覆盖。将可完整解析的 Patchstack 报错调用用新 schema 和 `_evaluate` 重放，7 个候选均完成评估且保留
  `bac_idor` 分类；另一个调用在 transcript 中被截断，不能声称已逐字节重放。

### 结果边界

- 已知的 schema/授权/分页/误读文件问题有回归测试覆盖，但不能保证下一次模型调用、供应商 API 或 Docker/WordPress
  环境绝不出现新的运行时错误。
- 本次未重新执行付费模型审计或动态 PoC；动态运行能力和候选结论没有因此改变。
- 若 Patchstack triage 需要机器可核验的逐 finding JSON，仍需单独实现并验证结构化写入工具；当前报告会如实标注
  Markdown-only。

## 2026-12-15：将 Patchstack 资格判断移出技术审计关键路径

### 背景与目标

上一版把 Patchstack `focus_decision` 同时当成提交建议和运行许可：`notes_only` finding 会从后续 Agent 的
`get_findings()` 消失；状态晋级/驳回被同一批 ID 再次过滤；去重必须先有 Patchstack 决策；动态证据工具还要求 finding
通过 Patchstack focus。结果是报告资格不明会被误当成“代码无需继续审查/复现”。

本轮把职责拆开：技术发现、复核和沙箱证据负责回答“代码是否存在可利用问题、证据到哪一步”；Patchstack
节点只在最后回答“按当前资料是否适合提交、还缺什么”。

### 实现

- `reference/workflow.wordpress.json`：覆盖调度后先进入 `findings_gate`
  和常规去重/Reviewer/Critic/Reproducer/校准/反思；Patchstack 评估移到技术工作之后，最后再进入 Patchstack
  triage 与 Reporter。无 finding 的 clean 分支也会经过空的 Patchstack 评估后生成报告。
- `reference/tools/research_tools.py`：移除 `get_findings()` 对 `focus_decision`
  的筛选，以及“缺少 Patchstack artifact 就 fail-closed”的行为；去重仍要求 WP profile 使用显式数值
  `duplicate_ids`，但不再要求策略工件或相同资格标签。
- `reference/core/graph_loader.py`：移除根据 Patchstack finding ID 集合拦截
  Reviewer/Critic 状态更新的逻辑；Reviewer/Critic 的常规逐 finding 复核和状态保护仍保留。
- `reference/tools/sandbox_tools.py`：动态证据工具不再读取 Patchstack
  artifact，也不检查漏洞类别、角色、版本、安装量或 `notes_only`。WP profile 仍要求能从参数或 sentinel 推导
  `finding_id`，以便隔离重置、运行结果、证据账本和 finding 互相归属；沙箱类型、环境健康、只读源码、sentinel
  新鲜度等独立安全控制保持有效。移除旧的 `run_sandbox` Patchstack gate 文案。
- `reference/tools/wordpress_policy_tools.py`：策略评估不再生成 `reproduction_allowed` /
  `reproduction_block_reason`；Markdown 明确说明
  `deep_dive`、`needs_evidence`、`notes_only` 是资格/优先级标签，不会过滤技术 finding
  或控制沙箱。Patchstack 正式资格、历史 AXP 参照和缺失证据仍保留。
- `reference/core/prompts.py`：Researcher 要保留所有合理安全候选；Reviewer、Critic
  必须查看全量候选；Reproducer 不参考 Patchstack 标签；去重不读取 Patchstack 结论；资格评估提示改为 post-audit
  角色。
- `reference/core/report_export.py`：最终报告移除误导性的动态“允许/阻止”列，改为清楚声明资格评估不改变
  finding、技术状态或沙箱执行；无资格工件时也不再暗示审计门槛失败。
- `reference/core/context.py`、`reference/core/schemas.py`：移除已废弃的 allowlist
  上下文，并更新策略输入说明。

### 回归验证

- 在 `reference/.venv` 运行 `tests.test_wp_audit_graph`：18 项通过。
- 设置仅用于构造测试图的虚构 `GOOGLE_CLOUD_PROJECT=mantis-test-project`，运行
  `tests.test_wp_audit_graph`、`tests.test_transcript`、`tests.test_wp_second_upgrade`、`tests.test_adk_invariants`、`tests.test_research_eval_scoring`：共
  148 项通过。
- 新测试覆盖：无 Patchstack artifact 时，`notes_only` 类 finding 仍能被 `get_findings()`
  读到；Reviewer 晋级和驳回状态可写回；动态证据工具调用路径不会因缺少 Patchstack artifact 被挡；WP 去重不依赖
  Patchstack 决策；策略结果本身不再含动态允许/阻止字段。
- 对动态工具的回归使用 mock sandbox runner，只验证控制流与证据归属；没有启动 Docker、WordPress 或真实
  PoC。`compileall -q core tools tests` 通过，`workflow.wordpress.json`
  可解析，`git diff --check` 通过。

### 结果与限制

- 下次使用 `workflow.wordpress.json` 时，Patchstack
  资格判断会在技术复核和配置的动态验证之后运行。比如管理员权限的候选可以被 Patchstack 标为不适合公开 Bug
  Bounty，但仍会留在技术报告中，并可在隔离环境内按其真实前提验证。
- Patchstack evaluator 仍按官方规则严格判断并输出 `eligible / needs_review / out_of_scope`
  建议；它不代表 Patchstack 官方接收，也不以历史正 AXP 案例替代证据。
- 真实运行仍可能因模型工具调用格式、Provider、Docker 健康检查或输入记录问题失败；本轮没有消除所有 Agent 节点失败导致 workflow
  中断的可能性。下一步应针对 post-audit 资格评估节点增加可恢复的失败路径，并用 WeForms Docker 新 run 验证
  timeline、finding 和 dynamic evidence 实际到达后置资格阶段。

## 2026-12-15：让 WP 审计遵循 Mantis 的 campaign 分片与检查点模式

### 背景

WeForms 最近一次运行使用 `--scan-mode whole`。它登记了 70 个入口（对应 350 个“入口 × 角色 × 视角”单元），随后
`wordpress_blind_discovery` 单节点达到默认 200
次工具调用上限并暂停。后续路径审计、Researcher、Review/Critic、动态 Reproducer 和 Patchstack triage
均未执行。该运行是未完成运行，不能解释为没有漏洞。

Google 上游 Mantis 的 `reference/workflow.json` 也配置每节点 200
次工具调用上限。上游给出的扩展方向是用已有结构索引和函数级检索减少整文件反复读取、把大仓库按高风险子系统聚焦、先小范围扫描再复核，并由程序化 runner
保存状态、分阶段继续。上游没有规定固定的“每批 N 个入口”。本轮采用 Mantis 已有的 `auto` / cross-functional
campaigns，不新造固定入口批次。

### 实现

- `reference/core/graph_loader.py`：将
  `wordpress_blind_discovery`、`wordpress_reverse_sink`、`wordpress_coverage_scheduler`
  纳入 Mantis hunting/context 指令范围。它们现在能看到分片说明以及操作员的 `--focus` 和 depth 指令。
- `reference/tools/wordpress_entrypoint_tools.py`：新增
  `campaign_entrypoint_scope()`，用 `RunContext.group_targets`
  与插件根目录，将入口矩阵的源码引用映射到当前 campaign。根目录 whole campaign 仍返回完整矩阵；子系统 campaign
  返回入口子集和本批/全量数量。
- 入口矩阵本身仍提供整个插件的静态视图，方便 Agent 自主发现跨文件关系；coverage worklist 只为当前 campaign
  实际负责的源码入口初始化单元。
- `get_wordpress_entrypoints(scope_only=true)` 和
  `get_wordpress_audit_coverage(scope_only=true)` 为盲审、规划、路径分析、Researcher
  与覆盖调度提供当前 campaign 视图。它们仍允许模型通过源码工具查看范围外的 caller/callee/helper；范围只决定任务归属和覆盖记账。
- `record_wordpress_audit_coverage` 拒绝为其他 campaign 的入口记账。filename-only
  引用仍不能升级为已完成覆盖。
- `reference/core/prompts.py`：WP 盲审与 sink-first 提示明确使用函数级检索、按当前 campaign
  处理入口、保留跨文件推理，并将其他分片留给对应 campaign。
- `reference/core/report_export.py`：覆盖摘要增加本批入口/完整矩阵入口比例与 campaign
  路径，明确本批范围之外的入口没有被计作已审。
- `CHANGELOG.md` 记录本次用户可见变更与验证限制。

### 验证

- `cd reference && .venv/bin/python -m py_compile core/graph_loader.py core/report_export.py tools/wordpress_entrypoint_tools.py tools/wordpress_audit_tools.py core/prompts.py tests/test_wp_audit_graph.py`：通过。
- `cd reference && .venv/bin/python -m unittest -v tests.test_wp_audit_graph`：20
  项通过。新增用例检查入口按 campaign 源码路径筛选、只生成本批 coverage、阻止跨批次覆盖写入，并确认 WP hunting 节点会收到
  Mantis 范围指令。
- 对 WeForms 运行
  `./run.sh ... --scan-mode auto --depth 30 --parallel 1 --dry-run --no-auto-configure`：退出成功，显示
  `remote` sandbox、DeepSeek Flash、默认每节点 200 工具调用及全局预算配置。`dry-run` 只验证配置装载，不会执行
  Surveyor/campaign、调用 LLM 或触碰 Docker。
- WeForms 当前源码目录统计为 130 个 PHP 文件（含 191 个 PHP/JS/INC/PHTML 文件）。根据 Mantis
  文档，`auto` 会在大于 depth 对应 whole-file 阈值时转为风险排序的 cross-functional
  campaigns；本轮没有付费调用 Surveyor，因此尚未核实实际会切出几个 campaign。

### 结果边界与下一步

- 原先 200 次工具调用的单节点上限没有移除；改动是让大插件通过 Mantis 现有 campaign 机制分区，并使 WP
  专属节点尊重该分区。任何一个仍然过大的 campaign 仍可能触及 200 次上限。
- `auto` 的本次分片结果和后续轮换依赖 Mantis 数据库中的
  campaign/覆盖记录。若每轮都创建新数据库，就无法跨轮复用未覆盖记录；下一次命令应将 `--db` 指向固定的 WeForms
  数据库，运行日志、transcript、spend report 则继续放入新建的独立 `RUN_DIR`。
- coverage 按入口的登记源码位置归属
  campaign。跨目录路径仍可自由追踪；若入口引用缺失或无法归入分片，它不会被计作本批完成，报告必须保留未知/未分配限制。
- 尚未执行新的真实 LLM 扫描、Docker 动态复现或 Patchstack 评估。下一步用新的 run 目录、固定的 WeForms knowledge
  DB 和 `--scan-mode auto` 运行；核对实际 campaign 数、每个节点工具调用数、各 campaign 的 coverage
  summary，以及 Reproducer 是否收到 Reviewer/Critic 通过的 finding。

## 2026-12-15：修复阶段数据、模型输出、证据账本与动态环境复位

### 目标

一次处理最近运行中暴露的四类问题：WordPress 阶段间入口
ID/矩阵不一致、模型工具调用或输出不稳定、动态状态变化没有进入证据账本、每条动态验证未从同一环境基线开始。修复以可追溯和 fail-closed
为约束：状态变化不冒充漏洞证明，未完成的 Agent 阶段不显示为完成，未配置复位的动态测试不启动。

### 实现

- `reference/core/schemas.py`、`reference/tools/wordpress_entrypoint_tools.py`：扩大入口矩阵长文本字段的合理上限；Pydantic
  校验错误输出字段路径和拒绝原因，便于模型修正具体字段。
- `reference/tools/wordpress_audit_tools.py`：若传入入口 ID 与规范 ID
  只有一个字符不同，且两者源码引用能唯一锚定同一入口，自动使用规范 ID；多候选、无引用或歧义时拒绝写入并返回规范 ID 供重新读取，避免猜测性地串错入口。
- `reference/tools/research_tools.py`：文件不存在时，仅在目标根目录内提供安全的近似路径提示，排除符号链接与大型目录；提示
  Agent 重新读取真实路径，不能把失败读取登记为代码已检查。
- `reference/core/config.py`：模型返回 `MALFORMED_FUNCTION_CALL` 时，使用一次非流式请求和明确的
  JSON/schema 修正提示重试；第二次仍不合法则写入阶段未完成原因。持续空输出会返回带 `INCOMPLETE` 的 harness
  消息，并记录原因。
- `reference/main.py`、`reference/core/context.py`：transcript 的阶段退出记录加入
  `completion` 和 `incomplete_reasons`。最终回归发现 ADK
  的节点事件在模型阶段完成后才送达，驱动器此前在看到节点事件时清空了刚写入的失败状态；现改为在阶段退出记录写入后消费状态。因此空输出阶段不会被记为
  completed。
- `reference/tools/sandbox_tools.py`：动态输出比较结构化的数据库/应用状态探针；观察到状态变化时记录哈希摘要并标成
  `effect_observed`。它和“到达特定 sink 的独立证据”分开，不会单独升级为动态确认；每次调用替换状态变化列表，旧 PoC 结果不复用。
- 回看 `weforms-auto-20261215-013643` 后，补上只检查 sentinel/崩溃回溯的盲点：账本新增
  `output_observed`，记录已采集但没有 sink 证明的命令输出，并附脱敏输出的 SHA-256。若已有结构化状态变化，优先记录为
  `effect_observed`；只有独立 sink 证据才是 `evidence_present`。比如响应 `success:true`
  现在不会再被写成“什么都没观察到”，也不会单凭成功响应确认为漏洞。
- `reference/core/report_export.py`、`reference/core/prompts.py`：报告展示状态变化摘要及复位范围，并明确
  `effect_observed` 不是漏洞确认；Patchstack triage 不得把该状态当作动态确认。
- `reference/core/environments/remote_env.py`：remote container 支持
  `reset_user`，可用 root 身份执行可信复位、用 `www-data` 执行
  PoC；配置的健康检查失败时先执行一次已配置复位，再重新检查，失败则拒绝继续，不静默退化。
- `reference/workflow.wordpress.local.json`（本地忽略配置，不纳入 Git）：WeForms PoC 身份设为
  `www-data`，复位身份设为 `root`。`reset_cmd` 恢复受保护的数据库快照和可写 WordPress 文档根快照，保留只读挂载的
  WeForms 源码，重建空 `workspace` 并恢复 uploads/workspace 写权限。REST
  健康检查跟随重定向并要求返回非空响应正文。每个 finding 前的状态探针输出数据库与应用文件清单摘要。

### 验证与发现

- 首轮回归的空模型测试失败，指出 transcript 阶段状态确实被提前清空；修复后该测试通过。另两项回归的测试前提也被补齐：远程目标源码写入用例显式模拟
  `patcher` 节点；报告 sidecar 测试显式传入 transcript 路径。没有放宽目标文件写入权限或导出器行为。
- 最终针对性回归共 87 项通过：`test_wp_audit_graph` 22、`test_cl5_sandbox_gates`
  24、`test_empty_response_retry` 18、`test_remote_env` 9、`test_wp_second_upgrade`
  14。新增回归用例以结构化 `success:true` 响应验证：报告为 `output_observed`、原始输出脱敏并留
  hash、`evidence_present` 仍为
  false。`compileall -q core tools tests`、`workflow.wordpress.json` 与本地 overlay
  JSON 解析、`git diff --check` 均通过。
- 在 WeForms Docker 实验容器中实际做了复位闭环验证：临时写入数据库 option、uploads 文件、文档根文件和 workspace
  文件；调用复位后四个标记均消失，数据库/应用状态摘要回到相同基线，REST 健康检查通过。复位快照由 root 管理，`www-data` 不能覆盖它。
- 未调用付费 LLM、未执行漏洞 PoC、未据此判断 WeForms 是否存在漏洞；本轮验证的是运行控制、状态记录和环境复位机制。

### 边界与限制

- Docker 快照是本地 WeForms 实验容器当前状态的基线，不是新安装的 WordPress。快照覆盖 WordPress
  数据库和可写文档根目录；保留只读 WeForms 源码挂载，且不代表容器外服务、其他数据库或其他挂载卷也被重置。
- 状态哈希用于判断复位前后是否一致，不保存数据库行的敏感值，也不证明某条变化由漏洞造成。
- 一次格式重试和未完成状态可减少模型格式问题造成的误记，但无法保证供应商始终响应或每个阶段都能完成。新的输入/schema/provider
  错误仍会在日志和报告中保留为错误/未完成，而不是伪装成成功。

## 2026-12-15：将动态验证改为静态报告后的独立运行

### 目标

静态发现和动态复现不再共享同一次 Mantis
运行。静态阶段先完整分析并固定源码版本，输出静态报告和机器可读候选清单；操作者随后另起运行，按清单顺序逐条验证。用户已明确说明旧版有备份，不要求保留同轮动态复现。

### 实现

- `reference/workflow.wordpress.json`
  现在只负责静态入口/路径分析、覆盖调度、去重、Reviewer/Critic、校准、反思和静态 Reporter；同轮 Reproducer 与
  Patchstack 节点已移除。
- 静态导出器生成 `verification-candidates.json`，记录静态 run ID、候选 finding
  ID、顺序、源码路径/哈希和完整结束状态。清单有 SHA-256 完整性校验；静态 run
  未完成、源码有变化、目标目录不一致或没有候选时，不能进入验证阶段。
- 新增 `--verify-manifest`。验证运行从静态 run 的 SQLite 数据库按 ID 重新取回 finding，复制为新的验证 run
  finding，并保留 source ↔ verification ID 映射；不信任清单内的描述作为 finding 正文，也不修改静态 finding。
- 验证图按优先级串行派发，每个候选有独立 finding scope。沙箱工具拒绝对其他 finding 执行；每项前必须复位；所有候选结束后才运行
  Patchstack focus、triage 和最终报告。图中没有 patcher，动态运行不写静态覆盖。
- 动态启动前分别核对本机源码快照和 Docker `runtime_target_path` 的文件树哈希，并读取
  `/proc/self/mountinfo` 检查插件目录所在挂载为只读；源码与容器插件不一致或挂载可写时，在 PoC 执行前拒绝运行。
- `WP-MANTIS.md` 和 `docs/wp-mantis-workflow.md`
  已改为说明两个阶段，并给出独立运行命令。两个阶段必须共用第一阶段的 `knowledge.db`，动态运行的 transcript、spend
  report、console log 和退出码则写入新目录。
- 本轮前自动生成的整仓备份位于
  `/Users/she11f/Desktop/WP-Mantis-backup-before-dynamic-verification-20261215`。

### 验证

- 新增 `tests.test_wp_verification` 覆盖静态/验证图拓扑、候选清单哈希和源码绑定、清单篡改拒绝、独立 finding
  克隆、静态报告清单导出、只读挂载门禁和候选证据越界拒绝。PHP runtime hash 与 Linux mountinfo 的联合测试要求 Linux
  容器；当前 macOS 环境跳过该项。
- 一次回归首先发现旧测试仍断言静态图直连
  Patchstack/Reproducer；按新架构更新测试后，`tests.test_wp_verification`、`tests.test_finding_evidence`、`tests.test_cli_contract`、`tests.test_wp_audit_graph`
  共运行 82 项，81 项通过、1 项因宿主机是 macOS 而跳过（容器挂载读取依赖 Linux
  `/proc/self/mountinfo`）。新增检查覆盖未完成/空清单拒绝、候选优先级排序和只读挂载门禁。
- `py_compile`、`workflow.wordpress.json` JSON
  解析、`render_wordpress_workflow.py --check`、`git diff --check`
  均通过。静态与验证两张图的拓扑分别检查，验证图不会进入 patcher，Reproducer 也没有 `write_file` 工具。
- 使用仓库内无漏洞 smoke 插件运行真实 CLI 的验证入口；它在缺少 `reset_cmd`/`reset_argv` 时以退出码 64 拒绝，未进入
  pipeline、未运行模型或 PoC。验证路径实现会额外检查目标 mount 为 `ro`，但是当前宿主机无法执行这段 Linux `/proc`
  联合检查。
- 没有启动真实 Docker 动态 PoC，也没有调用付费模型。当前 `workflow.wordpress.local.json` 只有容器和 HTTP
  健康检查，没有 `reset_cmd`/`reset_argv` 与
  `runtime_target_path`；所以真实第二阶段尚不能运行，运行器会拒绝执行 PoC。

### 结果边界

- 新流程落实的是阶段隔离、版本绑定、候选传递和证据归属，并不保证模型会正确找出所有漏洞，也不等于已在当前 WeForms 容器完成端到端验证。
- 在真实动态审计前，仍需为目标容器配置可验证的干净状态复位、确认容器内实际插件目录，并将该插件源码以只读方式挂载。不能仅凭 HTTP
  健康检查推断这些条件成立。

## 2026-12-16：修复 DeepSeek 畸形工具调用导致的阶段失败

### 现象与根因

- 检查运行 `720fe65c-41ec-4f0d-8695-aafb261033f5`（`weforms-static-20261215-232714`）的
  transcript、`errors.jsonl`、完成状态和 spend report 后，确认模型调用发生在
  `threat_modeler`。模型已经成功登记 12 条 `wordpress_guard_review`
  覆盖更新，随后同一阶段的模型回合没有产生可用最终内容，并被 ADK 标为 `MODEL_RETURNED_NO_CONTENT` 与
  `MALFORMED_FUNCTION_CALL`。
- 流适配器会暂存 thought-only/空 `STOP`，等待同一回合后续片段；但若后续片段是畸形函数调用，旧逻辑先把空 `STOP` 交给 ADK，导致
  `yielded_final=true`，从而跳过原本的畸形参数重试。ADK 因此同时看到空输出和坏函数调用。
- 另一个韧性缺口是畸形参数只允许一次非流式修正。一次修正仍失败时，阶段会正确进入不完整状态，但没有第二次有限重试机会。
- 这不是 WordPress 审计或 finding 证据门槛导致的错误。该次运行最终失败状态仍有真实依据：覆盖台账 435 个单元中 329
  个未完成，不能通过修改退出判定把它伪装成成功。

### 修复

- `reference/core/config.py`：如果 thought-only/空 `STOP` 后接畸形函数调用，先丢弃该空片段，不让它封闭回合；其
  token 用量仍记入预算。若后续是正常片段，原有顺序和处理保持不变。
- `reference/core/config.py`：畸形工具参数允许最多两次有界非流式修正，并在修正指令中明确要求匹配
  schema、不要声称工具已成功。仍无法解析时继续记录阶段不完整，fail closed。
- `reference/tests/test_empty_response_retry.py`：新增真实故障形态回归；验证 thought-only
  结束片段后两次畸形调用可在第三次修正成功、token 用量仍入账；另验证重试耗尽后仍标记不完整。保留原有单次重试恢复测试。
- 未改动 WP 审计阶段、入口/覆盖数据结构、finding 证据
  ledger、动态运行门禁或最终失败条件。上述代码回归期间没有调用真实模型；之后另做了下述隔离 API canary。

### 验证与边界

- `cd reference && .venv/bin/python -m unittest tests.test_empty_response_retry tests.test_wp_audit_graph tests.test_finding_evidence tests.test_result_integrity_pr`：89
  项通过；覆盖正常有效工具调用、空结束片段处理、WordPress 审计图、finding 证据账本与结果完整性。
- 该修复解决的是本次模型流兼容和有限恢复问题；它不能补做本次运行中未处理的 329 个审计单元，也不能保证 DeepSeek
  的每次工具调用都成功。覆盖不完整时运行仍应报告失败，并重新运行静态审计才能生成可用于动态验证的完整候选清单。

### 真实模型协议 canary（独立于插件审计）

- 使用 DeepSeek Flash 当前配置别名，对官方 OpenAI 兼容接口、WP-Mantis `ResilientLiteLlm`
  流式模式、非流式模式分别执行无副作用的虚拟工具往返。三种路径都完成“模型发起工具调用 → 本地 stub 返回结果 → 模型完成第二轮回答”；参数可解析、无
  ADK 错误码，流式与非流式适配器均观察到最终回答。
- 另用 `record_threat_model(threat_model: dict)` 的相同参数外形和本地 `ThreatModel` Pydantic
  schema 进行合成验证：4 个虚拟入口、4 条威胁通过校验；工具 stub 只在内存中验证，没有调用真实 SQLite 持久化函数。
- 未读取插件源码、未运行 WordPress/Docker、未生成或执行 PoC，也未设置 token 上限。真实 API 请求可能产生供应商费用；这组
  canary 没有生成 Mantis spend report，无法从运行文件核算费用。
- 这证明当前模型别名、基础工具往返和合成威胁模型形状在本次小样本中可用；**没有复现原审计中的 thought-only
  空结束片段加畸形工具参数**，也没有验证长上下文、多阶段静态审计会稳定完成。修复本身的故障路径仍由 89 项确定性回归覆盖。
- 探针观察到 1023 个 ADK 流事件，其中 689 个事件带有 `record_threat_model` 调用片段，但本地工具 stub 实际执行 1
  次。这些数值反映流片段/事件，不可解释成 689 次独立工具执行；后续若用它衡量工具调用次数，应按唯一调用 ID 去重并单独记录工具执行次数。

### 2026-12-16：格式错误后的工作流继续执行

#### 问题

前一轮运行中，`threat_modeler` 在两次有界修正后仍返回畸形工具调用。适配器把供应商错误响应交给 ADK，ADK 将当前 Agent
节点视为失败，导致整条图提前结束。覆盖表中的 435 个单元因此只登记了 106 个，329 个停留在未开始或未解决状态。

#### 修复

- `reference/core/config.py` 新增零成本的 `MALFORMED_TOOL_CALL_FINAL_TEXT` 和内部结束响应。
- 畸形工具参数达到修正上限后，先写入阶段未完成原因，再交给 ADK 一条普通结束响应，使工作流进入下一个节点。
- `ReviewVerdict`、`CriticVerdict` 和 `ReproVerdict` 继续经过现有 fail-closed
  sanitizer，格式错误只能得到保守 fallback，不能确认漏洞。
- `reference/core/graph_loader.py` 的完成状态回调检查阶段未完成标记。即使工作流继续，也不会把该节点写成
  `static_confirmed`、`dynamic_confirmed` 或 `patch_verified`。
- 已有的错误、工具结果、阶段转录和覆盖状态继续保留。最终运行仍会标记为 `partial` 或 `failed`，具体取决于未完成状态和其他运行错误。

#### 验证

- `tests.test_empty_response_retry` 运行通过，覆盖普通 Agent 在格式错误耗尽后继续、判定 Agent
  的保守路由，以及已有空响应恢复逻辑。
- `GOOGLE_CLOUD_PROJECT=local-test-project MANTIS_MUTATION_TEST=1 .venv/bin/python -m unittest -v tests.test_verdicts_recall_sentinel`
  运行 51 项通过，包含未完成阶段禁止完成状态回调的回归。
- 此次代码验证没有读取插件、运行 Docker 或执行漏洞 PoC。尚未重新执行 435 个单元的完整 WeForms 审计，因此还不能宣称整轮覆盖已达到
  100%。

#### 运行后的预期

```text
格式错误
   ↓
记录 errors.jsonl、transcript 和阶段未完成原因
   ↓
跳过当前 Agent 的剩余回合
   ↓
继续后续工作流节点
   ↓
覆盖表保留 not_started / unresolved
   ↓
最终报告显示 partial，并列出错误和未完成单元
```

这次修复解决的是“单个 Agent 格式错误导致整条图立即中止”。如果整个目标只有一个 campaign，运行仍可能以退出码 1
结束，因为覆盖不完整必须反映为失败或部分完成。退出码不再意味着后续节点完全没有运行。要让 435 个单元真正逐批独立派发，还需要把覆盖台账接入程序级批处理队列。

### 2026-12-16：允许部分静态候选进入动态验证

#### 背景

原来的 `load_and_validate_manifest()` 只接受
`source_execution_status=completed`。这会阻断一种有价值的恢复路径。静态运行虽然覆盖不完整，已经形成的
`static_confirmed` 候选仍然可以在源码和运行环境一致的前提下单独做动态验证。

#### 调整

- 候选清单新增 `source_scope_status`。完整静态运行记录为 `complete`，失败或暂停但仍有候选的运行记录为 `partial`。
- `--verify-manifest` 接受 `completed`、`failed` 和 `paused`
  三种已结束状态。`running`、未知状态和空候选清单仍然拒绝。
- 每条动态任务指令会携带部分静态来源提示。Agent 只能验证清单中的 finding，不能把动态结果解释为整个插件已经完成静态审计。
- 源码树哈希、容器插件哈希、只读挂载、复位命令和逐 finding 证据范围没有放宽。

#### 结果边界

这项调整允许先验证已经发现的候选。它不能补齐静态阶段遗漏的 329
个审计单元，也不能把动态候选报告当成完整审计报告。后续仍应重新运行静态阶段，直到覆盖表完成，再针对新候选继续验证。

## 2026-12-15：补齐 WeForms 独立动态验证环境

### 目标

让两阶段流程能在当前 WeForms 最新实验副本中实际启动：静态和动态阶段使用同一份固定插件源码；动态阶段每项候选前都恢复可验证的 WordPress
基线；插件源码不能被 PoC 改写。

### 环境与实现

- 改用隔离的 Compose 项目 `weforms-latest` 和容器 `wp-mantis-weforms-latest-wp`，固定
  WordPress 7.2.0 / weForms 1.6.31，宿主机端口 `8089`。此前的 `wordpress-lab-wp` 与其 WP
  6.9.4 / weForms 1.6.29 数据卷没有用于本轮验证。
- 容器内 Apache 增加 8089 别名监听，和宿主机映射的 8089 统一；Mantis 动态任务从
  `sandbox.options.wordpress_base_url` 读取 `http://127.0.0.1:8089` 并写入每个候选的
  campaign directive，确保 Agent 知道容器内可访问的实际测试地址。这样 8088 的 WordPress canonical
  redirect 不会把动态请求导向容器内未监听的端口。
- 审计源码
  `/Users/she11f/Desktop/Agent 开发/labs/wordpress/targets/weforms-latest/weforms`
  通过只读 bind mount 映射到
  `/var/www/html/wp-content/plugins/weforms`。`workflow.wordpress.local.json`
  自动覆盖远程 sandbox 选项，配置 `www-data` 执行 PoC、`root` 执行可信复位，并指定运行时源码目录。
- 新增实验环境脚本
  `labs/wordpress/weforms-latest/scripts/reset-wp-mantis-state.py`。脚本检查专用快照的
  root 所有权和私有权限、拒绝不安全归档成员、从清理范围中保护只读插件挂载；恢复数据库前先删除专用数据库中的表，再导入基线 SQL，防止旧
  option/记录残留。完成版本和 HTTP 检查后再次导入 SQL，避免检查过程写入的 WordPress transient 成为下一个候选的初始状态。
- 每项前后状态探针只输出数据库转储 SHA-256 与 uploads 文件清单 SHA-256，不输出行值或文件内容。健康检查请求静态 WordPress
  资源并执行只读 `SELECT 1`，不会为了健康探测而改写应用数据库。
- Compose 周期健康检查同步改为静态资源 + `SELECT 1`；原来的 `/wp-login.php` 检查会启动 WordPress 并可能更新
  transient，已移除以免测试期间产生后台状态噪声。
- `WP-MANTIS.md` 中的静态、动态命令已改为当前 WeForms 最新源码路径；说明运行器自动读取本地
  overlay、动态复位范围和版本/只读哈希门禁。

### 验证

- 连续执行两次复位成功，返回 WordPress 7.2、weForms 1.6.31，且报告 `plugin_read_only=true`。
- 做了破坏性复位回归：临时改数据库 `blogdescription`、在 uploads 写文件、在 WordPress 根目录写文件；复位后数据库和
  uploads 哈希与基线逐字相同，两个临时文件均不存在。
- 复位前后运行同一健康检查，状态探针摘要相同。测试发现 `/wp-json/` 探测会写入 WordPress
  transient；因此运行期间的健康检查改为静态资源 + `SELECT 1`。可信复位脚本自身仍测试 REST，并在最后重新导入数据库基线。
- 通过 WP-Mantis 的 `load_workflow_dict` 确认 `workflow.wordpress.local.json`
  被自动合并；调用真实 `run_preflight_checks` 时关闭 LLM 探测，remote sandbox preflight 通过。再通过
  Mantis `RemoteTargetEnvironment` 初始化并调用正式 `fingerprint_runtime_target()`，得到
  `sha256-tree-v1`、368 个文件、`read_only=true`；与静态目标源码哈希一致。
- 从宿主机访问 `http://127.0.0.1:8089/wp-json/` 返回 HTTP 200。未调用模型、未执行候选 PoC、未开始正式静态扫描。
- 增加容器内部访问回归：`http://127.0.0.1:8089/wp-json/` 和宿主机映射地址均返回 HTTP 200；Apache
  配置检查通过。
- 新增动态任务指令单测：检查候选与源 finding ID、假设状态、容器可达 URL 都进入 Agent 指令；畸形 URL
  被拒绝。`tests.test_wp_verification` 共 14 项，13 项通过、1 项因 macOS 没有 Linux mountinfo
  跳过。
- 按 `requirements.txt` 的哈希锁定更新项目 `.venv` 中不匹配的包；`google-adk` 为 2.14.1、`litellm`
  为 1.110.1，`pip check` 无依赖冲突。
- 更新后运行
  `tests.test_wp_verification`、`tests.test_finding_evidence`、`tests.test_cli_contract`、`tests.test_wp_audit_graph`：84
  项中 83 项通过、1 项因 macOS 不提供 Linux `/proc/self/mountinfo` 而跳过。`py_compile`、本地
  overlay JSON 解析、Compose `config -q`、`git diff --check` 均通过。
- 更新后再次调用真实 WP-Mantis dependency/sandbox preflight：两项均通过，无依赖版本警告；Mantis 的
  `RemoteTargetEnvironment.initialize()` 和 `fingerprint_runtime_target()`
  实际跑通，插件 368 文件哈希与只读状态再次确认。

### 当前可运行条件与边界

- 运行前必须先对同一目录生成一份完整静态报告和 `verification-candidates.json`；当前尚无针对 weForms 1.6.31
  的新静态清单，因此现在可以启动并验证沙箱，但还没有可执行的第二阶段候选。
- 复位覆盖专用容器内的 WordPress 数据库及可写文档根快照，保留只读插件源码；不覆盖此 Compose 项目之外的 Docker 服务或卷。
- 以上证明环境与复位链路可运行，不证明插件没有漏洞，也不等同于完成一次静态—动态端到端审计。接下来可以直接启动静态运行；动态运行须等本次静态运行生成候选清单。

## 2026-12-16：把覆盖调度改为有界待办队列

### 本次运行暴露的问题

检查 `weforms-static-20261216-201013` 后确认：运行退出码为 `0`，执行状态为 `completed`，但覆盖台账只有
`106/345` 个单元完成检查，仍有 `239` 个待处理，其中 `225` 个是 `not_started`、`14` 个是
`unresolved`。这不是“没有漏洞”的结论，而是覆盖工作没有做完。

原因有两层：

1. `wordpress_coverage_scheduler` 在旧图中只是一个 Agent 节点。它读取一次台账、返回一次结果，然后直接进入后续
   finding 审查，没有程序级待办队列，也没有完成条件检查。
2. 该次运行还有一批覆盖登记因为缺少 `attacker_role` 被 Pydantic 整批拒绝。稳定 `unit_id`
   已经足够确定真实角色，但旧记录器没有从 worklist 恢复它。

### 主流程改动

- `reference/workflow.wordpress.json` 增加程序控制的 `wordpress_coverage_gate`。路径变为：

  ```text
  coverage_scheduler
      ↓
  coverage_gate
      ├─ more：仍有待处理单元且上一批有进展，回到 coverage_scheduler
      ├─ done：队列已清空，或本批没有进展
      └─ exceeded：达到 40 次门禁访问上限
      ↓
  findings_gate
  ```

- `get_wordpress_audit_coverage()` 增加 `pending_only=true`，覆盖调度器每次只读取待处理单元，单次最多处理
  12 个，优先未授权、Subscriber 和 Customer。

- `get_wordpress_coverage_progress()` 由程序统计当前 campaign
  的总量、已检查量和待处理量。完成判断不再依赖模型说“我做完了”。

- `record_wordpress_audit_coverage()` 在 `attacker_role` 缺失时，优先依据 `unit_id` 从当前
  worklist 恢复角色；只有无法唯一恢复的记录才单独跳过，避免一个坏更新让同批有效更新全部丢失。

- 门禁设置 40 次访问上限，并对无进展批次停止循环。停止时继续生成报告，但 `audit_status` 保留
  `partial`，剩余单元、错误和停止原因继续进入完成状态与报告。这样避免无限循环和无证据的假完成。

### 这次实际验证

- `tests.test_wp_audit_graph`、`tests.test_wp_verification`、`tests.test_workflow_docs`、`tests.test_empty_response_retry`、`tests.test_finding_evidence`、`tests.test_result_integrity_pr`：共
  112 项通过，1 项因 macOS 没有 Linux `/proc/self/mountinfo` 跳过。
- `git diff --check` 已通过。下一步还需在真实 WeForms 静态运行中观察 coverage scheduler
  是否出现多次阶段访问，并检查 `run-completion.json` 的 `pending_count` 是否降到 0。

### 结果边界

这次修改解决的是“覆盖调度只执行一轮就结束”和“缺少角色字段导致批量登记失败”。它不会凭空替模型阅读剩余源码，也不会把没有实际证据的单元标成已检查。若模型连续几批都无法提供合法的源码引用，程序会保守停在
`partial`，报告会明确显示未完成原因。

当前已经启动的动态验证进程在启动时加载了旧工作流和旧代码，本次覆盖队列改动不会回写到那个进程。要验证本修复，需等待当前动态运行结束后重新启动一轮静态运行。

## 2026-12-17：修复动态复位竞态并补齐目标行为证据层

### 本次运行暴露的问题

复盘 `weforms-dynamic-20261216-212602` 时发现：动态运行最终退出码为 `0`，但 365 次
`run_sandbox_with_evidence` 中仍有 5 次 `reset-failed`，错误记录主要是复位期间读取不到 WordPress
核心目录。原因不是 Docker 自己随机丢文件，而是同一个动态运行中的多个模型工具调用可以 同时执行：调用 A 复位容器时，调用 B 还在请求或读取文件。

另一个问题是证据语义过于粗：原始动态输出中确实出现过 HTTP 响应、数据库变化和 WordPress 状态变化，但证据账本只用
`evidence_present` / `reproduced` 表示独立到达 sink 的证明，因此用户在
报告里看不到“目标有行为，但尚未达到确认门槛”和“动态确认”之间的中间层。

### 主流程改动

- `RunContext` 新增运行级 `sandbox_evidence_lock`。`run_sandbox_with_evidence()`
  现在把以下步骤 放在同一临界区：

  ```text
  reset_for_finding
      ↓
  清理旧哨兵 / 设置 nonce
      ↓
  执行 PoC
      ↓
  读取哨兵和结构化状态
      ↓
  写入 finding evidence ledger
  ```

- 普通 `run_sandbox()` 也使用同一把锁。这样模型先准备 PoC、另一个 finding 同时开始复位时，不会
  再发生交叉执行。锁只保护当前运行上下文，不会把不同审计运行互相阻塞。

- 每次动态工具结果新增 `execution_lock`，记录 `serialized`、`contended` 和 `wait_ms`；运行上下文
  同时累计等待次数和等待时间，可通过 transcript、工具轨迹和证据账本追溯。

- 新增确定性观察层：

  | 字段                       | 含义                                                            | 能否直接成为 `dynamic_confirmed`            |
  | -------------------------- | --------------------------------------------------------------- | ------------------------------------------- |
  | `target_behavior_observed` | 看到目标形状的 HTTP/WordPress 响应，或结构化数据库/应用状态变化 | 不能                                        |
  | `evidence_present`         | 哨兵或目标产生的、符合规则的 sanitizer/crash 到达证据           | 可以进入原有独立证据门，但仍需 finding 归属 |
  | `dynamic_confirmed`        | finding 自己的 `reproduced` 已由独立证据门确认                  | 是                                          |

- `observation_basis` 会说明观察来自 `http_response`、`wordpress_response_marker`、
  `structured_state_delta` 还是 `independent_reached_sink_evidence`。WordPress
  响应识别只用于 标注观察，不用于替代人工/独立证据归因。

- Reporter、`get_evidence_ledger()` 和中文复盘报告统一读取这些字段，报告不再把“HTTP 200、
  entry_id、数据库新增行”写成动态漏洞确认。

- `wordpress_patchstack_triage` 的阶段提示同步写明这一分层，模型在读取账本时必须把目标行为观察、 独立到达证据和
  Patchstack 报告准入分开描述。

### 最小回归验证

- 增加并发测试：两个 finding 同时调用动态验证时，执行中的 guest command 最大并发数必须为 `1`， 且至少一个调用记录锁竞争。
- 增加 WordPress 状态变化测试：状态变化记录为 `target_behavior_observed=true`，但
  `evidence_present=false`、`dynamic_confirmed=false`。
- 增加 WordPress 结构化响应测试：`{"success":true,"data":{"entry_id":17}}` 可记录为目标
  行为观察，但不会单独确认漏洞。
- 回归过程中发现运行完成测试的 `_export_run_report` 替身没有透传新增的验证清单参数；已修正测试
  包装器，避免把正常的最终报告导出误报为失败。
- 沙箱门禁、finding 证据账本和第二轮 WP 升级回归共 70 项通过。

### 结果边界与下一步

这次修复能消除同一运行内“复位与 PoC 交叉执行”的竞态，并让报告如实展示中间证据层；它不能 凭空证明 WeForms
的候选漏洞真实存在。下一轮真实动态运行仍需检查：`reset-failed` 是否降为 0、 `target_behavior_observed`
是否与原始输出对应、只有具备独立到达证据且正确归属的 finding 才能进入
`dynamic_confirmed`。如果模型调用仍产生读取不存在文件，报告应将其保留为可恢复错误，而不是宣称 整个审计失败。
