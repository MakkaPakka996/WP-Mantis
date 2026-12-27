# WP-Mantis

开发迭代记录见
[docs/wp-mantis-development-report.md](docs/wp-mantis-development-report.md)。

WordPress 插件版本和漏洞历史来源见
[docs/wp-mantis-history-sources.md](docs/wp-mantis-history-sources.md)。

本机 `reference/workflow.wordpress.local.json` 已配置独立 WeForms 实验容器
`wp-mantis-weforms-latest-wp`：WordPress 7.2.0、weForms 1.6.31，宿主机访问地址为
`http://127.0.0.1:8089/`。容器内 Apache 同时监听 `8088` 和 `8089`，因此 Agent 和宿主机
都能使用同一个测试地址。审计源码
`/Users/she11f/Desktop/Agent 开发/labs/wordpress/targets/weforms-latest/weforms`
以只读挂载到 `/var/www/html/wp-content/plugins/weforms`。 运行 `workflow.wordpress.json`
时，Mantis 会自动合并同目录的 `workflow.wordpress.local.json`；无需改基础工作流或追加
`--sandbox remote`。 复位脚本会先清空专用实验数据库并导入受保护的基线，再恢复 WordPress 可写文档目录；
每个候选开始前执行一次。容器健康检查、复位和源码哈希/只读挂载检查均已通过。 Patchstack 规则摘要见
[docs/wp-mantis-patchstack-rules.md](docs/wp-mantis-patchstack-rules.md)。

以上为本机实验配置记录，实际可用性以本次 preflight 为准。
当前阶段顺序与条件分支见自动生成的[工作流图](docs/wp-mantis-workflow.md)。

版本说明见 [CHANGELOG.md](CHANGELOG.md)，正式版本和中文发布说明见
[GitHub Releases](https://github.com/MakkaPakka996/WP-Mantis/releases)。

WP-Mantis 是 Mantis 的 WordPress 插件审计配置版。它保留 Mantis 的原始阶段、证据状态和数据库记录方式，只在桌面副本中增加
WordPress 专属的攻击面、权限模型、复现约束和 Patchstack 深挖/报告准入检查。

## 当前实现：静态发现后独立验证

WordPress 审计现在分成两个独立运行。第一阶段只扫描源码并生成静态报告与
`verification-candidates.json`；第二阶段读取该清单，在隔离的 WordPress 环境中按顺序验证候选。
第二阶段会拒绝源码版本不一致、容器插件目录不一致、静态运行未完成或缺少复位配置的情况。

### 第一阶段：静态发现

#### 方式 A（推荐）：高速入口中心化静态审计（`workflow.wordpress.fast.json`）

针对中大型插件，`workflow.wordpress.fast.json` 使用零 Token 确定性 PHP
提取节点（`wp_fast_extract`）一次性提取全部 AJAX/REST/Shortcode/直接访问入口并按 Patchstack 2026
风险分层打包，再由 `wp_deep_auditor` 逐簇在全新干净上下文中深审，最后经独立
`deduplicator → reviewer → critic → calibrator → reporter` 输出报告与
`verification-candidates.json`（无 `fork_from` 上下文雪球，显著降低耗时、Token 消耗与 128K
上下文耗尽风险）：

```zsh
cd "/Users/she11f/Desktop/WP-Mantis/reference"

TARGET="/path/to/your/wordpress-plugin"
RUN_DIR="static/runs/plugin-fast-$(date +%Y%m%d-%H%M%S)"
mkdir -p "$RUN_DIR"

./run.sh \
  "$TARGET" \
  --workflow "workflow.wordpress.fast.json" \
  --sandbox static-only \
  --scan-mode whole \
  --parallel 1 \
  --yes \
  --db "$RUN_DIR/knowledge.db" \
  --transcript-out "$RUN_DIR/transcript.jsonl" \
  --spend-report "$RUN_DIR/spend-report.json" \
  2>&1 | tee "$RUN_DIR/console.log"

printf '%s\n' "${pipestatus[1]}" > "$RUN_DIR/exit-code.txt"
```

> 如需在 `workflow.wordpress.fast.local.json` 中使用强/快模型混搭，可保留默认快速模型，并仅为
> `wp_deep_auditor`、`reviewer`、`critic` 节点指定更强推理模型。

#### 方式 B：完整多阶段深度静态审计（`workflow.wordpress.json`）

```zsh
cd "/Users/she11f/Desktop/WP-Mantis/reference"

TARGET="/Users/she11f/Desktop/Agent 开发/labs/wordpress/targets/weforms-latest/weforms"
RUN_DIR="static/runs/plugin-static-$(date +%Y%m%d-%H%M%S)"
mkdir -p "$RUN_DIR"

./run.sh \
  "$TARGET" \
  --workflow "workflow.wordpress.json" \
  --sandbox static-only \
  --scan-mode whole \
  --depth 30 \
  --parallel 1 \
  --yes \
  --db "$RUN_DIR/knowledge.db" \
  --transcript-out "$RUN_DIR/transcript.jsonl" \
  --spend-report "$RUN_DIR/spend-report.json" \
  2>&1 | tee "$RUN_DIR/console.log"

printf '%s\n' "${pipestatus[1]}" > "$RUN_DIR/exit-code.txt"
```

完整结束后，候选清单位于 `$RUN_DIR/verification-candidates.json`，与 transcript 同目录。
清单只包含静态审查状态达到 `static_confirmed` 或 `viable` 的 finding，并固定源码文件树哈希。 如果静态运行是
`failed` 或 `paused`，只要清单中有候选，仍然可以启动这些已列出的候选验证。 动态报告会标记静态覆盖为
`partial`，不能据此说明未列出的入口已经完成静态审计。

### 第二阶段：独立动态验证

把 `STATIC_RUN_DIR` 设为第一阶段实际生成的目录。必须继续使用第一阶段的 `knowledge.db`，因为清单保存的是该数据库里的
finding ID；动态运行会创建新的 run 和 finding 副本，不会覆盖静态记录。

```zsh
cd "/Users/she11f/Desktop/WP-Mantis/reference"
unset MANTIS_IGNORE_LOCAL_CONFIG

TARGET="/Users/she11f/Desktop/Agent 开发/labs/wordpress/targets/weforms-latest/weforms"
STATIC_RUN_DIR="static/runs/plugin-static-替换为第一阶段实际目录名"
RUN_DIR="static/runs/plugin-verify-$(date +%Y%m%d-%H%M%S)"
mkdir -p "$RUN_DIR"

./run.sh \
  "$TARGET" \
  --workflow "workflow.wordpress.json" \
  --verify-manifest "$STATIC_RUN_DIR/verification-candidates.json" \
  --scan-mode whole \
  --depth 30 \
  --parallel 1 \
  --yes \
  --db "$STATIC_RUN_DIR/knowledge.db" \
  --transcript-out "$RUN_DIR/transcript.jsonl" \
  --spend-report "$RUN_DIR/spend-report.json" \
  2>&1 | tee "$RUN_DIR/console.log"

printf '%s\n' "${pipestatus[1]}" > "$RUN_DIR/exit-code.txt"
```

第二阶段不需要命令行指定 `--sandbox remote`：本地 overlay 已选好专用容器、只读插件目录、
逐候选复位命令和数据库/上传目录状态探针。第二阶段会再次校验源码与容器中的 368 个插件文件 完全一致，并确认挂载只读；任一项不符都会在执行 PoC
前拒绝运行。

静态阶段显式传入 `--sandbox static-only`，因此不会连 Docker。动态阶段会在每个 finding 前执行配置的复位，
并核对宿主源码与容器插件目录哈希，同时自动检查该目录确实位于只读挂载；检查不通过就拒绝执行。还必须把容器中的插件源码目录以只读方式挂载； Reproducer
没有文件写入工具，但它会执行沙箱命令，提示约束不能代替容器文件系统的只读保护。 Patchstack 评估仅在所有候选验证任务结束后运行。

### 运行结果与退出码

| 退出码 | 含义                                         |
| ------ | -------------------------------------------- |
| `0`    | 工作流正常结束；实际覆盖范围仍以覆盖记录为准 |
| `1`    | 运行失败，或存在未完成阶段                   |
| `2`    | 资源限制触发暂停                             |
| `64`   | 命令行参数错误                               |

模型持续返回空内容、工具调用格式重试后仍不合法时，相关阶段标为 `incomplete`， 本次运行返回
`1`。同一阶段内恢复成功的临时错误不影响最终完成状态。 任务被中断时，最后一个已进入的阶段也会标为 `incomplete`，预算暂停仍返回 `2`。 开启
`--spend-report` 后，可查看 `campaigns[].status` 与 `campaigns[].incomplete_stages`；开启
`--transcript-out` 后，复盘报告开头的阶段表 也会展示完成状态。旧日志缺少完成标记时显示 `unknown`。

`report_export.status` 单独记录导出质量。日志预览被截断可能使它显示 `partial`， 不能单凭这一字段判断工作流是否完成。

超长的普通模型输出、工具参数和响应会保存到 `<transcript文件名>.payloads/`， JSONL
保留短预览和全文引用。报告的“完整长文本”部分提供可点击链接， `transcript-payloads.json` 列出文件、长度、SHA-256
和校验结果。 阶段的长输出预览使用相同机制，模型的 thought 部分不会进入这些文件。 复制运行记录时，需要一起保留 JSONL 和旁边的正文目录。

有预览截断但完整正文校验通过时，导出可以为 `complete`。 正文缺失、损坏、写入失败，或旧日志只有截断文本时，仍显示 `partial`。
`report_export.timeline.recovered_clipped` 和
`report_export.timeline.unrecoverable_clipped` 分别统计这两种情况。
完整文件保存的是程序已收到的可见内容，无法恢复模型服务或工具在上游已经丢弃的部分。

运行结束后新增 `run-completion.json`，同样的对象会保存在 spend report 的 `completion` 字段和数据库的
`run_completion` 工件中。

- `execution_status` 记录程序执行结果，正常结束为 `completed`，失败或暂停为 `failed` /
  `paused`。现有退出码及 `runs.finalized` 的程序流程含义保持不变。
- `audit_status` 单独记录审计完成程度，可能为 `complete`、`partial` 或 `unknown`。
  存在待处理覆盖单元或未审查候选时，不会仅凭退出码 0 显示审计完成。
- `coverage` 只统计已记录的入口、角色和视角单元，提供已审查数、待处理数及状态计数。 未知和冲突状态计入待处理，重复的规范单元在同一任务内只计一次。
  没有覆盖记录时为 `unknown`，比例为空，不代表整个插件已检查完成。
- `finding_review.pending_count` 显示仍为 `reported` 的候选数，未知状态另行计数。

串行和并行日志均保存 `campaign` 与 `pass_index`。前者使用完整任务路径， 第二轮及后续轮次带 `#passN`
后缀，避免同名文件或不同轮次混淆。 阶段、模型、工具及错误记录使用相同归属。旧日志缺失的归属不会被猜测补齐， 报告中显示为未知。

### 收集已有运行记录

运行结束或暂停后，可以使用只读采集器整理分析材料。它不会启动工作流、 复位站点或调用模型，也不能补回此前没有写入磁盘的控制台输出。

```bash
reference/.venv/bin/python reference/scripts/collect_run_artifacts.py \
  --run-dir "/absolute/path/to/run-directory" \
  --workflow reference/workflow.wordpress.json \
  --container wordpress-lab-wp
```

从仓库根目录执行。程序打印分析包目录，默认位于 `reference/static/analysis-packages/`。保留整个目录即可交给复盘分析。
`manifest.json` 列出文件 SHA-256、缺失文件、全文校验、数据库导出范围和采集状态。 `collection_status`
只描述材料采集，不代表审计完成。

采集器识别 `transcript.jsonl`、`spend-report.json` / `spend.json`、
`run-completion.json`、`console.log` / `run.log` 和已导出的报告及覆盖表， 同时复制旁边的
`*.payloads/` 正文文件。 新增 spend report 字段记录知识库、会话库和 transcript 的实际路径，
以及模型、沙箱和复位配置是否存在的运行时摘要。 旧记录无法自动定位数据库时，追加 `--db "/absolute/path/to/knowledge.db"`
与 `--sessions-db "/absolute/path/to/sessions.db"`。 混有多次运行且无法确定 run ID 时，追加
`--run-id "本次run_id"`。

数据库通过只读 SQLite 事务导出本次 run 的记录，包含已提交到 WAL 的内容， 不直接复制可能不一致的数据库文件。全局状态和无关历史表会列为省略。
配置快照经过常见凭据字段脱敏；原始日志、正文和数据库记录保持原样， 可能包含已记录的代码或敏感信息。Git 版本、配置和容器状态如果在采集时读取，
会明确标记为采集时状态，不能当作运行时快照。

### 历史 weForms 命令记录（已由两阶段命令取代）

下面保留先前 WordPress 7.2.0 / weForms 1.6.31 实验站的命令记录。 当前本地 overlay 已切换到
`wordpress-lab-wp`，下面的 latest 源码路径和版本 不能直接视为与当前容器匹配，也不代表当前实验站已完成动态验证。 这条旧命令未显式指定
`--sandbox static-only`，仅供查阅旧运行记录；当前请使用上面的第一阶段静态命令，动态验证另起 `--verify-manifest`
运行。

```zsh
cd "/Users/she11f/Desktop/WP-Mantis/reference"

RUN_DIR="static/runs/weforms-patchstack-$(date +%Y%m%d-%H%M%S)"
mkdir -p "$RUN_DIR"

./run.sh \
  "/Users/she11f/Desktop/Agent 开发/labs/wordpress/targets/weforms-latest/weforms" \
  --workflow "workflow.wordpress.json" \
  --scan-mode whole \
  --depth 30 \
  --parallel 1 \
  --yes \
  --db "static/knowledge.db" \
  --transcript-out "$RUN_DIR/transcript.jsonl" \
  --spend-report "$RUN_DIR/spend-report.json" \
  2>&1 | tee "$RUN_DIR/run.log"

printf '%s\n' "${pipestatus[1]}" > "$RUN_DIR/exit-code.txt"
```

上传动态验证会先检查源码中的类型/路径限制，再针对边界做有界的扩展名矩阵。只接受 `.txt` 不会被报告为任意上传；
运行约束和证据不足会记录具体原因。Patchstack 标签不阻止技术审查， 普通成功响应也不会单独把候选确认为漏洞。

环境内已创建 Subscriber 测试账号，密码保存在
`/Users/she11f/Desktop/Agent 开发/labs/wordpress/weforms-latest/credentials.local.json`，不放入命令或日志。
当前 Reproducer 没有自动读取该文件并生成 WordPress 登录态的 HTTP 工具：未认证入口可以照常验证；若某个候选只对 Subscriber
开放，且 Agent 无法通过现有会话复现，应标记为未测试/环境能力缺口，不能写成漏洞不存在或动态复现失败。

## 当前阶段与分支

完整静态发现图由[工作流图](docs/wp-mantis-workflow.md)展示，该图直接生成自
`reference/workflow.wordpress.json`。当前模板没有接入 `wordpress_history` 和
`wordpress_history_diff`；历史采集工具仍保留，但不会在本次静态审计中运行。

第一阶段从结构索引、WordPress 入口清单开始，同时保留盲审和逆向敏感操作两条发现路线；
之后整理入口到调用路径候选，执行威胁建模、计划、源码探索、研究、覆盖调度、去重和技术复核， 最后由 Reporter 生成静态报告和候选清单。这个图不包含
Reproducer 或 Patchstack 节点。

覆盖调度不是一次性的“请 Agent 看看剩余内容”。`wordpress_coverage_scheduler` 每轮领取有限数量的待处理单元，
`wordpress_coverage_gate` 由程序重新统计待处理数，有进展就回到调度器。队列清空才算覆盖完成；连续无进展或达到 40
次门禁访问时保守结束， 报告保留 `partial`、剩余单元和停止原因。`execution_status=completed` 只表示图走完，不能替代
`audit_status=complete`。

第二阶段由 `--verify-manifest` 单独启动。运行器从第一阶段的数据库恢复候选，按优先级串行调度： 每个候选使用独立 finding
ID，先复位 WordPress，再由 Reproducer 验证；全部候选处理完后， 才运行 Patchstack focus、triage 和最终
Reporter。动态运行不会重复静态扫描，也不增加静态覆盖计数。 没有可验证候选时，第二阶段会拒绝启动，而不是生成空的动态结论。

入口台账会沿阶段传递：planner 的调查和 researcher 的 finding 可引用 `entrypoint_ids`。运行结束后，
确定性导出器生成 `entrypoint-audit-trace.json/.md`，追踪每个入口是否进入计划、关联 finding、以及该 finding
是否有独立动态证据。 提供 `--transcript-out` 时，入口矩阵和追踪表也会导出到 transcript 同目录。未计划表示覆盖缺口；计划后没有
finding 也不等于证明安全。

焦点工件为 `patchstack-focus-pass-N.json/.md`。`notes_only` 和 `do_not_submit`
仅用于资格及优先级说明，不会从技术审查中隐藏候选，也不作为动态工具的执行许可。 沙箱隔离、状态记录和独立证据要求由运行时单独约束。
资格判断不代表漏洞已确认，也不代表 Patchstack 会接收。

关键原则：

- `wp_inventory` 的关键词只是入口候选，不是漏洞。
- `current_user_can()`、对象归属、多站点范围、REST `permission_callback` 与 nonce
  必须分别核对；nonce 不能替代授权。
- 静态阶段的 `static_confirmed`/`viable` 只是进入动态候选清单的技术审查状态；动态结论要结合该 finding
  自己的请求、响应、状态变化和 sink 证据。Patchstack 规则只评估报告条件，不能把猜测升级为漏洞。
- Patchstack focus 的内部系数只用于队列排序，不是 Patchstack 规则分、CVSS 或接收概率。普通 PII、公开活动优惠券码和
  无法公开获得的攻击者前提默认 `DO_NOT_SUBMIT`。
- 文件上传不能在 `.txt` 停止：要核实路径和扩展名控制、存储位置及实际影响；`.txt` 被接受不等于任意上传或代码执行。
- 动态复现必须分别记录请求、身份、响应、日志、数据库/对象/文件变化；直接调用私有 PHP 函数只能算微型验证，不能算真实入口复现。
- workflow 不包含自动 `patcher` 阶段，且程序已禁止 reproducer 通过 `write_file`
  直接改目标源码。动态阶段仍可执行远程 shell，因此容器内插件目录必须以只读方式挂载；运行器会检查挂载标记并拒绝可写目录，但不会自动替你修改 Docker
  挂载配置。

开发记录见
[`docs/wp-mantis-development-report.md`](docs/wp-mantis-development-report.md)。
