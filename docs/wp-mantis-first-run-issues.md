# WP-Mantis 首次真实运行问题记录

## 1. 文档目的

本文记录 WP-Mantis 第一次对 Geo Mashup WordPress
插件进行真实运行时遇到的问题、已经确认的原因、尚未确认的风险，以及下一轮改造顺序。

这份记录的原则是：

- 日志中直接出现的内容记为“事实”；
- 根据源码和多个产物推导出的内容记为“结论”；
- 当前证据不足的内容记为“待确认”；
- 不把“模型说它确认了”直接等同于“漏洞已经被动态证明”。

## 2. 本次运行概况

| 项目           | 结果                                                  |
| -------------- | ----------------------------------------------------- |
| 项目           | WP-Mantis                                             |
| 目标           | Geo Mashup 1.13.28                                    |
| 目标目录       | `/Users/she11f/Desktop/Agent 开发/targets/geo-mashup` |
| WordPress 地址 | `http://localhost:8088`                               |
| PHP            | 8.2.31                                                |
| 运行模式       | WordPress 专用 workflow，remote container sandbox     |
| 容器           | `wordpress-lab-wp`                                    |
| 图节点         | 21                                                    |
| LLM 调用       | 125                                                   |
| 重试次数       | 0                                                     |
| 总耗时         | 约 21 分 30 秒                                        |
| 退出码         | 0                                                     |
| 输入 token     | 16,117,557                                            |
| 输出 token     | 316,430                                               |
| 缓存命中率     | 92.36%                                                |
| run id         | `028a18f2-8753-4570-983e-5153aec224ed`                |

原始产物位于：

- [run.log](../runs/geo-mashup/run.log)
- [transcript.jsonl](../runs/geo-mashup/transcript.jsonl)
- [spend.json](../runs/geo-mashup/spend.json)
- [knowledge.db](../runs/geo-mashup/knowledge.db)
- [exit-code.txt](../runs/geo-mashup/exit-code.txt)

## 3. 问题一：输出路径变量为空，路径被展开到根目录

### 现象

第一次尝试时出现：

```text
tee: /run.log: Read-only file system
[SPEND REPORT WARNING] could not write /spend.json: [Errno 30] Read-only file system
```

### 原因

命令中的输出目录变量没有正确设置，导致：

```text
"$RUN_DIR/run.log"       -> /run.log
"$RUN_DIR/spend.json"    -> /spend.json
```

这不是 Mantis 审计失败，而是 shell 在启动程序前就把输出路径解析错了。macOS 不允许普通进程向根目录写文件，所以 `tee` 和 spend
report 同时失败。

### 修复方式

使用已确认存在的绝对目录，并在运行前创建目录：

```bash
RUN_DIR="/Users/she11f/Desktop/WP-Mantis/runs/geo-mashup"
mkdir -p "$RUN_DIR"
```

随后所有输出都写入 `$RUN_DIR`。这是后续可视化和复盘的前提，因为缺少 `run.log`、`transcript.jsonl` 或
`spend.json` 会让一次运行无法完整还原。

## 4. 问题二：workflow overlay 的文件名必须和主 workflow 对应

### 现象

使用：

```bash
--workflow "workflow.wordpress.json"
```

时，Mantis 会寻找与主 workflow 同名规则对应的本地覆盖文件，而不是自动读取一个泛用的 `workflow.local.json`。

### 实际配置

本项目使用：

```text
reference/workflow.wordpress.json
reference/workflow.wordpress.local.json
```

本地 overlay 保存模型和 sandbox 配置：

- DeepSeek API base 和模型名；
- remote container transport；
- 容器名 `wordpress-lab-wp`；
- `/var/www/html` 工作目录；
- WordPress REST API healthcheck。

### 结论

“主 workflow + 同名 `.local.json` overlay”是按项目切换模型、容器和测试环境的合理方式。不要把完整的 `nodes` 再复制到
overlay 中，否则可能意外覆盖 WP-Mantis 专用节点。

## 5. 问题三：history 阶段被跳过，日志文案容易误导

### 日志事实

日志出现：

```text
[history] Skipped stage in static-only sandbox mode.
```

但本次后续确实执行了 remote reproducer。

### 源码原因

`reference/core/graph_loader.py` 中的 history skip callback 只要发现 `ctx.sandbox`
不为空就会跳过 history。remote sandbox 也会设置这个字段，因此它被当成了 static-only。

### 应该如何理解

这里的 history 是“从 Git 历史、提交记录或变更上下文中读取审计背景”的阶段，不是动态复现阶段。sandbox
是“是否允许工具访问隔离运行环境”的上下文，也不应该被简单当成“纯静态模式”。

因此，本次运行的实际含义是：

- history 没有读取 Git 历史；
- structural index、architect、threat modeler、planner 等静态分析仍然执行；
- remote reproducer 后来仍然可以访问容器并运行验证。

### 修复建议

将 skip 条件改成明确判断 sandbox 类型：只有 `static-only` 时跳过 history；remote 或 gce sandbox
不应因为存在 `ctx.sandbox` 就跳过。日志也应改为：

```text
Skipped history because sandbox type is static-only.
```

## 6. 问题四：动态证据已产生，但 finding 状态仍是 static_confirmed

这是本次最重要的状态一致性问题。

### 事实

数据库 `findings` 表中，6 个 finding 都是：

```text
static_confirmed
```

但 `campaign_artifacts` 中已经有 5 个 `finding_evidence` 记录，并且均为：

```text
reproduced = true
EVIDENCE_PRESENT
```

也就是说，动态执行产生了证据，数据库的 finding 状态却没有升级为 `dynamic_confirmed`。

### 原因

基线 `workflow.no-patch.json` 的 reproducer 节点包含以下控制字段：

```json
{
  "skip_when_static": true,
  "on_enter_status": "static_confirmed",
  "output_key": "verdict"
}
```

WP workflow 里的 reproducer 节点只保留了节点身份、技能、分支和工具定义，没有保留这些状态控制字段。因此：

1. `run_sandbox_with_evidence` 确实运行了；
2. evidence ledger 确实保存了动态证据；
3. finding 状态提升逻辑没有获得正确的入口；
4. 最终用户看到的是“静态确认”，而不是“动态确认”。

### 结论

这不是“动态复现没有发生”，而是“动态证据层和 finding 状态层没有接通”。今后必须同时检查：

```text
findings.status
campaign_artifacts(kind=finding_evidence)
request/response/sentinel 证据
```

不能只看 findings 表里的 status。

## 7. 问题五：Patchstack triage 没有消费动态证据

### 事实

虽然 5 个 finding 有 evidence artifact，但生成的 `reportability.json` 仍将：

```text
runtime_response_captured: NO
```

写入多个 finding。

### 原因

当前 Patchstack triage 主要读取 finding 本身和源码分析结果，没有把 `finding_evidence` 证据台账作为同一个输入进行
join。因此它看到了“静态 finding”，却没有看到已经保存的请求、响应、sentinel 或数据库变化。

### 应有的数据流

```text
finding
  + finding_evidence
  + request/response
  + sentinel 或数据库变化
  + Patchstack 范围规则
  -> reportability
```

### 影响

当前 `eligible=0`、`needs_review=[1,2,3,4,5]`、`out_of_scope=[6]` 不能解释为“没有漏洞”。它只能说明
triage 层没有把足够的动态证据组合成 Patchstack 可审查的报告资格。

## 8. 问题六：DeepSeek reasoning_content 警告很多

### 现象

`run.log` 中反复出现类似：

```text
DeepSeek thinking mode: assistant message is missing reasoning_content...
```

本次约出现 139 次。

### 判断

它没有让本次运行退出，但说明 provider 适配层在多轮上下文中没有始终保留 DeepSeek thinking mode 需要的
`reasoning_content` 字段。短期影响是噪声和潜在的上下文质量下降；长期可能导致某些阶段的模型回答变短、格式不完整或无法连续推理。

### 下一步

检查 LiteLLM/DeepSeek provider mapping：

- 是否正确声明 thinking mode；
- 是否把 provider-specific fields 原样保留；
- 是否在 assistant 消息重新注入时丢失 `reasoning_content`；
- 是否应该对不带 reasoning 内容的历史消息关闭 thinking mode 或做兼容转换。

这属于模型适配问题，不应被误认为插件漏洞。

## 9. 问题七：部分阶段出现可恢复错误，但最终退出码仍为 0

`transcript.jsonl` 中记录了 4 类错误：

1. threat_modeler：`MODEL_RETURNED_NO_CONTENT`；
2. threat_modeler：`ValueError: Output already set`；
3. researcher：`MODEL_RETURNED_NO_CONTENT`；
4. researcher：`ValueError: Output already set`。

运行没有中止，最终退出码是 0。这说明 Mantis 把这些错误当作可恢复的阶段错误处理，后续节点继续运行。

这对学习很重要：

- 退出码 0 只表示整个 orchestrator 没有以失败退出；
- 不代表每个 agent 阶段都成功；
- 必须同时检查 transcript 中的 error、节点状态和产物完整性。

建议后续为每个节点记录：`started`、`completed`、`failed`、`recovered`，而不是只依赖最终退出码。

## 10. 问题八：没有自动生成独立 Markdown 报告

本次没有找到独立的 `review_packet-latest.md` 或类似 Markdown 报告。日志写的是：

```text
[reporter] Recorded deterministic executive report summary for 6 finding(s) without LLM call.
```

当前 reporter 主要把结果保存到 SQLite 的 `campaign_artifacts` 中，包括：

```text
workspace/kb/wordpress/entrypoint-matrix.md
workspace/kb/wordpress/entrypoint-matrix.jsonl
workspace/kb/wordpress/control-flow.md
workspace/kb/wordpress/patchstack-triage.md
workspace/kb/wordpress/reportability.json
workspace/engineering-reflection-zh.md
workspace/.structured/report.json
workspace/findings/1.json ... 6.json
workspace/repro_1/run.sh ...
```

因此“没有 Markdown 文件”不等于“没有报告”，而是报告被嵌在数据库的 artifact 表中。对学习和可视化来说，这种保存方式不够直观。

### 改进方向

增加一个确定性导出器，把本次运行的 SQLite artifacts 导出成：

```text
run-summary.md
findings.md
entrypoint-matrix.md
dynamic-evidence.md
patchstack-triage.md
timeline.jsonl
```

同时保留 SQLite 作为机器可读的原始记录。

## 11. 问题九：Docker 测试环境被写入观测和 PoC 文件

### 事实

本次没有 patcher 节点，目标插件源代码目录没有被直接修改。但 remote reproducer 为了验证 finding，仍在 Docker
环境中写入了观测文件、sentinel、PoC 和复现脚本，例如：

```text
sentinel_1 ... sentinel_5
workspace/repro_*
mantis-obs-34.php
```

### 影响

这会污染下一次复现的基线。若不重建或清理容器，下一次运行可能读到上次留下的状态，从而出现：

- 本次请求实际上没有触发，但旧 sentinel 仍存在；
- 旧的 mu-plugin 或 hook 影响后续请求；
- 数据库和文件系统变化无法归因到当前测试。

### 结论

动态复现必须具备“每个 finding 独立基线”的能力。最安全的顺序是：

```text
创建干净快照
  -> 执行一个 finding 的复现
  -> 保存请求/响应/文件/数据库变化
  -> 销毁或回滚快照
  -> 再测试下一个 finding
```

## 12. 第一次运行发现的 finding 概览

| 编号 | 初步问题                                        | 初步等级 | 动态证据 | 当前结论                                 |
| ---: | ----------------------------------------------- | -------- | -------- | ---------------------------------------- |
|    1 | 未登录用户可通过 comment 查询路径读取未批准评论 | HIGH     | 有       | 需要独立回归和影响边界确认               |
|    2 | `template_redirect` 将请求映射到静态方法        | HIGH     | 有       | 代码路径成立，DoS 影响仍需量化           |
|    3 | Subscriber 可枚举 `wp_postmeta.meta_key`        | MEDIUM   | 有       | 数据暴露范围和实际权限影响需确认         |
|    4 | 未登录 KML attachment/parent 枚举               | MEDIUM   | 有       | 返回 URL 为 404，文件内容泄露尚未证明    |
|    5 | `sanitize_kml_url()` 允许任意 host              | MEDIUM   | 有       | URL 反射已观察，XSS/DOM 执行尚未证明     |
|    6 | 明文 HTTP geocoder endpoint 和 admin email      | LOW      | 无       | 当前证据不足，triage 标记为 out_of_scope |

### 例：finding 1 的证据

动态请求：

```text
admin-ajax.php?action=geo_mashup_query&object_name=comment&object_ids=2
```

返回内容中出现：

```text
MANTIS-UNAPPROVED-BODY-35
```

这证明了测试环境中未批准评论内容进入了响应路径；但仍需要确认：

- 真实 WordPress 版本和权限前提；
- 该评论是否确实处于未批准状态；
- 返回内容是否稳定；
- 修复后同一请求是否不再返回该内容。

## 13. 当前最重要的认识

这次运行已经证明 WP-Mantis 具备一条基本可工作的 WordPress 审计链：

```text
入口盘点
  -> 结构索引
  -> WordPress 威胁建模
  -> 调查计划
  -> 代码探索
  -> 候选 finding
  -> 去重与复核
  -> remote 动态复现
  -> Patchstack triage
  -> 经验记录与汇总
```

但它还没有达到“动态证据自动改变 finding 状态、自动生成完整报告、每个 finding 隔离回滚、Patchstack 自动使用证据”的成熟程度。

## 14. 下一轮改造优先级

### P0：修正状态和证据连接

1. 补齐 WP reproducer 的 `skip_when_static`、`on_enter_status`、`output_key`；
2. 明确 `static_confirmed`、`dynamic_confirmed`、`evidence_absent` 的状态转换；
3. reporter 和 Patchstack triage 统一读取 finding evidence ledger。

### P1：修正运行环境隔离

1. 每个 finding 使用干净 container snapshot；
2. 记录每个工具调用前后的文件、数据库和 HTTP 变化；
3. 运行结束自动生成清理或回滚报告；
4. 禁止旧 sentinel 被下一次测试复用。

### P1：改善可读性和复盘

1. 输出独立 Markdown 报告；
2. 从 transcript 生成按时间排序的 timeline；
3. 为每个节点记录输入、输出、工具调用和错误恢复情况；
4. 修正 history 的 sandbox 判断和日志文案。

### P2：修复模型适配

1. 处理 DeepSeek `reasoning_content`；
2. 减少 `MODEL_RETURNED_NO_CONTENT`；
3. 解决同一节点多次设置 output 的 `Output already set`；
4. 将可恢复错误明确展示在最终报告中。

## 15. 第二轮升级已完成的修复

本轮已经把上面列出的 P0/P1/P2 中的通用执行器部分接上：

- remote 不再误跳过 history；只有真正的 static-only 才会跳过 history/reproducer；
- reproducer 使用 skip_when_static、on_enter_status 和 output_key，动态证据按 finding 归属；
- evidence_absent 进入独立证据账本，不会升级为 dynamic_confirmed；
- reporter 和 Patchstack triage 读取同一个 get_evidence_ledger；
- 每次动态 sandbox 调用保存 before/after、reset 模式、HTTP healthcheck 和工具响应；
- 每个 run 自动导出 Markdown、timeline 和环境清理报告；指定 --transcript-out 时会在 transcript
  同目录生成普通文件；
- DeepSeek Flash 不再接收不适用的 reasoning 参数，并增加 ADK 重复 output 防护。

本轮仍没有伪造“干净快照”：如果没有项目级 reset_cmd/reset_argv，报告会明确说只清理了 Mantis
自己的文件，数据库状态仍未知。这是安全的限制，而不是隐式宣称隔离已经完成。

## 16. 结论

第一次运行不是失败，而是暴露出了 WP-Mantis 当前最关键的工程缺口：

> 动态执行已经能跑，但动态证据、finding 状态、Patchstack triage、报告导出和环境回滚还没有形成闭环。

因此下一步不应该继续盲目增加更多 agent，而应该先修复这条证据闭环。只有做到“每个 finding
都有独立基线、请求/响应和环境变化可追溯、状态由证据驱动、报告可导出”，WP-Mantis 才真正适合用于 WordPress 插件安全审计学习和回归测试。
