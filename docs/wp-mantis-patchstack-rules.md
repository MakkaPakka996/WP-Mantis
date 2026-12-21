# WP-Mantis 的 Patchstack 报告准入规则

本文是 WP-Mantis 用来准备报告的规则摘要，不是漏洞成立证明，也不保证 Patchstack 会接收报告。 最终判定由 Patchstack 团队作出。

**规则快照日期：2026-12-17。** 规则可能随时变化，提交前应重新阅读
[Patchstack 当前报告提交表单](https://patchstack.com/database/report)和
[Bug Bounty Guidelines](https://patchstack.com/articles/bug-bounty-guidelines-rules/)。资格判断优先核对现行提交表单；若
XP 描述不明确，不自行推算。

## 普通 Bug Bounty 的准入事实

| 检查项     | WP-Mantis 应核对的条件                                                                                                   |
| ---------- | ------------------------------------------------------------------------------------------------------------------------ |
| 组件范围   | WordPress 插件/主题/核心；组件必须公开分发                                                                               |
| 维护状态   | 组件在提交日前三年内有过更新                                                                                             |
| 版本       | 漏洞影响插件最新公开稳定版；并在提交时最新稳定版 WordPress 核心上复现                                                    |
| 活跃安装量 | 普通 Bug Bounty 少于 100：不符合；100–999：CVSS v3.1 Base 至少 8.5；1000 及以上：无最低 CVSS 门槛；mVDP 无安装量最低门槛 |
| 安装与配置 | 普通项目要求接近默认安装和正常使用；不能依赖管理员特意开启不安全配置；组件在报告前 3 年内更新                            |
| 攻击者权限 | 未登录用户、默认 Subscriber 或 Customer；自定义角色必须与这两种角色权限相当                                              |
| 利用复杂度 | 普通 Bug Bounty 排除 AC:H；mVDP 仅在依赖条件现实可发生时例外                                                             |
| 证据       | 从安装开始的可复现步骤、原始 HTTP 请求和准确 payload；不能只交代码推测                                                   |
| 唯一性     | 同一根因的多个入口/变体应合并；仅换参数、路由或 payload 不会自动成为独立漏洞                                             |

**Contributor 角色例外：** Contributor 不属于普通 Bug Bounty 范围；确认组件属于 mVDP 后，Contributor
才可进入 mVDP 的条件审查，且仍需可衡量影响。这个例外不覆盖 Contributor-level stored XSS、nonce-reflected
XSS 或 Contributor 及以上权限的 shortcode execution；这些仍排除。

**VDP 标签解释：** Patchstack 插件详情页上的 `Active VDP` / `No VDP`
表示该插件页面当前是否标记为有活动的漏洞披露计划，不表示某条报告被接受或获得 AXP。未加入 VDP 的软件仍可通过普通 Bug Bounty
路径提交和验证漏洞；两类软件主要采用不同的开发者通知和修复协调流程。[Patchstack mVDP 说明](https://docs.patchstack.com/vulnerability-disclosure-program/getting-started/)、[两种项目的处理流程](https://docs.patchstack.com/vulnerability-disclosure-program/faq/how-is-a-vulnerability-processed/)。页面状态是采集时快照，不能代替报告提交时的项目状态。

**XP 注意：** 当前报告表单说明，mVDP 内 Contributor 报告可能不再获得 XP。`Active VDP` 徽标、角色范围和单条报告的
AXP 是不同事实；WP-Mantis 不得仅凭 VDP 徽标推断 XP 来源或受理原因。

## 漏洞类型条件

- XSS：Stored 或 Reflected 必须在受害者打开页面时自动执行，不应再要求点击、悬停或按键。Contributor+mVDP XSS 还要证明
  subtype、nonce 因果关系和可衡量影响；Contributor stored XSS 与 nonce-reflected XSS
  排除。DOM-based XSS 由人工映射到当前规则，不能自动放行。
- 任意文件上传、删除、下载以及 LFI/RFI：需要攻击者完整控制路径和扩展名。
- 权限提升：影响须达到 Contributor 或更高权限。
- Broken access control / IDOR：需要敏感对象或显著安全影响；普通个人信息泄露通常不够。
- CSRF：须导致规则认可的高影响写操作。
- SSRF：Blind SSRF 需要证明具体影响。
- DoS：须能造成整个站点的高可用性影响，且不能依赖大量输入。
- race condition：Patchstack 排除大多数 CVSS Base 低于 7.1 的 race。
- 其他适用类型包括 SQL injection、RCE、符合权限条件的 shortcode execution、PHP Object Injection
  和重大设置修改；仍须满足范围、权限和影响要求。

明确的排除项包括 open redirect、clickjacking、CSS/HTML-only 注入、full path disclosure、缺少
rate limit、CSV injection 和 预期功能本身造成的 DoS。若真实影响可归到另一个接受类别，应按那个类别重新评估。
默认情况下，如果问题只能在管理员特意建立的非默认配置中出现，也可能不符合项目规则。

## WP-Mantis 的深挖范围

在完整漏洞链路审查和动态复现前，先按攻击者角色、可获得前提和可衡量影响筛选线索。 默认投入深挖的类别是：

- RCE / 代码执行；
- 任意文件上传、删除、下载；
- 提权；
- SQL injection、PHP Object Injection、LFI/RFI；
- 可在受害者打开页面时自动执行的 stored/reflected XSS；
- 能证明高影响结果的 SSRF。

普通业务逻辑、BAC/IDOR、普通 CSRF、race condition、DoS、订单/优惠券/报名状态和一般数据枚举默认记为
`notes_only`。只有发现它们能升级成上述技术漏洞，或有源码和运行证据证明对账号、凭据/token、支付/真实订单、
敏感文件、插件/主题代码、站点控制权或高影响可用性产生明确影响时，才允许进入深入审查。

### 前提和资产门槛

- 先找未认证、Subscriber 或 Customer 路径。自定义角色必须检查 capability 集合，不能按角色名称猜测权限低。
- 利用依赖受害者姓名、邮箱、电话、订单号、booking code、attendee name、hash、token 或内部 ID 时，必须证明
  可通过公开页面、低权限接口、枚举 oracle、可预测顺序或同站点公开数据低成本获得。否则按 `DO_NOT_SUBMIT`。
- 只有姓名、邮箱、普通留言等 PII 时默认 `DO_NOT_SUBMIT`；需补出订单、付款、账户、证件、secret/token 等高敏上下文。
- 活动优惠券码通常本来就是公开信息。“可以兑换”不等于财务影响。只有单用户一次性/账户绑定、礼品卡余额、店铺
  信用、私密邀请权益，或可修改规则/绕过付款等证据，才进一步审查。
- XSS 必须无需点击、悬停或按键，在受害者打开页面时执行。
- 任意文件上传/删除/下载和 LFI/RFI 必须证明攻击者完整控制路径与扩展名。只接受 `.txt` 仅说明文本文件上传
  路径可用，不足以证明任意文件操作、可执行上传或安全影响。
- 提权必须达到 Contributor 或更高；SSRF 必须证明具体高影响结果；DoS 需证明高影响站点级不可用且不能靠大量输入。
- 先证明可衡量 C/I/A 影响，再讨论 CVSS。高 CVSS 不能替代 impact gate。

## 官方 XP 乘数与 WP-Mantis 排序

`reference/policies/patchstack-2026-focus.json` 保存 2026 官方 XP 乘数表。Policy
artifact 会单独记录漏洞类型、最低权限、 活跃安装量乘数，并可显示不含 CVSS Base 的乘数乘积。它不是最终
XP、CVSS、严重度或受理结论。`priority_weight` 是 WP-Mantis
使用上述漏洞类型/角色因素、再结合前提与影响形成的本地排序值，绝不是 Patchstack 官方分数。

| 官方漏洞类型                                   |                                                  XP 乘数 |
| ---------------------------------------------- | -------------------------------------------------------: |
| RCE、任意代码执行、任意上传/删除、提权到 Admin |                                                        3 |
| SQLi、不安全反序列化                           |                                                        2 |
| 任意下载、提权到非 Admin                       |                                                      1.5 |
| PHP Object Injection、LFI                      |                                                        1 |
| CSRF                                           |                                                     0.25 |
| race condition                                 |                                                      0.2 |
| 表中未列类型                                   | 没有专属乘数；按中性 x1 展示，不表示 Patchstack 特别给分 |

权限乘数：未认证 x2、Subscriber/Customer x1、Contributor（仅 mVDP）x0.75；活跃安装量表另有 x0.25 至 x10
分档。 规则 14.1 XP 惩罚乘数：满足 `UI:R`（如 CSRF、Reflected XSS）、mVDP 下 `AC:H`、或无自带 POP 链的
PHP Object Injection 任一项时乘 `x0.5`，满足两项及以上时乘 `x0.25`。
同时，`get_wordpress_audit_coverage` 会按确定性风险梯队（未认证/低权限 + 高危 Sink
优先于高权限入口、`unresolved` 优先于 `not_started`）排序返回待审队列，避免大插件在 40 轮上限内遗漏高价值面。 这些乘数用于 XP
与队列排序，不能替代技术影响和证据核查。当前工作流在技术审查之后整理资格， `notes_only` 不会阻止 Reviewer、Critic
或动态工具。缺少资格事实时保留待核查说明， 不会据此把技术候选判为不存在。

WP-Mantis 的“审计焦点”用于研究优先级建议，“Patchstack 范围”按报告资格单独评估。 两个决定分别记录，都不用于隐藏技术候选或阻断技术审查。

## mVDP 例外

mVDP 软件没有活跃安装量最低门槛，并可接受部分需要 Contributor 的漏洞；但这不意味着所有普通项目规则都被豁免。 Shortcode
execution 仍受未登录/Subscriber/Customer 权限要求约束，XSS 仍须在打开页面时自动执行。 每个判断都应记录 mVDP
状态的来源；未知时标记 `needs_review`。

## WP-Mantis 如何使用这份规则

当前执行位置见[工作流图](wp-mantis-workflow.md)。技术审查、校准和反思结束后， `wp_patchstack_focus`
将模型提供的事实交给版本化规则程序，记录 `deep_dive`、 `needs_evidence` 或 `notes_only`，随后进行最终资格核对和报告。
没有候选时，分类器可直接进入资格整理分支。

资格标签和技术状态分别记录。`notes_only`、`do_not_submit` 或资格工件缺失， 都不会隐藏技术候选或阻止技术状态更新。动态工具不读取
Patchstack 决策作为许可， 其隔离、归因、复位和证据要求由运行时单独执行。

规则程序只检查输入事实，不能证明角色、影响和证据引用真实。 最终资格核对仍需记录发行、版本、安装量或 mVDP、唯一性、类型条件和证据等事实。
当前默认工作流不采集历史情报，无法取得的资格事实保持未知。
历史相似案例不能替代当前证据，`candidate_for_history_and_reportability` 不能视为 `eligible`。

审计运行时版本应记录在同轮工件中。**截至 2026-12-17 核对：本机 `reference/workflow.wordpress.local.json`
当前指向 `wp-mantis-weforms-latest-wp`（WordPress 7.2 / weForms 1.6.31，映射到
`127.0.0.1:8089`，插件源码目录只读挂载， 并已配置 `reset-wp-mantis-state.py` 复位脚本）**，模板
`workflow.wordpress.json` 仍保留静态默认值。见
[WordPress 发布记录](https://wordpress.org/download/releases/) 和
[weForms 插件页/更新记录](https://wordpress.org/plugins/weforms/)。

## 动态验证只读可观测性与 Channel C 证据门禁

在插件目录只读挂载、禁止修改目标源码的前提下，WP-Mantis 提供两项可选的容器内只读观测组件（源码位于 `reference/scripts/`）：

- **`wp-mantis-state-probe.py`**：只读状态探针，除原有的 `database` 与 `uploads` 摘要外，还输出
  `application_state`（关键 options 哈希、用户角色哈希、文章统计、上传文件计数与 oracle
  事件摘要）。`_observed_state_changes()` 会自动记录 `application_state` 中发生变化的
  `changed_fields` 字段名，不持久化原始敏感值。
- **`wp-mantis-oracle.php`**：被动只读 MU-Plugin 观测探针。当动态验证请求携带与当次运行一致的
  `X-Mantis-Nonce: $MANTIS_SENTINEL_NONCE` 请求头时，仅在 WordPress 触发
  `updated_option`、`added_option`、`set_user_role`、`wp_handle_upload`、`wp_insert_post`、`rest_post_dispatch`
  或 `admin_init`（AJAX）时，向 `workspace/.mantis_wp_oracle.jsonl` 追加脱敏 JSONL（含
  `schema: "wp-mantis-oracle/v1"`、`nonce` 与 `WP_PLUGIN_DIR`
  相对调用栈帧），不改变任何插件或核心行为。
- **Channel C 证据门禁（fail-closed）**：`check_reached_sink_evidence()` 仅在动态容器（非
  `StaticOnlyEnvironment`）中读取上述 oracle 日志，严格校验当次随机 `nonce`（恒定时间比对）与插件调用栈帧（若指定
  `sink_symbol` 则必须命中对应帧；未指定 `sink_symbol`
  时写操作事件可由插件帧或结构化状态变化互证，分发事件必须命中插件帧），避免在只读挂载场景下因无法插桩源码而漏判真实触达。

## Patchstack 2026 提交就绪报告包与拒稿风险预检

每次运行导出时，`core/patchstack_submission.py` 会确定性汇总数据库 finding、独立动态证据账本、最新
`wp_patchstack_focus` 策略决策、历史快照与一致性冲突，生成 `patchstack-submission-packet.json` 与
`patchstack-submission-packet.md`（同步写入数据库工件与运行目录 sidecar，并在 `review-packet.md`
中展示摘要）：

- **Fail-closed 就绪度分级**：仅当 finding 同时满足「独立动态确认
  (`dynamic_confirmed=true`)」「Patchstack 2026 范围资格 `eligible`」「无账本一致性冲突」时才标为
  `ready_to_submit`；命中排除项（如规则 3.9/4.4/4.7/4.8）标为 `do_not_submit`；其余缺失证据或事实的候选标为
  `needs_verification_or_facts`。
- **拒稿风险预检与提示**：自动标记规则 14.1 XP 折减条件（`x0.5` /
  `x0.25`）、疑似同源码文件同类别的同根因查重分组、缺少历史快照提醒，以及面向 Patchstack 2026 表单的逐项人工核对清单（最新
  WordPress 核心/插件版本与 Patchstack 数据库查重）。
