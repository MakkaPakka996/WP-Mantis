# Patchstack 2026 年 11–12 月正 AXP 报告：详情页全量复核

统计基准：2026-12-13 的 leaderboard 快照；12 月只覆盖截至该日的数据。样本为研究员公开主页中单条 AXP>0 的 1,118 个
WordPress 插件报告 URL。

## 结论先看

- 全量检查 1118 个不同详情页：HTTP 200 为 1115，HTTP 403 为 3。403
  页面未重试；其中一条先前权限字段缺失的页面本轮重新读取成功，详情页明确显示 Subscriber。
- 详情页当前显示 Active VDP 868 条、No VDP 247 条、无法核实 3 条。它是目标插件的 VDP
  页面标签，不是本样本的筛选条件，也不是接受/拒绝标签；采集时状态不能证明报告提交时的项目状态。
- **所有 213 条 Contributor XSS 都显示 Active VDP；全部 278 条 Contributor 报告也都显示 Active
  VDP。** 这是观察到的关联，不能证明报告提交时属于 mVDP，更不能单独解释这些报告为何获得正 AXP。
- XSS 共 504 条，详情页都显示 User Interaction Required；该通用 UI:R
  提示不能单独证明是否还需要“打开受影响页面之后”的额外操作。当前规则要求打开页面即自动执行，PoC 仍不可见。
- 详情页没有公开 PoC（1115 个可读取页面均未发现公开 PoC 文本）；仅 24 条有 Patchstack 专门 Note。检查后这些 Note
  都讲缓解规则是否能覆盖，不是 triage 接收理由。
- 公开字段**无法逐案还原“为什么接受”**：详情页提供分类、版本、权限、CVSS/向量、VDP
  标签、优先级、修复版本和发布时间；不提供原始请求/响应、完整利用链、敏感对象证明或内部 triage
  备注。下表对每条报告只标注“可能的规则路径”和尚缺的证明，不能写成 Patchstack 的真实审核理由。

正 AXP 与受理的关系：本样本按研究员公开记录中单条报告 AXP>0 筛选，因此表示该记录有正积分。`Active VDP` / `No VDP`
是另行抓取的目标插件页面标签；非 VDP 插件可以通过普通 Bug Bounty 路径获得有效报告记录，故 No VDP 与正 AXP
并不矛盾。当前报告表单还说明 mVDP 内 Contributor 报告仍可提交，但可能不再获得 XP；因此不能用 VDP 标签反推 AXP
的来源或某条报告的内部处理路径。报告属于哪一项目、提交时适用哪版规则、以及逐案 triage 理由，公开详情页均无法证明。

### `Active VDP` / `No VDP` 标签是什么意思

VDP 是 Vulnerability Disclosure Program（漏洞披露计划）；Patchstack 的 mVDP
是面向软件维护者的托管披露服务，帮助研究员报告漏洞、由 Patchstack 验证并与开发者协调修复。`Active VDP` / `No VDP`
是目标插件详情页展示的项目状态标签：前者表示页面将该软件标记为有活动 VDP，后者表示未标记为活动 VDP。它**不表示**某一条漏洞报告被接受或拒绝，也不是正
AXP 样本的筛选条件。Patchstack 对已加入和未加入 VDP
的软件都描述了报告与验证流程，只是后续通知和修复协调方式不同。[mVDP 定义](https://docs.patchstack.com/vulnerability-disclosure-program/getting-started/)，[两种软件状态的报告处理流程](https://docs.patchstack.com/vulnerability-disclosure-program/faq/how-is-a-vulnerability-processed/)。

## 全量分类与页面标记

| 详情页分类                         | 条数 | Active VDP | No VDP | Contributor | Low priority | Medium | High |
| ---------------------------------- | ---: | ---------: | -----: | ----------: | -----------: | -----: | ---: |
| Cross Site Scripting (XSS)         |  504 |        346 |    158 |         213 |          222 |    282 |    0 |
| Broken Access Control              |  302 |        291 |      9 |          41 |          280 |      9 |   11 |
| Content Injection                  |  122 |        105 |     17 |           0 |          118 |      4 |    0 |
| Cross Site Request Forgery (CSRF)  |   60 |         33 |     27 |           1 |           30 |     30 |    0 |
| Sensitive Data Exposure            |   35 |         32 |      3 |           0 |           30 |      1 |    4 |
| PHP Object Injection               |   25 |         11 |     14 |           5 |            0 |      5 |   20 |
| Privilege Escalation               |   11 |          6 |      4 |           0 |            1 |      1 |    8 |
| SQL Injection                      |   10 |          5 |      5 |           3 |            3 |      0 |    7 |
| Arbitrary File Deletion            |   10 |          9 |      1 |           4 |            0 |      4 |    6 |
| Broken Authentication              |    8 |          7 |      1 |           0 |            4 |      2 |    2 |
| Local File Inclusion               |    7 |          6 |      1 |           4 |            4 |      0 |    3 |
| Denial of Service Attack           |    6 |          4 |      2 |           1 |            3 |      3 |    0 |
| Server Side Request Forgery (SSRF) |    4 |          4 |      0 |           3 |            3 |      1 |    0 |
| Arbitrary File Download            |    3 |          2 |      1 |           1 |            0 |      1 |    2 |
| Remote Code Execution (RCE)        |    2 |          1 |      1 |           0 |            0 |      0 |    2 |
| Path Traversal                     |    2 |          1 |      1 |           1 |            0 |      1 |    1 |
| Arbitrary Code Execution           |    2 |          2 |      0 |           1 |            0 |      1 |    1 |
| Bypass Vulnerability               |    2 |          2 |      0 |           0 |            1 |      1 |    0 |
| XML External Entity (XXE)          |    1 |          0 |      1 |           0 |            0 |      0 |    1 |
| Settings Change                    |    1 |          0 |      1 |           0 |            0 |      1 |    0 |
| Arbitrary File Upload              |    1 |          1 |      0 |           0 |            0 |      0 |    1 |

页面优先级：Low 699，Medium 347，High 69，403/其他未知 3。有 699 条同时显示 “No impactful
threat”；这是详情页标签，不应误读为“漏洞没有影响”或“未受理”。 页面交互提示：User Interaction
Required=567，无该横幅=548，不可读=3。XSS 的 504 条全部显示该横幅；它对应页面上的 UI:R 提示，不能替代逐案检查触发步骤。

## 关键交叉结论

### 1. Contributor XSS：VDP 标签有关联，但不能解释具体资格或 AXP

213 条 Contributor XSS 均显示 Active VDP，但这只说明抓取时插件页带有该标签。Patchstack 当前提交表单将
Contributor 作为 mVDP 的条件范围，同时注明此类报告可能不再获得 XP；它还明确排除 Contributor-level stored
XSS、涉及 nonce 的 reflected XSS。其他 XSS 也必须在打开受影响页面时无需进一步操作地执行。详情页没有披露子类型、nonce
因果关系或 PoC，因此**不能仅凭现有公开字段解释这 213 条为何各自获正 AXP**，也不能断定其提交时属于 mVDP。

示例：[ElementsKit XSS 详情页](https://patchstack.com/database/wordpress/plugin/elementskit-lite/vulnerability/wordpress-elementskit-elementor-addons-lite-plugin-4-1-0-cross-site-scripting-xss-vulnerability)：该报告在原数据中
AXP=19.62，权限 Contributor，页面标 Active VDP，CVSS 6.5、UI:R。页面未给 XSS 子类型或 PoC。CVE
聚合站点可能使用不同 subtype 标签，不能代替 Patchstack 内部报告/triage 证据。

### 2. Active VDP / No VDP 与权限分布相关，但不是准入或 AXP 证据

所有 278 条 Contributor 报告页面均标 Active VDP；No VDP 的 247 条中没有 Contributor，权限为
Unauthenticated、Subscriber 或 Customer。这个分布与当前表单的角色范围描述相符，但不能证明 Contributor
报告实际通过 mVDP 受理或因此获得 AXP。No VDP 报告可通过普通 Bug Bounty
的漏洞类型和影响要求进入有效报告记录；当前页面标签也不能证明报告提交当日的项目状态。**因此这组数据只能说明样本中的相关性，不足以归因受理路径或积分来源。**

### 3. No VDP 也有正 AXP：需要类型条件解释，单靠标签不够

247 条 No VDP 报告都是普通低权限角色，因此角色门槛可解释；但其中 17 条分类为 Content Injection、3 条 Sensitive
Data Exposure、1 条 Broken Authentication、1 条 XXE 等，不能仅凭分类直接映射到普通 Bug Bounty
当前明确受理类型。它们可能在真实报告中升级为 XSS/BAC/文件读等类别，或影响细节满足其他条件，也可能反映历史规则/页面状态差异。详情页不公开
PoC，故这些只能标作“公开规则路径待解释”，不能据此修改受理规则。

具体例子：[We’re Open! Content Injection](https://patchstack.com/database/wordpress/plugin/opening-hours/vulnerability/wordpress-we-re-open-plugin-2-8-content-injection-vulnerability)：No
VDP、Unauthenticated、CVSS 5.3、Low priority，正 AXP=7.95。页面不能说明这是否仅是 HTML 内容注入、实际为
XSS，或通过其他可衡量影响获接受。

### 4. 类型需要的关键证据不在详情页

| 类型                               | 当前规则需要核对                                              | 详情页通常缺少的事实                              |
| ---------------------------------- | ------------------------------------------------------------- | ------------------------------------------------- |
| XSS                                | 页面打开时立即执行；Contributor stored / nonce-reflected 排除 | subtype、nonce 因果链、触发步骤、原始 PoC         |
| BAC / IDOR                         | 显著敏感对象或站点安全影响                                    | 被访问对象是什么、攻击者如何获得 ID、实际响应内容 |
| CSRF                               | 是否导致规则认可的高影响写操作                                | 操作效果、受害者角色、完整请求链                  |
| 文件操作 / LFI / RFI               | 路径和扩展名都由攻击者完整控制                                | 参数约束、写入/下载位置、执行或敏感读结果         |
| SQLi / PHP Object Injection        | 真实可达的 injection 与影响链                                 | 参数、SQL/对象链、PoC、数据库/代码结果            |
| SSRF / DoS                         | SSRF 需高影响；DoS 需全站影响且不靠大量请求                   | 目标资源、结果、环境与请求成本                    |
| Content Injection / Sensitive Data | 需映射到受理类或证明 mVDP 可衡量影响                          | 是否可执行 JS、内容敏感度、C/I/A 影响             |

详情页的 24 条 Patchstack Note 中，21 条写“无法分配 mitigation rule”，2 条写 mitigation
会阻止所有合法/非法请求，1 条写 mitigation best-effort；这些都是缓解规则说明，不是漏洞受理原因。

## 对 WP-Mantis 的直接升级

从统计得到的改动不是“模型见过该类型就当成可交”，而是把详情页证明缺失转成明确证据契约：

- 为每条 XSS finding 记录 `stored/reflected/dom/unknown`、nonce 因果参与
  `yes/no/unknown`、打开页面时自动执行 `yes/no/unknown`；默认 unknown。
- Contributor XSS 只有在 mVDP 确认时才走条件审查；stored XSS 与 nonce-reflected XSS 拦截；其他
  subtype 仍须自动执行和可衡量 C/I/A 影响。
- Reviewer、focus、triage、reproducer prompts 要求引用 subtype、nonce 流、触发、影响证据；AXP
  统计不参与漏洞受理门槛。
- DOM XSS 保持人工映射，不能由模型自动判成可提交。

上述代码改动尚未运行测试或完整 WP-Mantis 扫描；策略分支仍需专门构造 stored/reflected/nonce/mVDP 边界案例验证。

## 方法与限制

- 对 1,118 个不同 Patchstack URL 串行抓取 HTML；每页间隔 3 秒，未并发；HTTP 403 页面不重试。初期 2 秒节奏出现 3
  个 403 后停止并保留检查点，再以 3 秒恢复；第二段未新增 403。
- 最终有 1,115 个页面 HTTP 200，3 个 HTTP 403。11 个早期 XSS 试读样本之后补齐其余字段。页面字段 Required
  privilege / 分类 / CVSS 与已有 CSV 在可交叉核对处一致；旧采集唯一空权限页面本次读取为 Subscriber。
- `Active VDP` / `No VDP` 是抓取时目标插件页面上的 VDP 标签，不是报告 AXP 筛选项或接受状态；不能证明报告提交时是否加入
  VDP。No VDP 以产品页徽标为准，避免把全站 footer 的 Active VDP directory 导航误识别为产品状态。
- 公开页面不显示报告创建者提交的完整文本、PoC、HTTP requests、私有 triage 对话、程序通道选择或 AXP 计算中的所有
  inputs；因此本复核不能给出每条报告的内部接受理由，也不能推断可提交概率。
- 由于 2026 年 12 月数据截止 12 月 13 日，这是该月的中旬快照，不是完整月度样本；Patchstack
  规则可能变化，提交前应再次核对官方表单。

## 官方规则来源与版本注意

- [Patchstack 报告提交表单](https://www.patchstack.com/database/report)：本次复核优先参考的现行资格页面。页面写明普通项目低权限要求、mVDP
  内 Contributor 条件范围及“可能不再获得 XP”，并列出 XSS 等类型的排除条件；已于 2026-12-14 复核。
- [Patchstack Bug Bounty Guidelines & Rules](https://patchstack.com/articles/bug-bounty-guidelines-rules/)：列有角色、类型、安装量和
  XP 计算条款；涉及 mVDP XP 的通用说明与报告表单措辞不完全等价，因此本报告不据此推算单条报告 AXP 的来源。
- [The Future of The Patchstack Bug Bounty Program](https://www.patchstack.com/articles/the-future-of-the-patchstack-bug-bounty-program/)：发布于
  2026-05-29，作为 2026-06-01 更新的历史公告保留；不单独作为 2026 年 11–12 月个案的现行 triage 依据。
- [Patchstack mVDP 文档](https://docs.patchstack.com/vulnerability-disclosure-program/getting-started/)
  与
  [报告处理流程](https://docs.patchstack.com/vulnerability-disclosure-program/faq/how-is-a-vulnerability-processed/)：解释托管披露计划的用途，以及已加入/未加入
  VDP 软件的报告处理流程。

## 数据文件

- 全量详情页：`patchstack_detail_audit_2026-11_12_with_rule_assessment.csv`（每条 URL
  附上可能规则路径与缺失证据；不代表内部 acceptance rationale）。
- 基础数据：`patchstack_axp_positive_2026-11_12_with_required_privilege.csv`。
- 详情页字段采集：`patchstack_detail_audit_2026-11_12.csv` 和 JSON 检查点。
