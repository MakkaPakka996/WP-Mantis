# WP-Mantis 的 WordPress 插件历史来源

当前 `workflow.wordpress.json` 没有接入 `wordpress_history` 和
`wordpress_history_diff`，默认运行不会自动进行历史查询或发行版差异审查。 相关 Python
工具和提示代码仍保留。当前执行顺序见[工作流图](wp-mantis-workflow.md)。

下文说明可选历史模块的接口及历史版本行为。该模块启用时，采集阶段读取插件头部和 `readme.txt`，确定插件 slug 与本地版本，再调用
`collect_wordpress_plugin_history`。

## 历史模块启用时的数据源

- **WordPress.org 插件 API**：始终按 slug 查询目录中的公开版本、最新公开版本、活跃安装量、最近更新时间和 `readme.txt`
  changelog。
- **Patchstack Threat Intelligence**：设置 `PATCHSTACK_API_KEY` 且能识别本地版本时，按 slug
  和版本查询。 当前实现使用 `PSKey` 请求头和插件版本查询端点。没有版本时显示 `version_required`。
- **WPScan Vulnerability Database**：设置 `WPSCAN_API_TOKEN` 后，按插件 slug 查询。WPScan
  响应以插件 slug 作为顶层键，解析器会从该对象的 `vulnerabilities` 字段读取公告，并保留
  `introduced_in`、`fixed_in`、 发布时间和来源标识。普通 slug 接口返回插件公告集合；按具体版本筛选的 WPScan API
  端点标注为 Enterprise， 因此标准接入在本地按公告边界匹配版本。
- **Wordfence Intelligence**：当前提供 slug 详情页作为人工核对来源，不自动抓取网页或下载整库。

在启动 Mantis 的 shell 环境中设置需要使用的凭据即可：

```bash
export PATCHSTACK_API_KEY='你的 Patchstack API key'
export WPSCAN_API_TOKEN='你的 WPScan API token'
```

两个凭据都可选，也可以只配置其中一个。WP-Mantis 不会把凭据写入 artifact、日志或报告；请求异常日志也不输出 请求头或 URL
中的凭据。Patchstack API 对新账户的可用性取决于服务商开通情况，若没有访问权限会如实记录 HTTP 状态和
`source_error`，不会把失败伪装成空结果。

## 查询结果保存位置

history artifact 会写入本次运行的数据库：

- `workspace/kb/wordpress/plugin-history/<slug>-<target-id>.json`
- `workspace/kb/wordpress/plugin-history/<slug>-<target-id>.md`

另外，Agent 工具响应会进入 Mantis session 和 transcript；报告导出器也可能将其摘要写入 Markdown/JSON。 这与
WordPress.org 发布历史一样，属于运行记录的一部分。**WP-Mantis 当前没有对 Patchstack/WPScan 公告做自动过期、
删除或“不落盘”处理。** 需要清理时，应按具体运行检查数据库 artifact、session、transcript 和导出报告。

Patchstack 和 WPScan 对其服务数据的使用、缓存和留存有各自规则。WP-Mantis 不会因为这些规则自动关闭用户已配置的
查询功能；运营者应结合自己的账户和集成用途查看适用协议，并自行决定运行产物的保留策略。

## 状态语义与证据边界

| 状态                        | 含义                                       |
| --------------------------- | ------------------------------------------ |
| `checked`                   | 来源响应成功，返回一条或多条公告           |
| `checked_empty`             | 来源响应成功，查询结果为空                 |
| `not_configured`            | 对应环境变量未设置，没有请求该 API         |
| `not_found`                 | 来源返回该插件或查询目标不存在             |
| `version_required`          | 已配置 Patchstack 凭据，但本地插件版本未知 |
| `invalid_credential_format` | 凭据格式不支持，工具没有发送请求           |
| `source_error`              | 网络、认证、限流、响应格式或其他来源错误   |
| `manual_reference`          | 提供人工核对入口；没有自动查询该来源       |

外部公告只能帮助建立历史线索。公告中的受影响版本、修复版本和漏洞描述仍需对照本地源码与运行证据；查询成功本身 不会把 finding 标为已确认。

## 历史发行版源码 diff

`wordpress_history_diff` 阶段读取已保存的 history artifact，优先检查本地版本落在公告范围内或可能落在范围内的
记录。程序用 WordPress.org 公布的版本列表、WPScan 的 `introduced_in` / `fixed_in`，为每条可解析公告生成一组
候选 tag：最后一个已列出的受影响版本与第一个已列出的修复版本。它会把相同版本对合并；每次运行最多分析五组， 并在报告中列出未处理项。

`collect_wordpress_release_diff` 通过只读 `svn info` 读取 tag 的仓库修订号，再以固定修订执行
`svn export`，从 `https://plugins.svn.wordpress.org/<slug>/tags/<version>`
获取快照。程序计算文件树 SHA-256 和代码文本 unified diff； 快照只在临时目录中存在，工具不会写入目标插件目录。运行数据库保存
diff、版本、SVN 修订号、哈希和变化文件清单； 提供 `--transcript-out` 时，报告导出器会另存 diff 的 Markdown/JSON
sidecar。

版本匹配只处理纯数字点分版本。非数字版本、缺失边界、缺少发行 tag 或版本列表不覆盖旧版本时，会标记为未知或无法 生成
diff；不得把这些情况当成“不受影响”。`range_match` 表示版本落入来源给出的边界，仍不等于源码已确认漏洞。 `possible_match`
表示公告只给出一个边界。diff Agent 只解释变更和当前代码的相似/差异位置，不改变 finding 状态。

### 历史线索进入后续审计

`wordpress_history_diff` 不再只写一段供 reporter 阅读的摘要。它把分析结果交给
`record_wordpress_history_review`，该工具会核对 advisory ID、版本对和改动路径是否确实存在于本次
history/SVN 工件，再生成稳定的 `history_lead_id`。Agent 对当前代码的解释仍是待复核判断；来源与路径核对不等于确认漏洞。

架构、威胁建模、planner、explorer、researcher 和 reviewer 都可以读取这些线索。planner 在对应调查中记录
`history_lead_ids`，researcher 只有在 finding 与该线索直接相关时才把 ID 附到 finding。确定性 exporter
将线索、计划、 finding 状态和 evidence ledger 汇总为：

- `workspace/kb/wordpress/history-audit-trace.json`
- `workspace/kb/wordpress/history-audit-trace.md`
- `history-diff-review-<slug>-<n>.json/.md`（与 transcript 同目录）

跟踪状态区分“未计划”“计划过但没有关联 finding”“已关联 finding”。没有 finding 关联不等于审计通过；它只表示没有形成 可追溯的
finding 关联。finding 的动态状态仍由该 finding 自己的 evidence ledger 决定。

生成 diff 需要本机可执行 `svn`。如果 tag 不存在、超时或快照超过安全上限，产物会记录失败状态，不会退回到 `trunk`
或猜测源码。WordPress.org 官方说明发行版使用 `/tags/`；`/trunk/` 可能不是稳定版；旧 tag 也可能不再保留，参见
[SVN 指南](https://developer.wordpress.org/plugins/wordpress-org/how-to-use-subversion/)和
[插件开发 FAQ](https://developer.wordpress.org/plugins/wordpress-org/plugin-developer-faq/)。

## 官方资料

- [WordPress 插件 API](https://developer.wordpress.org/reference/functions/plugins_api/)
- [WPScan API 文档](https://wpscan.com/docs/api/v3/)
- [WPScan API 使用说明](https://wpscan.com/api/)
- [Patchstack Threat Intelligence API 概览](https://docs.patchstack.com/api-solutions/threat-intelligence-api/overview/)
- [Patchstack 主服务协议](https://patchstack.com/master-solution-agreement/)
- [Wordfence Intelligence](https://www.wordfence.com/threat-intel/vulnerabilities/)
