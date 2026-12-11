# WP-Mantis 的 WordPress 插件历史来源

`workflow.wordpress.json` 的 `history` 阶段会读取本地插件头部和 `readme.txt`，确定插件 slug
与本地版本，再调用 `collect_wordpress_plugin_history`。

## 自动采集

- **WordPress.org 插件 API**：按 slug 查询目录中的公开版本、最新公开版本、 活跃安装量、最近更新时间和 `readme.txt`
  changelog。插件 API 的 `versions` 与 `sections` 字段分别提供版本列表和 changelog。
- **Patchstack Threat Intelligence**：如果本地版本已知且环境变量 `PATCHSTACK_API_KEY` 已设置，按插件
  slug 和本地版本查询适用于该版本的公告。 当前使用的 Standard endpoint 对新用户的可用性受 Patchstack 账户/API
  套餐限制； 若服务返回 401/403，报告会标记来源错误，不会改判为空结果。
- **WPScan Vulnerability Database**：如果环境变量 `WPSCAN_API_TOKEN` 已设置， 按插件 slug
  查询公告。每个 API 响应最多保存 50 条公告，工具传给模型的摘要 最多展示 20 条，完整来源总数与实际保留数分别记录。

可选密钥应在启动 Mantis 的 shell 环境中提供，例如：

```bash
export PATCHSTACK_API_KEY='你的 Patchstack API key'
export WPSCAN_API_TOKEN='你的 WPScan API token'
```

WP-Mantis 不会把密钥写入 workflow、数据库、日志或生成的报告。未配置时， 状态为
`not_configured`。这不代表对应漏洞库中没有记录。

## Wordfence Intelligence

每个插件的历史文件会附上 Wordfence Intelligence 的 slug 详情页，供人工核对
历史公告、CVE、受影响版本、修复版本与漏洞详情。当前版本不自动抓取该页面的 分页内容，也不下载完整 vulnerability feed；因此状态
`manual_reference` 表示“提供了复核入口”，不表示已经查询或确认没有公告。

## 输出文件

采集结果会记录为运行数据库中的：

- `workspace/kb/wordpress/plugin-history/<slug>-<target-id>.json`：机器可读结果，保留来源状态与
  查询版本；
- `workspace/kb/wordpress/plugin-history/<slug>-<target-id>.md`：中文复盘版。

如果启动命令提供了 `--transcript-out`，运行结束时会在 transcript 同一目录 额外导出
`plugin-history-<slug>-<序号>.md` 和对应 JSON。报告会列出 WP.org 版本、各漏洞情报源状态， 并把相关文件路径打印到
console log。

## 状态语义与证据边界

| 状态                        | 含义                                                      |
| --------------------------- | --------------------------------------------------------- |
| `checked`                   | 来源成功返回一条或多条公告                                |
| `checked_empty`             | 来源成功响应，但本次查询没有返回公告                      |
| `not_configured`            | 缺少对应 API 凭据，未进行查询                             |
| `not_found`                 | 来源未找到该插件或 slug/version 组合                      |
| `source_error`              | 网络、认证、限流或来源响应错误                            |
| `invalid_credential_format` | API 凭据包含不支持的字符，工具未发送请求                  |
| `version_required`          | Patchstack 已配置凭据，但本地版本未知，无法按具体版本查询 |
| `manual_reference`          | 提供 Wordfence 页面链接，尚未自动查询其内容               |

外部公告只帮助建立历史线索。Mantis 仍需独立检查本地源码、调用链、权限边界 和动态请求/响应，不能仅凭历史公告把 finding 标记为已确认。
