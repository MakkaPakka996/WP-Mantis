# WP-Mantis 更新日志

本文记录 WP-Mantis 每个版本对使用者可见的变化。版本号遵循
[语义化版本规范](https://semver.org/lang/zh-CN/)。GitHub 正式版本见
[Releases 页面](https://github.com/MakkaPakka996/WP-Mantis/releases)。

## [Unreleased]

暂无已发布版本之后的变更。

## [0.1.0] - 2026-12-11

首个公开预览版：在 Mantis 基线上增加 WordPress 插件审计工作流和证据复盘能力。

### 新增

- 新增 WordPress 审计工作流 `reference/workflow.wordpress.json`，增加插件入口清单和 Patchstack 报告准入核对阶段。
- 新增 WordPress 专属提示词与中文使用说明，复用 Mantis 原有的 Agent 节点和状态机制。
- 新增 finding evidence ledger，让动态复现、Patchstack 核对和最终报告读取同一份证据记录。
- 新增 Markdown 审查报告、按时间排序的 transcript 时间线，以及环境清理报告导出。
- 增加远程沙箱工具调用前后的状态摘要、每个 finding 的重置记录和带随机 nonce 的动态复现 sentinel。

### 变更

- 静态扫描与动态证据状态分开记录。remote sandbox 可以运行 history 和 reproducer 阶段；只有 `static-only` 才跳过动态阶段。
- transcript 增加序号和 UTC 时间，并记录阶段输入输出摘要、工具调用、错误和恢复结果。
- DeepSeek Flash 不再接收不适用的 reasoning 参数；首次空响应后会提示模型继续生成。

### 修复

- 缺少到达目标的独立证据时，finding 不会从静态确认升级为动态确认。
- 每次复现使用新的 sentinel，旧测试残留不能被下一次运行误认成成功证据。
- ADK 节点重复输出不再因为 `Output already set` 中断整个阶段。
- reporter 和 Patchstack triage 改为读取同一份 finding evidence ledger。

### 已知限制

- 每个 finding 的完整 WordPress 容器和数据库回滚，需要项目自己的 `reset_cmd` 或 `reset_argv`；未配置时，清理报告会标记为部分清理。
- 数据库变化记录需要项目自己的 `state_probe_cmd`，并由它输出 JSON。
- 本版本是公开预览版；动态验证仍依赖用户配置隔离的 WordPress 测试环境。
