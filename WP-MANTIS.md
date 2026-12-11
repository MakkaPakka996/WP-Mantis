# WP-Mantis

开发迭代记录见
[docs/wp-mantis-development-report.md](docs/wp-mantis-development-report.md)。

WordPress 插件版本和漏洞历史来源见
[docs/wp-mantis-history-sources.md](docs/wp-mantis-history-sources.md)。

版本说明见 [CHANGELOG.md](CHANGELOG.md)，正式版本和中文发布说明见
[GitHub Releases](https://github.com/MakkaPakka996/WP-Mantis/releases)。

WP-Mantis 是 Mantis 的 WordPress 插件审计配置版。它保留 Mantis 的原始阶段、证据状态和数据库记录方式，只在桌面副本中增加
WordPress 专属的攻击面、权限模型、复现约束和 Patchstack 报告准入检查。

## 当前实现

运行入口是：

```bash
cd reference

./run.sh \
  "/path/to/your/plugin" \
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

这个 profile 默认仍然是 `static-only`，因为不能替用户猜测
Docker、账号、插件版本或数据库。需要动态复现时，必须给它配置经过健康检查的隔离 WordPress 环境，再使用 `--sandbox remote`
或项目自己的 workflow overlay；如果远程沙箱不可用，Mantis 会拒绝静默降级。

## 阶段变化

```text
history
  ↓
structural_index（Mantis 确定性结构索引）
  ↓
wp_inventory（新增：WordPress 入口矩阵）
  ↓
architect / threat_modeler / planner / explorer（同一 Mantis 阶段，换成 WordPress 任务契约）
  ↓
researcher / deduplicator / reviewer / critic
  ↓
reproducer（只允许通过真实 WordPress 入口验证）
  ↓
chainer / calibrator / reflector
  ↓
wp_patchstack_triage（新增：报告准入核对，不改变 finding 状态）
  ↓
reporter（新增中文报告要求，保留原始英文证据）
```

关键原则：

- `wp_inventory` 的关键词只是入口候选，不是漏洞。
- `current_user_can()`、对象归属、多站点范围、REST `permission_callback` 与 nonce
  必须分别核对；nonce 不能替代授权。
- `confirmed` 必须来自 Mantis 的审查/复现证据，Patchstack 规则只决定“是否具备报告条件”，不能把猜测升级为漏洞。
- 动态复现必须分别记录请求、身份、响应、日志、数据库/对象/文件变化；直接调用私有 PHP 函数只能算微型验证，不能算真实入口复现。
- 第一版不包含自动 patcher，避免未经同意修改插件代码。

开发记录见
[`docs/wp-mantis-development-report.md`](docs/wp-mantis-development-report.md)。
