# Patchstack 积分漏洞库

这是 WP-Mantis 使用的正 AXP 历史案例库。当前首批数据来自 2026 年 11 月及
12 月 13 日前的公开研究员记录：只收录单条报告 AXP 大于 0 的 WordPress
插件报告。详情页字段于 2026-12-14 采集。

## 数据文件

- `manifest.json`：案例库版本、快照来源、采集时间、行数、SHA-256 和限制。
- `cases.jsonl`：按 Patchstack 详情页 URL 去重的案例；同一报告可以有多个排行榜/详情页观察快照。
- `../../scripts/import_patchstack_axp_library.py`：增量导入 CSV 的工具。

每条观察保存排行榜快照日期、详情页观察日期、AXP、漏洞类型、权限、CVSS、
修复版本和详情页 VDP 徽标。权限/漏洞类型保留原始标签，同时提供保守的
WP-Mantis 规范化值；未能无歧义映射的类型标为 `unmapped`，不参与精确类型匹配。

## 增加后续月份

准备与首批字段兼容的 CSV，确保每条记录有公开 Patchstack URL、报告月份、
`report_AXP`、漏洞分类、Required privilege 和详情页 VDP 徽标。然后运行：

```bash
python3 reference/scripts/import_patchstack_axp_library.py \
  "/path/to/new-positive-axp-snapshot.csv" \
  --snapshot-id "2027-01-leaderboard-2027-02-01" \
  --leaderboard-snapshot-date 2027-02-01 \
  --observed-at 2027-02-02
```

每个新 `snapshot-id` 会追加到 manifest；既有报告不会重复计数，同一报告新
观察会追加而不是覆盖。重复运行同一个 `snapshot-id` 会替换该快照，便于更正
导入。导入器会重新计算来源 CSV 和案例库的 SHA-256。

## 使用边界

- 案例匹配是历史参照，不是 Patchstack 官方准入结论、成功率或“可以提交”判定。
- 匹配以漏洞类型和最低攻击者权限为主；`Active VDP` / `No VDP` 只作为详情页
  采集时标签单独展示，不代表报告提交时的项目或处理通道。
- 正 AXP 样本不包含被拒报告作对照组，也不公开多数报告的 PoC 和私有 triage
  理由。相似案例不能填补当前 finding 缺失的利用证据、影响或资格事实。
- 当前 Patchstack 规则仍独立决定 `eligible`、`needs_review` 或
  `out_of_scope`；案例库不会改变该门槛。
