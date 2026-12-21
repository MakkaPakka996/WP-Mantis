# 当前 WordPress 工作流

本页根据 [workflow.wordpress.json](../reference/workflow.wordpress.json) 生成。

修改工作流后，在仓库根目录运行下面命令更新。

```bash
python3 reference/scripts/render_wordpress_workflow.py
```

使用同一命令的 `--check` 参数检查文档与图定义是否一致。

<!-- BEGIN GENERATED WORKFLOW -->

模板含 21 个节点和 25 条边。

基础 sandbox 配置为 `static-only`，本地 overlay 可覆盖配置。

本图描述仓库模板，实际访问路径还取决于本地 overlay 和运行时分支。

当前模板没有接入历史采集与历史差异审查节点。

```mermaid
flowchart TD
  START([START])
  n0["structural_index"]
  n1["wp_inventory"]
  n2["wordpress_blind_discovery"]
  n3["wordpress_reverse_sink"]
  n4["wordpress_path_mapper"]
  n5["architect"]
  n6["threat_modeler"]
  n7["planner"]
  n8["explorer"]
  n9["researcher"]
  n10["wordpress_coverage_scheduler"]
  n11{"wordpress_coverage_gate"}
  n12{"findings_gate"}
  n13["deduplicator"]
  n14["reviewer"]
  n15{"reviewer_classifier"}
  n16["critic"]
  n17{"critic_classifier"}
  n18["calibrator"]
  n19["reflector"]
  n20["reporter"]
  START --> n0
  n0 --> n1
  n1 --> n2
  n2 --> n3
  n3 --> n4
  n4 --> n5
  n5 --> n6
  n6 --> n7
  n7 --> n8
  n8 --> n9
  n9 --> n10
  n10 --> n11
  n11 -- "more" --> n10
  n11 -- ["done", "exceeded"] --> n12
  n12 -- "__DEFAULT__" --> n13
  n12 -- "clean" --> n20
  n13 --> n14
  n14 --> n15
  n15 -- "confirmed" --> n16
  n15 -- "__DEFAULT__" --> n18
  n16 --> n17
  n17 -- "viable" --> n18
  n17 -- "__DEFAULT__" --> n19
  n18 --> n19
  n19 --> n20
```

`__DEFAULT__` 表示分类器的默认分支，图中的分支不保证每次运行都会访问。

<!-- END GENERATED WORKFLOW -->

## 独立动态验证图

只有使用 `--verify-manifest` 时，运行器才会编译下面这张内置图。它不属于静态发现图： 静态候选按清单顺序逐条进入
Reproducer，每条任务拥有独立 finding ID 和沙箱复位；全部候选结束后， dispatcher 才进入一次 Patchstack
focus、triage 和 Reporter 汇总。

```mermaid
flowchart TD
  START([START]) --> D{"verification dispatcher"}
  D -- candidate --> R["wordpress-reproducer"]
  R --> C{"repro classifier"}
  C -- success --> CH["wordpress-chainer"]
  C -- default --> CAL["wordpress-calibrator"]
  CH --> CAL
  CAL --> CR["candidate report deferred"]
  D -- all candidates finished --> PF["wp_patchstack_focus"]
  PF --> PT["wp_patchstack_triage"]
  PT --> REP["final reporter"]
  CR -. "dispatcher continues in the next ordered campaign" .-> D
```

动态运行要求候选清单对应的源码快照未变化、容器内插件目录哈希完全匹配、插件源码所在挂载为只读，并配置 `reset_cmd` 或 `reset_argv`。
`source_execution_status=completed` 表示候选来自完整静态运行。`failed` 或 `paused`
也可以验证清单中已经形成的候选，但动态报告会保留静态覆盖不完整的警告。 任一检查失败，运行在执行 PoC
前终止。动态运行不会重复执行静态入口/调用路径扫描，也不会记录静态覆盖。
