#!/usr/bin/env python3
# Copyright 2026 Google LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     https://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""Generate or check documentation from the committed WordPress workflow."""

import argparse
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
WORKFLOW = ROOT / "reference" / "workflow.wordpress.json"
DOCUMENT = ROOT / "docs" / "wp-mantis-workflow.md"
BEGIN = "<!-- BEGIN GENERATED WORKFLOW -->"
END = "<!-- END GENERATED WORKFLOW -->"


def generated_block(spec: dict) -> str:
    nodes = spec["nodes"]
    identities = {node["id"]: "n" + str(i) for i, node in enumerate(nodes)}
    identities["START"] = "START"
    lines = [BEGIN, "", f"模板含 {len(nodes)} 个节点和 {len(spec['edges'])} 条边。", "",
             f"基础 sandbox 配置为 `{spec['config']['sandbox']['type']}`，本地 overlay 可覆盖配置。", ""]
    lines.extend(["本图描述仓库模板，实际访问路径还取决于本地 overlay 和运行时分支。", ""])
    if not {"history", "wordpress_history", "wordpress_history_diff"} & set(identities):
        lines.extend(["当前模板没有接入历史采集与历史差异审查节点。", ""])
    lines.extend(["```mermaid", "flowchart TD", "  START([START])"])
    for node in nodes:
        label = json.dumps(node["id"])
        shape = f"{{{label}}}" if node["type"] == "classifier" else f"[{label}]"
        lines.append(f"  {identities[node['id']]}{shape}")
    for edge in spec["edges"]:
        route = edge.get("on")
        arrow = " --> " if route is None else " -- " + json.dumps(route) + " --> "
        lines.append("  " + identities[edge["from"]] + arrow + identities[edge["to"]])
    lines.extend(["```", "", "`__DEFAULT__` 表示分类器的默认分支，图中的分支不保证每次运行都会访问。", "", END])
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    block = generated_block(json.loads(WORKFLOW.read_text()))
    existing = DOCUMENT.read_text() if DOCUMENT.exists() else ""
    if args.check:
        actual = existing.split(BEGIN, 1)[-1].split(END, 1)[0] if BEGIN in existing and END in existing else ""
        if actual.strip() != block.split(BEGIN, 1)[1].split(END, 1)[0].strip():
            print("WordPress workflow documentation differs from workflow.wordpress.json")
            return 1
        print("WordPress workflow documentation matches the JSON graph")
        return 0
    if BEGIN in existing and END in existing:
        text = existing.split(BEGIN, 1)[0] + block + existing.split(END, 1)[1]
    else:
        text = (
            "# 当前 WordPress 工作流\n\n"
            "本页根据 [workflow.wordpress.json](../reference/workflow.wordpress.json) 生成。\n\n"
            "修改工作流后，在仓库根目录运行下面命令更新。\n\n"
            "```bash\npython3 reference/scripts/render_wordpress_workflow.py\n```\n\n"
            "使用同一命令的 `--check` 参数检查文档与图定义是否一致。\n\n"
            + block + "\n"
        )
    DOCUMENT.write_text(text)
    print(DOCUMENT)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
