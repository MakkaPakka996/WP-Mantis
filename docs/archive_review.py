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


"""Offline JSONL archive checks for completed runs.

Only exported files are used. A timestamp index does not include payloads.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
from datetime import datetime
from pathlib import Path
from tempfile import NamedTemporaryFile

CLIPPED = re.compile(r"\[clipped \d+ chars\]")


def read_events(path: Path) -> dict[int, dict]:
    events = {}
    with path.open(encoding="utf-8") as stream:
        for number, line in enumerate(stream, 1):
            if not line.strip():
                continue
            try:
                event = json.loads(line)
            except ValueError as exc:
                raise ValueError(f"{path.name} 第 {number} 行 JSON 损坏") from exc
            sequence = event.get("sequence") if isinstance(event, dict) else None
            if type(sequence) is not int or sequence < 1 or sequence in events:
                raise ValueError(f"{path.name} 第 {number} 行序号无效或重复")
            events[sequence] = event
    if not events:
        raise ValueError(f"{path.name} 没有事件")
    return events


def event_time(event: dict) -> tuple[str | None, str | None]:
    for field in ("timestamp", "recorded_at"):
        value = event.get(field)
        if isinstance(value, str) and value.strip():
            try:
                datetime.fromisoformat(value.replace("Z", "+00:00"))
            except ValueError:
                continue
            return value, field
    return None, None


def compare_events(source: dict, exported: dict) -> dict:
    common = source.keys() & exported.keys()
    changed = []
    for sequence in sorted(common):
        original, copy = source[sequence], exported[sequence]
        original_fields = {key: copy[key] for key in original if key in copy}
        if json.dumps(original, sort_keys=True) != json.dumps(original_fields, sort_keys=True):
            changed.append(sequence)
    return {
        "missing": sorted(source.keys() - exported.keys()),
        "extra": sorted(exported.keys() - source.keys()),
        "changed": changed,
        "blank_timestamps": sum(not row.get("timestamp") for row in exported.values()),
    }


def review(directory: Path) -> dict:
    transcript = directory / "transcript.jsonl"
    timeline = directory / "timeline.jsonl"
    sources = [transcript]
    if timeline.exists():
        sources.append(timeline)
    fingerprints = {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in sources}
    rows = read_events(transcript)
    comparison = compare_events(rows, read_events(timeline)) if timeline in sources else None
    index = []
    for sequence, row in sorted(rows.items()):
        timestamp, field = event_time(row)
        index.append({
            "sequence": sequence,
            "timestamp": timestamp,
            "time_source": field,
            "clipped": bool(CLIPPED.search(json.dumps(row, ensure_ascii=False))),
        })
    if timeline.exists() != (timeline in sources) or any(
        hashlib.sha256(p.read_bytes()).hexdigest() != fingerprints[p.name] for p in sources
    ):
        raise ValueError("读取时源文件发生变化，请在写入结束后重新核对")
    return {
        "schema_version": 1,
        "sha256": fingerprints,
        "events": len(index),
        "sequence_gaps": max(rows) - len(rows),
        "missing_time": sum(item["timestamp"] is None for item in index),
        "clipped_events": sum(item["clipped"] for item in index),
        "comparison": comparison,
        "index": index,
    }


def summary(result: dict) -> str:
    comparison = result["comparison"]
    if comparison is None:
        transfer = "缺少 timeline.jsonl，无法核对转存结果"
    else:
        transfer = (
            f"缺少 {len(comparison['missing'])} 条，多出 {len(comparison['extra'])} 条，"
            f"原有字段发生变化 {len(comparison['changed'])} 条。"
            f"时间线中有 {comparison['blank_timestamps']} 条 timestamp 为空。"
        )
    time_count = result["events"] - result["missing_time"]
    recovered = sum(item["time_source"] == "recorded_at" for item in result["index"])
    return (
        "# 运行记录完整性复盘\n\n"
        f"共 {result['events']} 条事件，缺少 {result['sequence_gaps']} 个序号。"
        f"原文中有 **{result['clipped_events']} 条**事件带有截断标记。\n\n"
        f"**时间线与原始记录对照**　{transfer}\n\n"
        f"**时间索引**　{time_count} 条事件有可用时间，其中 {recovered} 条取自 recorded_at。"
        "优先使用 timestamp，缺失或无效时采用 recorded_at。"
        "无法确定的时间保留为空。索引保留原序号、时间来源和截断标记。\n\n"
        "**阅读范围**　转存一致只表明原有字段得到了保留。"
        "截断部分仍然缺失。记录中的结论沿用原作者的判断，独立复核状态未知。\n\n"
        "[时间索引与源文件摘要](archive-review.json) · [原始记录](transcript.jsonl)\n"
    )


def write_file(path: Path, text: str) -> None:
    file = NamedTemporaryFile("w", encoding="utf-8", dir=path.parent, delete=False)
    temporary = Path(file.name)
    try:
        with file:
            file.write(text)
        temporary.replace(path)
    finally:
        temporary.unlink(missing_ok=True)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path, help="已归档的运行目录")
    directory = parser.parse_args().directory
    try:
        result = review(directory)
        write_file(directory / "archive-review.json", json.dumps(result, indent=2) + "\n")
        write_file(directory / "archive-review.md", summary(result))
    except (OSError, ValueError) as exc:
        parser.error(str(exc))
    print(directory / "archive-review.md")


if __name__ == "__main__":
    main()
