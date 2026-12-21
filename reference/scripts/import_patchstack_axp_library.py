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

"""Import public positive-AXP Patchstack report snapshots into a reviewable JSONL library.

The library is a historical precedent index, not an acceptance oracle. Each
import is retained as an observation so later VDP-label or AXP changes do not
overwrite earlier snapshots.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
from datetime import date
from pathlib import Path
from typing import Any


LIBRARY_DIR = Path(__file__).resolve().parents[1] / "data" / "patchstack_points_library"
MANIFEST_PATH = LIBRARY_DIR / "manifest.json"
CASES_PATH = LIBRARY_DIR / "cases.jsonl"

TYPE_MAP = {
    "cross site scripting (xss)": "xss",
    "broken access control": "bac_idor",
    "cross site request forgery (csrf)": "csrf",
    "php object injection": "php_object_injection",
    "privilege escalation": "privilege_escalation",
    "sql injection": "sqli",
    "arbitrary file deletion": "arbitrary_delete",
    "local file inclusion": "lfi_rfi",
    "denial of service attack": "dos",
    "server side request forgery (ssrf)": "ssrf",
    "arbitrary file download": "arbitrary_download",
    "remote code execution (rce)": "rce_code_execution",
    "arbitrary code execution": "rce_code_execution",
    "settings change": "arbitrary_settings_change",
    "arbitrary file upload": "arbitrary_upload",
}

ROLE_MAP = {
    "unauthenticated": "unauthenticated",
    "subscriber": "subscriber",
    "customer": "customer",
    "contributor": "contributor",
}


def _bool(value: str) -> bool:
    return str(value or "").strip().lower() == "true"


def _number(value: str) -> float | None:
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def _vdp_status(row: dict[str, str]) -> str:
    if _bool(row.get("active_vdp_badge", "")):
        return "active_vdp"
    if _bool(row.get("no_vdp_badge", "")):
        return "no_vdp"
    return "unknown"


def _case_id(url: str) -> str:
    return hashlib.sha256(url.encode("utf-8", "replace")).hexdigest()[:20]


def _file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _snapshot_observation(
    row: dict[str, str],
    *,
    snapshot_id: str,
    leaderboard_snapshot_date: str,
    observed_at: str,
) -> dict[str, Any]:
    raw_class = (row.get("classification") or row.get("vulnerability_type") or "").strip()
    raw_role = (row.get("detail_privilege") or row.get("source_privilege") or "").strip()
    return {
        "snapshot_id": snapshot_id,
        "leaderboard_snapshot_date": leaderboard_snapshot_date,
        "observed_at": observed_at,
        "report_month": (row.get("month") or "").strip(),
        "report_axp": _number(row.get("report_AXP", "")),
        "http_status": int(row.get("http_status") or 0),
        "observed_vdp_status": _vdp_status(row),
        "raw_vulnerability_type": raw_class,
        "normalized_vulnerability_class": TYPE_MAP.get(raw_class.casefold(), "unmapped"),
        "required_privilege_raw": raw_role,
        "required_privilege": ROLE_MAP.get(raw_role.casefold(), "unknown"),
        "cvss_base_score": _number(row.get("cvss") or row.get("source_severity") or ""),
        "cvss_vector": (row.get("cvss_vector") or "").strip(),
        "priority_badge": (row.get("priority_badge") or "").strip(),
        "vulnerability_published_date": (row.get("published") or "").strip(),
        "vulnerable_versions": (row.get("vulnerable_versions") or "").strip(),
        "patched_in": (row.get("patched_in") or "").strip(),
        "public_poc_available": _bool(row.get("has_public_poc", "")),
        "case_specific_detail_available": _bool(row.get("has_case_specific_detail", "")),
    }


def _read_existing() -> tuple[dict[str, dict[str, Any]], dict[str, Any]]:
    manifest: dict[str, Any] = {}
    cases: dict[str, dict[str, Any]] = {}
    if MANIFEST_PATH.exists():
        manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    if CASES_PATH.exists():
        with CASES_PATH.open(encoding="utf-8") as handle:
            for line_number, line in enumerate(handle, 1):
                if not line.strip():
                    continue
                item = json.loads(line)
                if not isinstance(item, dict) or not item.get("case_id"):
                    raise ValueError(f"Invalid case record at JSONL line {line_number}")
                cases[str(item["case_id"])] = item
    return cases, manifest


def import_snapshot(
    source_csv: Path,
    *,
    snapshot_id: str,
    leaderboard_snapshot_date: str,
    observed_at: str,
) -> dict[str, int]:
    cases, manifest = _read_existing()
    old_ids = set(cases)
    imported_rows = 0
    skipped_nonpositive = 0
    deduped_in_file: set[str] = set()

    with source_csv.open(newline="", encoding="utf-8-sig") as handle:
        for row in csv.DictReader(handle):
            imported_rows += 1
            url = (row.get("canonical_url") or row.get("url") or "").strip()
            axp = _number(row.get("report_AXP", ""))
            if not url or axp is None or axp <= 0:
                skipped_nonpositive += 1
                continue

            case_id = _case_id(url)
            case = cases.setdefault(
                case_id,
                {
                    "case_id": case_id,
                    "url": url,
                    "plugin": (row.get("plugin") or "").strip(),
                    "observations": [],
                },
            )
            case["plugin"] = case["plugin"] or (row.get("plugin") or "").strip()
            observation = _snapshot_observation(
                row,
                snapshot_id=snapshot_id,
                leaderboard_snapshot_date=leaderboard_snapshot_date,
                observed_at=observed_at,
            )
            case["observations"] = [
                item for item in case.get("observations", [])
                if item.get("snapshot_id") != snapshot_id
            ]
            case["observations"].append(observation)
            deduped_in_file.add(case_id)

    snapshots = list(manifest.get("snapshots", []))
    prior_snapshot_ids = {str(item.get("snapshot_id", "")) for item in snapshots}
    snapshot_record = {
        "snapshot_id": snapshot_id,
        "leaderboard_snapshot_date": leaderboard_snapshot_date,
        "details_observed_at": observed_at,
        "source_file_name": source_csv.name,
        "source_sha256": _file_sha256(source_csv),
        "filter": "report_AXP > 0",
        "input_rows": imported_rows,
        "positive_axp_unique_reports": len(deduped_in_file),
        "skipped_missing_or_nonpositive_axp": skipped_nonpositive,
    }
    snapshots = [item for item in snapshots if item.get("snapshot_id") != snapshot_id]
    snapshots.append(snapshot_record)
    snapshots.sort(key=lambda item: (item.get("leaderboard_snapshot_date", ""), item.get("snapshot_id", "")))

    manifest.update({
        "library_name": "Patchstack 积分漏洞库",
        "schema_version": 1,
        "library_revision": int(manifest.get("library_revision", 0)) + (snapshot_id not in prior_snapshot_ids),
        "taxonomy_mapping_version": "wp-mantis-patchstack-types-v1",
        "case_count": len(cases),
        "snapshots": snapshots,
        "matching_contract": {
            "positive_axp_only": True,
            "vdp_semantics": "VDP status is a details-page observation at observed_at, not submission-time program proof.",
            "acceptance_semantics": "Similar cases are historical precedent signals only; they never modify current-rule eligibility, triage, or submission gates.",
            "primary_match_dimensions": ["normalized_vulnerability_class", "required_privilege"],
            "secondary_observation_dimension": "VDP badges are compared only as dated page snapshots when both sources and timestamps exist; they never establish submission-time route.",
        },
        "limitations": [
            "Only public reports with positive per-report AXP included in imported snapshots are indexed.",
            "Public details do not disclose private PoCs or Patchstack triage decisions.",
            "VDP badges reflect the details-page state when observed, not necessarily the report-submission state.",
            "Unmapped public vulnerability labels are retained but excluded from normalized exact-type matches.",
            "Presence of a similar positive-AXP case does not imply current eligibility or predict acceptance.",
        ],
    })

    LIBRARY_DIR.mkdir(parents=True, exist_ok=True)
    with CASES_PATH.open("w", encoding="utf-8", newline="\n") as handle:
        for case_id in sorted(cases):
            handle.write(json.dumps(cases[case_id], ensure_ascii=False, sort_keys=True) + "\n")
    manifest["cases_sha256"] = _file_sha256(CASES_PATH)
    MANIFEST_PATH.write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    return {
        "input_rows": imported_rows,
        "positive_unique_reports": len(deduped_in_file),
        "new_cases": len(set(cases) - old_ids),
        "library_cases": len(cases),
        "skipped": skipped_nonpositive,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source_csv", type=Path, help="CSV export with per-report AXP and detail-page fields")
    parser.add_argument("--snapshot-id", required=True, help="Stable unique identifier for this imported leaderboard snapshot")
    parser.add_argument("--leaderboard-snapshot-date", required=True, help="Date of leaderboard data, YYYY-MM-DD")
    parser.add_argument("--observed-at", required=True, help="Date VDP/detail-page fields were collected, YYYY-MM-DD")
    args = parser.parse_args()
    date.fromisoformat(args.leaderboard_snapshot_date)
    date.fromisoformat(args.observed_at)
    result = import_snapshot(
        args.source_csv,
        snapshot_id=args.snapshot_id,
        leaderboard_snapshot_date=args.leaderboard_snapshot_date,
        observed_at=args.observed_at,
    )
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
