#!/usr/bin/env python3
"""
Output formatters for Ship Integrity Gate (v1):
  - text     : Human-readable terminal output (RSI-compatible layout)
  - json     : Machine-readable JSON payload
  - markdown : GitHub Step Summary / PR comment table
  - github   : Native GitHub Actions workflow commands (::error / ::warning / ::notice)
"""

from __future__ import annotations

import json
from typing import Any


def _escape_gh_value(text: str) -> str:
    return text.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def format_report_text(report: dict[str, Any]) -> str:
    checks = report["checks"]
    cve = checks["dependency_cves"]
    sec = checks["secrets"]
    assets = checks["public_assets"]
    n1 = checks["db_n_plus_one"]
    lcp = checks["ui_lcp_advisory"]

    mode_tag = "DIFF-ONLY" if report.get("diff_only") else "FULL"
    lines: list[str] = [f"=== [SHIP INTEGRITY GATE v1 | {mode_tag}] ==="]

    lines.append(f"1. Dependency CVEs : [{cve['status']}] {cve['message']}")

    if sec["status"] == "SKIP":
        lines.append(f"2. Secret Shield   : [SKIP] {sec['message']}")
    elif sec["items"]:
        lines.append(
            f"2. Secret Shield   : [{sec['status']}] {sec['count']} potential secret(s) detected:"
        )
        for item in sec["items"][:10]:
            lines.append(
                f"   - {item['file']}:{item['line']} ({item['type']})"
            )
    else:
        lines.append("2. Secret Shield   : [OK] 0 exposed secrets or tracked .env files.")

    if assets["status"] == "SKIP":
        lines.append(f"3. Public Assets   : [SKIP] {assets['message']}")
    elif assets["items"]:
        lines.append(
            f"3. Public Assets   : [{assets['status']}] {assets['count']} oversized asset(s) (> {assets['threshold_kb']} KB):"
        )
        for item in assets["items"][:10]:
            lines.append(f"   - {item['file']} ({item['size_kb']} KB)")
    else:
        lines.append(
            f"3. Public Assets   : [OK] 0 oversized static assets (> {assets['threshold_kb']} KB) in public/."
        )

    if n1["status"] == "SKIP":
        lines.append(f"4. DB N+1 Guard    : [SKIP] {n1['message']}")
    elif n1["items"]:
        lines.append(
            f"4. DB N+1 Guard    : [{n1['status']}] {n1['count']} potential awaited DB query inside loop:"
        )
        for hit in n1["items"][:10]:
            lines.append(f"   - {hit['file']}:{hit['line']} -> {hit['sample']}")
    else:
        lines.append(
            "4. DB N+1 Guard    : [OK] 0 obvious N+1 DB loop patterns detected in src/."
        )

    if lcp["status"] == "SKIP":
        lines.append(f"5. UI LCP Check    : [SKIP] {lcp['message']}")
    elif lcp["pages"]:
        lines.append(
            f"5. UI LCP Check    : [{lcp['status']}] {lcp['count']} modified UI page(s) -> run DevTools/LCP check before final commit:"
        )
        for page in lcp["pages"][:8]:
            lines.append(f"   - {page}")
    else:
        lines.append(
            "5. UI LCP Check    : [OK] No modified UI page files pending LCP review."
        )

    lines.append("-" * 52)
    verdict = "PASS" if report["passed"] else "FAIL"
    lines.append(f"[{verdict}] Ship Integrity Gate complete.")
    return "\n".join(lines)


def format_report_json(report: dict[str, Any]) -> str:
    return json.dumps(report, indent=2)


def format_report_markdown(report: dict[str, Any]) -> str:
    checks = report["checks"]
    cve = checks["dependency_cves"]
    sec = checks["secrets"]
    assets = checks["public_assets"]
    n1 = checks["db_n_plus_one"]
    lcp = checks["ui_lcp_advisory"]

    verdict = "PASS" if report["passed"] else "FAIL"
    scope = "diff-only" if report.get("diff_only") else "full-repo"
    lines = [
        f"## Ship Integrity Gate — **{verdict}** (`{scope}`)",
        "",
        "| Check | Status | Details |",
        "| :--- | :---: | :--- |",
        f"| 1. Dependency CVEs | `{cve['status']}` | {cve['message']} |",
        f"| 2. Secret Shield | `{sec['status']}` | {sec['count']} finding(s) |",
        f"| 3. Public Assets (> {assets['threshold_kb']} KB) | `{assets['status']}` | {assets['count']} oversized asset(s) |",
        f"| 4. DB N+1 Guard | `{n1['status']}` | {n1['count']} finding(s) |",
        f"| 5. UI LCP Check | `{lcp['status']}` | {lcp['count']} modified page(s) |",
    ]

    if sec["items"]:
        lines.extend(["", "### Secret Findings"])
        for item in sec["items"][:10]:
            lines.append(f"- `{item['file']}:{item['line']}` — {item['type']}")
    if assets["items"]:
        lines.extend(["", "### Oversized Public Assets"])
        for item in assets["items"][:10]:
            lines.append(f"- `{item['file']}` ({item['size_kb']} KB)")
    if n1["items"]:
        lines.extend(["", "### Potential DB N+1 Loops"])
        for hit in n1["items"][:10]:
            lines.append(f"- `{hit['file']}:{hit['line']}` — `{hit['sample']}`")
    if lcp["pages"]:
        lines.extend(["", "### Modified UI Pages (LCP Advisory)"])
        for page in lcp["pages"][:10]:
            lines.append(f"- `{page}`")

    return "\n".join(lines)


def format_report_github(report: dict[str, Any]) -> str:
    checks = report["checks"]
    cve = checks["dependency_cves"]
    sec = checks["secrets"]
    assets = checks["public_assets"]
    n1 = checks["db_n_plus_one"]
    lcp = checks["ui_lcp_advisory"]

    lines: list[str] = []

    if cve["status"] == "FAIL":
        lines.append(
            f"::error title=Dependency CVEs::{_escape_gh_value(cve['message'])}"
        )
    elif cve["status"] == "WARN":
        lines.append(
            f"::warning title=Dependency CVEs::{_escape_gh_value(cve['message'])}"
        )

    sec_level = "error" if sec["status"] == "FAIL" else "warning"
    for item in sec["items"]:
        msg = _escape_gh_value(f"Potential secret detected: {item['type']}")
        lines.append(
            f"::{sec_level} file={item['file']},line={item['line']},title=Secret Shield::{msg}"
        )

    asset_level = "error" if assets["status"] == "FAIL" else "warning"
    for item in assets["items"]:
        msg = _escape_gh_value(
            f"Oversized public asset ({item['size_kb']} KB > {assets['threshold_kb']} KB)"
        )
        lines.append(
            f"::{asset_level} file={item['file']},title=Oversized Public Asset::{msg}"
        )

    n1_level = "error" if n1["status"] == "FAIL" else "warning"
    for hit in n1["items"]:
        msg = _escape_gh_value(
            f"Potential awaited DB query inside loop: {hit['sample']}"
        )
        lines.append(
            f"::{n1_level} file={hit['file']},line={hit['line']},title=DB N+1 Guard::{msg}"
        )

    for page in lcp["pages"]:
        msg = _escape_gh_value("Modified UI page — verify LCP before final release")
        lines.append(
            f"::notice file={page},title=UI LCP Check::{msg}"
        )

    verdict = "PASS" if report["passed"] else "FAIL"
    lines.append(f"::notice title=Ship Integrity Gate::[{verdict}] Gate complete.")
    return "\n".join(lines)


def render_report(report: dict[str, Any], output_format: str) -> str:
    if output_format == "json":
        return format_report_json(report)
    if output_format == "markdown":
        return format_report_markdown(report)
    if output_format == "github":
        return format_report_github(report)
    return format_report_text(report)
