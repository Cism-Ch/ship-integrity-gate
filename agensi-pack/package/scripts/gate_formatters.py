#!/usr/bin/env python3
"""
Output formatters for Ship Integrity Gate (v2):
  - text     : Human-readable terminal output (backwards-compatible layout)
  - json     : Machine-readable JSON payload
  - markdown : GitHub Step Summary / PR comment table
  - github   : Native GitHub Actions workflow commands (::error / ::warning / ::notice)
  - sarif    : SARIF 2.1.0 report for GitHub Code Scanning (zero raw secret snippets)
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from gate_config import normalize_rel_posix  # noqa: E402

SARIF_SCHEMA_URI = "https://json.schemastore.org/sarif-2.1.0.json"

SARIF_RULES: list[dict[str, Any]] = [
    {
        "id": "SIG001",
        "name": "DependencyCVEs",
        "shortDescription": {"text": "High or critical production dependency CVE"},
    },
    {
        "id": "SIG002",
        "name": "SecretShield",
        "shortDescription": {
            "text": "Exposed credential, high-entropy secret, or tracked .env file"
        },
    },
    {
        "id": "SIG003",
        "name": "OversizedPublicAsset",
        "shortDescription": {"text": "Oversized static media asset in public/"},
    },
    {
        "id": "SIG004",
        "name": "DatabaseNPlusOne",
        "shortDescription": {
            "text": "Sequential awaited database or I/O query inside loop"
        },
    },
    {
        "id": "SIG005",
        "name": "UiLcpAdvisory",
        "shortDescription": {
            "text": "Modified UI route or static LCP anti-pattern pending review"
        },
    },
    {
        "id": "SIG006",
        "name": "ServerSecurity",
        "shortDescription": {
            "text": "Client/server boundary leak, unguarded Server Action, or unverified webhook"
        },
    },
    {
        "id": "SIG007",
        "name": "DatabaseMigrations",
        "shortDescription": {
            "text": "Destructive SQL migration or Supabase table missing RLS"
        },
    },
    {
        "id": "SIG008",
        "name": "EnvSync",
        "shortDescription": {
            "text": "Undocumented or unvalidated environment variable in src/"
        },
    },
    {
        "id": "SIG009",
        "name": "RuntimeHardening",
        "shortDescription": {
            "text": "Runtime anti-pattern, missing HTTP security headers, unbounded DB pool, or WAF gap"
        },
    },
]


def _escape_gh_value(text: str) -> str:
    return text.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def _status_to_sarif_level(status: str) -> str:
    if status == "FAIL":
        return "error"
    if status == "WARN":
        return "warning"
    return "note"


def format_report_text(report: dict[str, Any]) -> str:
    checks = report["checks"]
    cve = checks["dependency_cves"]
    sec = checks["secrets"]
    assets = checks["public_assets"]
    n1 = checks["db_n_plus_one"]
    lcp = checks["ui_lcp_advisory"]
    srv = checks.get("server_security")
    mig = checks.get("db_migrations")
    env = checks.get("env_sync")
    hard = checks.get("runtime_hardening")

    if report.get("staged"):
        mode_tag = "STAGED"
    elif report.get("diff_only"):
        mode_tag = "DIFF-ONLY"
    else:
        mode_tag = "FULL"

    lines: list[str] = [f"=== [SHIP INTEGRITY GATE v2 | {mode_tag}] ==="]

    lines.append(f"1. Dependency CVEs : [{cve['status']}] {cve['message']}")

    if sec["status"] == "SKIP":
        lines.append(f"2. Secret Shield   : [SKIP] {sec['message']}")
    elif sec["items"]:
        lines.append(
            f"2. Secret Shield   : [{sec['status']}] {sec['count']} potential secret(s) detected:"
        )
        for item in sec["items"][:10]:
            lines.append(f"   - {item['file']}:{item['line']} ({item['type']})")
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
            f"4. DB N+1 Guard    : [{n1['status']}] {n1['count']} potential awaited DB/IO query inside loop:"
        )
        for hit in n1["items"][:10]:
            lines.append(f"   - {hit['file']}:{hit['line']} -> {hit['sample']}")
    else:
        lines.append(
            "4. DB N+1 Guard    : [OK] 0 obvious N+1 DB loop patterns detected in src/."
        )

    if lcp["status"] == "SKIP":
        lines.append(f"5. UI LCP Check    : [SKIP] {lcp['message']}")
    elif lcp["pages"] or lcp.get("hints"):
        lines.append(
            f"5. UI LCP Check    : [{lcp['status']}] {lcp['count']} modified UI page(s) -> run DevTools/LCP check before final commit:"
        )
        for page in lcp["pages"][:8]:
            lines.append(f"   - {page}")
        for hint in (lcp.get("hints") or [])[:8]:
            lines.append(
                f"   - [hint] {hint['file']}:{hint['line']} ({hint['rule']}) -> {hint['message']}"
            )
    else:
        lines.append(
            "5. UI LCP Check    : [OK] No modified UI page files pending LCP review."
        )

    if srv is not None:
        if srv["status"] == "SKIP":
            lines.append(f"6. Server Security : [SKIP] {srv['message']}")
        elif srv["items"]:
            lines.append(
                f"6. Server Security : [{srv['status']}] {srv['count']} server/webhook security issue(s):"
            )
            for item in srv["items"][:10]:
                lines.append(
                    f"   - {item['file']}:{item['line']} ({item['rule']}) -> {item['message']}"
                )
        else:
            lines.append(
                "6. Server Security : [OK] 0 boundary leaks, unguarded actions, or unverified webhooks."
            )

    if mig is not None:
        if mig["status"] == "SKIP":
            lines.append(f"7. DB Migrations   : [SKIP] {mig['message']}")
        elif mig["items"]:
            lines.append(
                f"7. DB Migrations   : [{mig['status']}] {mig['count']} migration/RLS hazard(s):"
            )
            for item in mig["items"][:10]:
                lines.append(
                    f"   - {item['file']}:{item['line']} ({item['rule']}) -> {item['message']}"
                )
        else:
            lines.append(
                "7. DB Migrations   : [OK] 0 destructive SQL statements or missing Supabase RLS."
            )

    if env is not None:
        if env["status"] == "SKIP":
            lines.append(f"8. Env Sync        : [SKIP] {env['message']}")
        elif env["items"]:
            lines.append(
                f"8. Env Sync        : [{env['status']}] {env['count']} undocumented env variable(s):"
            )
            for item in env["items"][:10]:
                lines.append(f"   - {item['file']}:{item['line']} -> {item['message']}")
        else:
            lines.append(
                "8. Env Sync        : [OK] All referenced env variables are documented."
            )

    if hard is not None:
        if hard["status"] == "SKIP":
            lines.append(f"9. Hardening       : [SKIP] {hard['message']}")
        elif hard["items"]:
            lines.append(
                f"9. Hardening       : [{hard['status']}] {hard['count']} runtime/header/WAF hardening issue(s):"
            )
            for item in hard["items"][:10]:
                lines.append(
                    f"   - {item['file']}:{item['line']} ({item['rule']}) -> {item['message']}"
                )
        else:
            lines.append(
                "9. Hardening       : [OK] 0 runtime anti-patterns, header gaps, or WAF/pool issues."
            )

    baseline_info = report.get("baseline")
    if isinstance(baseline_info, dict) and baseline_info.get("active"):
        b_msg = f"Baseline           : {baseline_info['suppressed_count']} finding(s) suppressed"
        if baseline_info.get("stale_count") is not None:
            b_msg += f", {baseline_info['stale_count']} stale entry(ies)"
        lines.append(b_msg)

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
    srv = checks.get("server_security", {"status": "SKIP", "count": 0, "items": []})
    mig = checks.get("db_migrations", {"status": "SKIP", "count": 0, "items": []})
    env = checks.get(
        "env_sync", {"status": "SKIP", "count": 0, "items": [], "message": "Skipped"}
    )
    hard = checks.get("runtime_hardening", {"status": "SKIP", "count": 0, "items": []})

    verdict = "PASS" if report["passed"] else "FAIL"
    if report.get("staged"):
        scope = "staged"
    elif report.get("diff_only"):
        scope = "diff-only"
    else:
        scope = "full-repo"

    lines = [
        f"## Ship Integrity Gate — **{verdict}** (`{scope}`)",
        "",
        "| Check | Status | Details |",
        "| :--- | :---: | :--- |",
        f"| 1. Dependency CVEs | `{cve['status']}` | {cve['message']} |",
        f"| 2. Secret Shield | `{sec['status']}` | {sec['count']} finding(s) |",
        f"| 3. Public Assets (> {assets['threshold_kb']} KB) | `{assets['status']}` | {assets['count']} oversized asset(s) |",
        f"| 4. DB N+1 Guard | `{n1['status']}` | {n1['count']} finding(s) |",
        f"| 5. UI LCP Check | `{lcp['status']}` | {lcp['count']} modified page(s), {len(lcp.get('hints') or [])} hint(s) |",
        f"| 6. Server Security | `{srv['status']}` | {srv['count']} finding(s) |",
        f"| 7. DB Migrations | `{mig['status']}` | {mig['count']} finding(s) |",
        f"| 8. Env Sync | `{env['status']}` | {env['message'] if env['status'] == 'SKIP' else str(env['count']) + ' finding(s)'} |",
        f"| 9. Hardening | `{hard['status']}` | {hard['count']} finding(s) |",
    ]

    baseline_info = report.get("baseline")
    if isinstance(baseline_info, dict) and baseline_info.get("active"):
        lines.extend(
            [
                "",
                f"> **Baseline**: `{baseline_info['suppressed_count']}` finding(s) suppressed"
                + (
                    f", `{baseline_info['stale_count']}` stale."
                    if baseline_info.get("stale_count") is not None
                    else "."
                ),
            ]
        )

    if sec["items"]:
        lines.extend(["", "### Secret Findings"])
        for item in sec["items"][:10]:
            lines.append(f"- `{item['file']}:{item['line']}` — {item['type']}")
    if assets["items"]:
        lines.extend(["", "### Oversized Public Assets"])
        for item in assets["items"][:10]:
            lines.append(f"- `{item['file']}` ({item['size_kb']} KB)")
    if n1["items"]:
        lines.extend(["", "### Potential DB / I/O N+1 Loops"])
        for hit in n1["items"][:10]:
            lines.append(f"- `{hit['file']}:{hit['line']}` — `{hit['sample']}`")
    if lcp["pages"] or lcp.get("hints"):
        lines.extend(["", "### Modified UI Pages (LCP Advisory)"])
        for page in lcp["pages"][:10]:
            lines.append(f"- `{page}`")
        for hint in (lcp.get("hints") or [])[:10]:
            lines.append(
                f"- `{hint['file']}:{hint['line']}` (`{hint['rule']}`) — {hint['message']}"
            )
    if srv["items"]:
        lines.extend(["", "### Server & Webhook Security"])
        for item in srv["items"][:10]:
            lines.append(
                f"- `{item['file']}:{item['line']}` (`{item['rule']}`) — {item['message']}"
            )
    if mig["items"]:
        lines.extend(["", "### Database Migrations & RLS"])
        for item in mig["items"][:10]:
            lines.append(
                f"- `{item['file']}:{item['line']}` (`{item['rule']}`) — {item['message']}"
            )
    if env["items"]:
        lines.extend(["", "### Environment Variable Sync"])
        for item in env["items"][:10]:
            lines.append(f"- `{item['file']}:{item['line']}` — {item['message']}")
    if hard["items"]:
        lines.extend(["", "### Runtime, Headers & Perimeter Hardening"])
        for item in hard["items"][:10]:
            lines.append(
                f"- `{item['file']}:{item['line']}` (`{item['rule']}`) — {item['message']}"
            )

    return "\n".join(lines)


def format_report_github(report: dict[str, Any]) -> str:
    checks = report["checks"]
    cve = checks["dependency_cves"]
    sec = checks["secrets"]
    assets = checks["public_assets"]
    n1 = checks["db_n_plus_one"]
    lcp = checks["ui_lcp_advisory"]
    srv = checks.get("server_security", {"status": "OK", "items": []})
    mig = checks.get("db_migrations", {"status": "OK", "items": []})
    env = checks.get("env_sync", {"status": "OK", "items": []})
    hard = checks.get("runtime_hardening", {"status": "OK", "items": []})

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
            f"Potential awaited DB/IO query inside loop: {hit['sample']}"
        )
        lines.append(
            f"::{n1_level} file={hit['file']},line={hit['line']},title=DB N+1 Guard::{msg}"
        )

    for page in lcp["pages"]:
        msg = _escape_gh_value("Modified UI page — verify LCP before final release")
        lines.append(f"::notice file={page},title=UI LCP Check::{msg}")
    for hint in lcp.get("hints") or []:
        lines.append(
            f"::notice file={hint['file']},line={hint['line']},title=UI LCP Hint::{_escape_gh_value(hint['message'])}"
        )

    srv_level = "error" if srv["status"] == "FAIL" else "warning"
    for item in srv["items"]:
        lines.append(
            f"::{srv_level} file={item['file']},line={item['line']},title=Server Security::{_escape_gh_value(item['message'])}"
        )

    mig_level = "error" if mig["status"] == "FAIL" else "warning"
    for item in mig["items"]:
        lines.append(
            f"::{mig_level} file={item['file']},line={item['line']},title=DB Migrations::{_escape_gh_value(item['message'])}"
        )

    env_level = "error" if env["status"] == "FAIL" else "warning"
    for item in env["items"]:
        lines.append(
            f"::{env_level} file={item['file']},line={item['line']},title=Env Sync::{_escape_gh_value(item['message'])}"
        )

    hard_level = "error" if hard["status"] == "FAIL" else "warning"
    for item in hard["items"]:
        lines.append(
            f"::{hard_level} file={item['file']},line={item['line']},title=Runtime Hardening::{_escape_gh_value(item['message'])}"
        )

    verdict = "PASS" if report["passed"] else "FAIL"
    lines.append(f"::notice title=Ship Integrity Gate::[{verdict}] Gate complete.")
    return "\n".join(lines)


def _make_sarif_result(
    rule_id: str, level: str, message: str, uri: str, start_line: int = 1
) -> dict[str, Any]:
    clean_uri = normalize_rel_posix(uri) or "package.json"
    safe_line = max(1, int(start_line))
    return {
        "ruleId": rule_id,
        "level": level,
        "message": {"text": message},
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": clean_uri},
                    "region": {"startLine": safe_line},
                }
            }
        ],
    }


def format_report_sarif(report: dict[str, Any]) -> str:
    """
    Formats the gate report as a SARIF 2.1.0 JSON document suitable for
    `github/codeql-action/upload-sarif`. Never includes raw secret snippets.
    """
    checks = report["checks"]
    results: list[dict[str, Any]] = []

    # 1. Dependency CVEs (SIG001)
    cve = checks["dependency_cves"]
    if cve["status"] in ("FAIL", "WARN"):
        cve_level = _status_to_sarif_level(cve["status"])
        cve_items = cve.get("items") or []
        fallback_lock = str(cve.get("lockfile") or "package.json")
        if cve_items:
            for v in cve_items:
                fix_part = f" (fix: >={v['fixed']})" if v.get("fixed") else ""
                msg = (
                    f"{v.get('id', 'CVE')}: {v.get('package', 'pkg')}@{v.get('version', '*')}"
                    f" [{v.get('severity', 'HIGH')}]{fix_part} — {v.get('summary') or cve['message']}"
                )
                results.append(
                    _make_sarif_result(
                        "SIG001",
                        cve_level,
                        msg,
                        str(v.get("lockfile") or fallback_lock),
                        1,
                    )
                )
        else:
            results.append(
                _make_sarif_result("SIG001", cve_level, cve["message"], fallback_lock, 1)
            )

    # 2. Secret Shield (SIG002) — strictly NO snippet/raw secret values!
    sec = checks["secrets"]
    if sec["status"] in ("FAIL", "WARN", "INFO"):
        sec_level = _status_to_sarif_level(sec["status"])
        for item in sec["items"]:
            results.append(
                _make_sarif_result(
                    "SIG002",
                    sec_level,
                    f"Potential secret detected: {item['type']}",
                    item["file"],
                    item.get("line", 1),
                )
            )

    # 3. Public Assets (SIG003)
    assets = checks["public_assets"]
    if assets["status"] in ("FAIL", "WARN", "INFO"):
        asset_level = _status_to_sarif_level(assets["status"])
        for item in assets["items"]:
            results.append(
                _make_sarif_result(
                    "SIG003",
                    asset_level,
                    f"Oversized public asset ({item['size_kb']} KB > {assets['threshold_kb']} KB)",
                    item["file"],
                    1,
                )
            )

    # 4. DB N+1 Guard (SIG004)
    n1 = checks["db_n_plus_one"]
    if n1["status"] in ("FAIL", "WARN", "INFO"):
        n1_level = _status_to_sarif_level(n1["status"])
        for hit in n1["items"]:
            results.append(
                _make_sarif_result(
                    "SIG004",
                    n1_level,
                    f"Sequential awaited DB/IO query inside loop: {hit['sample']}",
                    hit["file"],
                    hit.get("line", 1),
                )
            )

    # 5. UI LCP Advisory (SIG005)
    lcp = checks["ui_lcp_advisory"]
    if lcp["status"] in ("FAIL", "WARN", "INFO"):
        lcp_level = _status_to_sarif_level(lcp["status"])
        for page in lcp["pages"]:
            results.append(
                _make_sarif_result(
                    "SIG005",
                    lcp_level,
                    "Modified UI page — verify Largest Contentful Paint (LCP) before release.",
                    page,
                    1,
                )
            )
        for hint in lcp.get("hints") or []:
            results.append(
                _make_sarif_result(
                    "SIG005",
                    lcp_level,
                    hint["message"],
                    hint["file"],
                    hint.get("line", 1),
                )
            )

    # 6. Server Security (SIG006)
    srv = checks.get("server_security")
    if srv and srv["status"] in ("FAIL", "WARN", "INFO"):
        srv_level = _status_to_sarif_level(srv["status"])
        for item in srv["items"]:
            results.append(
                _make_sarif_result(
                    "SIG006",
                    srv_level,
                    item["message"],
                    item["file"],
                    item.get("line", 1),
                )
            )

    # 7. DB Migrations (SIG007)
    mig = checks.get("db_migrations")
    if mig and mig["status"] in ("FAIL", "WARN", "INFO"):
        mig_level = _status_to_sarif_level(mig["status"])
        for item in mig["items"]:
            results.append(
                _make_sarif_result(
                    "SIG007",
                    mig_level,
                    item["message"],
                    item["file"],
                    item.get("line", 1),
                )
            )

    # 8. Env Sync (SIG008)
    env = checks.get("env_sync")
    if env and env["status"] in ("FAIL", "WARN", "INFO"):
        env_level = _status_to_sarif_level(env["status"])
        for item in env["items"]:
            results.append(
                _make_sarif_result(
                    "SIG008",
                    env_level,
                    item["message"],
                    item["file"],
                    item.get("line", 1),
                )
            )

    # 9. Runtime Hardening (SIG009)
    hard = checks.get("runtime_hardening")
    if hard and hard["status"] in ("FAIL", "WARN", "INFO"):
        hard_level = _status_to_sarif_level(hard["status"])
        for item in hard["items"]:
            results.append(
                _make_sarif_result(
                    "SIG009",
                    hard_level,
                    item["message"],
                    item["file"],
                    item.get("line", 1),
                )
            )

    sarif_doc = {
        "$schema": SARIF_SCHEMA_URI,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Ship Integrity Gate",
                        "version": str(report.get("version", "2.0.0")),
                        "informationUri": "https://github.com/ship-integrity-gate",
                        "rules": SARIF_RULES,
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(sarif_doc, indent=2)


def render_report(report: dict[str, Any], output_format: str) -> str:
    if output_format == "json":
        return format_report_json(report)
    if output_format == "markdown":
        return format_report_markdown(report)
    if output_format == "github":
        return format_report_github(report)
    if output_format == "sarif":
        return format_report_sarif(report)
    return format_report_text(report)
