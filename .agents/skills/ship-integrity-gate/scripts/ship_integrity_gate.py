#!/usr/bin/env python3
"""
Ship Integrity Gate (v1.0.0) - Standalone Security & Performance Gate
---------------------------------------------------------------------
Modular, zero-dependency Python CLI implementing 5 pre-release checks:
  1. Production Dependency CVEs (pnpm / yarn v1 & Berry / npm / bun) — ALWAYS full-repo
  2. Secret & Tracked .env Shield (never bypassable by inline ignore)
  3. Oversized Public Assets (> maxAssetKb in public/)
  4. Brace-Aware Multi-ORM DB N+1 Query Guard (supports // ship-gate-ignore)
  5. Modified UI Pages LCP Advisory (src/app/**/page.{tsx,jsx} & app/**/page.{tsx,jsx})

Supports .shipgate.json, --diff-only (--base <ref>), --format {text,json,markdown,github},
--strict (fail-closed on any WARN), and --delegate-rsi for strict RSI compatibility.
"""

from __future__ import annotations

import argparse
import subprocess
import sys
from pathlib import Path
from typing import Any

# Ensure sibling modules resolve regardless of CWD
SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

# Ensure clean UTF-8 output on Windows consoles
if hasattr(sys.stdout, "reconfigure") and sys.stdout.encoding != "utf-8":
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

from gate_checks import (  # noqa: E402
    audit_heavy_public_assets,
    audit_n_plus_one_queries,
    audit_secrets,
    detect_package_manager,
    is_ui_page_file,
    is_yarn_berry,
    run_dependency_cve_audit,
)
from gate_config import (  # noqa: E402
    DEFAULT_MAX_ASSET_KB,
    ConfigError,
    GateConfig,
    compile_posix_glob,
    get_diff_files_against_base,
    get_modified_workspace_files,
    is_path_ignored,
    load_gate_config,
)
from gate_formatters import render_report  # noqa: E402

GATE_VERSION = "1.0.0"
VALID_FORMATS = ("text", "json", "markdown", "github")


def _severity_to_status(severity: str, has_findings: bool) -> str:
    if severity == "off":
        return "SKIP"
    if not has_findings:
        return "OK"
    return severity.upper()


def _status_fails(status: str, strict: bool) -> bool:
    if status == "FAIL":
        return True
    if strict and status == "WARN":
        return True
    return False


def run_ship_integrity_gate(
    root_dir: Path,
    *,
    max_asset_kb: int | None = None,
    strict: bool = False,
    skip_cve: bool = False,
    diff_only: bool = False,
    base_ref: str | None = None,
    config_file: str | None = None,
    output_format: str = "text",
    json_output: bool = False,
    emit_output: bool = True,
) -> dict[str, Any]:
    """Executes all configured Ship Integrity Gate checks and returns the structured report."""
    cfg: GateConfig = load_gate_config(root_dir, explicit_config=config_file)
    effective_max_kb = (
        max_asset_kb if max_asset_kb is not None else cfg.max_asset_kb
    )
    if effective_max_kb < 1:
        raise ValueError("max_asset_kb must be >= 1")

    compiled_ignores = [compile_posix_glob(p) for p in cfg.ignore_paths]
    changed_files = (
        get_diff_files_against_base(root_dir, base_ref)
        if base_ref
        else get_modified_workspace_files(root_dir)
    )
    diff_filter: set[str] | None = set(changed_files) if diff_only else None

    # 1. Dependency CVEs (NEVER filtered by --diff-only)
    cve_rule = cfg.rules.get("cves", "fail")
    if cve_rule == "off":
        cve_status, cve_msg = ("SKIP", "Disabled in .shipgate.json (rules.cves = off).")
    else:
        raw_status, cve_msg = run_dependency_cve_audit(root_dir, skip_cve=skip_cve)
        if raw_status == "FAIL" and cve_rule in ("warn", "info"):
            cve_status = cve_rule.upper()
        else:
            cve_status = raw_status

    # 2. Secret Shield
    sec_rule = cfg.rules.get("secrets", "fail")
    if sec_rule == "off":
        secret_hits: list[dict[str, Any]] = []
        sec_status = "SKIP"
        sec_msg = "Disabled in .shipgate.json (rules.secrets = off)."
    else:
        secret_hits = audit_secrets(root_dir, compiled_ignores, diff_files=diff_filter)
        sec_status = _severity_to_status(sec_rule, bool(secret_hits))
        sec_msg = (
            f"{len(secret_hits)} potential secret(s) detected."
            if secret_hits
            else "0 exposed secrets or tracked .env files."
        )

    # 3. Public Assets
    asset_rule = cfg.rules.get("publicAssets", "warn")
    if asset_rule == "off":
        heavy_assets: list[dict[str, Any]] = []
        asset_status = "SKIP"
        asset_msg = "Disabled in .shipgate.json (rules.publicAssets = off)."
    else:
        heavy_assets = audit_heavy_public_assets(
            root_dir,
            max_asset_kb=effective_max_kb,
            ignore_patterns=compiled_ignores,
            diff_files=diff_filter,
        )
        asset_status = _severity_to_status(asset_rule, bool(heavy_assets))
        asset_msg = (
            f"{len(heavy_assets)} oversized asset(s) (> {effective_max_kb} KB)."
            if heavy_assets
            else f"0 oversized static assets (> {effective_max_kb} KB)."
        )

    # 4. DB N+1 Guard
    n1_rule = cfg.rules.get("dbNPlusOne", "warn")
    if n1_rule == "off":
        n1_hits: list[dict[str, Any]] = []
        n1_status = "SKIP"
        n1_msg = "Disabled in .shipgate.json (rules.dbNPlusOne = off)."
    else:
        n1_hits = audit_n_plus_one_queries(
            root_dir,
            ignore_patterns=compiled_ignores,
            diff_files=diff_filter,
        )
        n1_status = _severity_to_status(n1_rule, bool(n1_hits))
        n1_msg = (
            f"{len(n1_hits)} potential awaited DB query inside loop."
            if n1_hits
            else "0 obvious N+1 DB loop patterns detected."
        )

    # 5. UI LCP Advisory
    lcp_rule = cfg.rules.get("uiLcp", "info")
    if lcp_rule == "off":
        ui_pages: list[str] = []
        lcp_status = "SKIP"
        lcp_msg = "Disabled in .shipgate.json (rules.uiLcp = off)."
    else:
        ui_pages = [
            f
            for f in changed_files
            if is_ui_page_file(f) and not is_path_ignored(f, compiled_ignores)
        ]
        lcp_status = _severity_to_status(lcp_rule, bool(ui_pages))
        lcp_msg = (
            f"{len(ui_pages)} modified UI page(s) pending LCP review."
            if ui_pages
            else "No modified UI page files pending LCP review."
        )

    statuses = (cve_status, sec_status, asset_status, n1_status, lcp_status)
    passed = not any(_status_fails(st, strict) for st in statuses)

    report: dict[str, Any] = {
        "gate": "ship-integrity-gate",
        "version": GATE_VERSION,
        "passed": passed,
        "strict": strict,
        "diff_only": diff_only,
        "base_ref": base_ref,
        "config_path": cfg.config_path,
        "root": str(root_dir),
        "checks": {
            "dependency_cves": {"status": cve_status, "message": cve_msg},
            "secrets": {
                "status": sec_status,
                "message": sec_msg,
                "count": len(secret_hits),
                "items": secret_hits,
            },
            "public_assets": {
                "status": asset_status,
                "message": asset_msg,
                "threshold_kb": effective_max_kb,
                "count": len(heavy_assets),
                "items": heavy_assets,
            },
            "db_n_plus_one": {
                "status": n1_status,
                "message": n1_msg,
                "count": len(n1_hits),
                "items": n1_hits,
            },
            "ui_lcp_advisory": {
                "status": lcp_status,
                "message": lcp_msg,
                "count": len(ui_pages),
                "pages": ui_pages,
            },
        },
    }

    resolved_format = "json" if json_output else output_format
    if emit_output:
        print(render_report(report, resolved_format))
    return report


# Backwards-compatible alias for callers migrating from sprint-end-gate
run_sprint_gate = run_ship_integrity_gate


def try_delegate_to_rsi(root_dir: Path) -> int | None:
    """Delegates to evals/rsi_orchestrator.py --sprint-gate if present."""
    rsi_script = root_dir / "evals" / "rsi_orchestrator.py"
    if not rsi_script.is_file():
        return None
    res = subprocess.run(
        [sys.executable, str(rsi_script), "--sprint-gate"],
        cwd=str(root_dir),
        shell=False,
    )
    return res.returncode


def _positive_int(raw_value: str) -> int:
    """Argparse validator ensuring strictly positive integers (>= 1)."""
    try:
        parsed = int(raw_value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(
            f"invalid integer value: {raw_value!r}"
        ) from exc
    if parsed < 1:
        raise argparse.ArgumentTypeError("must be an integer >= 1")
    return parsed


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Ship Integrity Gate (v1) - Standalone Security & Performance Gate"
    )
    parser.add_argument(
        "--cwd",
        type=str,
        default=".",
        help="Target repository root directory (default: current directory)",
    )
    parser.add_argument(
        "--config",
        type=str,
        default=None,
        help="Path to custom .shipgate.json configuration file",
    )
    parser.add_argument(
        "--max-asset-kb",
        type=_positive_int,
        default=None,
        help=f"Override public/ asset size threshold in KB (>= 1, default: {DEFAULT_MAX_ASSET_KB})",
    )
    parser.add_argument(
        "--diff-only",
        action="store_true",
        help="Filter Secrets, Public Assets, N+1, and LCP to changed Git files (CVEs always run full-repo)",
    )
    parser.add_argument(
        "--base",
        type=str,
        default=None,
        help="Git base ref for --diff-only (e.g. origin/main); implies --diff-only",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Fail-closed: exit 1 on ANY warning (including CVE WARN/offline, oversized assets, or N+1)",
    )
    parser.add_argument(
        "--skip-cve",
        action="store_true",
        help="Skip package manager dependency CVE audit",
    )
    parser.add_argument(
        "--format",
        choices=VALID_FORMATS,
        default=None,
        help="Output format: text (default), json, markdown, or github",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Backwards-compatible alias for --format json",
    )
    parser.add_argument(
        "--delegate-rsi",
        action="store_true",
        help="Delegate to evals/rsi_orchestrator.py --sprint-gate if present (exclusive with standalone flags)",
    )
    args = parser.parse_args(argv)

    root_dir = Path(args.cwd).resolve()
    if not root_dir.is_dir():
        print(f"[ERROR] Target directory does not exist: {root_dir}", file=sys.stderr)
        return 2

    if args.json and args.format is not None and args.format != "json":
        print(
            f"[ERROR] --json conflicts with --format {args.format}",
            file=sys.stderr,
        )
        return 2

    effective_format = "json" if args.json else (args.format or "text")
    effective_diff_only = bool(args.diff_only or args.base)

    if args.delegate_rsi:
        incompatible: list[str] = []
        if args.json or (args.format is not None and args.format != "text"):
            incompatible.append("--format/--json")
        if args.strict:
            incompatible.append("--strict")
        if args.skip_cve:
            incompatible.append("--skip-cve")
        if args.max_asset_kb is not None:
            incompatible.append("--max-asset-kb")
        if effective_diff_only:
            incompatible.append("--diff-only/--base")
        if args.config is not None:
            incompatible.append("--config")
        if incompatible:
            flags = ", ".join(incompatible)
            print(
                f"[ERROR] --delegate-rsi cannot be combined with standalone flag(s): {flags}",
                file=sys.stderr,
            )
            return 2

        delegated_code = try_delegate_to_rsi(root_dir)
        if delegated_code is not None:
            return delegated_code

    try:
        report = run_ship_integrity_gate(
            root_dir,
            max_asset_kb=args.max_asset_kb,
            strict=args.strict,
            skip_cve=args.skip_cve,
            diff_only=effective_diff_only,
            base_ref=args.base,
            config_file=args.config,
            output_format=effective_format,
        )
    except (ConfigError, ValueError) as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 2

    return 0 if report["passed"] else 1


__all__ = [
    "ConfigError",
    "DEFAULT_MAX_ASSET_KB",
    "GATE_VERSION",
    "audit_heavy_public_assets",
    "audit_n_plus_one_queries",
    "audit_secrets",
    "compile_posix_glob",
    "detect_package_manager",
    "get_diff_files_against_base",
    "get_modified_workspace_files",
    "is_ui_page_file",
    "is_yarn_berry",
    "load_gate_config",
    "main",
    "run_dependency_cve_audit",
    "run_ship_integrity_gate",
    "run_sprint_gate",
    "try_delegate_to_rsi",
]


if __name__ == "__main__":
    raise SystemExit(main())
