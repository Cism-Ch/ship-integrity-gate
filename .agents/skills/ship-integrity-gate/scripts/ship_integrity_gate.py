#!/usr/bin/env python3
"""
Ship Integrity Gate (v2.0.0) - Standalone Security & Performance Gate
---------------------------------------------------------------------
Modular, zero-dependency Python 3.10+ CLI implementing 8 pre-release checks:
  1. Hybrid Production Dependency CVEs (OSV.dev multi-ecosystem API + PM prod-only fallback)
  2. Secret & Tracked/Staged .env Shield (collection-time redaction + Shannon entropy)
  3. Oversized Public Assets (> maxAssetKb in public/)
  4. Stack-Based Multi-ORM & I/O N+1 Guard (Prisma, Drizzle, Supabase, Mongoose, fetch, Resend)
  5. Modified UI Pages LCP Advisory + Static Anti-Pattern Hints (raw <img>, force-dynamic)
  6. Server & Webhook Security ('use client' leaks, per-function 'use server' Auth + Zod, webhooks)
  7. Database Migrations & Supabase RLS Shield (destructive SQL + cross-migration RLS)
  8. Environment Variable Sync (process.env.* / env.* vs .env.example/.schema & src/env.ts)

Supports .shipgate.json, --diff-only (--base <ref>), --staged, --baseline / --write-baseline,
--format {text,json,markdown,github,sarif}, --init, --install-hook, --strict, and --delegate-rsi.
"""

from __future__ import annotations

import argparse
import io
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

# Ensure sibling modules resolve regardless of CWD or console_script invocation
SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

# Ensure clean UTF-8 output on Windows consoles
if isinstance(sys.stdout, io.TextIOWrapper) and sys.stdout.encoding != "utf-8":
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass
if isinstance(sys.stderr, io.TextIOWrapper) and sys.stderr.encoding != "utf-8":
    try:
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

from gate_baseline import (  # noqa: E402
    filter_findings_with_baseline,
    load_baseline_file,
    save_baseline_file,
)
from gate_checks import (  # noqa: E402
    audit_heavy_public_assets,
    audit_n_plus_one_queries,
    audit_secrets,
    audit_ui_lcp_pages,
    compute_shannon_entropy,
    detect_package_manager,
    detect_primary_lockfile,
    is_ui_page_file,
    is_yarn_berry,
    redact_secret_sample,
    run_dependency_cve_audit,
)
from gate_checks_fullstack import (  # noqa: E402
    audit_db_migrations,
    audit_env_sync,
    audit_server_security,
)
from gate_checks_hardening import audit_runtime_hardening  # noqa: E402
from gate_config import (  # noqa: E402
    ALLOWED_CVE_ENGINES,
    DEFAULT_MAX_ASSET_KB,
    ConfigError,
    GateConfig,
    RepoReader,
    compile_posix_glob,
    discover_workspace_roots,
    get_diff_files_against_base,
    get_modified_workspace_files,
    get_staged_files,
    is_path_ignored,
    load_gate_config,
)
from gate_formatters import render_report  # noqa: E402
from gate_osv import compute_cvss_v3_score  # noqa: E402
from gate_scaffold import run_init_config, run_install_hook  # noqa: E402

GATE_VERSION = "2.2.0"
VALID_FORMATS = ("text", "json", "markdown", "github", "sarif")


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


def _invoke_cve_audit_compat(
    root_dir: Path,
    *,
    skip_cve: bool,
    cve_engine: str,
    use_cache: bool,
    cve_details: dict[str, Any],
) -> tuple[str, str]:
    """
    Calls `run_dependency_cve_audit` while remaining 100% compatible with v1 unit
    tests that mock `sig.run_dependency_cve_audit` using a 1-arg or 2-arg callable.
    """
    try:
        return run_dependency_cve_audit(
            root_dir,
            skip_cve=skip_cve,
            cve_engine=cve_engine,
            use_cache=use_cache,
            detail_out=cve_details,
        )
    except TypeError:
        return run_dependency_cve_audit(root_dir, skip_cve=skip_cve)


def run_ship_integrity_gate(
    root_dir: Path,
    *,
    max_asset_kb: int | None = None,
    strict: bool = False,
    skip_cve: bool = False,
    no_cache: bool = False,
    diff_only: bool = False,
    base_ref: str | None = None,
    staged: bool = False,
    cve_engine: str | None = None,
    baseline_file: str | None = None,
    write_baseline: str | None = None,
    config_file: str | None = None,
    output_format: str = "text",
    json_output: bool = False,
    emit_output: bool = True,
) -> dict[str, Any]:
    """Executes all 8 configured Ship Integrity Gate checks in parallel and returns the report."""
    if staged and (diff_only or base_ref):
        raise ConfigError("--staged cannot be combined with --diff-only or --base.")

    cfg: GateConfig = load_gate_config(root_dir, explicit_config=config_file)
    effective_max_kb = (
        max_asset_kb if max_asset_kb is not None else cfg.max_asset_kb
    )
    if effective_max_kb < 1:
        raise ValueError("max_asset_kb must be >= 1")

    effective_cve_engine = cve_engine or cfg.cve_engine
    if effective_cve_engine not in ALLOWED_CVE_ENGINES:
        raise ConfigError(f"Invalid CVE engine: {effective_cve_engine!r}")

    compiled_ignores = [compile_posix_glob(p) for p in cfg.ignore_paths]
    workspace_roots = discover_workspace_roots(root_dir, cfg.workspaces or None)
    reader = RepoReader(root_dir, staged=staged)

    if staged:
        changed_files = reader.staged_changed_files
        diff_filter: set[str] | None = set(changed_files)
    else:
        changed_files = (
            get_diff_files_against_base(root_dir, base_ref)
            if base_ref
            else get_modified_workspace_files(root_dir)
        )
        diff_filter = set(changed_files) if diff_only else None

    effective_baseline_path = baseline_file or cfg.baseline_path
    remaining_quotas: dict[str, int] | None = None
    if effective_baseline_path and write_baseline is None:
        b_data = load_baseline_file(root_dir, effective_baseline_path)
        remaining_quotas = {
            fp: int(entry.get("count", 1))
            for fp, entry in b_data["entries"].items()
        }

    cve_rule = cfg.rules.get("cves", "fail")
    cve_details: dict[str, Any] = {
        "lockfile": detect_primary_lockfile(root_dir),
        "items": [],
    }

    # Run network/CLI CVE check concurrently with read-only static checks 2-8
    with ThreadPoolExecutor(max_workers=2) as pool:
        cve_future = (
            None
            if cve_rule == "off"
            else pool.submit(
                _invoke_cve_audit_compat,
                root_dir,
                skip_cve=skip_cve,
                cve_engine=effective_cve_engine,
                use_cache=not no_cache,
                cve_details=cve_details,
            )
        )

        # 2. Secret Shield (NEVER filtered by baseline)
        sec_rule = cfg.rules.get("secrets", "fail")
        if sec_rule == "off":
            secret_hits: list[dict[str, Any]] = []
        else:
            secret_hits = audit_secrets(
                root_dir,
                compiled_ignores,
                diff_files=diff_filter,
                reader=reader,
                entropy_threshold=cfg.entropy_threshold,
            )

        # 3. Public Assets
        asset_rule = cfg.rules.get("publicAssets", "warn")
        if asset_rule == "off":
            heavy_assets: list[dict[str, Any]] = []
        else:
            heavy_assets = audit_heavy_public_assets(
                root_dir,
                max_asset_kb=effective_max_kb,
                ignore_patterns=compiled_ignores,
                diff_files=diff_filter,
                reader=reader,
                workspace_roots=workspace_roots,
            )

        # 4. DB & I/O N+1 Guard
        n1_rule = cfg.rules.get("dbNPlusOne", "warn")
        if n1_rule == "off":
            n1_hits: list[dict[str, Any]] = []
        else:
            n1_hits = audit_n_plus_one_queries(
                root_dir,
                ignore_patterns=compiled_ignores,
                diff_files=diff_filter,
                reader=reader,
                workspace_roots=workspace_roots,
            )

        # 5. UI LCP Advisory + Static Anti-Patterns
        lcp_rule = cfg.rules.get("uiLcp", "info")
        if lcp_rule == "off":
            ui_pages: list[str] = []
            ui_hints: list[dict[str, Any]] = []
        else:
            ui_pages, ui_hints = audit_ui_lcp_pages(
                changed_files,
                compiled_ignores,
                reader=reader,
                workspace_roots=workspace_roots,
            )

        # 6. Server & Webhook Security
        srv_rule = cfg.rules.get("serverSecurity", "warn")
        if srv_rule == "off":
            srv_hits: list[dict[str, Any]] = []
        else:
            srv_hits = audit_server_security(
                root_dir,
                ignore_patterns=compiled_ignores,
                diff_files=diff_filter,
                reader=reader,
                workspace_roots=workspace_roots,
            )

        # 7. DB Migrations & Supabase RLS Shield
        mig_rule = cfg.rules.get("dbMigrations", "warn")
        if mig_rule == "off":
            mig_hits: list[dict[str, Any]] = []
        else:
            mig_hits = audit_db_migrations(
                root_dir,
                ignore_patterns=compiled_ignores,
                diff_files=diff_filter,
                reader=reader,
                workspace_roots=workspace_roots,
            )

        # 8. Env Sync
        env_rule = cfg.rules.get("envSync", "warn")
        env_skip_reason: str | None = None
        if env_rule == "off":
            env_hits: list[dict[str, Any]] = []
        else:
            env_skip_reason, env_hits = audit_env_sync(
                root_dir,
                ignore_patterns=compiled_ignores,
                diff_files=diff_filter,
                reader=reader,
                workspace_roots=workspace_roots,
            )

        # 9. Runtime, HTTP Headers, Pool & Perimeter Hardening
        hard_rule = cfg.rules.get("runtimeHardening", "warn")
        if hard_rule == "off":
            hard_hits: list[dict[str, Any]] = []
        else:
            hard_hits = audit_runtime_hardening(
                root_dir,
                ignore_patterns=compiled_ignores,
                diff_files=diff_filter,
                reader=reader,
                workspace_roots=workspace_roots,
            )

        # Collect 1. Dependency CVEs result
        if cve_future is None:
            cve_status, cve_msg = (
                "SKIP",
                "Disabled in .shipgate.json (rules.cves = off).",
            )
        else:
            raw_status, cve_msg = cve_future.result()
            if raw_status == "FAIL" and cve_rule in ("warn", "info"):
                cve_status = cve_rule.upper()
            else:
                cve_status = raw_status

    # Apply baseline suppression (if active) strictly to eligible non-secret/non-CVE checks
    suppressed_total = 0
    stale_count: int | None = None
    if remaining_quotas is not None:
        heavy_assets, s1 = filter_findings_with_baseline(
            "public_assets", heavy_assets, remaining_quotas
        )
        n1_hits, s2 = filter_findings_with_baseline(
            "db_n_plus_one", n1_hits, remaining_quotas
        )
        ui_pages, s3 = filter_findings_with_baseline(
            "ui_lcp_advisory", ui_pages, remaining_quotas
        )
        ui_hints, s4 = filter_findings_with_baseline(
            "ui_lcp_advisory", ui_hints, remaining_quotas
        )
        srv_hits, s5 = filter_findings_with_baseline(
            "server_security", srv_hits, remaining_quotas
        )
        mig_hits, s6 = filter_findings_with_baseline(
            "db_migrations", mig_hits, remaining_quotas
        )
        env_hits, s7 = filter_findings_with_baseline(
            "env_sync", env_hits, remaining_quotas
        )
        hard_hits, s8 = filter_findings_with_baseline(
            "runtime_hardening", hard_hits, remaining_quotas
        )
        suppressed_total = s1 + s2 + s3 + s4 + s5 + s6 + s7 + s8
        if not diff_only and not staged:
            stale_count = sum(v for v in remaining_quotas.values() if v > 0)

    # Finalize check statuses & messages
    if sec_rule == "off":
        sec_status, sec_msg = (
            "SKIP",
            "Disabled in .shipgate.json (rules.secrets = off).",
        )
    else:
        sec_status = _severity_to_status(sec_rule, bool(secret_hits))
        sec_msg = (
            f"{len(secret_hits)} potential secret(s) detected."
            if secret_hits
            else "0 exposed secrets or tracked .env files."
        )

    if asset_rule == "off":
        asset_status, asset_msg = (
            "SKIP",
            "Disabled in .shipgate.json (rules.publicAssets = off).",
        )
    else:
        asset_status = _severity_to_status(asset_rule, bool(heavy_assets))
        asset_msg = (
            f"{len(heavy_assets)} oversized asset(s) (> {effective_max_kb} KB)."
            if heavy_assets
            else f"0 oversized static assets (> {effective_max_kb} KB)."
        )

    if n1_rule == "off":
        n1_status, n1_msg = (
            "SKIP",
            "Disabled in .shipgate.json (rules.dbNPlusOne = off).",
        )
    else:
        n1_status = _severity_to_status(n1_rule, bool(n1_hits))
        n1_msg = (
            f"{len(n1_hits)} potential awaited DB/IO query inside loop."
            if n1_hits
            else "0 obvious N+1 DB loop patterns detected."
        )

    if lcp_rule == "off":
        lcp_status, lcp_msg = (
            "SKIP",
            "Disabled in .shipgate.json (rules.uiLcp = off).",
        )
    else:
        has_lcp = bool(ui_pages or ui_hints)
        lcp_status = _severity_to_status(lcp_rule, has_lcp)
        lcp_msg = (
            f"{len(ui_pages)} modified UI page(s) pending LCP review ({len(ui_hints)} static hint(s))."
            if has_lcp
            else "No modified UI page files pending LCP review."
        )

    if srv_rule == "off":
        srv_status, srv_msg = (
            "SKIP",
            "Disabled in .shipgate.json (rules.serverSecurity = off).",
        )
    else:
        srv_status = _severity_to_status(srv_rule, bool(srv_hits))
        srv_msg = (
            f"{len(srv_hits)} server/webhook security issue(s)."
            if srv_hits
            else "0 boundary leaks, unguarded actions, or unverified webhooks."
        )

    if mig_rule == "off":
        mig_status, mig_msg = (
            "SKIP",
            "Disabled in .shipgate.json (rules.dbMigrations = off).",
        )
    else:
        mig_status = _severity_to_status(mig_rule, bool(mig_hits))
        mig_msg = (
            f"{len(mig_hits)} migration/RLS hazard(s)."
            if mig_hits
            else "0 destructive SQL statements or missing Supabase RLS."
        )

    if env_rule == "off":
        env_status, env_msg = (
            "SKIP",
            "Disabled in .shipgate.json (rules.envSync = off).",
        )
    elif env_skip_reason is not None:
        env_status, env_msg = ("SKIP", env_skip_reason)
    else:
        env_status = _severity_to_status(env_rule, bool(env_hits))
        env_msg = (
            f"{len(env_hits)} undocumented env variable(s)."
            if env_hits
            else "All referenced env variables are documented."
        )

    if hard_rule == "off":
        hard_status, hard_msg = (
            "SKIP",
            "Disabled in .shipgate.json (rules.runtimeHardening = off).",
        )
    else:
        hard_status = _severity_to_status(hard_rule, bool(hard_hits))
        hard_msg = (
            f"{len(hard_hits)} runtime/header/WAF hardening issue(s)."
            if hard_hits
            else "0 runtime anti-patterns, header gaps, or WAF/pool issues."
        )

    checks_dict: dict[str, Any] = {
        "dependency_cves": {
            "status": cve_status,
            "message": cve_msg,
            "lockfile": cve_details.get("lockfile", "package.json"),
            "items": cve_details.get("items", []),
        },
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
            "hints": ui_hints,
        },
        "server_security": {
            "status": srv_status,
            "message": srv_msg,
            "count": len(srv_hits),
            "items": srv_hits,
        },
        "db_migrations": {
            "status": mig_status,
            "message": mig_msg,
            "count": len(mig_hits),
            "items": mig_hits,
        },
        "env_sync": {
            "status": env_status,
            "message": env_msg,
            "count": len(env_hits),
            "items": env_hits,
        },
        "runtime_hardening": {
            "status": hard_status,
            "message": hard_msg,
            "count": len(hard_hits),
            "items": hard_hits,
        },
    }

    written_baseline: str | None = None
    if write_baseline is not None:
        target_b = None if write_baseline == "" else write_baseline
        saved = save_baseline_file(root_dir, checks_dict, target_b)
        written_baseline = str(saved)

    statuses = (
        cve_status,
        sec_status,
        asset_status,
        n1_status,
        lcp_status,
        srv_status,
        mig_status,
        env_status,
        hard_status,
    )
    passed = not any(_status_fails(st, strict) for st in statuses)

    report: dict[str, Any] = {
        "gate": "ship-integrity-gate",
        "version": GATE_VERSION,
        "passed": passed,
        "strict": strict,
        "diff_only": diff_only,
        "staged": staged,
        "base_ref": base_ref,
        "cve_engine": effective_cve_engine,
        "workspaces": workspace_roots,
        "config_path": cfg.config_path,
        "baseline": {
            "active": remaining_quotas is not None,
            "path": effective_baseline_path,
            "written_to": written_baseline,
            "suppressed_count": suppressed_total,
            "stale_count": stale_count,
        },
        "root": str(root_dir),
        "checks": checks_dict,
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
        description="Ship Integrity Gate (v2) - Standalone Security & Performance Gate"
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
        help="Filter Checks 2-8 to changed Git workspace files (CVEs always run full-repo)",
    )
    parser.add_argument(
        "--base",
        type=str,
        default=None,
        help="Git base ref for --diff-only (e.g. origin/main); implies --diff-only",
    )
    parser.add_argument(
        "--staged",
        action="store_true",
        help="Scan exclusively staged Git index blobs (ideal for pre-commit hooks)",
    )
    parser.add_argument(
        "--cve-engine",
        choices=sorted(ALLOWED_CVE_ENGINES),
        default=None,
        help="CVE audit engine: auto (default), osv (OSV.dev API), or pm (local CLI)",
    )
    parser.add_argument(
        "--baseline",
        type=str,
        default=None,
        help="Path to .shipgate-baseline.json to suppress known non-secret findings",
    )
    parser.add_argument(
        "--write-baseline",
        nargs="?",
        const="",
        default=None,
        metavar="PATH",
        help="Generate/update .shipgate-baseline.json from current non-secret findings",
    )
    parser.add_argument(
        "--init",
        action="store_true",
        help="Generate a stack-tailored, strict .shipgate.json in target repository",
    )
    parser.add_argument(
        "--force",
        action="store_true",
        help="Overwrite existing .shipgate.json when used with --init",
    )
    parser.add_argument(
        "--install-hook",
        action="store_true",
        help="Install a portable Git/Husky pre-commit hook (or pre-push with --pre-push)",
    )
    parser.add_argument(
        "--pre-push",
        action="store_true",
        help="Install a pre-push hook instead of pre-commit when used with --install-hook",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Fail-closed: exit 1 on ANY warning across all 8 checks",
    )
    parser.add_argument(
        "--skip-cve",
        action="store_true",
        help="Skip dependency CVE audit",
    )
    parser.add_argument(
        "--no-cache",
        action="store_true",
        help="Bypass the 30-minute local OSV.dev CVE cache",
    )
    parser.add_argument(
        "--format",
        choices=VALID_FORMATS,
        default=None,
        help="Output format: text (default), json, markdown, github, or sarif",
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

    if args.force and not args.init:
        print("[ERROR] --force can only be used with --init", file=sys.stderr)
        return 2

    if args.pre_push and not args.install_hook:
        print(
            "[ERROR] --pre-push can only be used with --install-hook", file=sys.stderr
        )
        return 2

    dx_actions = [
        name
        for name, enabled in (
            ("--init", args.init),
            ("--install-hook", args.install_hook),
            ("--write-baseline", args.write_baseline is not None),
        )
        if enabled
    ]
    if len(dx_actions) > 1:
        print(
            f"[ERROR] Mutually exclusive actions cannot be combined: {', '.join(dx_actions)}",
            file=sys.stderr,
        )
        return 2

    effective_format = "json" if args.json else (args.format or "text")
    effective_diff_only = bool(args.diff_only or args.base)

    if args.staged and effective_diff_only:
        print(
            "[ERROR] --staged cannot be combined with --diff-only or --base",
            file=sys.stderr,
        )
        return 2

    if args.delegate_rsi:
        incompatible: list[str] = []
        if args.json or (args.format is not None and args.format != "text"):
            incompatible.append("--format/--json")
        if args.strict:
            incompatible.append("--strict")
        if args.skip_cve:
            incompatible.append("--skip-cve")
        if args.no_cache:
            incompatible.append("--no-cache")
        if args.max_asset_kb is not None:
            incompatible.append("--max-asset-kb")
        if effective_diff_only:
            incompatible.append("--diff-only/--base")
        if args.staged:
            incompatible.append("--staged")
        if args.config is not None:
            incompatible.append("--config")
        if args.cve_engine is not None:
            incompatible.append("--cve-engine")
        if args.baseline is not None:
            incompatible.append("--baseline")
        if args.write_baseline is not None:
            incompatible.append("--write-baseline")
        if args.init or args.force:
            incompatible.append("--init/--force")
        if args.install_hook or args.pre_push:
            incompatible.append("--install-hook/--pre-push")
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

    if args.init:
        try:
            code, msg = run_init_config(root_dir, force=args.force)
        except ConfigError as exc:
            print(f"[ERROR] {exc}", file=sys.stderr)
            return 2
        stream = sys.stdout if code == 0 else sys.stderr
        print(msg, file=stream)
        return code

    if args.install_hook:
        code, msg = run_install_hook(root_dir, pre_push=args.pre_push)
        stream = sys.stdout if code == 0 else sys.stderr
        print(msg, file=stream)
        return code

    try:
        report = run_ship_integrity_gate(
            root_dir,
            max_asset_kb=args.max_asset_kb,
            strict=args.strict,
            skip_cve=args.skip_cve,
            no_cache=args.no_cache,
            diff_only=effective_diff_only,
            base_ref=args.base,
            staged=args.staged,
            cve_engine=args.cve_engine,
            baseline_file=args.baseline,
            write_baseline=args.write_baseline,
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
    "RepoReader",
    "audit_db_migrations",
    "audit_env_sync",
    "audit_heavy_public_assets",
    "audit_n_plus_one_queries",
    "audit_secrets",
    "audit_server_security",
    "audit_ui_lcp_pages",
    "compile_posix_glob",
    "compute_cvss_v3_score",
    "compute_shannon_entropy",
    "detect_package_manager",
    "detect_primary_lockfile",
    "get_diff_files_against_base",
    "get_modified_workspace_files",
    "get_staged_files",
    "is_ui_page_file",
    "is_yarn_berry",
    "load_gate_config",
    "main",
    "redact_secret_sample",
    "run_dependency_cve_audit",
    "run_init_config",
    "run_install_hook",
    "run_ship_integrity_gate",
    "run_sprint_gate",
    "try_delegate_to_rsi",
]


if __name__ == "__main__":
    raise SystemExit(main())
