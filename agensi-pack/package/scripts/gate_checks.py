#!/usr/bin/env python3
"""
Core security and performance checks for Ship Integrity Gate (v2):
  1. Hybrid Dependency CVEs (OSV.dev multi-ecosystem API + PM CLI prod-only fallback)
  2. Secret & Tracked/Staged .env Shield (with mandatory collection-time redaction & Shannon entropy)
  3. Oversized Public Assets (> maxAssetKb in public/)
  4. Stack-Based Multi-ORM & I/O N+1 Guard (Prisma, Drizzle, Supabase, Mongoose, fetch, Resend)
  5. Modified UI Pages LCP Advisory + Static Anti-Pattern Hints (raw <img>, force-dynamic)
"""

from __future__ import annotations

import math
import re
import shutil
import subprocess
import sys
from collections import Counter
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from gate_config import (  # noqa: E402
    DEFAULT_ENTROPY_THRESHOLD,
    DEFAULT_MAX_ASSET_KB,
    RepoReader,
)
from gate_osv import (  # noqa: E402
    OsvNetworkError,
    collect_lockfile_dependencies,
    query_osv_vulnerabilities,
)

PUBLIC_ASSET_EXTENSIONS = {
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".bmp",
    ".webp",
    ".svg",
    ".mp4",
    ".mov",
    ".webm",
}
CODE_EXTENSIONS = {".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs"}
SECRET_SCAN_EXTENSIONS = {
    ".ts",
    ".tsx",
    ".js",
    ".jsx",
    ".mjs",
    ".cjs",
    ".py",
    ".json",
    ".yml",
    ".yaml",
    ".toml",
    ".sh",
    ".ps1",
}
SECRET_SKIP_FILENAMES = {
    "pnpm-lock.yaml",
    "package-lock.json",
    "yarn.lock",
    "bun.lock",
    "bun.lockb",
    "poetry.lock",
    "uv.lock",
    "Cargo.lock",
    "go.sum",
    ".shipgate-baseline.json",
}
ALLOWED_ENV_TEMPLATES = {
    ".env.example",
    ".env.sample",
    ".env.template",
    ".env.schema",
}

MAX_SECRET_FILE_BYTES = 1_048_576
IGNORE_MARKER = "ship-gate-ignore"

LOOP_START_RE = re.compile(
    r"^\s*(?:for\s*(?:await\s*)?\(|while\s*\(|[^\n]*\.forEach\s*\(\s*async\b)"
)

# Multi-ORM & sequential I/O async patterns (strictly avoids Array.prototype.find collisions)
DB_AWAIT_RE = re.compile(
    r"\bawait\s+(?:"
    r"(?:prisma|db)\.[a-zA-Z0-9_]+\."
    r"(?:findUnique|findFirst|findMany|create|createMany|update|updateMany|upsert|delete|deleteMany|count|aggregate)\s*\("
    r"|(?:prisma|db)\.\$(?:queryRaw|executeRaw|queryRawUnsafe|executeRawUnsafe)\b"
    r"|db\.(?:select|selectDistinct|insert|update|delete|execute)\s*\("
    r"|db\.query\.[a-zA-Z0-9_]+\.(?:findFirst|findMany)\s*\("
    r"|supabase\.from\s*\("
    r"|[A-Z][A-Za-z0-9_]*\."
    r"(?:findOne|findById|findByIdAndUpdate|findOneAndUpdate|findOneAndDelete|updateOne|deleteOne|insertMany)\s*\("
    r"|(?:globalThis\.)?fetch\s*\("
    r"|resend\.emails\.send\s*\("
    r")"
)

SECRET_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (
        re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"),
        "Private Key (RSA/EC/SSH)",
    ),
    (
        re.compile(r"\b(?:sk_live|rk_live|whsec)_[a-zA-Z0-9]{16,}\b"),
        "Stripe Live/Webhook Secret",
    ),
    (
        re.compile(r"\bsk-(?:proj-|ant-|or-v1-)?[a-zA-Z0-9_-]{20,}\b"),
        "Secret API Key (sk-...)",
    ),
    (
        re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
        "AWS Access Key ID",
    ),
    (
        re.compile(r"\bgithub_pat_[a-zA-Z0-9_]{22,}\b"),
        "GitHub Fine-Grained PAT",
    ),
    (
        re.compile(r"\bgh[pousr]_[a-zA-Z0-9]{36,}\b"),
        "GitHub Personal Access Token",
    ),
    (
        re.compile(r"\bxox[baprs]-[a-zA-Z0-9-]{10,48}\b"),
        "Slack API Token",
    ),
    (
        re.compile(r"\bsbp_[a-f0-9]{30,}\b"),
        "Supabase Access Token (sbp_...)",
    ),
    (
        re.compile(r"\bre_[a-zA-Z0-9_]{20,}\b"),
        "Resend API Key (re_...)",
    ),
    (
        re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b"),
        "Google API Key (AIza...)",
    ),
    (
        re.compile(
            r"\b(?:qstash|upstash)_[a-zA-Z0-9_-]{20,}\b"
            r"|\bQSTASH_(?:TOKEN|CURRENT_SIGNING_KEY|NEXT_SIGNING_KEY)\s*[:=]\s*[\"'][^\"']{16,}[\"']"
        ),
        "Upstash/QStash Secret Token",
    ),
    (
        re.compile(
            r"(?:postgres|postgresql|mysql|mongodb\+srv|redis|rediss)://[^\s:@\"']+:[^\s@\"']+@[^\s/\"']+"
        ),
        "Database URI with embedded password",
    ),
    (
        re.compile(
            r"\bNEXT_PUBLIC_[A-Z0-9_]*(?:SECRET|PRIVATE_KEY|SERVICE_ROLE|API_SECRET|API_KEY|ACCESS_TOKEN|AUTH_TOKEN|SIGNING_KEY|PASSWORD)\b"
        ),
        "Public env var exposing secret name (NEXT_PUBLIC_*)",
    ),
    (
        re.compile(
            r"\b(?:VITE|PUBLIC)_[A-Z0-9_]*(?:SECRET|PRIVATE_KEY|SERVICE_ROLE|API_SECRET|API_KEY|ACCESS_TOKEN|AUTH_TOKEN|SIGNING_KEY|PASSWORD)\b"
        ),
        "Public env var exposing secret name (VITE_*/PUBLIC_*)",
    ),
]

ENTROPY_ASSIGNMENT_RE = re.compile(
    r"\b([A-Za-z0-9_]*(?:SECRET|PRIVATE_KEY|API_KEY|ACCESS_TOKEN|AUTH_TOKEN|SIGNING_KEY|PASSWORD)[A-Za-z0-9_]*)"
    r"\s*[:=]\s*([\"'])([^\"'\s]{20,})\2"
)
UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)

PLACEHOLDER_HINTS = (
    "example",
    "placeholder",
    "dummy",
    "your_",
    "your-",
    "changeme",
    "fake",
    "mock",
    "sample",
    "test-key",
    "localhost",
    "127.0.0.1",
    "<redacted>",
)

RAW_IMG_RE = re.compile(r"<img\b")
FORCE_DYNAMIC_RE = re.compile(
    r"\bexport\s+const\s+dynamic\s*=\s*[\"']force-dynamic[\"']"
)


def compute_shannon_entropy(value: str) -> float:
    """Computes Shannon entropy (bits per character) of a string literal."""
    if not value:
        return 0.0
    length = len(value)
    counts = Counter(value)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def redact_secret_sample(
    stripped_line: str, secret_type: str, match_value: str | None = None
) -> str:
    """
    Irreversibly scrubs sensitive token/password values at collection time so raw
    secrets never enter in-memory reports, JSON outputs, or SARIF uploads.
    """
    if secret_type == "Private Key (RSA/EC/SSH)":
        return "-----BEGIN [REDACTED] PRIVATE KEY-----"
    if secret_type == "Public env var exposing secret name (NEXT_PUBLIC_*)":
        # Variable name itself is safe metadata; strip any assigned value after '='
        if "=" in stripped_line:
            lhs = stripped_line.split("=", 1)[0].strip()
            return f"{lhs}=<REDACTED>"[:60]
        return stripped_line[:60]
    if secret_type == "Database URI with embedded password":
        redacted = re.sub(
            r"((?:postgres|postgresql|mysql|mongodb\+srv|redis|rediss)://[^\s:@\"']+:)[^\s@\"']+(@[^\s/\"']+)",
            r"\1<REDACTED>\2",
            stripped_line,
        )
        return redacted[:60]

    sanitized = stripped_line
    if match_value:
        prefix = match_value[:4] if len(match_value) >= 8 else ""
        replacement = f"{prefix}****<REDACTED>" if prefix else "<REDACTED>"
        sanitized = sanitized.replace(match_value, replacement)

    # Secondary sweep: scrub any remaining long quoted literals (>= 12 chars) on the same line
    sanitized = re.sub(r'(["\'])[^"\']{12,}\1', r'\1<REDACTED>\1', sanitized)
    return sanitized[:60]


def _join_ws_subdir(ws_root: str, subdir: str) -> str:
    """Joins a workspace root prefix ('', 'apps/web') with a subdir ('src', 'public')."""
    if not ws_root:
        return subdir
    return f"{ws_root}/{subdir}" if subdir else ws_root


def strip_multiline_block_comments(lines: list[str]) -> list[str]:
    """
    Replaces /* ... */ block comments (single-line and multi-line) with spaces
    while respecting JS/TS string literals and preserving exact 1-to-1 line numbers.
    """
    result: list[str] = []
    in_block = False
    for line in lines:
        out: list[str] = []
        in_quote: str | None = None
        escape = False
        i = 0
        n = len(line)
        while i < n:
            ch = line[i]
            if in_block:
                if ch == "*" and i + 1 < n and line[i + 1] == "/":
                    in_block = False
                    out.append("  ")
                    i += 2
                else:
                    out.append(" ")
                    i += 1
                continue

            if in_quote:
                out.append(ch)
                if escape:
                    escape = False
                elif ch == "\\":
                    escape = True
                elif ch == in_quote:
                    in_quote = None
                i += 1
                continue

            if ch == "/" and i + 1 < n and line[i + 1] == "/":
                out.append(line[i:])
                break
            if ch == "/" and i + 1 < n and line[i + 1] == "*":
                in_block = True
                out.append("  ")
                i += 2
                continue
            if ch in ('"', "'", "`"):
                in_quote = ch
                out.append(ch)
                i += 1
                continue

            out.append(ch)
            i += 1
        result.append("".join(out))
    return result


def _strip_code_strings_and_comments(line: str) -> str:
    """
    Removes string literals and trailing // comments so braces inside strings
    or comments never skew loop brace-stack depth.
    """
    out: list[str] = []
    in_quote: str | None = None
    escape = False
    i = 0
    n = len(line)
    while i < n:
        ch = line[i]
        if in_quote:
            if escape:
                escape = False
            elif ch == "\\":
                escape = True
            elif ch == in_quote:
                in_quote = None
            i += 1
            continue

        if ch == "/" and i + 1 < n and line[i + 1] == "/":
            break
        if ch in ('"', "'", "`"):
            in_quote = ch
            out.append('""')
            i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def detect_package_manager(root_dir: Path) -> str:
    """Detects JS/TS package manager from repository lockfiles."""
    if (root_dir / "pnpm-lock.yaml").exists():
        return "pnpm"
    if (root_dir / "bun.lock").exists() or (root_dir / "bun.lockb").exists():
        return "bun"
    if (root_dir / "yarn.lock").exists():
        return "yarn"
    return "npm"


def detect_primary_lockfile(root_dir: Path) -> str:
    """Returns the primary lockfile or manifest path for SARIF location anchoring."""
    for candidate in (
        "pnpm-lock.yaml",
        "package-lock.json",
        "yarn.lock",
        "bun.lock",
        "bun.lockb",
        "uv.lock",
        "poetry.lock",
        "requirements.txt",
        "Cargo.lock",
        "go.mod",
        "package.json",
        "pyproject.toml",
    ):
        if (root_dir / candidate).is_file():
            return candidate
    return "package.json"


def is_yarn_berry(root_dir: Path) -> bool:
    """Detects Yarn v2+ (Berry) repositories."""
    return (root_dir / ".yarnrc.yml").is_file() or (root_dir / ".yarn").is_dir()


def _run_node_pm_audit(root_dir: Path) -> tuple[str, str]:
    """Runs local Node package manager production CVE audit (v1 contract)."""
    pm = detect_package_manager(root_dir)
    pm_bin = shutil.which(pm)
    if not pm_bin:
        return ("WARN", f"Package manager '{pm}' not found in PATH.")

    if pm == "pnpm":
        cmd = [pm_bin, "audit", "--prod", "--audit-level=high"]
    elif pm == "bun":
        cmd = [pm_bin, "audit", "--prod", "--audit-level=high"]
    elif pm == "yarn":
        if is_yarn_berry(root_dir):
            cmd = [
                pm_bin,
                "npm",
                "audit",
                "--environment",
                "production",
                "--severity",
                "high",
            ]
        else:
            cmd = [pm_bin, "audit", "--groups", "dependencies", "--level", "high"]
    else:
        cmd = [pm_bin, "audit", "--omit=dev", "--audit-level=high"]

    try:
        res = subprocess.run(
            cmd,
            cwd=str(root_dir),
            shell=False,
            capture_output=True,
            text=True,
            timeout=45,
            encoding="utf-8",
            errors="replace",
        )
        if res.returncode == 0:
            return ("OK", f"{pm} prod dependency audit passed (0 high/critical CVEs).")

        combined = "\n".join(
            part.strip()
            for part in (res.stdout, res.stderr)
            if part and part.strip()
        )
        low = combined.lower()
        net_errors = (
            "enotfound",
            "eai_again",
            "etimedout",
            "network",
            "offline",
            "econnrefused",
        )
        if any(err in low for err in net_errors):
            return ("WARN", f"{pm} audit skipped (network unavailable).")

        if pm in ("yarn", "bun") and any(
            msg in low
            for msg in ("command not found", "unknown command", "couldn't find a script")
        ):
            return (
                "WARN",
                f"{pm} audit subcommand unsupported by installed {pm} version.",
            )

        primary = (res.stdout or "").strip() or combined
        tail = " | ".join(
            [line.strip() for line in primary.splitlines() if line.strip()][-3:]
        )
        return ("FAIL", f"{pm} audit reported high/critical CVEs: {tail[:180]}")
    except subprocess.TimeoutExpired:
        return ("WARN", f"{pm} audit timed out after 45s.")
    except Exception as exc:
        return ("WARN", f"{pm} audit error: {exc}")


def _run_non_node_pm_fallback(root_dir: Path) -> list[tuple[str, str]]:
    """Attempts optional local CLI auditors (pip-audit, cargo audit, govulncheck) if installed."""
    results: list[tuple[str, str]] = []

    if any(
        (root_dir / f).is_file() for f in ("requirements.txt", "poetry.lock", "uv.lock")
    ):
        pip_audit = shutil.which("pip-audit")
        if pip_audit:
            try:
                cmd = [pip_audit]
                if (root_dir / "requirements.txt").is_file():
                    cmd.extend(["-r", "requirements.txt"])
                res = subprocess.run(
                    cmd,
                    cwd=str(root_dir),
                    shell=False,
                    capture_output=True,
                    text=True,
                    timeout=45,
                    encoding="utf-8",
                    errors="replace",
                )
                if res.returncode == 0:
                    results.append(("OK", "pip-audit passed (0 vulnerabilities)."))
                else:
                    results.append(("FAIL", "pip-audit reported Python vulnerabilities."))
            except Exception as exc:
                results.append(("WARN", f"pip-audit error: {exc}"))

    if (root_dir / "Cargo.lock").is_file():
        cargo = shutil.which("cargo")
        if cargo:
            try:
                res = subprocess.run(
                    [cargo, "audit"],
                    cwd=str(root_dir),
                    shell=False,
                    capture_output=True,
                    text=True,
                    timeout=45,
                    encoding="utf-8",
                    errors="replace",
                )
                if res.returncode == 0:
                    results.append(("OK", "cargo audit passed."))
                elif "no such command" not in (res.stderr or "").lower():
                    results.append(("FAIL", "cargo audit reported Rust vulnerabilities."))
            except Exception:
                pass

    return results


def _format_osv_vuln_summary(vulns: list[dict[str, Any]]) -> str:
    parts: list[str] = []
    for v in vulns[:3]:
        fix_str = f" -> >={v['fixed']}" if v.get("fixed") else ""
        parts.append(f"{v['package']}@{v['version']}{fix_str} ({v['id']})")
    return ", ".join(parts)


def run_dependency_cve_audit(
    root_dir: Path,
    skip_cve: bool = False,
    *,
    cve_engine: str = "pm",
    use_cache: bool = True,
    detail_out: dict[str, Any] | None = None,
) -> tuple[str, str]:
    """
    Runs production dependency CVE audit (high/critical) across supported ecosystems.
    Defaults `cve_engine="pm"` on direct calls for 100% v1 test backwards compatibility;
    `run_ship_integrity_gate` passes `cfg.cve_engine` ('auto' by default in v2).
    Never filtered by --diff-only because newly disclosed CVEs affect unchanged lockfiles.
    """
    primary_lock = detect_primary_lockfile(root_dir)
    if detail_out is not None:
        detail_out["lockfile"] = primary_lock
        detail_out["items"] = []

    if skip_cve:
        return ("SKIP", "Dependency CVE audit skipped via --skip-cve.")

    has_node = (root_dir / "package.json").is_file()
    has_binary_bun = (root_dir / "bun.lockb").is_file() and not (
        root_dir / "bun.lock"
    ).is_file()
    has_graph_node_lock = any(
        (root_dir / f).is_file()
        for f in ("pnpm-lock.yaml", "yarn.lock", "bun.lock", "bun.lockb")
    )

    if cve_engine == "pm":
        if has_node:
            st, msg = _run_node_pm_audit(root_dir)
            if detail_out is not None and st == "FAIL":
                detail_out["items"] = [
                    {
                        "id": "PM-AUDIT",
                        "package": "dependencies",
                        "version": "*",
                        "severity": "HIGH",
                        "lockfile": primary_lock,
                        "summary": msg,
                    }
                ]
            return (st, msg)
        non_node = _run_non_node_pm_fallback(root_dir)
        if non_node:
            for st, msg in non_node:
                if st == "FAIL":
                    return (st, msg)
            return non_node[0]
        return ("SKIP", "No package.json or supported PM auditor detected.")

    if cve_engine == "osv":
        deps, lockfiles = collect_lockfile_dependencies(
            root_dir, include_graph_ambiguous_node=True
        )
        if not lockfiles:
            if has_binary_bun:
                return (
                    "WARN",
                    "Binary bun.lockb cannot be parsed for OSV; use text bun.lock or --cve-engine pm.",
                )
            return ("SKIP", "No supported lockfile detected for OSV.dev audit.")
        try:
            vulns = query_osv_vulnerabilities(deps, use_cache=use_cache)
        except OsvNetworkError as exc:
            return ("WARN", f"OSV.dev audit skipped ({exc}).")
        if detail_out is not None:
            detail_out["lockfile"] = lockfiles[0]
            detail_out["items"] = vulns
        if vulns:
            sample_ids = _format_osv_vuln_summary(vulns)
            return (
                "FAIL",
                f"OSV.dev reported {len(vulns)} high/critical CVE(s): {sample_ids}",
            )
        return (
            "OK",
            f"OSV.dev dependency audit passed ({len(deps)} packages across {', '.join(lockfiles)}).",
        )

    # Hybrid 'auto' mode:
    # 1. Preserve strict prod-only accuracy for pnpm/yarn/bun when PM binary is available
    statuses_msgs: list[tuple[str, str]] = []
    collected_items: list[dict[str, Any]] = []

    use_pm_for_node = False
    if has_node and (has_graph_node_lock or not (root_dir / "package-lock.json").is_file()):
        pm = detect_package_manager(root_dir)
        if shutil.which(pm) or not has_graph_node_lock:
            use_pm_for_node = True

    deps, lockfiles = collect_lockfile_dependencies(
        root_dir, include_graph_ambiguous_node=not use_pm_for_node
    )

    if use_pm_for_node:
        st_node, msg_node = _run_node_pm_audit(root_dir)
        statuses_msgs.append((st_node, msg_node))
        if st_node == "FAIL":
            collected_items.append(
                {
                    "id": "PM-AUDIT",
                    "package": "dependencies",
                    "version": "*",
                    "severity": "HIGH",
                    "lockfile": primary_lock,
                    "summary": msg_node,
                }
            )

    if lockfiles:
        try:
            vulns = query_osv_vulnerabilities(deps, use_cache=use_cache)
            if vulns:
                collected_items.extend(vulns)
                sample_ids = _format_osv_vuln_summary(vulns)
                statuses_msgs.append(
                    (
                        "FAIL",
                        f"OSV.dev reported {len(vulns)} high/critical CVE(s): {sample_ids}",
                    )
                )
            else:
                statuses_msgs.append(
                    (
                        "OK",
                        f"OSV.dev audit passed ({len(deps)} packages in {', '.join(lockfiles)}).",
                    )
                )
        except OsvNetworkError:
            # Fallback to local CLI auditors if OSV.dev is unreachable
            if (root_dir / "package-lock.json").is_file() and not use_pm_for_node:
                statuses_msgs.append(_run_node_pm_audit(root_dir))
            fb = _run_non_node_pm_fallback(root_dir)
            if fb:
                statuses_msgs.extend(fb)
            elif not statuses_msgs:
                statuses_msgs.append(
                    ("WARN", "OSV.dev audit skipped (network unavailable).")
                )

    if detail_out is not None:
        if lockfiles:
            detail_out["lockfile"] = lockfiles[0]
        detail_out["items"] = collected_items

    if not statuses_msgs:
        if has_binary_bun:
            return ("WARN", "Package manager 'bun' not found in PATH for bun.lockb.")
        return ("SKIP", "No package.json or supported lockfile detected.")

    fails = [m for s, m in statuses_msgs if s == "FAIL"]
    if fails:
        return ("FAIL", " | ".join(fails)[:220])
    warns = [m for s, m in statuses_msgs if s == "WARN"]
    if warns:
        return ("WARN", " | ".join(warns)[:220])
    oks = [m for s, m in statuses_msgs if s == "OK"]
    return ("OK", " | ".join(oks)[:220])


def audit_secrets(
    root_dir: Path,
    ignore_patterns: list[re.Pattern[str]],
    diff_files: set[str] | None = None,
    *,
    reader: RepoReader | None = None,
    entropy_threshold: float = DEFAULT_ENTROPY_THRESHOLD,
) -> list[dict[str, Any]]:
    """
    Scans for hardcoded secrets, high-entropy credentials, and tracked/staged .env files.
    Scrubs all matched secret values at collection time (`redact_secret_sample`) and
    intentionally does NOT honor inline // ship-gate-ignore comments.
    """
    active_reader = reader or RepoReader(root_dir, staged=False)
    findings: list[dict[str, Any]] = []

    # 1. Detect .env / .env.* tracked or staged in Git (excluding safe templates)
    for rel in active_reader.tracked_or_staged_env_candidates(diff_files):
        if any(pat.match(rel) is not None for pat in ignore_patterns):
            continue
        name = Path(rel).name
        if (
            name == ".env" or name.startswith(".env.")
        ) and name not in ALLOWED_ENV_TEMPLATES:
            findings.append(
                {
                    "file": rel,
                    "line": 1,
                    "type": "Tracked .env file in Git",
                    "sample": name,
                }
            )

    # 2. Static pattern + Shannon entropy scan across candidate files
    candidates = active_reader.list_files(
        "",
        allowed_extensions=SECRET_SCAN_EXTENSIONS,
        ignore_patterns=ignore_patterns,
        diff_files=diff_files,
    )
    for rel in candidates:
        fname = Path(rel).name
        if fname in SECRET_SKIP_FILENAMES or fname in ALLOWED_ENV_TEMPLATES:
            continue
        content = active_reader.read_text(rel, max_bytes=MAX_SECRET_FILE_BYTES)
        if content is None:
            continue

        is_test_file = (
            rel.startswith("tests/")
            or "/tests/" in rel
            or ".test." in fname
            or ".spec." in fname
            or fname.startswith("test_")
        )

        raw_lines = content.splitlines()
        cleaned_lines = (
            strip_multiline_block_comments(raw_lines)
            if Path(rel).suffix.lower() in CODE_EXTENSIONS
            else raw_lines
        )

        for idx, line in enumerate(cleaned_lines, start=1):
            stripped = line.strip()
            if not stripped or stripped.startswith("//") or stripped.startswith("#"):
                continue
            lower_line = stripped.lower()
            if any(hint in lower_line for hint in PLACEHOLDER_HINTS):
                continue
            if is_test_file and ("mock" in lower_line or "fixture" in lower_line):
                continue

            matched_known = False
            for pattern, label in SECRET_PATTERNS:
                m = pattern.search(line)
                if not m:
                    continue
                findings.append(
                    {
                        "file": rel,
                        "line": idx,
                        "type": label,
                        "sample": redact_secret_sample(stripped, label, m.group(0)),
                    }
                )
                matched_known = True
                break

            if matched_known:
                continue

            ent_m = ENTROPY_ASSIGNMENT_RE.search(line)
            if ent_m:
                var_name, _, secret_lit = ent_m.groups()
                if (
                    secret_lit.startswith(("${", "http://", "https://", "/", "./", "../"))
                    or "process.env" in line
                    or UUID_RE.match(secret_lit)
                ):
                    continue
                if compute_shannon_entropy(secret_lit) >= entropy_threshold:
                    findings.append(
                        {
                            "file": rel,
                            "line": idx,
                            "type": "High-entropy secret literal",
                            "sample": f'{var_name}="<REDACTED>"'[:60],
                        }
                    )

    return findings


def audit_heavy_public_assets(
    root_dir: Path,
    max_asset_kb: int = DEFAULT_MAX_ASSET_KB,
    ignore_patterns: list[re.Pattern[str]] | None = None,
    diff_files: set[str] | None = None,
    *,
    reader: RepoReader | None = None,
    workspace_roots: list[str] | None = None,
) -> list[dict[str, Any]]:
    """Detects oversized media/image assets (> max_asset_kb) inside public/ across all workspace roots."""
    if max_asset_kb < 1:
        raise ValueError("max_asset_kb must be >= 1")

    active_reader = reader or RepoReader(root_dir, staged=False)
    patterns = ignore_patterns or []
    roots = workspace_roots if workspace_roots is not None else [""]
    max_bytes = max_asset_kb * 1024
    heavy: list[dict[str, Any]] = []

    candidates_set: set[str] = set()
    for ws in roots:
        candidates_set.update(
            active_reader.list_files(
                _join_ws_subdir(ws, "public"),
                allowed_extensions=PUBLIC_ASSET_EXTENSIONS,
                ignore_patterns=patterns,
                diff_files=diff_files,
            )
        )
    for rel in sorted(candidates_set):
        sz = active_reader.file_size(rel)
        if sz is not None and sz > max_bytes:
            heavy.append({"file": rel, "size_kb": round(sz / 1024, 1)})

    return sorted(heavy, key=lambda x: -x["size_kb"])


def audit_n_plus_one_queries(
    root_dir: Path,
    ignore_patterns: list[re.Pattern[str]] | None = None,
    diff_files: set[str] | None = None,
    *,
    reader: RepoReader | None = None,
    workspace_roots: list[str] | None = None,
) -> list[dict[str, Any]]:
    """
    Stack-based brace-aware static scan for awaited DB & network I/O queries inside
    sequential loops in src/ (across repo root and monorepo workspaces). Strips
    multi-line /* ... */ comments, reports ALL hits per loop, and honors `// ship-gate-ignore`.
    """
    active_reader = reader or RepoReader(root_dir, staged=False)
    patterns = ignore_patterns or []
    roots = workspace_roots if workspace_roots is not None else [""]
    candidates_set: set[str] = set()
    for ws in roots:
        candidates_set.update(
            active_reader.list_files(
                _join_ws_subdir(ws, "src"),
                allowed_extensions=CODE_EXTENSIONS,
                ignore_patterns=patterns,
                diff_files=diff_files,
            )
        )

    findings: list[dict[str, Any]] = []
    for rel_file in sorted(candidates_set):
        content = active_reader.read_text(rel_file)
        if not content:
            continue
        if "await" not in content or not any(
            kw in content for kw in ("for", "while", "forEach")
        ):
            continue

        raw_lines = content.splitlines()
        uncommented_lines = strip_multiline_block_comments(raw_lines)
        total_depth = 0
        # Each entry stores the brace depth right before a loop body opened
        loop_stack: list[int] = []
        pending_loop_open = False

        for idx, (raw_line, line) in enumerate(
            zip(raw_lines, uncommented_lines), start=1
        ):
            stripped = line.strip()
            if not stripped or stripped.startswith("//") or stripped.startswith("*"):
                continue

            prev_raw = raw_lines[idx - 2] if idx >= 2 else ""
            has_ignore = (IGNORE_MARKER in raw_line) or (IGNORE_MARKER in prev_raw)
            clean_code = _strip_code_strings_and_comments(line)
            opens = clean_code.count("{")
            closes = clean_code.count("}")

            is_loop_header = bool(LOOP_START_RE.match(line))

            if is_loop_header:
                if DB_AWAIT_RE.search(clean_code) and not has_ignore:
                    findings.append(
                        {"file": rel_file, "line": idx, "sample": stripped[:70]}
                    )
                if opens > 0:
                    entry_depth = total_depth
                    total_depth = max(0, total_depth + opens - closes)
                    if total_depth > entry_depth:
                        loop_stack.append(entry_depth)
                    pending_loop_open = False
                else:
                    pending_loop_open = True
                continue

            if pending_loop_open:
                if DB_AWAIT_RE.search(clean_code) and not has_ignore:
                    findings.append(
                        {"file": rel_file, "line": idx, "sample": stripped[:70]}
                    )
                if opens > 0:
                    entry_depth = total_depth
                    total_depth = max(0, total_depth + opens - closes)
                    if total_depth > entry_depth:
                        loop_stack.append(entry_depth)
                pending_loop_open = False
                while loop_stack and total_depth <= loop_stack[-1]:
                    loop_stack.pop()
                continue

            if loop_stack and DB_AWAIT_RE.search(clean_code) and not has_ignore:
                findings.append(
                    {"file": rel_file, "line": idx, "sample": stripped[:70]}
                )

            total_depth = max(0, total_depth + opens - closes)
            while loop_stack and total_depth <= loop_stack[-1]:
                loop_stack.pop()

    return findings


def is_ui_page_file(
    rel_path: str, workspace_roots: list[str] | None = None
) -> bool:
    """Matches Next.js App Router page files under src/app/ or app/ (root & monorepo workspaces)."""
    normalized = rel_path.replace("\\", "/")
    if not normalized.endswith(("page.tsx", "page.jsx")):
        return False
    roots = workspace_roots if workspace_roots is not None else [""]
    for ws in roots:
        src_prefix = f"{ws}/src/app/" if ws else "src/app/"
        app_prefix = f"{ws}/app/" if ws else "app/"
        if normalized.startswith((src_prefix, app_prefix)):
            return True
    return False


def audit_ui_lcp_pages(
    changed_files: list[str],
    ignore_patterns: list[re.Pattern[str]],
    *,
    reader: RepoReader,
    workspace_roots: list[str] | None = None,
) -> tuple[list[str], list[dict[str, Any]]]:
    """
    Identifies modified UI page routes and statically inspects them for obvious
    LCP / TTFB anti-patterns (raw <img> tags and uncached force-dynamic exports).
    """
    ui_pages = [
        f
        for f in changed_files
        if is_ui_page_file(f, workspace_roots)
        and not any(pat.match(f) is not None for pat in ignore_patterns)
    ]
    hints: list[dict[str, Any]] = []

    for page in ui_pages:
        content = reader.read_text(page)
        if not content:
            continue
        lines = content.splitlines()
        for idx, line in enumerate(lines, start=1):
            stripped = line.strip()
            if not stripped or stripped.startswith("//") or stripped.startswith("{/*"):
                continue
            prev_line = lines[idx - 2] if idx >= 2 else ""
            if IGNORE_MARKER in line or IGNORE_MARKER in prev_line:
                continue
            if RAW_IMG_RE.search(line):
                hints.append(
                    {
                        "file": page,
                        "line": idx,
                        "rule": "raw-img-tag",
                        "message": "Raw <img> tag detected; prefer next/image to protect LCP.",
                    }
                )
            elif FORCE_DYNAMIC_RE.search(line):
                hints.append(
                    {
                        "file": page,
                        "line": idx,
                        "rule": "force-dynamic-page",
                        "message": "force-dynamic disables static/ISR caching; verify TTFB/LCP impact.",
                    }
                )

    return (ui_pages, hints)
