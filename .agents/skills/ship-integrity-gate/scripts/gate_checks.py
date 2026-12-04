#!/usr/bin/env python3
"""
Core security and performance checks for Ship Integrity Gate (v1):
  1. Dependency CVEs (pnpm / yarn v1 & Berry / npm / bun)
  2. Secret & Tracked .env Shield (never bypassable by ship-gate-ignore)
  3. Oversized Public Assets (> maxAssetKb in public/)
  4. Brace-Aware Multi-ORM DB N+1 Query Guard (for / for await / while / .forEach(async)
  5. Modified UI Pages LCP Advisory (src/app/**/page.{tsx,jsx} & app/**/page.{tsx,jsx})
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any

from gate_config import (
    DEFAULT_MAX_ASSET_KB,
    get_tracked_files,
    is_path_ignored,
)

PUBLIC_ASSET_EXTENSIONS = {
    ".png", ".jpg", ".jpeg", ".gif", ".bmp", ".webp", ".svg",
    ".mp4", ".mov", ".webm",
}
CODE_EXTENSIONS = {".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs"}
SECRET_SCAN_EXTENSIONS = {
    ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs",
    ".py", ".json", ".yml", ".yaml", ".toml", ".sh", ".ps1",
}
IGNORED_WALK_DIRS = {
    ".git", "node_modules", ".next", "dist", "build", "out",
    "generated", "__pycache__", ".venv", "venv", "coverage",
    ".turbo", ".cache", ".vercel", ".agents", ".agent",
}
SECRET_SKIP_FILENAMES = {
    "pnpm-lock.yaml", "package-lock.json", "yarn.lock",
    "bun.lock", "bun.lockb", "poetry.lock", "Cargo.lock",
}
ALLOWED_ENV_TEMPLATES = {
    ".env.example", ".env.sample", ".env.template", ".env.schema",
}

MAX_LOOP_SCAN_LINES = 40
MAX_SECRET_FILE_BYTES = 1_048_576
IGNORE_MARKER = "ship-gate-ignore"

LOOP_START_RE = re.compile(
    r"^\s*(?:for\s*(?:await\s*)?\(|while\s*\(|[^\n]*\.forEach\s*\(\s*async\b)"
)

# Multi-ORM async DB query patterns (strictly avoids Array.prototype.find collisions)
DB_AWAIT_RE = re.compile(
    r"\bawait\s+(?:"
    r"(?:prisma|db)\.[a-zA-Z0-9_]+\."
    r"(?:findUnique|findFirst|findMany|create|update|upsert|delete|count|aggregate)\s*\("
    r"|supabase\.from\s*\("
    r"|[A-Z][A-Za-z0-9_]*\."
    r"(?:findOne|findById|findByIdAndUpdate|findOneAndUpdate|findOneAndDelete|updateOne|deleteOne|insertMany)\s*\("
    r")"
)

SECRET_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (
        re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----"),
        "Private Key (RSA/EC/SSH)",
    ),
    (
        re.compile(r"\bsk-[a-zA-Z0-9]{20,}\b"),
        "Secret API Key (sk-...)",
    ),
    (
        re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
        "AWS Access Key ID",
    ),
    (
        re.compile(r"\bghp_[a-zA-Z0-9]{36}\b"),
        "GitHub Personal Access Token",
    ),
    (
        re.compile(r"\bxox[baprs]-[a-zA-Z0-9-]{10,48}\b"),
        "Slack API Token",
    ),
    (
        re.compile(
            r"(?:postgres|postgresql|mysql|mongodb\+srv)://[^\s:@\"']+:[^\s@\"']+@[^\s/\"']+"
        ),
        "Database URI with embedded password",
    ),
    (
        re.compile(
            r"\bNEXT_PUBLIC_[A-Z0-9_]*(?:SECRET|PRIVATE_KEY|SERVICE_ROLE|API_SECRET)\b"
        ),
        "Public env var exposing secret name (NEXT_PUBLIC_*)",
    ),
]

PLACEHOLDER_HINTS = (
    "example", "placeholder", "dummy", "your_", "your-",
    "changeme", "fake", "mock", "sample", "test-key", "localhost",
)


def _strip_inline_comment(line: str) -> str:
    """Removes simple trailing // comments without touching URLs like http://."""
    idx = line.find("//")
    if idx != -1 and (idx == 0 or line[idx - 1] != ":"):
        return line[:idx]
    return line


def detect_package_manager(root_dir: Path) -> str:
    """Detects JS/TS package manager from repository lockfiles."""
    if (root_dir / "pnpm-lock.yaml").exists():
        return "pnpm"
    if (root_dir / "bun.lock").exists() or (root_dir / "bun.lockb").exists():
        return "bun"
    if (root_dir / "yarn.lock").exists():
        return "yarn"
    return "npm"


def is_yarn_berry(root_dir: Path) -> bool:
    """Detects Yarn v2+ (Berry) repositories."""
    return (root_dir / ".yarnrc.yml").is_file() or (root_dir / ".yarn").is_dir()


def run_dependency_cve_audit(
    root_dir: Path, skip_cve: bool = False
) -> tuple[str, str]:
    """
    Runs production dependency CVE audit (high/critical) if package.json exists.
    Never filtered by --diff-only because newly disclosed CVEs affect unchanged lockfiles.
    """
    if skip_cve:
        return ("SKIP", "Dependency CVE audit skipped via --skip-cve.")
    if not (root_dir / "package.json").exists():
        return ("SKIP", "No package.json detected (non-Node repository).")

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


def _iter_candidate_files(
    root_dir: Path,
    base_subdir: Path,
    allowed_extensions: set[str],
    ignore_patterns: list[re.Pattern[str]],
    diff_files: set[str] | None = None,
) -> list[tuple[Path, str]]:
    """Yields (abs_path, rel_posix_path) filtered by extension, ignorePaths, and optional diff set."""
    if not base_subdir.is_dir():
        return []

    results: list[tuple[Path, str]] = []
    if diff_files is not None:
        base_rel = (
            str(base_subdir.relative_to(root_dir)).replace("\\", "/")
            if base_subdir != root_dir
            else ""
        )
        for rel in sorted(diff_files):
            if base_rel and not rel.startswith(base_rel + "/"):
                continue
            p = root_dir / rel
            if not p.is_file() or p.is_symlink():
                continue
            parts = set(Path(rel).parts[:-1])
            if parts & IGNORED_WALK_DIRS:
                continue
            if p.suffix.lower() not in allowed_extensions:
                continue
            if is_path_ignored(rel, ignore_patterns):
                continue
            results.append((p, rel))
        return results

    for root, dirs, files in os.walk(base_subdir):
        dirs[:] = [
            d
            for d in dirs
            if d not in IGNORED_WALK_DIRS and not (Path(root) / d).is_symlink()
        ]
        for fname in files:
            p = Path(root) / fname
            if p.is_symlink() or p.suffix.lower() not in allowed_extensions:
                continue
            rel = str(p.relative_to(root_dir)).replace("\\", "/")
            if is_path_ignored(rel, ignore_patterns):
                continue
            results.append((p, rel))
    return results


def audit_secrets(
    root_dir: Path,
    ignore_patterns: list[re.Pattern[str]],
    diff_files: set[str] | None = None,
) -> list[dict[str, Any]]:
    """
    Scans for hardcoded secrets and git-tracked .env files.
    Intentionally does NOT honor inline // ship-gate-ignore comments.
    """
    findings: list[dict[str, Any]] = []

    # 1. Detect .env / .env.* tracked in Git (excluding safe templates)
    tracked = get_tracked_files(root_dir)
    for rel in tracked:
        if diff_files is not None and rel not in diff_files:
            continue
        if is_path_ignored(rel, ignore_patterns):
            continue
        name = Path(rel).name
        if (name == ".env" or name.startswith(".env.")) and name not in ALLOWED_ENV_TEMPLATES:
            findings.append(
                {
                    "file": rel,
                    "line": 1,
                    "type": "Tracked .env file in Git",
                    "sample": name,
                }
            )

    # 2. Static scan of code/config files for secret patterns
    candidates = _iter_candidate_files(
        root_dir,
        root_dir,
        SECRET_SCAN_EXTENSIONS,
        ignore_patterns,
        diff_files=diff_files,
    )
    for p, rel in candidates:
        if p.name in SECRET_SKIP_FILENAMES or p.name in ALLOWED_ENV_TEMPLATES:
            continue
        try:
            if p.stat().st_size > MAX_SECRET_FILE_BYTES:
                continue
            content = p.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue

        is_test_file = (
            rel.startswith("tests/")
            or "/tests/" in rel
            or ".test." in p.name
            or ".spec." in p.name
            or p.name.startswith("test_")
        )

        for idx, line in enumerate(content.splitlines(), start=1):
            stripped = line.strip()
            if not stripped or stripped.startswith("//") or stripped.startswith("#"):
                continue
            lower_line = stripped.lower()
            for pattern, label in SECRET_PATTERNS:
                if not pattern.search(line):
                    continue
                # Skip obvious documentation/test dummy values without weakening real keys
                if any(hint in lower_line for hint in PLACEHOLDER_HINTS):
                    continue
                if is_test_file and ("mock" in lower_line or "fixture" in lower_line):
                    continue
                findings.append(
                    {
                        "file": rel,
                        "line": idx,
                        "type": label,
                        "sample": stripped[:60],
                    }
                )
                break

    return findings


def audit_heavy_public_assets(
    root_dir: Path,
    max_asset_kb: int = DEFAULT_MAX_ASSET_KB,
    ignore_patterns: list[re.Pattern[str]] | None = None,
    diff_files: set[str] | None = None,
) -> list[dict[str, Any]]:
    """Detects oversized media/image assets (> max_asset_kb) inside public/."""
    if max_asset_kb < 1:
        raise ValueError("max_asset_kb must be >= 1")
    public_dir = root_dir / "public"
    if not public_dir.is_dir():
        return []

    patterns = ignore_patterns or []
    max_bytes = max_asset_kb * 1024
    heavy: list[dict[str, Any]] = []

    candidates = _iter_candidate_files(
        root_dir,
        public_dir,
        PUBLIC_ASSET_EXTENSIONS,
        patterns,
        diff_files=diff_files,
    )
    for p, rel in candidates:
        try:
            sz = p.stat().st_size
            if sz > max_bytes:
                heavy.append({"file": rel, "size_kb": round(sz / 1024, 1)})
        except OSError:
            continue

    return sorted(heavy, key=lambda x: -x["size_kb"])


def audit_n_plus_one_queries(
    root_dir: Path,
    ignore_patterns: list[re.Pattern[str]] | None = None,
    diff_files: set[str] | None = None,
) -> list[dict[str, Any]]:
    """
    Brace-aware static check for awaited DB queries inside sequential loops in src/.
    Supports for / for await / while / .forEach(async and prisma / db / supabase / Mongoose async methods.
    Honors `// ship-gate-ignore` on the query line or preceding line.
    """
    src_dir = root_dir / "src"
    if not src_dir.is_dir():
        return []

    patterns = ignore_patterns or []
    candidates = _iter_candidate_files(
        root_dir,
        src_dir,
        CODE_EXTENSIONS,
        patterns,
        diff_files=diff_files,
    )

    findings: list[dict[str, Any]] = []
    for p, rel_file in candidates:
        try:
            content = p.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        if "await" not in content or not any(
            kw in content for kw in ("for", "while", "forEach")
        ):
            continue

        lines = content.splitlines()
        in_loop = False
        awaiting_open_brace = False
        brace_depth = 0
        scanned_in_loop = 0

        for idx, line in enumerate(lines, start=1):
            stripped = line.strip()
            if not stripped or stripped.startswith("//") or stripped.startswith("*"):
                continue

            prev_line = lines[idx - 2] if idx >= 2 else ""
            has_ignore = (IGNORE_MARKER in line) or (IGNORE_MARKER in prev_line)
            code_part = _strip_inline_comment(line)

            if LOOP_START_RE.match(line):
                opens = code_part.count("{")
                closes = code_part.count("}")
                if DB_AWAIT_RE.search(code_part) and not has_ignore:
                    findings.append(
                        {"file": rel_file, "line": idx, "sample": stripped[:70]}
                    )
                if opens > 0:
                    depth = opens - closes
                    if depth > 0:
                        in_loop = True
                        awaiting_open_brace = False
                        brace_depth = depth
                        scanned_in_loop = 0
                    else:
                        in_loop = False
                        awaiting_open_brace = False
                        brace_depth = 0
                else:
                    in_loop = True
                    awaiting_open_brace = True
                    brace_depth = 0
                    scanned_in_loop = 0
                continue

            if not in_loop:
                continue

            scanned_in_loop += 1
            opens = code_part.count("{")
            closes = code_part.count("}")

            if awaiting_open_brace:
                if DB_AWAIT_RE.search(code_part) and not has_ignore:
                    findings.append(
                        {"file": rel_file, "line": idx, "sample": stripped[:70]}
                    )
                if opens > 0:
                    depth = opens - closes
                    awaiting_open_brace = False
                    if depth > 0:
                        brace_depth = depth
                    else:
                        in_loop = False
                else:
                    in_loop = False
                    awaiting_open_brace = False
                continue

            if DB_AWAIT_RE.search(code_part):
                if not has_ignore:
                    findings.append(
                        {"file": rel_file, "line": idx, "sample": stripped[:70]}
                    )
                in_loop = False
                brace_depth = 0
                continue

            brace_depth += opens - closes
            if brace_depth <= 0 or scanned_in_loop >= MAX_LOOP_SCAN_LINES:
                in_loop = False
                brace_depth = 0

    return findings


def is_ui_page_file(rel_path: str) -> bool:
    """Matches Next.js App Router page files under src/app/ or root app/."""
    normalized = rel_path.replace("\\", "/")
    return (
        normalized.startswith("src/app/") or normalized.startswith("app/")
    ) and normalized.endswith(("page.tsx", "page.jsx"))
