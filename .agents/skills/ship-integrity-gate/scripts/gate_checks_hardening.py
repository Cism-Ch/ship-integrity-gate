#!/usr/bin/env python3
"""
Runtime hardening, HTTP security headers, ORM pool bounds, and perimeter WAF
checks (Check 9 — `runtimeHardening` / SIG009) for Ship Integrity Gate (v2.2.0):
  9.1 [R-PAT-04] Runtime anti-patterns: eval(), new Function(), unsanitized
      dangerouslySetInnerHTML, and personal host path leaks.
  9.2 HTTP Security Headers in next.config.{ts,mjs,js,cjs} (CSP, HSTS,
      X-Frame-Options, X-Content-Type-Options, Referrer-Policy,
      Permissions-Policy, poweredByHeader: false).
  9.3 [R-DB-02] ORM singleton & connection pool bounds in prisma.{ts,js}.
  9.4 [R-SEC-06] Perimeter WAF matcher coverage (/api) in proxy.ts/middleware.ts.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from gate_checks import (  # noqa: E402
    CODE_EXTENSIONS,
    IGNORE_MARKER,
    _join_ws_subdir,
    _strip_code_strings_and_comments,
    strip_multiline_block_comments,
)
from gate_config import RepoReader  # noqa: E402

EVAL_OR_FUNCTION_RE = re.compile(r"\b(?:eval\s*\(|new\s+Function\s*\()")
DANGEROUS_HTML_RE = re.compile(r"\bdangerouslySetInnerHTML\b")
HTML_SANITIZER_RE = re.compile(
    r"\b(?:DOMPurify|sanitizeHtml|sanitize|xss|escapeHtml|purify)\b",
    re.IGNORECASE,
)
HOST_PATH_LEAK_RE = re.compile(
    r"""(?:[A-Za-z]:\\{1,2}Users\\{1,2}[^\\\s"'`]+\\{1,2}|[A-Za-z]:/Users/[^/\s"'`]+/|/Users/[A-Za-z0-9._-]+/|/home/[A-Za-z0-9._-]+/)"""
)

NEXT_CONFIG_CANDIDATES = (
    "next.config.ts",
    "next.config.mjs",
    "next.config.js",
    "next.config.cjs",
)
REQUIRED_SECURITY_HEADERS = (
    "Content-Security-Policy",
    "Strict-Transport-Security",
    "X-Frame-Options",
    "X-Content-Type-Options",
    "Referrer-Policy",
    "Permissions-Policy",
)
POWERED_BY_FALSE_RE = re.compile(r"\bpoweredByHeader\s*:\s*false\b")

PRISMA_CLIENT_CANDIDATES = (
    "src/lib/prisma.ts",
    "src/lib/prisma.js",
    "lib/prisma.ts",
    "lib/prisma.js",
    "src/server/prisma.ts",
    "src/server/db.ts",
)
POOL_INSTANTIATION_RE = re.compile(r"\b(?:new\s+Pool\s*\(|new\s+PrismaPg\s*\()")
POOL_MAX_RE = re.compile(r"\bmax\s*:")
POOL_TIMEOUT_RE = re.compile(
    r"\b(?:connectionTimeoutMillis|idleTimeoutMillis|statement_timeout)\b"
)

PERIMETER_CANDIDATES = (
    "src/proxy.ts",
    "src/middleware.ts",
    "proxy.ts",
    "middleware.ts",
)
WAF_INDICATOR_RE = re.compile(
    r"(?:/\.env|/\.git|wp-login|phpmyadmin|rateLimit|ratelimit|403|429)",
    re.IGNORECASE,
)
MATCHER_EXCLUDES_API_RE = re.compile(
    r"""matcher\s*:[^\n]*\(\?\![^)]*\bapi\b""",
    re.IGNORECASE,
)


def _is_test_file(rel: str) -> bool:
    fname = Path(rel).name
    return ".test." in fname or ".spec." in fname or fname.startswith("test_")


def audit_runtime_hardening(
    root_dir: Path,
    ignore_patterns: list[re.Pattern[str]] | None = None,
    diff_files: set[str] | None = None,
    *,
    reader: RepoReader | None = None,
    workspace_roots: list[str] | None = None,
) -> list[dict[str, Any]]:
    """
    Check 9 — Audits runtime anti-patterns ([R-PAT-04]), Next.js HTTP security
    headers, ORM connection pool bounds ([R-DB-02]), and perimeter WAF matcher
    coverage ([R-SEC-06]) across the repo root and discovered monorepo workspaces.
    """
    active_reader = reader or RepoReader(root_dir, staged=False)
    patterns = ignore_patterns or []
    roots = workspace_roots if workspace_roots is not None else [""]
    findings: list[dict[str, Any]] = []

    # 9.1 [R-PAT-04] Runtime anti-patterns in src/ and app/
    candidates_set: set[str] = set()
    for ws in roots:
        for sub in ("src", "app"):
            candidates_set.update(
                active_reader.list_files(
                    _join_ws_subdir(ws, sub),
                    allowed_extensions=CODE_EXTENSIONS,
                    ignore_patterns=patterns,
                    diff_files=diff_files,
                )
            )

    for rel in sorted(candidates_set):
        if _is_test_file(rel):
            continue
        content = active_reader.read_text(rel)
        if not content:
            continue
        raw_lines = content.splitlines()
        cleaned_lines = strip_multiline_block_comments(raw_lines)
        cleaned_content = "\n".join(cleaned_lines)
        has_sanitizer = bool(HTML_SANITIZER_RE.search(cleaned_content))

        for idx, line in enumerate(cleaned_lines, start=1):
            raw_line = raw_lines[idx - 1]
            prev_raw = raw_lines[idx - 2] if idx >= 2 else ""
            if IGNORE_MARKER in raw_line or IGNORE_MARKER in prev_raw:
                continue

            code_only = _strip_code_strings_and_comments(line)
            if EVAL_OR_FUNCTION_RE.search(code_only):
                findings.append(
                    {
                        "file": rel,
                        "line": idx,
                        "rule": "runtime-eval-function",
                        "message": "Dynamic code execution (eval/new Function) is forbidden ([R-PAT-04]).",
                        "target": f"{rel}:{idx}:eval",
                    }
                )

            if not has_sanitizer and DANGEROUS_HTML_RE.search(code_only):
                findings.append(
                    {
                        "file": rel,
                        "line": idx,
                        "rule": "unsanitized-html-injection",
                        "message": "dangerouslySetInnerHTML used without an HTML sanitizer (e.g. DOMPurify) ([R-PAT-04]).",
                        "target": f"{rel}:{idx}:html",
                    }
                )

            if HOST_PATH_LEAK_RE.search(line):
                findings.append(
                    {
                        "file": rel,
                        "line": idx,
                        "rule": "host-path-leak",
                        "message": "Hardcoded personal host filesystem path detected in source code ([R-PAT-04]).",
                        "target": f"{rel}:{idx}:host-path",
                    }
                )

    # 9.2 HTTP Security Headers in next.config.*
    for ws in roots:
        for cfg_name in NEXT_CONFIG_CANDIDATES:
            rel_cfg = _join_ws_subdir(ws, cfg_name)
            if not active_reader.file_exists(rel_cfg):
                continue
            if diff_files is not None and rel_cfg not in diff_files:
                continue
            content = active_reader.read_text(rel_cfg)
            if not content or IGNORE_MARKER in content:
                continue
            cleaned = "\n".join(strip_multiline_block_comments(content.splitlines()))
            if not POWERED_BY_FALSE_RE.search(cleaned):
                findings.append(
                    {
                        "file": rel_cfg,
                        "line": 1,
                        "rule": "next-missing-powered-by-false",
                        "message": f"{rel_cfg} should set 'poweredByHeader: false' to avoid framework fingerprinting.",
                        "target": f"{rel_cfg}:poweredByHeader",
                    }
                )
            lower_cfg = cleaned.lower()
            missing_headers = [
                hdr
                for hdr in REQUIRED_SECURITY_HEADERS
                if hdr.lower() not in lower_cfg
            ]
            if missing_headers:
                findings.append(
                    {
                        "file": rel_cfg,
                        "line": 1,
                        "rule": "next-missing-security-headers",
                        "message": f"{rel_cfg} is missing HTTP security header(s): {', '.join(missing_headers)}.",
                        "target": f"{rel_cfg}:headers",
                    }
                )

    # 9.3 [R-DB-02] ORM Singleton & Pool Bounds
    for ws in roots:
        for prisma_rel_sub in PRISMA_CLIENT_CANDIDATES:
            rel_prisma = _join_ws_subdir(ws, prisma_rel_sub)
            if not active_reader.file_exists(rel_prisma):
                continue
            if diff_files is not None and rel_prisma not in diff_files:
                continue
            content = active_reader.read_text(rel_prisma)
            if not content or IGNORE_MARKER in content:
                continue
            cleaned = "\n".join(strip_multiline_block_comments(content.splitlines()))
            if "globalThis" not in cleaned and "global." not in cleaned:
                findings.append(
                    {
                        "file": rel_prisma,
                        "line": 1,
                        "rule": "prisma-missing-singleton",
                        "message": f"{rel_prisma} does not cache the ORM client on globalThis (singleton risk in serverless/dev) ([R-DB-02]).",
                        "target": f"{rel_prisma}:singleton",
                    }
                )
            if POOL_INSTANTIATION_RE.search(cleaned):
                if not (POOL_MAX_RE.search(cleaned) and POOL_TIMEOUT_RE.search(cleaned)):
                    findings.append(
                        {
                            "file": rel_prisma,
                            "line": 1,
                            "rule": "prisma-unbounded-pool",
                            "message": f"{rel_prisma} creates a DB Pool without explicit 'max' and timeout bounds ([R-DB-02]).",
                            "target": f"{rel_prisma}:pool",
                        }
                    )

    # 9.4 [R-SEC-06] Perimeter WAF matcher coverage in proxy.ts / middleware.ts
    for ws in roots:
        for perim_sub in PERIMETER_CANDIDATES:
            rel_perim = _join_ws_subdir(ws, perim_sub)
            if not active_reader.file_exists(rel_perim):
                continue
            if diff_files is not None and rel_perim not in diff_files:
                continue
            content = active_reader.read_text(rel_perim)
            if not content or IGNORE_MARKER in content:
                continue
            cleaned = "\n".join(strip_multiline_block_comments(content.splitlines()))
            if WAF_INDICATOR_RE.search(cleaned) and MATCHER_EXCLUDES_API_RE.search(
                cleaned
            ):
                findings.append(
                    {
                        "file": rel_perim,
                        "line": 1,
                        "rule": "waf-excludes-api-matcher",
                        "message": f"{rel_perim} defines WAF/rate-limit logic but its matcher excludes '/api' routes ([R-SEC-06]).",
                        "target": f"{rel_perim}:matcher",
                    }
                )

    return findings
