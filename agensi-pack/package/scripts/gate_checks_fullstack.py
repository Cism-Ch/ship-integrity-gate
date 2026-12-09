#!/usr/bin/env python3
"""
Full-stack production security, database migration/RLS, and environment sync
checks (Checks 6, 7, 8) for Ship Integrity Gate (v2):
  6. Server & Webhook Security ('use client' boundary leaks, per-function 'use server'
     auth + input validation, and webhook cryptographic signature verification)
  7. Database Migrations & Supabase RLS Shield (destructive SQL + cross-migration RLS)
  8. Environment Variable Sync (process.env.* / env.* vs .env.example/.schema & src/env.ts)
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
    ALLOWED_ENV_TEMPLATES,
    CODE_EXTENSIONS,
    IGNORE_MARKER,
    _join_ws_subdir,
    _strip_code_strings_and_comments,
    strip_multiline_block_comments,
)
from gate_config import RepoReader, compile_posix_glob  # noqa: E402

USE_CLIENT_DIRECTIVE_RE = re.compile(r'^\s*["\']use client["\']\s*;?\s*$')
USE_SERVER_DIRECTIVE_RE = re.compile(r'^\s*["\']use server["\']\s*;?\s*$')

SERVER_ONLY_IMPORT_RE = re.compile(
    r"""^\s*import\s+(?!type\b)[^;]*?\bfrom\s+['"](@prisma/client|@/lib/prisma|@/server(?:/[^'"]*)?|drizzle-orm(?:/[^'"]*)?|next/headers|server-only|node:(?:fs|crypto|child_process)|fs|child_process)['"]"""
)

# Matches single-line AND multi-line exported async function / arrow declarations
EXPORTED_ASYNC_FN_START_RE = re.compile(
    r"^\s*export\s+(?:async\s+function\s+([A-Za-z0-9_]+)\s*(?:<[^>]*>)?\s*\(|const\s+([A-Za-z0-9_]+)\s*=\s*async\s*(?:<[^>]*>)?\s*\()"
)

API_ROUTE_GLOB = compile_posix_glob("**/api/**/route.*")
API_PUBLIC_SKIP_GLOBS = [
    compile_posix_glob("**/api/auth/**/route.*"),
    compile_posix_glob("**/api/health/**/route.*"),
    compile_posix_glob("**/api/health/route.*"),
]
MUTATING_HTTP_METHODS = {"POST", "PUT", "PATCH", "DELETE"}
REQUEST_BODY_READ_RE = re.compile(
    r"\.(?:json|formData|text)\s*\("
)

AUTH_GUARD_RE = re.compile(
    r"\b(?:auth|getSession|getServerSession|getUser|currentUser|requireUser|requireAuth|requireSession|verifySession|assertAuth)\s*\("
)
INPUT_VALIDATION_RE = re.compile(
    r"\b(?:z\.[A-Za-z0-9_]+|[A-Za-z0-9_]*Schema\.(?:parse|safeParse|parseAsync|safeParseAsync)|\.safeParse\s*\(|\.parse\s*\(|v\.parse\s*\(|safeParseAsync\s*\(|parseWithZod\s*\(|validate[A-Za-z0-9_]*\s*\()"
)

WEBHOOK_PATH_GLOBS = [
    compile_posix_glob("**/api/**/webhook*/**/route.*"),
    compile_posix_glob("**/api/**/webhooks/**/route.*"),
    compile_posix_glob("**/webhooks/**/route.*"),
]
WEBHOOK_VERIFY_RE = re.compile(
    r"\b(?:verify|verifySignature|constructEvent|constructEventAsync|Webhook|timingSafeEqual|createHmac)\s*\("
)

# Check 6.5 — Anti Open Redirect (CWE-601)
REDIRECT_PARAM_EXTRACT_RE = re.compile(
    r"""(?:const|let|var)\s+([A-Za-z0-9_]+)\s*=\s*[^\n;]*\bsearchParams(?:\.get\s*\(\s*['"](?:callbackUrl|returnTo|redirectTo|next)['"]\s*\)|\.(?:callbackUrl|returnTo|redirectTo|next)\b)"""
)
REDIRECT_CALL_DIRECT_RE = re.compile(
    r"""\b(?:NextResponse\.)?redirect\s*\([^\n)]*\bsearchParams(?:\.get\s*\(\s*['"](?:callbackUrl|returnTo|redirectTo|next)['"]\s*\)|\.(?:callbackUrl|returnTo|redirectTo|next)\b)"""
)
REDIRECT_SAFE_GUARD_RE = re.compile(
    r"""(?:\.startsWith\s*\(\s*['"]/['"]\s*\)|\b(?:isSafeRedirect|sanitizeCallbackUrl|sanitizeRedirect|safeRedirect|validateRedirect|validateCallbackUrl)\s*\(|['"]//['"])"""
)

# Check 6.6 — Sensitive Data Exposure ([R-SEC-02])
SENSITIVE_SELECT_RE = re.compile(
    r"\bselect\s*:\s*\{[^}]*\b(passwordHash|password_hash|hashedPassword|privateKey|secretKey)\s*:\s*true\b"
)
SENSITIVE_JSON_RESPONSE_RE = re.compile(
    r"\bNextResponse\.json\s*\([^;\n]*\b(passwordHash|password_hash|hashedPassword|privateKey|secretKey|kycDocumentUrl)\b"
)

# Check 6.7 — S3 Object Storage Proxy & Private Streaming ([R-API-05])
S3_COMMAND_RE = re.compile(r"\bnew\s+(PutObjectCommand|GetObjectCommand)\s*\(")
S3_TRAVERSAL_GUARD_RE = re.compile(
    r"""(?:\.\.|\\\\|\\0|\b(?:sanitizeKey|validateS3Key|validateObjectKey|isSafeKey|normalizeS3Key)\s*\()"""
)

# Check 7.3 — Broad SQL Grants to client roles ([R-DB-05])
BROAD_SQL_GRANT_RE = re.compile(
    r"\bGRANT\s+(?:ALL(?:\s+PRIVILEGES)?|(?:(?:INSERT|UPDATE|DELETE|TRUNCATE|REFERENCES|TRIGGER)\s*,?\s*)+)\s+ON\b[^;]*\bTO\s+(?:[^;]*\b)?(anon|authenticated|PUBLIC)\b",
    re.IGNORECASE,
)

DESTRUCTIVE_SQL_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"\bDROP\s+TABLE\b", re.IGNORECASE), "DROP TABLE statement"),
    (re.compile(r"\bDROP\s+COLUMN\b", re.IGNORECASE), "DROP COLUMN statement"),
    (
        re.compile(r"\bTRUNCATE\s+(?:TABLE\s+)?[A-Za-z0-9_.\"]+", re.IGNORECASE),
        "TRUNCATE TABLE statement",
    ),
]
ADD_COL_NOT_NULL_RE = re.compile(
    r"\bADD\s+(?:COLUMN\s+)?(?:IF\s+NOT\s+EXISTS\s+)?[A-Za-z0-9_\"]+\s+([^;,)]+)",
    re.IGNORECASE,
)

CREATE_TABLE_RE = re.compile(
    r"\bCREATE\s+(?:(TEMP|TEMPORARY|UNLOGGED)\s+)?TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?([A-Za-z0-9_.\"]+)\b",
    re.IGNORECASE,
)
DROP_TABLE_NAME_RE = re.compile(
    r"\bDROP\s+TABLE\s+(?:IF\s+EXISTS\s+)?([A-Za-z0-9_.\"]+)\b",
    re.IGNORECASE,
)
ENABLE_RLS_RE = re.compile(
    r"\bALTER\s+TABLE\s+(?:IF\s+EXISTS\s+)?(?:ONLY\s+)?([A-Za-z0-9_.\"]+)\s+ENABLE\s+ROW\s+LEVEL\s+SECURITY\b",
    re.IGNORECASE,
)

ENV_TYPED_SCHEMA_FILES = (
    "src/env.ts",
    "src/env.mjs",
    "src/env.js",
    "src/lib/env.ts",
    "src/lib/env.mjs",
    "src/lib/env.js",
)

PROCESS_ENV_RE = re.compile(
    r"\b(?:process\.env|import\.meta\.env)\.([A-Z][A-Z0-9_]+)\b"
)
TYPED_ENV_IMPORT_RE = re.compile(
    r"""\bimport\s+\{[^}]*\benv\b[^}]*\}\s+from\s+['"](?:@/env|@/lib/env|~/env|\.{1,2}/env)['"]"""
)
TYPED_ENV_ACCESS_RE = re.compile(r"\benv\.([A-Z][A-Z0-9_]+)\b")
ENV_TEMPLATE_ACTIVE_RE = re.compile(r"^\s*(?:export\s+)?([A-Z][A-Z0-9_]+)\s*=")
ENV_TEMPLATE_COMMENTED_RE = re.compile(
    r"^\s*#\s*(?:export\s+)?([A-Z][A-Z0-9_]+)\s*="
)
ENV_TS_KEY_RE = re.compile(r"\b([A-Z][A-Z0-9_]+)\s*:")

PLATFORM_ENV_VARS = {
    "NODE_ENV",
    "CI",
    "PORT",
    "HOST",
    "HOSTNAME",
    "TZ",
    "PWD",
    "HOME",
    "PATH",
    "ANALYZE",
    "NEXT_RUNTIME",
    "NEXT_PHASE",
    "SKIP_ENV_VALIDATION",
    "VITEST",
    "JEST_WORKER_ID",
    "MODE",
    "DEV",
    "PROD",
    "SSR",
    "BASE_URL",
}
PLATFORM_ENV_PREFIXES = ("VERCEL", "PLAYWRIGHT_", "GITHUB_", "NPM_PACKAGE_")


def _has_module_directive(lines: list[str], directive_re: re.Pattern[str]) -> bool:
    """Checks whether 'use client' or 'use server' appears at the top of a module."""
    in_block_comment = False
    for raw in lines[:30]:
        s = raw.strip()
        if not s:
            continue
        if in_block_comment:
            if "*/" in s:
                in_block_comment = False
            continue
        if s.startswith("/*"):
            if "*/" not in s:
                in_block_comment = True
            continue
        if s.startswith("//"):
            continue
        return bool(directive_re.match(s))
    return False


def _extract_exported_async_functions(
    raw_lines: list[str], cleaned_lines: list[str]
) -> list[dict[str, Any]]:
    """
    Extracts individual exported async function blocks using paren + brace stacks so
    both single-line and multi-line TypeScript Server Actions / API Route Handlers
    are audited independently for Auth and Validation.
    """
    functions: list[dict[str, Any]] = []
    n = len(cleaned_lines)
    i = 0

    while i < n:
        line = cleaned_lines[i]
        m = EXPORTED_ASYNC_FN_START_RE.match(line)
        if not m:
            i += 1
            continue

        fn_name = m.group(1) or m.group(2) or "anonymous"
        start_line = i + 1
        prev_line = raw_lines[i - 1] if i >= 1 else ""

        # Accumulate parameter list across multiple lines until matching ')'
        param_chars: list[str] = []
        paren_depth = 1
        sig_end_idx = i
        col = m.end()
        j = i
        while j < n and paren_depth > 0:
            cur_clean = _strip_code_strings_and_comments(cleaned_lines[j])
            while col < len(cur_clean) and paren_depth > 0:
                ch = cur_clean[col]
                if ch == "(":
                    paren_depth += 1
                    param_chars.append(ch)
                elif ch == ")":
                    paren_depth -= 1
                    if paren_depth > 0:
                        param_chars.append(ch)
                else:
                    param_chars.append(ch)
                col += 1
            sig_end_idx = j
            if paren_depth > 0:
                param_chars.append(" ")
                j += 1
                col = 0

        # Track function body braces starting from sig_end_idx
        depth = 0
        opened = False
        raw_body_lines: list[str] = raw_lines[i:sig_end_idx]
        clean_body_lines: list[str] = cleaned_lines[i:sig_end_idx]
        k = sig_end_idx
        while k < n:
            raw_body_lines.append(raw_lines[k])
            clean_body_lines.append(cleaned_lines[k])
            cur_code = _strip_code_strings_and_comments(cleaned_lines[k])
            if k == sig_end_idx:
                cur_code = cur_code[col:]
            opens = cur_code.count("{")
            closes = cur_code.count("}")
            if opens > 0:
                opened = True
            depth += opens - closes
            if opened and depth <= 0:
                break
            k += 1

        functions.append(
            {
                "name": fn_name,
                "params": "".join(param_chars).strip(),
                "line": start_line,
                "prev_line": prev_line,
                "raw_body": "\n".join(raw_body_lines),
                "body": "\n".join(clean_body_lines),
            }
        )
        i = max(i + 1, k + 1)

    return functions


def audit_server_security(
    root_dir: Path,
    ignore_patterns: list[re.Pattern[str]] | None = None,
    diff_files: set[str] | None = None,
    *,
    reader: RepoReader | None = None,
    workspace_roots: list[str] | None = None,
) -> list[dict[str, Any]]:
    """
    Check 6 — Audits Next.js / Full-Stack server boundaries, Server Actions, Webhooks & API routes:
      1. 'use client' importing server-only DB/auth modules (non-bypassable inline).
      2. Per-function 'use server' checks (single & multi-line) for Auth guard AND Input Validation.
      3. Webhook route handlers missing cryptographic signature verification.
      4. Mutating API Route Handlers (POST/PUT/PATCH/DELETE) missing Auth or body validation.
    """
    active_reader = reader or RepoReader(root_dir, staged=False)
    patterns = ignore_patterns or []
    roots = workspace_roots if workspace_roots is not None else [""]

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

    findings: list[dict[str, Any]] = []
    for rel in sorted(candidates_set):
        content = active_reader.read_text(rel)
        if not content:
            continue
        raw_lines = content.splitlines()
        cleaned_lines = strip_multiline_block_comments(raw_lines)
        cleaned_content = "\n".join(cleaned_lines)

        # 6.1 Client/Server boundary leak
        if _has_module_directive(raw_lines, USE_CLIENT_DIRECTIVE_RE):
            for idx, line in enumerate(cleaned_lines, start=1):
                imp_m = SERVER_ONLY_IMPORT_RE.match(line)
                if imp_m:
                    mod_name = imp_m.group(1)
                    findings.append(
                        {
                            "file": rel,
                            "line": idx,
                            "rule": "client-server-leak",
                            "message": f"'use client' file imports server-only module '{mod_name}'.",
                            "target": mod_name,
                        }
                    )

        # 6.2 Per-function 'use server' Auth & Validation checks
        module_is_server = _has_module_directive(raw_lines, USE_SERVER_DIRECTIVE_RE)
        extracted_fns: list[dict[str, Any]] | None = None
        if module_is_server or "use server" in cleaned_content:
            extracted_fns = _extract_exported_async_functions(raw_lines, cleaned_lines)
            for fn in extracted_fns:
                body = fn["body"]
                raw_body = fn["raw_body"]
                inline_is_server = any(
                    USE_SERVER_DIRECTIVE_RE.match(bl) for bl in body.splitlines()[1:6]
                )
                if not (module_is_server or inline_is_server):
                    continue

                if IGNORE_MARKER in fn["prev_line"] or IGNORE_MARKER in raw_body:
                    continue

                has_auth = bool(AUTH_GUARD_RE.search(body))
                params = fn["params"]
                has_params = bool(params and params not in ("_", "_?: never"))
                has_validation = (not has_params) or bool(
                    INPUT_VALIDATION_RE.search(body)
                )

                if not has_auth:
                    findings.append(
                        {
                            "file": rel,
                            "line": fn["line"],
                            "rule": "server-action-missing-auth",
                            "message": f"Server Action '{fn['name']}' has no authentication/session guard.",
                            "target": fn["name"],
                        }
                    )
                if not has_validation:
                    findings.append(
                        {
                            "file": rel,
                            "line": fn["line"],
                            "rule": "server-action-missing-validation",
                            "message": f"Server Action '{fn['name']}' accepts parameters without schema validation (e.g. Zod).",
                            "target": fn["name"],
                        }
                    )

        # 6.3 Webhook signature verification check
        is_webhook = any(g.match(rel) is not None for g in WEBHOOK_PATH_GLOBS)
        if is_webhook:
            if not WEBHOOK_VERIFY_RE.search(cleaned_content):
                findings.append(
                    {
                        "file": rel,
                        "line": 1,
                        "rule": "webhook-missing-verify",
                        "message": "Webhook route handler has no signature verification call (verify / constructEvent / Webhook).",
                        "target": rel,
                    }
                )
            continue

        # 6.4 Mutating API Route Handlers (POST/PUT/PATCH/DELETE) Auth + Body Validation
        if API_ROUTE_GLOB.match(rel) is not None and not any(
            g.match(rel) is not None for g in API_PUBLIC_SKIP_GLOBS
        ):
            fns = (
                extracted_fns
                if extracted_fns is not None
                else _extract_exported_async_functions(raw_lines, cleaned_lines)
            )
            for fn in fns:
                if fn["name"] not in MUTATING_HTTP_METHODS:
                    continue
                if IGNORE_MARKER in fn["prev_line"] or IGNORE_MARKER in fn["raw_body"]:
                    continue
                body = fn["body"]
                if not AUTH_GUARD_RE.search(body):
                    findings.append(
                        {
                            "file": rel,
                            "line": fn["line"],
                            "rule": "api-route-missing-auth",
                            "message": f"API route handler '{fn['name']}' has no authentication/session guard.",
                            "target": f"{rel}:{fn['name']}",
                        }
                    )
                if REQUEST_BODY_READ_RE.search(body) and not INPUT_VALIDATION_RE.search(
                    body
                ):
                    findings.append(
                        {
                            "file": rel,
                            "line": fn["line"],
                            "rule": "api-route-missing-validation",
                            "message": f"API route handler '{fn['name']}' reads request body without schema validation (e.g. Zod).",
                            "target": f"{rel}:{fn['name']}",
                        }
                    )

        # 6.5 Anti Open Redirect (CWE-601)
        if not REDIRECT_SAFE_GUARD_RE.search(cleaned_content):
            extracted_redirect_vars: dict[str, int] = {}
            for idx, line in enumerate(cleaned_lines, start=1):
                prev_raw = raw_lines[idx - 2] if idx >= 2 else ""
                if IGNORE_MARKER in raw_lines[idx - 1] or IGNORE_MARKER in prev_raw:
                    continue
                if REDIRECT_CALL_DIRECT_RE.search(line):
                    findings.append(
                        {
                            "file": rel,
                            "line": idx,
                            "rule": "open-redirect-unsanitized",
                            "message": "Redirect uses searchParams callback/return URL without internal relative-path sanitization (CWE-601).",
                            "target": f"{rel}:redirect",
                        }
                    )
                    continue
                m_var = REDIRECT_PARAM_EXTRACT_RE.search(line)
                if m_var:
                    extracted_redirect_vars[m_var.group(1)] = idx
                elif extracted_redirect_vars and "redirect(" in line:
                    for var_name in list(extracted_redirect_vars):
                        if re.search(
                            rf"\b(?:NextResponse\.)?redirect\s*\([^)]*\b{re.escape(var_name)}\b",
                            line,
                        ):
                            findings.append(
                                {
                                    "file": rel,
                                    "line": idx,
                                    "rule": "open-redirect-unsanitized",
                                    "message": f"Redirect uses unsanitized '{var_name}' from searchParams; enforce internal '/' path without '//' or '\\' (CWE-601).",
                                    "target": f"{rel}:{var_name}",
                                }
                            )
                            extracted_redirect_vars.pop(var_name, None)

        # 6.6 Zero Sensitive Data Exposure ([R-SEC-02])
        for idx, line in enumerate(cleaned_lines, start=1):
            prev_raw = raw_lines[idx - 2] if idx >= 2 else ""
            if IGNORE_MARKER in raw_lines[idx - 1] or IGNORE_MARKER in prev_raw:
                continue
            m_sel = SENSITIVE_SELECT_RE.search(line)
            if m_sel:
                field_name = m_sel.group(1)
                findings.append(
                    {
                        "file": rel,
                        "line": idx,
                        "rule": "sensitive-data-exposure",
                        "message": f"Sensitive field '{field_name}' explicitly selected for query output ([R-SEC-02]).",
                        "target": field_name,
                    }
                )
            m_json = SENSITIVE_JSON_RESPONSE_RE.search(line)
            if m_json:
                field_name = m_json.group(1)
                findings.append(
                    {
                        "file": rel,
                        "line": idx,
                        "rule": "sensitive-data-exposure",
                        "message": f"Sensitive field '{field_name}' referenced directly in NextResponse.json() ([R-SEC-02]).",
                        "target": field_name,
                    }
                )

        # 6.7 Server-Side S3 Proxy & Private Document Streaming ([R-API-05])
        s3_matches = list(S3_COMMAND_RE.finditer(cleaned_content))
        if s3_matches:
            s3_cmd_names = {m.group(1) for m in s3_matches}
            first_s3_line = cleaned_content[: s3_matches[0].start()].count("\n") + 1
            prev_raw = raw_lines[first_s3_line - 2] if first_s3_line >= 2 else ""
            s3_ignored = (
                IGNORE_MARKER in raw_lines[first_s3_line - 1]
                or IGNORE_MARKER in prev_raw
            )
            if not s3_ignored:
                if "Key" in cleaned_content and not S3_TRAVERSAL_GUARD_RE.search(
                    cleaned_content
                ):
                    findings.append(
                        {
                            "file": rel,
                            "line": first_s3_line,
                            "rule": "s3-missing-traversal-guard",
                            "message": "S3 object command lacks key path-traversal guard (reject '..', '\\', '\\0') ([R-API-05]).",
                            "target": f"{rel}:s3-key",
                        }
                    )
                if "GetObjectCommand" in s3_cmd_names and API_ROUTE_GLOB.match(rel) is not None:
                    lower_txt = cleaned_content.lower()
                    if "no-store" not in lower_txt or "nosniff" not in lower_txt:
                        findings.append(
                            {
                                "file": rel,
                                "line": first_s3_line,
                                "rule": "s3-private-stream-headers",
                                "message": "Private S3 GetObjectCommand route should set 'Cache-Control: private, no-store' and 'X-Content-Type-Options: nosniff' ([R-API-05]).",
                                "target": f"{rel}:s3-headers",
                            }
                        )

    return findings


def _split_sql_statements(raw_lines: list[str]) -> list[tuple[int, str, bool]]:
    """
    Splits SQL content into complete `;`-terminated statements while stripping
    `--` and `/* ... */` comments, preserving each statement's 1-based start line
    and detecting `-- ship-gate-ignore` on the statement or preceding line.
    """
    statements: list[tuple[int, str, bool]] = []
    in_block = False
    cur_parts: list[str] = []
    cur_start_line: int | None = None
    cur_ignored = False

    def _flush() -> None:
        nonlocal cur_parts, cur_start_line, cur_ignored
        stmt = " ".join(" ".join(cur_parts).split()).strip()
        if stmt and cur_start_line is not None:
            statements.append((cur_start_line, stmt, cur_ignored))
        cur_parts = []
        cur_start_line = None
        cur_ignored = False

    for idx, raw in enumerate(raw_lines, start=1):
        prev_raw = raw_lines[idx - 2] if idx >= 2 else ""
        line_has_ignore = (IGNORE_MARKER in raw) or (IGNORE_MARKER in prev_raw)

        # Strip /* ... */ and -- comments on this line (respecting single quotes)
        out: list[str] = []
        in_sq = False
        i = 0
        n = len(raw)
        while i < n:
            ch = raw[i]
            if in_block:
                if ch == "*" and i + 1 < n and raw[i + 1] == "/":
                    in_block = False
                    i += 2
                else:
                    i += 1
                continue
            if in_sq:
                out.append(ch)
                if ch == "'" and i + 1 < n and raw[i + 1] == "'":
                    out.append("'")
                    i += 2
                elif ch == "'":
                    in_sq = False
                    i += 1
                else:
                    i += 1
                continue
            if ch == "-" and i + 1 < n and raw[i + 1] == "-":
                break
            if ch == "/" and i + 1 < n and raw[i + 1] == "*":
                in_block = True
                i += 2
                continue
            if ch == "'":
                in_sq = True
                out.append(ch)
                i += 1
                continue
            out.append(ch)
            i += 1

        clean_line = "".join(out).strip()
        if not clean_line:
            continue

        # Split multiple statements on the same line by ';'
        segments = clean_line.split(";")
        for seg_idx, seg in enumerate(segments):
            part = seg.strip()
            if part:
                if cur_start_line is None:
                    cur_start_line = idx
                if line_has_ignore:
                    cur_ignored = True
                cur_parts.append(part)
            if seg_idx < len(segments) - 1:
                _flush()

    _flush()
    return statements


def _normalize_pg_table_name(raw_ident: str) -> tuple[str, str]:
    """Splits optional schema and table name ('public.users' -> ('public', 'users'))."""
    cleaned = raw_ident.strip().replace('"', "")
    if "." in cleaned:
        schema, table = cleaned.split(".", 1)
        return (schema.lower(), table.lower())
    return ("public", cleaned.lower())


def audit_db_migrations(
    root_dir: Path,
    ignore_patterns: list[re.Pattern[str]] | None = None,
    diff_files: set[str] | None = None,
    *,
    reader: RepoReader | None = None,
    workspace_roots: list[str] | None = None,
) -> list[dict[str, Any]]:
    """
    Check 7 — Audits SQL migrations (complete `;` statements across root & monorepo workspaces):
      1. Destructive SQL (DROP TABLE, DROP COLUMN, TRUNCATE, multi-line ADD COLUMN NOT NULL without DEFAULT).
      2. Cross-migration Supabase RLS check ensuring every active public table enables RLS.
    """
    active_reader = reader or RepoReader(root_dir, staged=False)
    patterns = ignore_patterns or []
    roots = workspace_roots if workspace_roots is not None else [""]
    findings: list[dict[str, Any]] = []

    migration_roots = ("prisma/migrations", "supabase/migrations", "drizzle", "migrations")
    sql_candidates: set[str] = set()
    for ws in roots:
        for sub in migration_roots:
            sql_candidates.update(
                active_reader.list_files(
                    _join_ws_subdir(ws, sub),
                    allowed_extensions={".sql"},
                    ignore_patterns=patterns,
                    diff_files=diff_files,
                )
            )

    # 7.1 Destructive / blocking DDL scan on complete SQL statements
    for rel in sorted(sql_candidates):
        content = active_reader.read_text(rel)
        if not content:
            continue
        for start_line, stmt, is_ignored in _split_sql_statements(content.splitlines()):
            if is_ignored:
                continue
            for pat, label in DESTRUCTIVE_SQL_PATTERNS:
                if pat.search(stmt):
                    findings.append(
                        {
                            "file": rel,
                            "line": start_line,
                            "rule": "destructive-sql",
                            "message": f"Destructive SQL migration operation: {label}.",
                            "target": label,
                        }
                    )
                    break
            else:
                for add_m in ADD_COL_NOT_NULL_RE.finditer(stmt):
                    col_tail = add_m.group(1).upper()
                    if "NOT NULL" in col_tail and "DEFAULT" not in col_tail:
                        findings.append(
                            {
                                "file": rel,
                                "line": start_line,
                                "rule": "add-not-null-without-default",
                                "message": "ADD COLUMN ... NOT NULL without DEFAULT locks/fails on populated tables.",
                                "target": stmt[:50],
                            }
                        )
                        break

    # 7.2 Cross-migration chronological Supabase RLS resolution across all workspace roots
    all_supa_sql_set: set[str] = set()
    for ws in roots:
        all_supa_sql_set.update(
            active_reader.list_files(
                _join_ws_subdir(ws, "supabase/migrations"),
                allowed_extensions={".sql"},
                ignore_patterns=patterns,
                diff_files=None,
                include_all_index_in_staged=True,
            )
        )
    created_public_tables: dict[str, tuple[str, int, bool]] = {}
    rls_enabled_tables: set[str] = set()

    for rel in sorted(all_supa_sql_set):
        content = active_reader.read_text(rel)
        if not content:
            continue
        for start_line, stmt, has_ignore in _split_sql_statements(content.splitlines()):
            ct_m = CREATE_TABLE_RE.search(stmt)
            if ct_m:
                modifier, raw_tbl = ct_m.groups()
                if modifier and modifier.upper() in ("TEMP", "TEMPORARY", "UNLOGGED"):
                    continue
                schema, tbl = _normalize_pg_table_name(raw_tbl)
                if schema == "public" and tbl:
                    created_public_tables[tbl] = (rel, start_line, has_ignore)

            dt_m = DROP_TABLE_NAME_RE.search(stmt)
            if dt_m:
                schema, tbl = _normalize_pg_table_name(dt_m.group(1))
                if schema == "public":
                    created_public_tables.pop(tbl, None)

            rls_m = ENABLE_RLS_RE.search(stmt)
            if rls_m:
                schema, tbl = _normalize_pg_table_name(rls_m.group(1))
                if schema == "public":
                    rls_enabled_tables.add(tbl)

            # 7.3 Broad SQL Grants to anon / authenticated / PUBLIC ([R-DB-05])
            if not has_ignore and (diff_files is None or rel in diff_files):
                grant_m = BROAD_SQL_GRANT_RE.search(stmt)
                if grant_m:
                    role_name = grant_m.group(1)
                    findings.append(
                        {
                            "file": rel,
                            "line": start_line,
                            "rule": "supabase-broad-grant",
                            "message": f"Overly broad SQL GRANT to '{role_name}'; revoke write/ALL privileges and grant column-scoped SELECT only ([R-DB-05]).",
                            "target": f"{rel}:{role_name}",
                        }
                    )

    for tbl, (origin_rel, origin_line, ignored) in sorted(created_public_tables.items()):
        if ignored or tbl in rls_enabled_tables:
            continue
        if diff_files is not None and origin_rel not in diff_files:
            continue
        findings.append(
            {
                "file": origin_rel,
                "line": origin_line,
                "rule": "supabase-missing-rls",
                "message": f"Supabase public table '{tbl}' is created without ENABLE ROW LEVEL SECURITY.",
                "target": tbl,
            }
        )

    return findings


def audit_env_sync(
    root_dir: Path,
    ignore_patterns: list[re.Pattern[str]] | None = None,
    diff_files: set[str] | None = None,
    *,
    reader: RepoReader | None = None,
    workspace_roots: list[str] | None = None,
) -> tuple[str | None, list[dict[str, Any]]]:
    """
    Check 8 — Verifies environment variables referenced in src/ (across repo root &
    monorepo workspaces) are documented in .env.example/.sample/.template/.schema
    and (when present) validated in src/env.ts. Strictly read-only on all .env* files.
    Returns (skip_reason_or_None, findings).
    """
    active_reader = reader or RepoReader(root_dir, staged=False)
    patterns = ignore_patterns or []
    roots = workspace_roots if workspace_roots is not None else [""]

    present_templates: list[str] = []
    present_schemas: list[str] = []
    all_schema_paths: set[str] = set()
    for ws in roots:
        for tpl in sorted(ALLOWED_ENV_TEMPLATES):
            rel_tpl = _join_ws_subdir(ws, tpl)
            if active_reader.file_exists(rel_tpl) and rel_tpl not in present_templates:
                present_templates.append(rel_tpl)
        for sch in ENV_TYPED_SCHEMA_FILES:
            rel_sch = _join_ws_subdir(ws, sch)
            all_schema_paths.add(rel_sch)
            if active_reader.file_exists(rel_sch) and rel_sch not in present_schemas:
                present_schemas.append(rel_sch)

    if not present_templates and not present_schemas:
        return ("No .env.example/.schema or src/env.ts detected.", [])

    active_tpl_keys: set[str] = set()
    commented_tpl_keys: set[str] = set()
    for tpl in present_templates:
        txt = active_reader.read_text(tpl) or ""
        for line in txt.splitlines():
            m_act = ENV_TEMPLATE_ACTIVE_RE.match(line)
            if m_act:
                active_tpl_keys.add(m_act.group(1))
                continue
            m_com = ENV_TEMPLATE_COMMENTED_RE.match(line)
            if m_com:
                commented_tpl_keys.add(m_com.group(1))

    schema_keys: set[str] = set()
    primary_schema = present_schemas[0] if present_schemas else None
    for sch in present_schemas:
        stxt = active_reader.read_text(sch) or ""
        for m_k in ENV_TS_KEY_RE.finditer(stxt):
            schema_keys.add(m_k.group(1))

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
    seen_missing: set[tuple[str, str]] = set()

    for rel in sorted(candidates_set):
        if rel in all_schema_paths:
            continue
        fname = Path(rel).name
        if ".test." in fname or ".spec." in fname or fname.startswith("test_"):
            continue
        content = active_reader.read_text(rel)
        if not content:
            continue

        uses_typed_env = bool(TYPED_ENV_IMPORT_RE.search(content))
        lines = content.splitlines()
        for idx, line in enumerate(lines, start=1):
            stripped = line.strip()
            if not stripped or stripped.startswith("//") or stripped.startswith("*"):
                continue
            prev_line = lines[idx - 2] if idx >= 2 else ""
            if IGNORE_MARKER in line or IGNORE_MARKER in prev_line:
                continue

            referenced: list[str] = [
                m.group(1) for m in PROCESS_ENV_RE.finditer(line)
            ]
            if uses_typed_env:
                referenced.extend(
                    m.group(1) for m in TYPED_ENV_ACCESS_RE.finditer(line)
                )

            for key in referenced:
                if key in PLATFORM_ENV_VARS or key.startswith(PLATFORM_ENV_PREFIXES):
                    continue

                if present_templates and key not in active_tpl_keys:
                    dedup = (key, "template")
                    if dedup not in seen_missing:
                        seen_missing.add(dedup)
                        tpl_name = present_templates[0]
                        if key in commented_tpl_keys:
                            msg = f"Env var '{key}' used in {rel} is commented out in {tpl_name}."
                        else:
                            msg = f"Env var '{key}' used in {rel} is missing from {tpl_name}."
                        findings.append(
                            {
                                "file": rel,
                                "line": idx,
                                "rule": "missing-env-template",
                                "message": msg,
                                "target": key,
                            }
                        )

                if primary_schema and key not in schema_keys:
                    dedup_s = (key, "schema")
                    if dedup_s not in seen_missing:
                        seen_missing.add(dedup_s)
                        findings.append(
                            {
                                "file": rel,
                                "line": idx,
                                "rule": "missing-env-schema",
                                "message": f"Env var '{key}' used in {rel} is missing from {primary_schema}.",
                                "target": key,
                            }
                        )

    return (None, findings)
