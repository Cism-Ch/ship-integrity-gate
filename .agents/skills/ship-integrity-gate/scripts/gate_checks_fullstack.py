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
    _strip_code_strings_and_comments,
)
from gate_config import RepoReader, compile_posix_glob  # noqa: E402

USE_CLIENT_DIRECTIVE_RE = re.compile(r'^\s*["\']use client["\']\s*;?\s*$')
USE_SERVER_DIRECTIVE_RE = re.compile(r'^\s*["\']use server["\']\s*;?\s*$')

SERVER_ONLY_IMPORT_RE = re.compile(
    r"""^\s*import\s+(?!type\b)[^;]*?\bfrom\s+['"](@prisma/client|@/lib/prisma|@/server(?:/[^'"]*)?|drizzle-orm(?:/[^'"]*)?|next/headers|server-only|node:(?:fs|crypto|child_process)|fs|child_process)['"]"""
)

EXPORTED_ASYNC_FN_RE = re.compile(
    r"^\s*export\s+(?:async\s+function\s+([A-Za-z0-9_]+)\s*\(([^)]*)\)|const\s+([A-Za-z0-9_]+)\s*=\s*async\s*\(([^)]*)\)\s*=>)"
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
    r"\b(?:verify|verifySignature|constructEvent|constructEventAsync|Webhook)\s*\("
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
    lines: list[str],
) -> list[dict[str, Any]]:
    """
    Extracts individual exported async function blocks using a brace stack so
    each Server Action in a file is audited independently for Auth and Validation.
    """
    functions: list[dict[str, Any]] = []
    n = len(lines)
    i = 0

    while i < n:
        line = lines[i]
        m = EXPORTED_ASYNC_FN_RE.match(line)
        if not m:
            i += 1
            continue

        fn_name = m.group(1) or m.group(3) or "anonymous"
        raw_params = (m.group(2) if m.group(1) else m.group(4)) or ""
        start_line = i + 1
        prev_line = lines[i - 1] if i >= 1 else ""

        # Handle multi-line parameter lists if ')' was not on the first line cleanly
        depth = 0
        opened = False
        body_lines: list[str] = []
        j = i
        while j < n:
            cur = lines[j]
            body_lines.append(cur)
            clean = _strip_code_strings_and_comments(cur)
            opens = clean.count("{")
            closes = clean.count("}")
            if opens > 0:
                opened = True
            depth += opens - closes
            if opened and depth <= 0:
                break
            j += 1

        functions.append(
            {
                "name": fn_name,
                "params": raw_params.strip(),
                "line": start_line,
                "prev_line": prev_line,
                "body": "\n".join(body_lines),
            }
        )
        i = max(i + 1, j + 1)

    return functions


def audit_server_security(
    root_dir: Path,
    ignore_patterns: list[re.Pattern[str]] | None = None,
    diff_files: set[str] | None = None,
    *,
    reader: RepoReader | None = None,
) -> list[dict[str, Any]]:
    """
    Check 6 — Audits Next.js / Full-Stack server boundaries, Server Actions, and Webhooks:
      1. 'use client' importing server-only DB/auth modules (non-bypassable inline).
      2. Per-function 'use server' checks for both Auth guard AND Input Validation.
      3. Webhook route handlers missing cryptographic signature verification.
    """
    active_reader = reader or RepoReader(root_dir, staged=False)
    patterns = ignore_patterns or []

    candidates_set: set[str] = set()
    for sub in ("src", "app"):
        candidates_set.update(
            active_reader.list_files(
                sub,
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
        lines = content.splitlines()

        # 6.1 Client/Server boundary leak
        if _has_module_directive(lines, USE_CLIENT_DIRECTIVE_RE):
            for idx, line in enumerate(lines, start=1):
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
        module_is_server = _has_module_directive(lines, USE_SERVER_DIRECTIVE_RE)
        if module_is_server or "use server" in content:
            for fn in _extract_exported_async_functions(lines):
                body = fn["body"]
                inline_is_server = any(
                    USE_SERVER_DIRECTIVE_RE.match(bl) for bl in body.splitlines()[1:6]
                )
                if not (module_is_server or inline_is_server):
                    continue

                if IGNORE_MARKER in fn["prev_line"] or IGNORE_MARKER in body:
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
        if any(g.match(rel) is not None for g in WEBHOOK_PATH_GLOBS):
            if not WEBHOOK_VERIFY_RE.search(content):
                findings.append(
                    {
                        "file": rel,
                        "line": 1,
                        "rule": "webhook-missing-verify",
                        "message": "Webhook route handler has no signature verification call (verify / constructEvent / Webhook).",
                        "target": rel,
                    }
                )

    return findings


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
) -> list[dict[str, Any]]:
    """
    Check 7 — Audits SQL migrations for zero-downtime hazards and missing Supabase RLS:
      1. Destructive SQL (DROP TABLE, DROP COLUMN, TRUNCATE, ADD COLUMN NOT NULL without DEFAULT).
      2. Cross-migration Supabase RLS check ensuring every active public table enables RLS.
    """
    active_reader = reader or RepoReader(root_dir, staged=False)
    patterns = ignore_patterns or []
    findings: list[dict[str, Any]] = []

    migration_roots = ("prisma/migrations", "supabase/migrations", "drizzle", "migrations")
    sql_candidates: set[str] = set()
    for sub in migration_roots:
        sql_candidates.update(
            active_reader.list_files(
                sub,
                allowed_extensions={".sql"},
                ignore_patterns=patterns,
                diff_files=diff_files,
            )
        )

    # 7.1 Destructive / blocking DDL scan on active scope
    for rel in sorted(sql_candidates):
        content = active_reader.read_text(rel)
        if not content:
            continue
        lines = content.splitlines()
        for idx, raw_line in enumerate(lines, start=1):
            prev_line = lines[idx - 2] if idx >= 2 else ""
            if IGNORE_MARKER in raw_line or IGNORE_MARKER in prev_line:
                continue
            sql_code = raw_line.split("--", 1)[0].strip()
            if not sql_code:
                continue

            for pat, label in DESTRUCTIVE_SQL_PATTERNS:
                if pat.search(sql_code):
                    findings.append(
                        {
                            "file": rel,
                            "line": idx,
                            "rule": "destructive-sql",
                            "message": f"Destructive SQL migration operation: {label}.",
                            "target": label,
                        }
                    )
                    break
            else:
                add_m = ADD_COL_NOT_NULL_RE.search(sql_code)
                if add_m:
                    col_tail = add_m.group(1).upper()
                    if "NOT NULL" in col_tail and "DEFAULT" not in col_tail:
                        findings.append(
                            {
                                "file": rel,
                                "line": idx,
                                "rule": "add-not-null-without-default",
                                "message": "ADD COLUMN ... NOT NULL without DEFAULT locks/fails on populated tables.",
                                "target": sql_code[:50],
                            }
                        )

    # 7.2 Cross-migration chronological Supabase RLS resolution
    all_supa_sql = active_reader.list_files(
        "supabase/migrations",
        allowed_extensions={".sql"},
        ignore_patterns=patterns,
        diff_files=None,
        include_all_index_in_staged=True,
    )
    created_public_tables: dict[str, tuple[str, int, bool]] = {}
    rls_enabled_tables: set[str] = set()

    for rel in sorted(all_supa_sql):
        content = active_reader.read_text(rel)
        if not content:
            continue
        lines = content.splitlines()
        for idx, raw_line in enumerate(lines, start=1):
            prev_line = lines[idx - 2] if idx >= 2 else ""
            has_ignore = (IGNORE_MARKER in raw_line) or (IGNORE_MARKER in prev_line)
            sql_code = raw_line.split("--", 1)[0].strip()
            if not sql_code:
                continue

            ct_m = CREATE_TABLE_RE.search(sql_code)
            if ct_m:
                modifier, raw_tbl = ct_m.groups()
                if modifier and modifier.upper() in ("TEMP", "TEMPORARY", "UNLOGGED"):
                    continue
                schema, tbl = _normalize_pg_table_name(raw_tbl)
                if schema == "public" and tbl:
                    created_public_tables[tbl] = (rel, idx, has_ignore)

            dt_m = DROP_TABLE_NAME_RE.search(sql_code)
            if dt_m:
                schema, tbl = _normalize_pg_table_name(dt_m.group(1))
                if schema == "public":
                    created_public_tables.pop(tbl, None)

            rls_m = ENABLE_RLS_RE.search(sql_code)
            if rls_m:
                schema, tbl = _normalize_pg_table_name(rls_m.group(1))
                if schema == "public":
                    rls_enabled_tables.add(tbl)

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
) -> tuple[str | None, list[dict[str, Any]]]:
    """
    Check 8 — Verifies environment variables referenced in src/ are documented in
    .env.example/.sample/.template/.schema and (when present) validated in src/env.ts.
    Strictly read-only on all .env* files.
    Returns (skip_reason_or_None, findings).
    """
    active_reader = reader or RepoReader(root_dir, staged=False)
    patterns = ignore_patterns or []

    present_templates = [
        tpl for tpl in sorted(ALLOWED_ENV_TEMPLATES) if active_reader.file_exists(tpl)
    ]
    present_schemas = [
        sch for sch in ENV_TYPED_SCHEMA_FILES if active_reader.file_exists(sch)
    ]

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
    if primary_schema:
        stxt = active_reader.read_text(primary_schema) or ""
        for m_k in ENV_TS_KEY_RE.finditer(stxt):
            schema_keys.add(m_k.group(1))

    candidates = active_reader.list_files(
        "src",
        allowed_extensions=CODE_EXTENSIONS,
        ignore_patterns=patterns,
        diff_files=diff_files,
    )

    findings: list[dict[str, Any]] = []
    seen_missing: set[tuple[str, str]] = set()

    for rel in candidates:
        if rel in ENV_TYPED_SCHEMA_FILES:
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
