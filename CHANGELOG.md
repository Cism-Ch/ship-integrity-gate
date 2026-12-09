# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [2.2.0] - 2026-12-09

### Added

- **Modular Generic Security Ruleset (`references/security-ruleset.md` + `references/rules/*.md`)**: 5 portable, category-named rule molds (`authentication.md`, `perimeter.md`, `database.md`, `api-storage.md`, `runtime-supply-chain.md`), each strictly `<= 80` lines for progressive context loading without OS symlink or admin requirements.
- **Check 9 — Runtime, Headers, Pool & Perimeter Hardening (`runtimeHardening` / `SIG009`, `gate_checks_hardening.py`)**: detects `eval()`/`new Function()`, unsanitized `dangerouslySetInnerHTML`, personal host filesystem path leaks (`[R-PAT-04]`), missing `next.config.*` HTTP security headers & `poweredByHeader: false`, unbounded ORM pools / missing `globalThis` singletons (`[R-DB-02]`), and WAF matchers excluding `/api` (`[R-SEC-06]`).
- **Expanded Checks 2, 6 & 7**: flags `VITE_*` and `PUBLIC_*` secret env prefixes (`[R-SEC-04]`/`[R-AI-03]`), unsanitized `callbackUrl`/`returnTo` open redirects (`CWE-601`), direct exposure of sensitive fields like `passwordHash` (`[R-SEC-02]`), S3 `PutObjectCommand`/`GetObjectCommand` missing path-traversal guards or private streaming headers (`[R-API-05]`), constant-time HMAC (`timingSafeEqual`/`createHmac`) webhook recognition (`[R-API-03]`), and broad `GRANT ALL/INSERT/UPDATE/DELETE` to `anon`/`authenticated`/`PUBLIC` in SQL migrations (`[R-DB-05]`).

## [2.1.0] - 2026-12-09

### Added

- **Native Monorepo Workspace Discovery**: auto-detects `pnpm-workspace.yaml` and `package.json` `workspaces` (or explicit `"workspaces"` in `.shipgate.json`) so Checks 3–8 scan `apps/*` and `packages/*` automatically.
- **OSV.dev Fixed-Version Hints & 30-Minute Local TTL Cache**: extracts recommended upgrade versions (`-> >=X.Y.Z`) from OSV advisories, caches lockfile audit results in the OS temp directory (`--no-cache` to bypass), and surfaces fix versions in CLI and SARIF outputs.
- **Mutating API Route Handler Audits (Check 6.4)**: audits `POST`, `PUT`, `PATCH`, and `DELETE` handlers in `**/api/**/route.{ts,js}` (excluding webhooks, `/api/auth/`, and `/api/health`) for authentication guards and request-body schema validation.

### Fixed

- **Multi-Line TypeScript Signatures**: `_extract_exported_async_functions` now tracks `(` / `)` depth across lines so Prettier-formatted multi-line Server Actions and API route handlers are never missed.
- **Statement-Level SQL Parsing**: `audit_db_migrations` now parses complete `;`-terminated SQL statements (stripping `--` and `/* ... */`), catching multi-line `ADD COLUMN ... NOT NULL` hazards and avoiding false positives on multi-line `ENABLE ROW LEVEL SECURITY`.
- **Multi-Line Block Comments (`/* ... */`)**: stateful comment stripping in `gate_checks.py` preserves exact line numbers and prevents commented-out loops or docs from corrupting N+1 brace depth or triggering false positives.

## [2.0.0] - 2026-12-04

### Added

- **Hybrid Multi-Ecosystem CVE Engine (`gate_osv.py`)**: stdlib `urllib.request` batch client for **OSV.dev** supporting `package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`, `bun.lock`, `uv.lock`, `poetry.lock`, `requirements.txt`, `Cargo.lock`, and `go.mod` with pure-Python CVSS v3.0/v3.1 vector scoring, `next_page_token` pagination, and `--cve-engine {auto,osv,pm}` prod-only fallback.
- **Secret Shield v2**: immediate collection-time secret redaction (`redact_secret_sample`) preventing raw secret exfiltration across JSON/SARIF/CI, Shannon entropy detection (`entropyThreshold`), staged `.env*` detection, and 13+ credential patterns (Stripe, GitHub fine-grained PAT, Supabase, Resend, Google API, Upstash/QStash, Redis/DB URIs).
- **Staged Git Index Mode (`--staged`)**: unified `RepoReader` batch-loading staged blobs via `git ls-files --stage -z` + `git cat-file --batch` across Checks 2–8 for sub-second, working-tree-isolated `pre-commit` hooks.
- **Check 6 — Server & Webhook Security (`serverSecurity`)**: detects `"use client"` imports of server-only modules, audits `"use server"` exported functions **individually** for both authentication guards and input schema validation, and flags webhook routes missing cryptographic signature verification.
- **Check 7 — DB Migrations & Supabase RLS Shield (`dbMigrations`)**: flags destructive/locking SQL statements (`DROP TABLE`, `DROP COLUMN`, `TRUNCATE`, `ADD COLUMN ... NOT NULL` without `DEFAULT`) and resolves `supabase/migrations/*.sql` chronologically to detect `public` tables missing `ENABLE ROW LEVEL SECURITY`.
- **Check 8 — Environment Variable Sync (`envSync`)**: cross-checks `process.env.*`, `import.meta.env.*`, and typed `env.*` references in `src/` against `.env.example`/`.sample`/`.template`/`.schema` and `src/env.ts` (strictly read-only).
- **UI LCP Static Hints**: inspects modified Next.js `page.{tsx,jsx}` routes for raw `<img>` tags and `export const dynamic = "force-dynamic"`.
- **SARIF 2.1.0 Formatter (`--format sarif`)**: native GitHub Code Scanning integration with guaranteed repo-relative POSIX URIs and zero raw secret snippets.
- **Count-Aware Baseline Mode (`gate_baseline.py`)**: `--write-baseline` and `--baseline` with line-resilient SHA-256 fingerprints, multiplicity quotas, full-scan-only stale tracking, and strict exclusion of `cves`/`secrets`.
- **DX Scaffolding (`gate_scaffold.py`)**: `--init [--force]` strict JSON config generator and `--install-hook [--pre-push]` portable, worktree-safe Git/Husky hook installer.
- **Parallel Execution & Packaging**: concurrent CVE + static check execution via `ThreadPoolExecutor`, root Composite GitHub Action (`action.yml`), and zero-dependency `pyproject.toml` (`ship-integrity-gate` CLI entrypoint).

### Changed

- **DB N+1 Guard (`dbNPlusOne`)**: replaced scalar brace counter and 40-line cap with an unbounded loop brace stack reporting **all** sequential queries per loop, and added Drizzle (`db.select/insert/update/delete/query`), `$queryRaw`, `fetch`, and `resend.emails.send` detection.

## [1.0.0] - 2026-12-04

### Added

- Standalone, zero-dependency Python CLI (`ship_integrity_gate.py`) packaged as an Agent Skill under `.agents/skills/ship-integrity-gate/`.
- Initial 5 checks: Dependency CVEs, Secret & Tracked `.env` Shield, Public Assets, Multi-ORM DB N+1 Guard, and UI LCP Advisory.
- `.shipgate.json` validation, `--diff-only` / `--base`, `text` / `json` / `markdown` / `github` formatters, and unit test suite.
