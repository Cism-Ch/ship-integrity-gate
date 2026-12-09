---
name: ship-integrity-gate
description: >-
  Run a standalone, RSI-compatible Ship Integrity Gate v2 (hybrid OSV.dev + CLI
  production dependency CVEs, redacted secret/staged .env shield with Shannon
  entropy, oversized public/ assets, stack-based multi-ORM & I/O N+1 guard,
  static UI page LCP hints, Server Actions & Webhook security, destructive SQL
  migrations & Supabase RLS shield, and .env.example/env.ts sync) before
  commits, PRs, sprint closure, or releases. Use when the user asks for a ship
  integrity gate, sprint-end gate, pre-commit security and performance check,
  SARIF audit, or CVE/secret/asset/N+1/LCP/RLS/Server-Action audit.
---

# Ship Integrity Gate (v2.2.0)

Standalone, zero-dependency Python 3.10+ skill running **9 pre-release security
and performance checks** in parallel without requiring external packages or the
RSI protocol (`evals/rsi_orchestrator.py`).

## What It Checks

1. **Dependency CVEs (Blocking)** — Hybrid **OSV.dev** batch API (Node, Python,
   Rust, Go without external binaries) + prod-only local PM CLI (`pnpm`, `bun`,
   `yarn` Classic/Berry, `npm`, `pip-audit`, `cargo audit`) with pure-Python
   CVSS v3.0/v3.1 scoring. **Always runs full-repo** (never skipped by `--diff-only`).
2. **Secret & Tracked/Staged `.env` Shield (Blocking)** — Detects tracked or
   staged `.env*` files, 13+ provider credential signatures (PEM, Stripe, AWS,
   GitHub classic & fine-grained PATs, Slack, Supabase, Resend, Google,
   Upstash/QStash, DB URIs, `NEXT_PUBLIC_*SECRET*`), and high-entropy secret
   literals. **Redacts all matched values immediately** (zero raw secret
   exfiltration in JSON/SARIF) and is never bypassable inline or via baseline.
3. **Public Assets (Warning)** — Flags static media files larger than `500 KB`
   (configurable) inside `public/`.
4. **DB & I/O N+1 Guard (Warning)** — Stack-based brace-aware scan of `src/`
   reporting all sequential `await` calls inside loops (`prisma.*`, `db.*`,
   Drizzle `db.select/insert/update/delete`, `supabase.from`, Mongoose, `fetch`,
   `resend.emails.send`). Supports `// ship-gate-ignore`.
5. **UI LCP Check (Advisory)** — Lists modified `src/app/**/page.{tsx,jsx}` and
   `app/**/page.{tsx,jsx}` routes and flags static LCP anti-patterns (`<img>`
   without `next/image`, `export const dynamic = "force-dynamic"`).
6. **Server & Webhook Security (Warning)** — Detects `"use client"` server-module
   leaks, audits `"use server"` actions **per function** for both authentication
   and schema validation (Zod/Valibot), and checks webhook routes for signature
   verification (`verify` / `constructEvent` / `Webhook`).
7. **DB Migrations & Supabase RLS Shield (Warning)** — Flags destructive SQL
   (`DROP TABLE`, `DROP COLUMN`, `TRUNCATE`, `ADD COLUMN NOT NULL` without
   `DEFAULT`) and resolves `supabase/migrations/*.sql` chronologically to catch
   `public` tables missing `ENABLE ROW LEVEL SECURITY`.
8. **Env Sync (Warning)** — Cross-checks `process.env.*` / `import.meta.env.*` /
   typed `env.*` in `src/` against `.env.example`/`.schema` and `src/env.ts`.
9. **Runtime, Headers, Pool & Perimeter Hardening (`runtimeHardening` — Warning)** —
   Flags `eval()`/`new Function()`, unsanitized `dangerouslySetInnerHTML`, host
   path leaks, missing `next.config.*` HTTP security headers (`poweredByHeader:
   false`, CSP, HSTS, `X-Frame-Options`, `X-Content-Type-Options`,
   `Referrer-Policy`, `Permissions-Policy`), unbounded ORM pools, and WAF
   matchers excluding `/api`.

## Modular Security Ruleset (`references/`)

Load only the category mold (`<= 80` lines each) relevant to your task via
[references/security-ruleset.md](./references/security-ruleset.md):
- [authentication.md](./references/rules/authentication.md) (`R-SEC-01..05`, `CWE-601`)
- [perimeter.md](./references/rules/perimeter.md) (`R-SEC-06`, `R-API-02`)
- [database.md](./references/rules/database.md) (`R-DB-01`, `R-DB-02`, `R-DB-05`, `R-DB-06`)
- [api-storage.md](./references/rules/api-storage.md) (`R-API-03..05`)
- [runtime-supply-chain.md](./references/rules/runtime-supply-chain.md) (`R-SEC-04`, `R-AI-03`, `R-PAT-04`, HTTP Headers)

## Usage

```bash
# Full-repo audit (parallel execution)
python .agents/skills/ship-integrity-gate/scripts/ship_integrity_gate.py

# Pre-commit check on staged Git index blobs only
python .agents/skills/ship-integrity-gate/scripts/ship_integrity_gate.py --staged --skip-cve

# PR diff-only check against origin/main + SARIF 2.1.0 report
python .agents/skills/ship-integrity-gate/scripts/ship_integrity_gate.py --base origin/main --format sarif

# Initialize .shipgate.json or install a portable Git/Husky pre-commit hook
python .agents/skills/ship-integrity-gate/scripts/ship_integrity_gate.py --init
python .agents/skills/ship-integrity-gate/scripts/ship_integrity_gate.py --install-hook
```

### Key CLI Flags

| Flag | Purpose |
| :--- | :--- |
| `--cwd <path>` | Target repository root directory (default: `.`). |
| `--config <path>` | Custom `.shipgate.json` path (auto-loaded from repo root). |
| `--diff-only` / `--base <ref>` | Filter Checks 2–8 to changed workspace / PR files (CVEs stay full-repo). |
| `--staged` | Scan exclusively staged Git index blobs (`git cat-file --batch`). |
| `--cve-engine {auto,osv,pm}` | Select hybrid (`auto`), `osv` (OSV.dev API), or `pm` (local CLI). |
| `--no-cache` | Bypass the 30-minute local OSV.dev CVE cache. |
| `--baseline <path>` / `--write-baseline` | Suppress or record legacy non-secret/non-CVE findings with count quotas. |
| `--init [--force]` | Generate a strict, stack-tailored `.shipgate.json`. |
| `--install-hook [--pre-push]` | Install a portable, worktree-safe Git or Husky hook. |
| `--strict` | Fail-closed: exit `1` on **any** `WARN` across all 8 checks. |
| `--format {text,json,markdown,github,sarif}` | Output format (`--json` alias supported). |
| `--skip-cve` | Skip dependency CVE audit. |
| `--delegate-rsi` | Delegate to `evals/rsi_orchestrator.py --sprint-gate` when present. |

For `.shipgate.json` v2 schema, baseline rules, and GitHub Action usage, read
[references/config-schema.md](./references/config-schema.md).

## Procedure

1. Run the gate (`--staged --skip-cve` pre-commit, `--base origin/main` on PRs, full-repo before releases).
2. Fix `[FAIL]` items immediately; remediate `[WARN]` items or use `--write-baseline` / `.shipgate.json` / `// ship-gate-ignore` (`-- ship-gate-ignore` in SQL) where appropriate.
3. Verify changes to skill scripts with the offline unit test suite:
   ```bash
   python .agents/skills/ship-integrity-gate/scripts/test_ship_integrity_gate.py -v
   ```

## Author

Created by **Ismael Chonfoungo Coulibaly** — Licensed under the MIT License.
