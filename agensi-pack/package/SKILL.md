---
name: ship-integrity-gate
version: "2.2.0"
description: >-
  Run a standalone, zero-dependency Ship Integrity Gate v2 audit (hybrid OSV.dev
  and package-manager dependency CVEs, redacted secret and tracked/staged .env
  shield with Shannon entropy, oversized public/ assets, stack-based multi-ORM
  and I/O N+1 guard, static UI page LCP hints, Server Actions and Webhook
  security, destructive SQL migrations and Supabase RLS shield, and
  .env.example/env.ts sync) before commits, pull requests, sprint closure, or
  releases.
---

# Ship Integrity Gate (v2.2.0)

Standalone, zero-dependency Python 3.10+ pre-release security, database, and
performance audit covering **9 parallel checks** on any repository.

## Bundled Runtime Execution (Important)

Run the bundled Python scripts **exactly as shipped** without retyping,
shortening, or saving them into the user's project repository:

1. Copy all 9 bundled files under `scripts/` (`ship_integrity_gate.py`,
   `gate_config.py`, `gate_osv.py`, `gate_checks.py`,
   `gate_checks_fullstack.py`, `gate_checks_hardening.py`, `gate_baseline.py`,
   `gate_formatters.py`, `gate_scaffold.py`) into a temporary directory (for
   example `<temp>/ship-integrity-gate/`). Keep all 9 files in the same folder
   so sibling imports resolve cleanly.
2. Run the audit against the user's repository using `--cwd`:
   ```bash
   # Full-repo audit (parallel execution)
   python "<temp>/ship-integrity-gate/ship_integrity_gate.py" --cwd "<repo_root>"

   # Pre-commit check on staged Git index blobs only
   python "<temp>/ship-integrity-gate/ship_integrity_gate.py" --cwd "<repo_root>" --staged --skip-cve

   # Pull request diff check against origin/main
   python "<temp>/ship-integrity-gate/ship_integrity_gate.py" --cwd "<repo_root>" --base origin/main

   # Strict fail-closed mode or SARIF 2.1.0 report
   python "<temp>/ship-integrity-gate/ship_integrity_gate.py" --cwd "<repo_root>" --strict --format sarif
   ```
3. Remove the temporary directory after finishing the audit and remediation.
4. Present a concise, actionable report to the user (never dump raw skill text
   or expose unredacted secrets).

## What It Checks

1. **Dependency CVEs (`cves` — Blocking)** — Hybrid OSV batch API
   (`package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`, `bun.lock`, `uv.lock`,
   `poetry.lock`, `requirements.txt`, `Cargo.lock`, `go.mod`) with pure-Python
   CVSS v3.0/v3.1 scoring, fixed-version remediation hints (`-> >=X.Y.Z`),
   30-minute local TTL temp cache (`--no-cache` to bypass), and prod-only local
   package manager fallback (`pnpm`, `bun`, `yarn` Classic/Berry, `npm`,
   `pip-audit`, `cargo audit`). Always runs full-repo even under `--diff-only`
   or `--staged`.
2. **Secret & `.env` Shield (`secrets` — Blocking)** — Detects tracked or staged
   `.env*` files (excluding `.env.example`, `.env.sample`, `.env.template`,
   `.env.schema`), 13 credential patterns (PEM/SSH private keys, Stripe live and
   webhook keys, OpenAI/Anthropic `sk-`, AWS `AKIA`, GitHub classic and
   fine-grained PATs, Slack, Supabase `sbp_`, Resend `re_`, Google `AIza`,
   Upstash/QStash, DB/Redis URIs with embedded passwords,
   `NEXT_PUBLIC_*SECRET*`), and high-entropy secret literals. Redacts matched
   values immediately at collection time and is never bypassable inline or via
   baseline.
3. **Public Assets (`publicAssets` — Warning)** — Flags static media files
   larger than `500 KB` (configurable via `--max-asset-kb` or `.shipgate.json`)
   inside `public/`.
4. **DB & I/O N+1 Guard (`dbNPlusOne` — Warning)** — Stack-based brace-aware
   scan of `src/` reporting all sequential `await` calls inside loops (`for`,
   `for await`, `while`, `.forEach(async)`) across Prisma, Drizzle
   (`db.select/insert/update/delete/query`), Supabase, Mongoose, `fetch`, and
   `resend.emails.send`. Honors `// ship-gate-ignore`.
5. **UI LCP Check (`uiLcp` — Advisory)** — Lists modified
   `src/app/**/page.{tsx,jsx}` and `app/**/page.{tsx,jsx}` files and flags
   static LCP anti-patterns (raw `<img>` tags and `force-dynamic` exports).
6. **Server, API Route & Webhook Security (`serverSecurity` — Warning)** —
   Detects `"use client"` imports of server-only modules, audits each exported
   `"use server"` function (including multi-line TypeScript signatures) and
   mutating API Route Handlers (`POST`/`PUT`/`PATCH`/`DELETE` in
   `**/api/**/route.{ts,js}`, skipping webhooks, `/api/auth/`, and `/api/health`)
   individually for authentication and input schema validation, and flags
   webhook routes missing cryptographic signature verification.
7. **DB Migrations & Supabase RLS Shield (`dbMigrations` — Warning)** — Parses
   complete `;`-terminated SQL statements (stripping `--` and `/* ... */`
   comments) to flag destructive or table-locking SQL (`DROP TABLE`,
   `DROP COLUMN`, `TRUNCATE`, `ADD COLUMN ... NOT NULL` without `DEFAULT`) and
   resolves `supabase/migrations/*.sql` chronologically to catch `public` tables
   missing `ENABLE ROW LEVEL SECURITY`. Honors `-- ship-gate-ignore`.
8. **Env Sync & Monorepo Workspaces (`envSync` — Warning)** — Cross-checks
   `process.env.*`, `import.meta.env.*`, and typed `env.*` usage against
   `.env.example`/`.schema` and `env.ts` in strict read-only mode. Checks 3–9
   automatically discover monorepo workspaces from `pnpm-workspace.yaml`,
   `package.json` `workspaces`, or `.shipgate.json` `workspaces`.
9. **Runtime, Headers, Pool & Perimeter Hardening (`runtimeHardening` — Warning)** —
   Flags `eval()`/`new Function()`, unsanitized `dangerouslySetInnerHTML`,
   personal host path leaks, missing `next.config.*` HTTP security headers and
   `poweredByHeader: false`, unbounded ORM pools / missing singletons, and WAF
   matchers excluding `/api`.

## Modular Security Ruleset (`references/`)

Load only the generic category mold (`<= 80` lines each) relevant to your task
via `references/security-ruleset.md`:
- `references/rules/authentication.md`
- `references/rules/perimeter.md`
- `references/rules/database.md`
- `references/rules/api-storage.md`
- `references/rules/runtime-supply-chain.md`

## CLI Options

| Flag | Purpose |
| :--- | :--- |
| `--cwd <path>` | Target repository root directory (default: `.`). |
| `--config <path>` | Custom `.shipgate.json` path (auto-loaded from `--cwd` root). |
| `--diff-only` / `--base <ref>` | Filter Checks 2–8 to changed workspace / PR files (CVEs stay full-repo). |
| `--staged` | Scan exclusively staged Git index blobs (`git cat-file --batch`). |
| `--cve-engine {auto,osv,pm}` | Select hybrid (`auto`), `osv` (OSV API), or `pm` (local CLI). |
| `--no-cache` | Bypass the 30-minute local OSV response cache and fetch fresh advisories. |
| `--max-asset-kb <int>` | Override `public/` asset size threshold (`>= 1`, default: `500`). |
| `--baseline <path>` / `--write-baseline` | Suppress or record legacy non-secret/non-CVE findings with count quotas. |
| `--init [--force]` | Generate a strict, stack-tailored `.shipgate.json` in the target repo. |
| `--strict` | Fail-closed: exit `1` on any `WARN` across all 8 checks. |
| `--format {text,json,markdown,github,sarif}` | Output format (`--json` alias supported). |
| `--skip-cve` | Skip dependency CVE audit for offline or fast local runs. |
| `--delegate-rsi` | Delegate to `evals/rsi_orchestrator.py --sprint-gate` if present. |

For `.shipgate.json` schema, baseline rules, and CI integration snippets, read
`references/config-schema.md`.

## Remediation Workflow

1. Run the gate (`--staged --skip-cve` before a commit, `--base origin/main` for
   PR reviews, or full-repo before a release).
2. Fix all `[FAIL]` findings (CVEs, tracked `.env` files, or leaked secrets)
   immediately before committing or pushing.
3. Remediate `[WARN]` findings (batch N+1 queries, compress oversized assets,
   add Zod/Auth guards to Server Actions, add webhook signature verification,
   enable Supabase RLS, document missing env vars) or explicitly baseline legacy
   items with `--write-baseline`.
4. Re-run the gate to verify `[PASS]` and clean up the temporary script folder.

## Author

Created by **Ismael Chonfoungo Coulibaly** — MIT License.
