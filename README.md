# Ship Integrity Gate (v2.2.0)

[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/downloads/)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-zero-brightgreen.svg)](#installation)
[![Agent Skill](https://img.shields.io/badge/agent--skill-v2.2.0-purple.svg)](.agents/skills/ship-integrity-gate/SKILL.md)
[![Agensi Marketplace](https://img.shields.io/badge/Agensi-Free%20Skill-0ea5e9.svg)](https://agensi.io/skills/pre-release-security-review-integrity-gate)
[![SARIF 2.1.0](https://img.shields.io/badge/SARIF-2.1.0-informational.svg)](#example-5-sarif-210--github-code-scanning-actionyml)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![Created by Ismael Chonfoungo Coulibaly](https://img.shields.io/badge/author-Ismael%20Chonfoungo%20Coulibaly-orange.svg)](#author)

> **The zero-dependency deterministic safety net your AI coding agent and CI run before every commit, pull request, or production release** — catching the security, database, runtime hardening, and performance blind spots that `tsc --noEmit` and linters never inspect.

**Ship Integrity Gate** ships simultaneously as:

1. **An AI Agent Skill** ([`.agents/skills/ship-integrity-gate/`](.agents/skills/ship-integrity-gate/SKILL.md)) compatible with Antigravity, Claude Code, Cursor, Codex, and Windsurf — also available on [Agensi Marketplace](https://agensi.io/skills/pre-release-security-review-integrity-gate).
2. **A Standalone Python 3.10+ CLI** (`ship-integrity-gate` / `ship_integrity_gate.py`) built strictly on the Python standard library (zero packages to install, no API keys required).
3. **A Composite GitHub Action** ([`action.yml`](action.yml)) with native GitHub Annotations, Markdown PR Summaries, and **SARIF 2.1.0** (`SIG001`–`SIG009`) Code Scanning support.

---

## Table of Contents

- [Why Ship Integrity Gate Exists](#why-ship-integrity-gate-exists)
- [Architecture (v2.2 Parallel Engine)](#architecture-v22-parallel-engine)
- [Deep Dive: All 9 Integrity Checks](#deep-dive-all-9-integrity-checks)
- [Modular Security Ruleset (≤ 80-Line Generic Molds)](#modular-security-ruleset--80-line-generic-molds)
- [Installation](#installation)
- [Concrete Real-World Examples](#concrete-real-world-examples)
  - [Example 1: Pre-Release Full-Stack Audit (9 Checks)](#example-1-pre-release-full-stack-audit-9-checks)
  - [Example 2: Server Actions, API Routes, Webhooks & Supabase RLS](#example-2-server-actions-api-routes-webhooks--supabase-rls)
  - [Example 3: Legacy Adoption with Count-Aware Baselines & `--base`](#example-3-legacy-adoption-with-count-aware-baselines----base)
  - [Example 4: Sub-Second Pre-Commit Hook with `--staged`](#example-4-sub-second-pre-commit-hook-with---staged)
  - [Example 5: SARIF 2.1.0 & GitHub Code Scanning (`action.yml`)](#example-5-sarif-210--github-code-scanning-actionyml)
  - [Example 6: Using with AI Coding Agents](#example-6-using-with-ai-coding-agents)
- [CLI Reference](#cli-reference)
- [Configuration Reference (`.shipgate.json`)](#configuration-reference-shipgatejson)
- [RSI Protocol Compatibility](#rsi-protocol-compatibility)
- [Project Structure](#project-structure)
- [Testing & Contributing](#testing--contributing)
- [Author](#author)
- [License](#license)

---

## Why Ship Integrity Gate Exists

Modern full-stack teams—especially when shipping rapidly with AI coding assistants—rely on type-checkers and linters that validate syntax, **not** production incidents such as:

1. **Multi-ecosystem vulnerable dependencies**: Newly disclosed `high`/`critical` CVEs across Node.js, Python, Rust, or Go lockfiles.
2. **Credential leaks & exfiltration**: Accidentally staged `.env*` files, hardcoded Stripe/AWS/Supabase/Resend/QStash keys, high-entropy literals, or secret prefixes exposed via `NEXT_PUBLIC_*`, `VITE_*`, or `PUBLIC_*`.
3. **Oversized static media**: Uncompressed `2 MB` PNGs or videos dropped into `public/` degrading Core Web Vitals.
4. **Sequential DB & I/O N+1 loops**: `await prisma.*`, Drizzle `await db.select()`, `await supabase.from()`, `await fetch()`, or `await resend.emails.send()` inside loops.
5. **Unreviewed UI route LCP regressions**: Modified Next.js `page.tsx` routes shipping raw `<img>` tags or unintended `force-dynamic` exports.
6. **Unguarded Server Actions, API routes, Webhooks & S3 proxies**: Multi-line `"use server"` actions or mutating `POST`/`PUT`/`PATCH`/`DELETE` routes missing auth or Zod validation, webhooks missing HMAC/SDK signature checks, unsanitized `callbackUrl` Open Redirects (`CWE-601`), sensitive field leaks (`passwordHash`), or S3 handlers missing traversal guards / private streaming headers.
7. **Dangerous SQL migrations, missing RLS & broad grants**: Zero-downtime killers (`DROP COLUMN`, multi-line `ADD COLUMN ... NOT NULL` without `DEFAULT`), Supabase `public` tables missing `ENABLE ROW LEVEL SECURITY`, or `GRANT ALL/INSERT/UPDATE/DELETE` to `anon`/`authenticated`/`PUBLIC`.
8. **Undocumented environment variables**: New `process.env.*` / `env.*` references added in `src/` without updating `.env.example` or `src/env.ts`, causing silent startup crashes in production.
9. **Runtime anti-patterns, missing HTTP security headers & perimeter gaps**: `eval()`/`new Function()`, unsanitized `dangerouslySetInnerHTML`, personal host path leaks (`C:\Users\...`, `/Users/...`, `/home/...`), missing `next.config.*` security headers or `poweredByHeader: false`, unbounded ORM pools, or WAF matchers excluding `/api`.

---

## Architecture (v2.2 Parallel Engine)

```mermaid
flowchart TD
    CLI["CLI v2.2 (ship_integrity_gate.py)"] --> DX["DX Commands: --init | --install-hook"]
    CLI --> CFG["Config, Monorepo & Scope (gate_config.py)<br/>.shipgate.json + Workspace Auto-Discovery + RepoReader (--staged / --base)"]
    CFG --> EXEC["Parallel ThreadPoolExecutor"]

    EXEC --> C1["1. Hybrid CVEs (gate_osv.py + PM)<br/>OSV.dev Batch API + CVSS v3 + Fix Hints + 30m TTL Cache"]
    EXEC --> C2["2. Secret Shield (gate_checks.py)<br/>Redaction + 14 Patterns + VITE_/PUBLIC_ + Shannon Entropy"]
    EXEC --> C3["3. Public Assets (gate_checks.py)<br/>Media > maxAssetKb across root & monorepo workspaces"]
    EXEC --> C4["4. DB & I/O N+1 (gate_checks.py)<br/>Brace Stack, Multi-Line Comments, Prisma/Drizzle/Supabase/fetch/Resend"]
    EXEC --> C5["5. UI LCP Advisory (gate_checks.py)<br/>Modified Pages + Static Hints (&lt;img&gt;, force-dynamic)"]
    EXEC --> C6["6. Server, API & Webhook Security (gate_checks_fullstack.py)<br/>Multi-Line Actions, Mutating API Routes, HMAC/Webhooks, CWE-601, S3"]
    EXEC --> C7["7. DB Migrations & RLS (gate_checks_fullstack.py)<br/>Statement-Level SQL, Chronological RLS & Broad SQL GRANTs"]
    EXEC --> C8["8. Env Sync (gate_checks_fullstack.py)<br/>process.env.* / env.* vs .env.example & env.ts"]
    EXEC --> C9["9. Runtime & Perimeter Hardening (gate_checks_hardening.py)<br/>eval/XSS/Host Paths, next.config Headers, ORM Pool Bounds, WAF Matcher"]

    C1 & C2 & C3 & C4 & C5 & C6 & C7 & C8 & C9 --> BASE["Baseline Filter (gate_baseline.py)<br/>Line-Resilient SHA-256 + Multiplicity Quotas"]
    BASE --> FMT["Formatters (gate_formatters.py)<br/>text | json | markdown | github | sarif (SIG001–SIG009)"]
```

---

## Deep Dive: All 9 Integrity Checks

| # | Check (`rules` key) | SARIF | Default | `--diff-only` / `--staged` | Summary |
| :- | :--- | :---: | :---: | :---: | :--- |
| 1 | **Dependency CVEs** (`cves`) | `SIG001` | `FAIL` | Always full-repo | Hybrid **OSV.dev** batch API (Node, Python, Rust, Go) with pure-Python CVSS v3.0/v3.1 math, fixed-version hints (`-> >=X.Y.Z`), 30-min local TTL cache (`--no-cache`), and prod-only local PM CLI fallback. |
| 2 | **Secret Shield** (`secrets`) | `SIG002` | `FAIL` | Yes | Blocks tracked/staged `.env*` files, 14 credential patterns (PEM, Stripe, OpenAI/Anthropic, AWS, GitHub PATs, Slack, Supabase, Resend, Google, Upstash/QStash, DB URIs, `NEXT_PUBLIC_*`/`VITE_*`/`PUBLIC_*` secret names), and high-entropy literals. **Scrubs matched secrets immediately** and is never bypassable inline or via baseline. |
| 3 | **Public Assets** (`publicAssets`) | `SIG003` | `WARN` | Yes | Flags static media (`.png`, `.jpg`, `.jpeg`, `.gif`, `.bmp`, `.webp`, `.svg`, `.mp4`, `.mov`, `.webm`) exceeding `500 KB` in `public/` across root and monorepo workspaces. |
| 4 | **DB & I/O N+1 Guard** (`dbNPlusOne`) | `SIG004` | `WARN` | Yes | Unbounded brace-stack analyzer (with multi-line `/* ... */` comment stripping) reporting **all** sequential `await` queries inside `for`, `for await`, `while`, and `.forEach(async)` across Prisma, Drizzle, Supabase, Mongoose, `fetch`, and `resend.emails.send`. |
| 5 | **UI LCP Advisory** (`uiLcp`) | `SIG005` | `INFO` | Yes | Lists modified `app/**/page.{tsx,jsx}` routes across root and workspaces and emits static hints for raw `<img>` tags and `export const dynamic = "force-dynamic"`. |
| 6 | **Server, API & Webhook Security** (`serverSecurity`) | `SIG006` | `WARN` | Yes | Flags `"use client"` server-module leaks; audits multi-line `"use server"` actions and mutating API Route Handlers (`POST`/`PUT`/`PATCH`/`DELETE`) for Auth + Zod/Valibot validation; verifies webhook HMAC (`timingSafeEqual`/`createHmac`) or SDK signatures; catches Open Redirects (`CWE-601`), sensitive field exposure (`passwordHash`), and S3 path-traversal / private streaming header gaps. |
| 7 | **DB Migrations & RLS** (`dbMigrations`) | `SIG007` | `WARN` | Yes (global RLS state) | Statement-level `;` SQL parser flagging `DROP TABLE`, `DROP COLUMN`, `TRUNCATE`, multi-line `ADD COLUMN ... NOT NULL` without `DEFAULT`, overly broad `GRANT ALL/INSERT/UPDATE/DELETE` to `anon`/`authenticated`/`PUBLIC`, and chronological `supabase/migrations/*.sql` tables missing `ENABLE ROW LEVEL SECURITY`. |
| 8 | **Env Sync** (`envSync`) | `SIG008` | `WARN` | Yes | Verifies `process.env.*`, `import.meta.env.*`, and typed `env.*` keys used in `src/` are documented in `.env.example`/`.schema` and (when present) declared in `env.ts`. Strictly read-only on all `.env*` files. |
| 9 | **Runtime, Headers, Pool & WAF Hardening** (`runtimeHardening`) | `SIG009` | `WARN` | Yes | Flags `eval()`/`new Function()`, unsanitized `dangerouslySetInnerHTML`, personal host path leaks, missing `next.config.*` HTTP security headers & `poweredByHeader: false`, missing `globalThis` singleton / unbounded ORM pools in `prisma.ts`, and WAF matchers excluding `/api` in `proxy.ts`/`middleware.ts`. |

---

## Modular Security Ruleset (≤ 80-Line Generic Molds)

Ship Integrity Gate bundles a **100% portable, generic Master Security Ruleset** under [`.agents/skills/ship-integrity-gate/references/security-ruleset.md`](.agents/skills/ship-integrity-gate/references/security-ruleset.md). Every category module is strictly **`<= 80` lines** (enforced by unit tests) so AI agents load only the exact mold needed without bloating context or requiring OS symlinks:

| Category Module | Rule IDs | Automated Coverage |
| :--- | :--- | :--- |
| [`authentication.md`](.agents/skills/ship-integrity-gate/references/rules/authentication.md) | `R-SEC-01`, `R-SEC-02`, `R-SEC-03`, `R-SEC-05`, `CWE-601` | Check 6 (`serverSecurity`) + Manual Review |
| [`perimeter.md`](.agents/skills/ship-integrity-gate/references/rules/perimeter.md) | `R-SEC-06`, `R-API-02` | Check 9 (`runtimeHardening`) + Manual Review |
| [`database.md`](.agents/skills/ship-integrity-gate/references/rules/database.md) | `R-DB-01`, `R-DB-02`, `R-DB-05`, `R-DB-06` | Checks 4, 6, 7, 9 + Live SQL Check |
| [`api-storage.md`](.agents/skills/ship-integrity-gate/references/rules/api-storage.md) | `R-API-03`, `R-API-04`, `R-API-05` | Check 6 (`serverSecurity`) + Manual Review |
| [`runtime-supply-chain.md`](.agents/skills/ship-integrity-gate/references/rules/runtime-supply-chain.md) | `R-SEC-04`, `R-AI-03`, `R-PAT-04`, HTTP Headers | Checks 1, 2, 8, 9 + Pre-Ship Gate |

---

## Installation

### Requirements

- **Python 3.10+** (100% standard library — zero third-party packages)
- **Git** (for diff resolution, staged blob batching, and `.env` tracking checks)

### Option A: Project-Level Agent Skill (Recommended)

```bash
mkdir -p .agents/skills
git clone https://github.com/Cism-Ch/ship-integrity-gate.git /tmp/ship-integrity-gate
cp -r /tmp/ship-integrity-gate/.agents/skills/ship-integrity-gate .agents/skills/
rm -rf /tmp/ship-integrity-gate
```

### Option B: CLI via `pipx` or `uvx`

```bash
pipx install git+https://github.com/Cism-Ch/ship-integrity-gate.git
# or run ephemerally with uvx:
uvx --from git+https://github.com/Cism-Ch/ship-integrity-gate.git ship-integrity-gate
```

### Option C: Global Agent Skill (`~/.agents/skills/`) or Agensi Marketplace

```bash
mkdir -p ~/.agents/skills
cp -r path/to/ship-integrity-gate/.agents/skills/ship-integrity-gate ~/.agents/skills/
```

Or install directly as a free Agent Skill from [Agensi Marketplace](https://agensi.io/skills/pre-release-security-review-integrity-gate).

---

## Concrete Real-World Examples

### Example 1: Pre-Release Full-Stack Audit (9 Checks)

```bash
python .agents/skills/ship-integrity-gate/scripts/ship_integrity_gate.py
```

**Sample output catching real production hazards (`exit code 1`):**

```text
=== [SHIP INTEGRITY GATE v2 | FULL] ===
1. Dependency CVEs : [FAIL] OSV.dev reported 1 high/critical CVE(s): next@15.0.0 -> >=15.0.4 (GHSA-xxxx-yyyy)
2. Secret Shield   : [FAIL] 1 potential secret(s) detected:
   - src/lib/payments.ts:9 (Stripe Live/Webhook Secret)
3. Public Assets   : [WARN] 1 oversized asset(s) (> 500 KB):
   - public/images/hero-banner.png (1620.0 KB)
4. DB N+1 Guard    : [WARN] 2 potential awaited DB/IO query inside loop:
   - src/server/billing.ts:42 -> await db.update(invoices).set({ synced: true })
   - src/server/billing.ts:43 -> await resend.emails.send({ to: inv.email, ... })
5. UI LCP Check    : [INFO] 1 modified UI page(s) -> run DevTools/LCP check before final commit:
   - src/app/pricing/page.tsx
   - [hint] src/app/pricing/page.tsx:18 (raw-img-tag) -> Raw <img> tag detected; prefer next/image to protect LCP.
6. Server Security : [WARN] 2 server/webhook security issue(s):
   - src/app/actions/invoice.ts:14 (server-action-missing-auth) -> Server Action 'deleteInvoice' has no authentication/session guard.
   - src/app/api/orders/route.ts:8 (api-route-missing-validation) -> API route handler 'POST' reads request body without schema validation (e.g. Zod).
7. DB Migrations   : [WARN] 1 migration/RLS hazard(s):
   - supabase/migrations/20261204_init.sql:12 (supabase-missing-rls) -> Supabase public table 'invoices' is created without ENABLE ROW LEVEL SECURITY.
8. Env Sync        : [WARN] 1 undocumented env variable(s):
   - src/lib/qstash.ts:5 -> Env var 'QSTASH_TOKEN' used in src/lib/qstash.ts is missing from .env.example.
9. Hardening       : [WARN] 1 runtime/header/WAF hardening issue(s):
   - next.config.ts:1 (next-missing-powered-by-false) -> next.config.ts should set 'poweredByHeader: false' to avoid framework fingerprinting.
----------------------------------------------------
[FAIL] Ship Integrity Gate complete.
```

---

### Example 2: Server Actions, API Routes, Webhooks & Supabase RLS

#### Guarded Next.js Server Action (Passes Check 6)

Check 6 inspects **every exported `async` function individually** (including multi-line Prettier-formatted signatures) in `"use server"` modules and mutating API Route Handlers (`POST`/`PUT`/`PATCH`/`DELETE`):

```ts
"use server";

import { z } from "zod";
import { auth } from "@/lib/auth";
import { prisma } from "@/lib/prisma";

const DeleteInvoiceSchema = z.object({ invoiceId: z.string().uuid() });

export async function deleteInvoice(rawInput: unknown) {
  const session = await auth();
  if (!session?.user) return { data: null, error: "Unauthorized" };

  const parsed = DeleteInvoiceSchema.safeParse(rawInput);
  if (!parsed.success) return { data: null, error: "Invalid input" };

  await prisma.invoice.delete({ where: { id: parsed.data.invoiceId } });
  return { data: { deleted: true }, error: null };
}

// Intentional public action (e.g., newsletter signup)
// ship-gate-ignore: public unauthenticated lead form
export async function subscribeNewsletter(formData: FormData) {
  const email = z.string().email().parse(formData.get("email"));
  return { data: email, error: null };
}
```

#### Hardened Supabase RLS Migration (Passes Check 7)

```sql
-- supabase/migrations/2026120401_create_invoices.sql
CREATE TABLE public.invoices (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id uuid NOT NULL,
  amount_cents integer NOT NULL DEFAULT 0
);

ALTER TABLE public.invoices ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON TABLE public.invoices FROM anon, authenticated;
```

---

### Example 3: Legacy Adoption with Count-Aware Baselines & `--base`

On an existing codebase with legacy warnings, initialize `.shipgate.json` and snapshot current non-secret warnings into `.shipgate-baseline.json`:

```bash
# 1. Generate a strict .shipgate.json tailored to your detected stack
python .agents/skills/ship-integrity-gate/scripts/ship_integrity_gate.py --init

# 2. Record existing non-secret / non-CVE warnings (count-aware & line-number resilient)
python .agents/skills/ship-integrity-gate/scripts/ship_integrity_gate.py --write-baseline

# 3. Run in strict fail-closed mode: passes today, fails immediately on ANY new warning!
python .agents/skills/ship-integrity-gate/scripts/ship_integrity_gate.py \
  --baseline .shipgate-baseline.json --strict
```

- **Line-number resilient**: Refactoring code above a baselined finding won't break its SHA-256 fingerprint.
- **Multiplicity-aware**: If a file had `1` baselined N+1 query and someone adds a `2nd` identical query, the new occurrence is immediately caught.
- **Security fail-closed**: `cves` and `secrets` can **never** be written to or suppressed by a baseline file.

---

### Example 4: Sub-Second Pre-Commit Hook with `--staged`

Install a portable, worktree-safe Git or Husky hook in one command:

```bash
python .agents/skills/ship-integrity-gate/scripts/ship_integrity_gate.py --install-hook
```

Under `--staged`, Ship Integrity Gate loads staged blobs in **a single batched `git cat-file --batch` call**:
- Unstaged scratch files in your working directory are **never** scanned.
- Staged bugs or staged `.env` files are **always** caught—even if you edited the file on disk without re-running `git add`.

---

### Example 5: SARIF 2.1.0 & GitHub Code Scanning (`action.yml`)

Use this repository directly as a GitHub Action in any workflow:

```yaml
name: Ship Integrity Gate

on:
  pull_request:
    branches: [main]

permissions:
  contents: read
  security-events: write # Needed for upload-sarif

jobs:
  integrity:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0

      - name: Run Ship Integrity Gate v2.2
        uses: Cism-Ch/ship-integrity-gate@main
        with:
          base: origin/main
          strict: "true"
          sarif-file: shipgate.sarif

      - name: Upload SARIF to GitHub Security Tab
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: shipgate.sarif
```

> **Zero Secret Exfiltration Guarantee**: Secret Shield (`SIG002`) scrubs matched tokens at collection time (`sk_l****<REDACTED>`) and omits code snippets in SARIF, ensuring live credentials are never leaked into CI logs or SARIF artifacts.

---

### Example 6: Using with AI Coding Agents

When installed in `.agents/skills/` or `~/.agents/skills/`, ask your agent:

- *"Run the ship integrity gate in strict mode before committing."*
- *"Load the authentication and database security rule molds and review my PR against `origin/main`."*
- *"Initialize `.shipgate.json` and install the pre-commit hook on this repo."*

---

## CLI Reference

| Flag | Description |
| :--- | :--- |
| `--cwd <path>` | Target repository root directory (default: `.`). |
| `--config <path>` | Path to custom `.shipgate.json` (auto-loaded from `--cwd` root). |
| `--diff-only` | Filter Checks 2–9 to uncommitted/untracked workspace files (`CVEs` stay full-repo). |
| `--base <ref>` | Filter Checks 2–9 to PR diff (`<ref>...HEAD` + local edits); implies `--diff-only`. |
| `--staged` | Scan exclusively staged Git index blobs (`git cat-file --batch`); mutually exclusive with `--diff-only`/`--base`. |
| `--cve-engine {auto,osv,pm}` | Select hybrid `auto` (default), `osv` (OSV.dev batch API), or `pm` (local CLI). |
| `--no-cache` | Bypass the 30-minute local OSV.dev CVE cache. |
| `--max-asset-kb <int>` | Override `public/` asset size threshold in KB (`>= 1`, default: `500`). |
| `--baseline <path>` | Load `.shipgate-baseline.json` to suppress known non-secret findings. |
| `--write-baseline [path]` | Write current non-secret/non-CVE findings to `.shipgate-baseline.json`. |
| `--init [--force]` | Generate a strict, stack-tailored `.shipgate.json` (`--force` overwrites). |
| `--install-hook [--pre-push]` | Install an idempotent, portable POSIX `pre-commit` (or `pre-push`) hook. |
| `--strict` | Fail-closed: exit `1` on **any** `WARN` across all 9 checks. |
| `--format <fmt>` | Output format: `text` (default), `json`, `markdown`, `github`, or `sarif`. |
| `--json` | Backwards-compatible shorthand for `--format json`. |
| `--skip-cve` | Skip dependency CVE audit. |
| `--delegate-rsi` | Delegate to `evals/rsi_orchestrator.py --sprint-gate` if present (exclusive with standalone flags). |

### Exit Codes

- `0` — Gate passed (or `--init` / `--install-hook` completed).
- `1` — Gate failed (`FAIL` check, or `WARN` check under `--strict`).
- `2` — Invalid CLI flags, conflicting options, or malformed `.shipgate.json` / `.shipgate-baseline.json`.

---

## Configuration Reference (`.shipgate.json`)

```json
{
  "maxAssetKb": 500,
  "cveEngine": "auto",
  "entropyThreshold": 4.2,
  "baselinePath": ".shipgate-baseline.json",
  "workspaces": [
    "apps/*",
    "packages/*"
  ],
  "ignorePaths": [
    "src/app/api/seed/**",
    "prisma/seed.ts"
  ],
  "rules": {
    "cves": "fail",
    "secrets": "fail",
    "publicAssets": "warn",
    "dbNPlusOne": "warn",
    "uiLcp": "info",
    "serverSecurity": "warn",
    "dbMigrations": "warn",
    "envSync": "warn",
    "runtimeHardening": "warn"
  }
}
```

> Monorepo workspaces are auto-discovered from `pnpm-workspace.yaml` or root `package.json` `workspaces` when `"workspaces"` is omitted.

See [references/config-schema.md](.agents/skills/ship-integrity-gate/references/config-schema.md) for complete field documentation.

---

## RSI Protocol Compatibility

Pass `--delegate-rsi` to delegate directly to `evals/rsi_orchestrator.py --sprint-gate` on repositories using the [Agentic-RSI-Protocol](https://github.com/Cism-Ch/Agentic-RSI-Protocol), automatically falling back to the standalone gate when absent.

---

## Project Structure

```text
.
├── .agents/
│   └── skills/
│       └── ship-integrity-gate/
│           ├── SKILL.md                        # Agent Skill manifest (v2.2.0)
│           ├── references/
│           │   ├── config-schema.md            # .shipgate.json, baseline & SARIF reference
│           │   ├── security-ruleset.md         # Modular security ruleset index (≤ 80 lines)
│           │   └── rules/
│           │       ├── authentication.md       # R-SEC-01..05, CWE-601 (≤ 80 lines)
│           │       ├── perimeter.md            # R-SEC-06, R-API-02 (≤ 80 lines)
│           │       ├── database.md             # R-DB-01, R-DB-02, R-DB-05, R-DB-06 (≤ 80 lines)
│           │       ├── api-storage.md          # R-API-03..05, payment callbacks (≤ 80 lines)
│           │       └── runtime-supply-chain.md # R-SEC-04, R-AI-03, R-PAT-04, HTTP headers (≤ 80 lines)
│           └── scripts/
│               ├── ship_integrity_gate.py      # Parallel CLI entrypoint & orchestrator
│               ├── gate_config.py              # Strict config schema, monorepo discovery & RepoReader
│               ├── gate_osv.py                 # Multi-ecosystem OSV.dev client, CVSS v3 & 30m cache
│               ├── gate_checks.py              # Checks 1–5 (redacted secrets, stack N+1, LCP)
│               ├── gate_checks_fullstack.py    # Checks 6–8 (Server/API/Webhook/S3, SQL/RLS, Env)
│               ├── gate_checks_hardening.py    # Check 9 (eval/XSS/paths, headers, pool, WAF)
│               ├── gate_baseline.py            # Line-resilient, count-aware SHA-256 baselines
│               ├── gate_formatters.py          # text, json, markdown, github & SARIF 2.1.0
│               ├── gate_scaffold.py            # --init & portable --install-hook utilities
│               └── test_ship_integrity_gate.py # Offline unit test suite (32 tests: v1 + v2.0 + v2.1 + v2.2)
├── .github/
│   └── workflows/
│       └── ci.yml                              # Ubuntu/Windows Python 3.10–3.13 CI + packaging
├── action.yml                                  # Composite GitHub Action
├── MANIFEST.in
├── pyproject.toml                              # Zero-dependency console_script packaging
├── CHANGELOG.md
├── CONTRIBUTING.md
├── LICENSE
├── README.md
└── SECURITY.md
```

---

## Testing & Contributing

```bash
python .agents/skills/ship-integrity-gate/scripts/test_ship_integrity_gate.py -v
```

Contributions are welcome! Please read [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md).

---

## Author

Created and maintained by **Ismael Chonfoungo Coulibaly** ([coulibaly.ismael.ch.0@gmail.com](mailto:coulibaly.ismael.ch.0@gmail.com)).

---

## License

This project is licensed under the **MIT License** — see [LICENSE](LICENSE) for details.
