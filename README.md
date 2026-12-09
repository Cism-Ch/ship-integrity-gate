# Ship Integrity Gate (v2.2.0)

[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/downloads/)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-zero-brightgreen.svg)](#installation)
[![Agent Skill](https://img.shields.io/badge/agent--skill-v2.2.0-purple.svg)](.agents/skills/ship-integrity-gate/SKILL.md)
[![SARIF 2.1.0](https://img.shields.io/badge/SARIF-2.1.0-informational.svg)](#sarif-210--github-code-scanning)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![Created by Ismael Chonfoungo Coulibaly](https://img.shields.io/badge/author-Ismael%20Chonfoungo%20Coulibaly-orange.svg)](#author)

**Ship Integrity Gate** is a zero-dependency security, database, and performance quality gate packaged simultaneously as:

1. **An AI Agent Skill** ([`.agents/skills/ship-integrity-gate/`](.agents/skills/ship-integrity-gate/SKILL.md)) compatible with Antigravity, Claude Code, Cursor, and Codex.
2. **A Standalone Python 3.10+ CLI** (`ship-integrity-gate` / `ship_integrity_gate.py`) requiring zero third-party packages.
3. **A Composite GitHub Action** ([`action.yml`](action.yml)) with native GitHub Annotations, Step Summaries, and **SARIF 2.1.0** Code Scanning support.

It acts as a fast, deterministic pre-flight check before **commits, pull requests, sprint closures, and production releases**—catching the high-impact security flaws and production bottlenecks that `tsc --noEmit` and linters never inspect.

---

## Table of Contents

- [Why Ship Integrity Gate Exists](#why-ship-integrity-gate-exists)
- [How It Works (v2 Parallel Architecture)](#how-it-works-v2-parallel-architecture)
- [Deep Dive: All 8 Integrity Checks](#deep-dive-all-8-integrity-checks)
- [Installation](#installation)
- [Concrete Real-World Examples](#concrete-real-world-examples)
  - [Example 1: Pre-Release Full-Stack Audit (Failure → Remediation → Pass)](#example-1-pre-release-full-stack-audit-failure--remediation--pass)
  - [Example 2: Server Actions, Webhooks & Supabase RLS Protection](#example-2-server-actions-webhooks--supabase-rls-protection)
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

Modern full-stack teams—especially when building at high velocity with AI coding assistants—ship features rapidly. Compilers and linters validate types and syntax, **not** production disasters such as:

1. **Multi-ecosystem vulnerable dependencies**: Newly disclosed `high`/`critical` advisories across Node.js, Python, Rust, or Go lockfiles.
2. **Credential leaks & exfiltration**: Accidentally staged `.env.local` files, hardcoded Stripe/AWS/Supabase/Resend/QStash keys, high-entropy secrets, or `NEXT_PUBLIC_*SECRET*` leaks.
3. **Oversized static media**: Uncompressed `2 MB` PNGs or videos dropped into `public/` degrading Core Web Vitals.
4. **Sequential DB & I/O N+1 loops**: `await prisma.*`, Drizzle `await db.select()`, `await supabase.from()`, `await fetch()`, or `await resend.emails.send()` inside loops.
5. **Unreviewed UI route LCP regressions**: Modified Next.js `page.tsx` routes shipping raw `<img>` tags or unintended `force-dynamic` exports.
6. **Unguarded Server Actions & Webhooks**: `"use server"` mutations missing authentication or Zod input validation, `"use client"` components importing server-only DB clients, or webhook endpoints missing signature verification.
7. **Dangerous SQL migrations & missing RLS**: Zero-downtime killers (`DROP COLUMN`, `ADD COLUMN ... NOT NULL` without `DEFAULT`) or new Supabase `public` tables created without `ENABLE ROW LEVEL SECURITY`.
8. **Undocumented environment variables**: New `process.env.XYZ` references added in `src/` without updating `.env.example` or `src/env.ts`, causing silent startup crashes in production.
9. **Runtime anti-patterns, missing HTTP security headers & perimeter gaps**: `eval()`/`new Function()`, unsanitized `dangerouslySetInnerHTML`, personal host path leaks, missing `next.config.*` security headers, unbounded DB pools, or WAF matchers excluding `/api`.

> **Modular Security Ruleset**: All rules are also documented as generic, portable `<= 80`-line category molds under [`.agents/skills/ship-integrity-gate/references/security-ruleset.md`](.agents/skills/ship-integrity-gate/references/security-ruleset.md).

---

## How It Works (v2 Parallel Architecture)

```mermaid
flowchart TD
    CLI["CLI v2 (ship_integrity_gate.py)"] --> DX["DX Commands: --init | --install-hook"]
    CLI --> CFG["Config & Scope (gate_config.py)<br/>.shipgate.json v2 + WorkspaceReader vs StagedIndexReader"]
    CFG --> EXEC["Parallel ThreadPoolExecutor"]

    EXEC --> C1["1. Hybrid CVEs (gate_osv.py + PM)<br/>OSV.dev Batch API (Node, Python, Rust, Go) + CVSS v3"]
    EXEC --> C2["2. Secret Shield v2 (gate_checks.py)<br/>Immediate Redaction + 13 Patterns + Shannon Entropy"]
    EXEC --> C3["3. Public Assets (gate_checks.py)<br/>Media > maxAssetKb in public/"]
    EXEC --> C4["4. DB & I/O N+1 v2 (gate_checks.py)<br/>Brace Stack, Prisma, Drizzle, Supabase, Mongoose, fetch/Resend"]
    EXEC --> C5["5. UI LCP v2 (gate_checks.py)<br/>Modified Pages + Static Hints (&lt;img&gt;, force-dynamic)"]
    EXEC --> C6["6. Server & Webhook Security (gate_checks_fullstack.py)<br/>Per-Function 'use server' Auth + Zod, Webhooks, 'use client' Leaks"]
    EXEC --> C7["7. DB Migrations & RLS (gate_checks_fullstack.py)<br/>Destructive DDL + Cross-Migration Supabase RLS"]
    EXEC --> C8["8. Env Sync (gate_checks_fullstack.py)<br/>process.env.* / env.* vs .env.example & src/env.ts"]

    C1 & C2 & C3 & C4 & C5 & C6 & C7 & C8 --> BASE["Baseline Filter (gate_baseline.py)<br/>Line-Resilient SHA-256 + Multiplicity Quotas"]
    BASE --> FMT["Formatters (gate_formatters.py)<br/>text | json | markdown | github | sarif (2.1.0)"]
```

---

## Deep Dive: All 8 Integrity Checks

| # | Check (`rules` key) | Default | `--diff-only` / `--staged` | Summary |
| :- | :--- | :---: | :---: | :--- |
| 1 | **Dependency CVEs** (`cves`) | `FAIL` | Always full-repo | Hybrid **OSV.dev** batch API (`package-lock.json`, `uv.lock`, `poetry.lock`, `requirements.txt`, `Cargo.lock`, `go.mod`) with pure-Python CVSS v3.0/v3.1 vector math + prod-only local PM CLI (`pnpm`, `bun`, `yarn` v1/Berry, `npm`, `pip-audit`, `cargo audit`). |
| 2 | **Secret Shield v2** (`secrets`) | `FAIL` | Yes | Blocks tracked/staged `.env*` files, 13 credential signatures (PEM, Stripe `sk_live_`/`whsec_`, OpenAI/Anthropic `sk-`, AWS `AKIA`, GitHub `ghp_`/`github_pat_`, Slack, Supabase `sbp_`, Resend `re_`, Google `AIza`, Upstash/QStash, DB/Redis URIs, `NEXT_PUBLIC_*SECRET*`), and high-entropy secret literals. **Scrubs matched secrets immediately at collection time** and never honors inline or baseline suppression. |
| 3 | **Public Assets** (`publicAssets`) | `WARN` | Yes | Flags static media (`.png`, `.jpg`, `.jpeg`, `.gif`, `.bmp`, `.webp`, `.svg`, `.mp4`, `.mov`, `.webm`) exceeding `500 KB` in `public/`. |
| 4 | **DB & I/O N+1 Guard** (`dbNPlusOne`) | `WARN` | Yes | Unbounded brace-stack analyzer reporting **all** sequential `await` queries inside `for`, `for await`, `while`, and `.forEach(async)` across Prisma, Drizzle (`db.select/insert/update/delete/query`), Supabase, Mongoose, `fetch`, and `resend.emails.send`. Honors `// ship-gate-ignore`. |
| 5 | **UI LCP Advisory** (`uiLcp`) | `INFO` | Yes | Lists modified `src/app/**/page.{tsx,jsx}` and `app/**/page.{tsx,jsx}` routes and emits static hints for raw `<img>` tags and `export const dynamic = "force-dynamic"`. |
| 6 | **Server & Webhook Security** (`serverSecurity`) | `WARN` | Yes | Flags `"use client"` imports of server-only modules (`@prisma/client`, `@/lib/prisma`, `@/server`, `drizzle-orm`, `next/headers`), audits each `"use server"` exported function **individually** for both Auth guard AND schema validation (Zod/Valibot), and checks webhook routes for signature verification (`verify` / `constructEvent` / `Webhook`). |
| 7 | **DB Migrations & RLS** (`dbMigrations`) | `WARN` | Yes (global RLS state) | Flags `DROP TABLE`, `DROP COLUMN`, `TRUNCATE`, and `ADD COLUMN ... NOT NULL` without `DEFAULT`, and resolves all chronological `supabase/migrations/*.sql` files to catch `public` tables missing `ENABLE ROW LEVEL SECURITY`. Honors `-- ship-gate-ignore`. |
| 8 | **Env Sync** (`envSync`) | `WARN` | Yes | Verifies `process.env.*`, `import.meta.env.*`, and typed `env.*` keys used in `src/` are documented in `.env.example`/`.schema` and (when present) declared in `src/env.ts`. Strictly read-only on all `.env*` files. |

---

## Installation

### Requirements

- **Python 3.10+** (100% standard library — zero external dependencies)
- **Git** (for diff resolution, staged blob batching, and `.env` tracking checks)

### Option A: Project-Level Agent Skill (Recommended)

```bash
mkdir -p .agents/skills
git clone https://github.com/<your-org>/ship-integrity-gate.git /tmp/ship-integrity-gate
cp -r /tmp/ship-integrity-gate/.agents/skills/ship-integrity-gate .agents/skills/
rm -rf /tmp/ship-integrity-gate
```

### Option B: CLI via `pipx` or `uvx`

```bash
pipx install git+https://github.com/<your-org>/ship-integrity-gate.git
# or run ephemerally with uvx:
uvx --from git+https://github.com/<your-org>/ship-integrity-gate.git ship-integrity-gate
```

### Option C: Global Agent Skill (`~/.agents/skills/`)

```bash
mkdir -p ~/.agents/skills
cp -r path/to/ship-integrity-gate/.agents/skills/ship-integrity-gate ~/.agents/skills/
```

---

## Concrete Real-World Examples

### Example 1: Pre-Release Full-Stack Audit (Failure → Remediation → Pass)

```bash
python .agents/skills/ship-integrity-gate/scripts/ship_integrity_gate.py
```

**Sample output catching real production hazards (`exit code 1`):**

```text
=== [SHIP INTEGRITY GATE v2 | FULL] ===
1. Dependency CVEs : [OK] OSV.dev audit passed (142 packages in package-lock.json).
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
   - src/app/api/webhooks/qstash/route.ts:1 (webhook-missing-verify) -> Webhook route handler has no signature verification call (verify / constructEvent / Webhook).
7. DB Migrations   : [WARN] 1 migration/RLS hazard(s):
   - supabase/migrations/20261204_init.sql:12 (supabase-missing-rls) -> Supabase public table 'invoices' is created without ENABLE ROW LEVEL SECURITY.
8. Env Sync        : [WARN] 1 undocumented env variable(s):
   - src/lib/qstash.ts:5 -> Env var 'QSTASH_TOKEN' used in src/lib/qstash.ts is missing from .env.example.
----------------------------------------------------
[FAIL] Ship Integrity Gate complete.
```

---

### Example 2: Server Actions, Webhooks & Supabase RLS Protection

#### Guarded Next.js Server Action (Passes Check 6)

Check 6 inspects **every exported `async` function individually** in `"use server"` modules, requiring both an authentication check and input schema validation when parameters are accepted:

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

#### Verified Webhook Route (Passes Check 6) & RLS Migration (Passes Check 7)

```sql
-- supabase/migrations/2026120401_create_invoices.sql
CREATE TABLE public.invoices (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id uuid NOT NULL,
  amount_cents integer NOT NULL DEFAULT 0
);

ALTER TABLE public.invoices ENABLE ROW LEVEL SECURITY;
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

- **Line-number resilient**: Refactoring code above a baselined query won't break its SHA-256 fingerprint.
- **Multiplicity-aware**: If a file had `1` baselined N+1 query and someone adds a `2nd` identical query in the same file, the new occurrence is immediately caught.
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

      - name: Run Ship Integrity Gate v2
        uses: <your-org>/ship-integrity-gate@v2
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
- *"Check my staged changes for secrets, unguarded Server Actions, missing RLS, and N+1 loops."*
- *"Initialize `.shipgate.json` and install the pre-commit hook on this repo."*

---

## CLI Reference

| Flag | Description |
| :--- | :--- |
| `--cwd <path>` | Target repository root directory (default: `.`). |
| `--config <path>` | Path to custom `.shipgate.json` (auto-loaded from `--cwd` root). |
| `--diff-only` | Filter Checks 2–8 to uncommitted/untracked workspace files (`CVEs` stay full-repo). |
| `--base <ref>` | Filter Checks 2–8 to PR diff (`<ref>...HEAD` + local edits); implies `--diff-only`. |
| `--staged` | Scan exclusively staged Git index blobs (`git cat-file --batch`); mutually exclusive with `--diff-only`/`--base`. |
| `--cve-engine {auto,osv,pm}` | Select hybrid `auto` (default), `osv` (OSV.dev batch API), or `pm` (local CLI). |
| `--no-cache` | Bypass the 30-minute local OSV.dev CVE cache. |
| `--max-asset-kb <int>` | Override `public/` asset size threshold in KB (`>= 1`, default: `500`). |
| `--baseline <path>` | Load `.shipgate-baseline.json` to suppress known non-secret findings. |
| `--write-baseline [path]` | Write current non-secret/non-CVE findings to `.shipgate-baseline.json`. |
| `--init [--force]` | Generate a strict, stack-tailored `.shipgate.json` (`--force` overwrites). |
| `--install-hook [--pre-push]` | Install an idempotent, portable POSIX `pre-commit` (or `pre-push`) hook. |
| `--strict` | Fail-closed: exit `1` on **any** `WARN` across all 8 checks. |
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
    "envSync": "warn"
  }
}
```

See [references/config-schema.md](.agents/skills/ship-integrity-gate/references/config-schema.md) for complete field documentation.

---

## RSI Protocol Compatibility

Pass `--delegate-rsi` to delegate directly to `evals/rsi_orchestrator.py --sprint-gate` on repositories using the RSI protocol, automatically falling back to the standalone v2 gate when absent.

---

## Project Structure

```text
.
├── .agents/
│   └── skills/
│       └── ship-integrity-gate/
│           ├── SKILL.md                        # Agent Skill manifest (v2.0.0)
│           ├── references/
│           │   └── config-schema.md            # .shipgate.json, baseline & SARIF reference
│           └── scripts/
│               ├── ship_integrity_gate.py      # Parallel CLI entrypoint & orchestrator
│               ├── gate_config.py              # Strict config schema, POSIX globs & RepoReader
│               ├── gate_osv.py                 # Multi-ecosystem OSV.dev client & CVSS v3 math
│               ├── gate_checks.py              # Checks 1–5 (redacted secrets, stack N+1, LCP)
│               ├── gate_checks_fullstack.py    # Checks 6–8 (Server/Webhook, Migrations/RLS, Env)
│               ├── gate_baseline.py            # Line-resilient, count-aware SHA-256 baselines
│               ├── gate_formatters.py          # text, json, markdown, github & SARIF 2.1.0
│               ├── gate_scaffold.py            # --init & portable --install-hook utilities
│               └── test_ship_integrity_gate.py # Offline unit test suite (v1 + v2)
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

Distributed under the [MIT License](LICENSE) — Copyright © 2026 **Ismael Chonfoungo Coulibaly**.
