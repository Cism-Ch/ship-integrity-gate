# Ship Integrity Gate

[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/downloads/)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-zero-brightgreen.svg)](#requirements)
[![Agent Skill](https://img.shields.io/badge/agent--skill-compatible-purple.svg)](.agents/skills/ship-integrity-gate/SKILL.md)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![Created by Ismael Chonfoungo Coulibaly](https://img.shields.io/badge/author-Ismael%20Chonfoungo%20Coulibaly-orange.svg)](#author)

**Ship Integrity Gate** is a zero-dependency security and performance quality gate packaged both as an **AI Agent Skill** (`.agents/skills/ship-integrity-gate/`) and as a **standalone Python CLI**.

It acts as a fast, deterministic pre-flight check before **commits, pull requests, sprint closures, and production releases**—catching the high-impact issues that TypeScript (`tsc --noEmit`) and linters (`eslint` / `biome`) never look for.

---

## Table of Contents

- [Why Ship Integrity Gate Exists](#why-ship-integrity-gate-exists)
- [How It Works (Architecture)](#how-it-works-architecture)
- [Deep Dive: The 5 Integrity Checks](#deep-dive-the-5-integrity-checks)
- [Installation](#installation)
- [Concrete Real-World Examples](#concrete-real-world-examples)
  - [Example 1: Pre-Release Audit (Failure → Remediation → Pass)](#example-1-pre-release-audit-failure--remediation--pass)
  - [Example 2: Fixing vs. Suppressing a DB N+1 Loop](#example-2-fixing-vs-suppressing-a-db-n1-loop)
  - [Example 3: Adopting on a Legacy Codebase (`--diff-only` + `.shipgate.json`)](#example-3-adopting-on-a-legacy-codebase---diff-only--shipgatejson)
  - [Example 4: Using with AI Coding Agents](#example-4-using-with-ai-coding-agents)
  - [Example 5: Output Formats (`markdown`, `github`, `json`)](#example-5-output-formats-markdown-github-json)
  - [Example 6: GitHub Actions, Pre-Commit Hooks & Python API](#example-6-github-actions-pre-commit-hooks--python-api)
- [CLI Reference](#cli-reference)
- [Configuration Reference (`.shipgate.json`)](#configuration-reference-shipgatejson)
- [RSI Protocol Compatibility](#rsi-protocol-compatibility)
- [Project Structure](#project-structure)
- [Testing & Contributing](#testing--contributing)
- [Author](#author)
- [License](#license)

---

## Why Ship Integrity Gate Exists

Modern web teams—especially when pairing with AI coding agents—ship features at high velocity. While compilers and linters validate types and syntax, silent production regressions regularly slip into branches right before shipping:

1. **Vulnerable production dependencies**: A `high` or `critical` CVE is disclosed in a transitive package, or a newly added library pulls in a vulnerable dependency.
2. **Leaked credentials & tracked `.env` files**: Someone runs `git add .` without noticing `.env.local` wasn't ignored, hardcodes a temporary `sk-...` / `AKIA...` key during debugging, or exposes a server secret to the browser via `NEXT_PUBLIC_API_SECRET`.
3. **Unoptimized media in `public/`**: A `2.4 MB` PNG hero image or raw `.mp4` video lands in `public/`, hurting Largest Contentful Paint (LCP) and CDN egress costs.
4. **Sequential DB N+1 queries**: An `await prisma.order.update(...)` or `await supabase.from(...)` call gets written inside a `for (const item of items)` loop—working fine with 3 rows locally, then timing out with 500 rows in production.
5. **Unreviewed UI route changes**: Next.js `page.tsx` routes are created or refactored without checking whether LCP / Core Web Vitals degraded.

**Ship Integrity Gate** catches all five in seconds using **only the Python 3.10+ standard library**—requiring no `pip install`, no `npm install`, no Docker container, and no external SaaS account.

---

## How It Works (Architecture)

```mermaid
flowchart LR
    A["CLI Flags + .shipgate.json"] --> B["Scope Resolver (Git)"]
    B -->|"Always Full-Repo"| C1["1. Dependency CVEs"]
    B -->|"Full or --diff-only"| C2["2. Secret & .env Shield"]
    B -->|"Full or --diff-only"| C3["3. Public Assets"]
    B -->|"Full or --diff-only"| C4["4. Multi-ORM DB N+1"]
    B -->|"Git Modified / PR Diff"| C5["5. UI LCP Advisory"]
    C1 & C2 & C3 & C4 & C5 --> D["Verdict Engine (Normal / --strict)"]
    D --> E["Formatter: text | json | markdown | github"]
```

The tool is split into four focused, zero-dependency modules inside [`.agents/skills/ship-integrity-gate/scripts/`](.agents/skills/ship-integrity-gate/scripts/):

- **`ship_integrity_gate.py`** — CLI entrypoint, argument validation, orchestration, exit-code handling, and optional RSI delegation.
- **`gate_config.py`** — Strict `.shipgate.json` schema validator, cross-platform POSIX glob compiler (`**`, `*`, `?`), and Git workspace/PR diff discovery.
- **`gate_checks.py`** — Implementation of the 5 static and package-manager checks.
- **`gate_formatters.py`** — Output renderers for `text`, `json`, `markdown`, and `github` workflow annotations.

---

## Deep Dive: The 5 Integrity Checks

### 1. Production Dependency CVEs (`cves` — Default: `FAIL`)

Audits **production** dependencies for `high` and `critical` security advisories when a `package.json` is present.

- **Auto-detected package managers** (in priority order):
  - **pnpm** (`pnpm-lock.yaml`) → `pnpm audit --prod --audit-level=high`
  - **Bun** (`bun.lock` / `bun.lockb`) → `bun audit --prod --audit-level=high`
  - **Yarn v2+ Berry** (`yarn.lock` + `.yarnrc.yml` or `.yarn/`) → `yarn npm audit --environment production --severity high`
  - **Yarn v1 Classic** (`yarn.lock`) → `yarn audit --groups dependencies --level high`
  - **npm** (fallback) → `npm audit --omit=dev --audit-level=high`
- **Never skipped by `--diff-only`**: Newly disclosed CVEs affect repositories even when `package.json` and lockfiles were not modified in the current PR.
- **Resilient offline behavior**: Network outages or 45s registry timeouts emit `[WARN]` instead of crashing local offline workflows—unless `--strict` is passed, which fails closed (`exit 1`).

### 2. Secret & Tracked `.env` Shield (`secrets` — Default: `FAIL`)

Two-layer credential leak detector:

1. **Git-tracked `.env` detection**: Queries `git ls-files` and blocks any tracked `.env` or `.env.*` file, while explicitly allowing safe templates (`.env.example`, `.env.sample`, `.env.template`, `.env.schema`).
2. **Static credential scan**: Scans source and config files (`.ts`, `.tsx`, `.js`, `.jsx`, `.mjs`, `.cjs`, `.py`, `.json`, `.yml`, `.yaml`, `.toml`, `.sh`, `.ps1` up to `1 MB`, skipping lockfiles and build directories) for 7 high-signal secret patterns:
   - `-----BEGIN [RSA|EC|DSA|OPENSSH] PRIVATE KEY-----` — PEM/SSH private keys
   - `sk-[a-zA-Z0-9]{20,}` — OpenAI / Stripe / API secret keys
   - `AKIA[0-9A-Z]{16}` — AWS Access Key IDs
   - `ghp_[a-zA-Z0-9]{36}` — GitHub Personal Access Tokens
   - `xox[baprs]-...` — Slack Bot/User/App tokens
   - `(postgres|postgresql|mysql|mongodb+srv)://user:password@host` — Database connection strings with embedded passwords
   - `NEXT_PUBLIC_*` containing `SECRET`, `PRIVATE_KEY`, `SERVICE_ROLE`, or `API_SECRET` — Server secrets accidentally exposed to client bundles
- **Low false positives**: Automatically ignores comment lines (`//`, `#`) and obvious documentation placeholders (`example`, `placeholder`, `changeme`, `your_`, `localhost`, test mocks/fixtures).
- **Non-bypassable by design**: Intentionally ignores `// ship-gate-ignore` comments so secrets can never be silently suppressed in code.

### 3. Oversized Public Assets (`publicAssets` — Default: `WARN`)

Scans `public/` for static media files exceeding `500 KB` (configurable via `--max-asset-kb` or `maxAssetKb` in `.shipgate.json`), sorted from largest to smallest.

- **Inspected extensions**: `.png`, `.jpg`, `.jpeg`, `.gif`, `.bmp`, `.webp`, `.svg`, `.mp4`, `.mov`, `.webm`.

### 4. Brace-Aware Multi-ORM DB N+1 Guard (`dbNPlusOne` — Default: `WARN`)

Statically scans `src/**/*.{ts,tsx,js,jsx,mjs,cjs}` for `await` database queries executed sequentially inside loops.

- **Detected loop constructs**: `for (...)`, `for await (...)`, `while (...)`, and `.forEach(async ...)`.
- **Brace-aware scope tracking**: Tracks `{ ... }` nesting depth (supporting both same-line K&R and next-line Allman braces up to 40 lines per loop) so queries *after* a loop closes are not falsely flagged.
- **Supported ORMs & clients** (designed to never collide with `Array.prototype.find`):
  - **Prisma & Drizzle / Kysely (`prisma.<model>.*` or `db.<model>.*`)**: `findUnique`, `findFirst`, `findMany`, `create`, `update`, `upsert`, `delete`, `count`, `aggregate`
  - **Supabase**: `await supabase.from(...)`
  - **Mongoose**: `await Model.findOne(...)`, `findById`, `findByIdAndUpdate`, `findOneAndUpdate`, `findOneAndDelete`, `updateOne`, `deleteOne`, `insertMany`
- **Targeted inline suppression**: Honors `// ship-gate-ignore` on the query line or the line immediately above it for intentional sequential operations (e.g., ordered migrations or rate-limited backfills).

### 5. Modified UI Pages LCP Advisory (`uiLcp` — Default: `INFO`)

Inspects Git status (or `--base <ref>...HEAD` PR diffs) to list added, copied, modified, or renamed Next.js App Router pages matching:

- `src/app/**/page.tsx` / `src/app/**/page.jsx`
- `app/**/page.tsx` / `app/**/page.jsx`

Deleted pages are automatically excluded. This acts as a checklist reminding developers or browser-capable AI agents to verify Largest Contentful Paint (LCP) on touched routes before release.

---

## Installation

### Requirements

- **Python 3.10+** (standard library only — zero third-party packages)
- **Git** (used for tracked `.env` checks, `--diff-only` / `--base` filtering, and UI page discovery)

### Option A: Project-Level Agent Skill (Recommended for Teams)

Vendor the skill directly into your project's `.agents/skills/` directory so both teammates, CI pipelines, and AI coding agents share the exact same gate:

```bash
mkdir -p .agents/skills
git clone https://github.com/<your-org>/ship-integrity-gate.git /tmp/ship-integrity-gate
cp -r /tmp/ship-integrity-gate/.agents/skills/ship-integrity-gate .agents/skills/
rm -rf /tmp/ship-integrity-gate
```

### Option B: Global Agent Skill (Available Across All Your Repos)

Install once in your home directory (`~/.agents/skills/`) so your AI assistant can run the gate on any local project:

```bash
mkdir -p ~/.agents/skills
git clone https://github.com/<your-org>/ship-integrity-gate.git /tmp/ship-integrity-gate
cp -r /tmp/ship-integrity-gate/.agents/skills/ship-integrity-gate ~/.agents/skills/
rm -rf /tmp/ship-integrity-gate
```

**PowerShell (Windows):**

```powershell
New-Item -ItemType Directory -Force -Path "$HOME\.agents\skills" | Out-Null
Copy-Item -Recurse -Force ".\.agents\skills\ship-integrity-gate" "$HOME\.agents\skills\"
```

---

## Concrete Real-World Examples

### Example 1: Pre-Release Audit (Failure → Remediation → Pass)

Suppose you are about to merge a feature branch on a Next.js + Prisma SaaS app. You run the gate:

```bash
python .agents/skills/ship-integrity-gate/scripts/ship_integrity_gate.py
```

**Output when issues are found (`exit code 1`):**

```text
=== [SHIP INTEGRITY GATE v1 | FULL] ===
1. Dependency CVEs : [OK] pnpm prod dependency audit passed (0 high/critical CVEs).
2. Secret Shield   : [FAIL] 2 potential secret(s) detected:
   - .env.production:1 (Tracked .env file in Git)
   - src/lib/stripe.ts:4 (Public env var exposing secret name (NEXT_PUBLIC_*))
3. Public Assets   : [WARN] 1 oversized asset(s) (> 500 KB):
   - public/images/hero-dashboard.png (1842.4 KB)
4. DB N+1 Guard    : [WARN] 1 potential awaited DB query inside loop:
   - src/app/actions/billing.ts:48 -> await prisma.invoice.update({ where: { id: inv.id }, data: { synced: t
5. UI LCP Check    : [INFO] 1 modified UI page(s) -> run DevTools/LCP check before final commit:
   - src/app/(marketing)/pricing/page.tsx
----------------------------------------------------
[FAIL] Ship Integrity Gate complete.
```

**How you remediate each finding:**

1. Untrack `.env.production` (`git rm --cached .env.production`), rotate the credential, and add `.env.*` to `.gitignore`.
2. Rename `NEXT_PUBLIC_STRIPE_SECRET_KEY` to server-only `STRIPE_SECRET_KEY` in `src/lib/stripe.ts`.
3. Convert `public/images/hero-dashboard.png` (`1.8 MB`) to WebP (`140 KB`).
4. Replace the `for` loop in `src/app/actions/billing.ts` with `prisma.invoice.updateMany(...)`.
5. Verify LCP on `/pricing`, then re-run in `--strict` mode:

```bash
python .agents/skills/ship-integrity-gate/scripts/ship_integrity_gate.py --strict
```

**Output after remediation (`exit code 0`):**

```text
=== [SHIP INTEGRITY GATE v1 | FULL] ===
1. Dependency CVEs : [OK] pnpm prod dependency audit passed (0 high/critical CVEs).
2. Secret Shield   : [OK] 0 exposed secrets or tracked .env files.
3. Public Assets   : [OK] 0 oversized static assets (> 500 KB) in public/.
4. DB N+1 Guard    : [OK] 0 obvious N+1 DB loop patterns detected in src/.
5. UI LCP Check    : [INFO] 1 modified UI page(s) -> run DevTools/LCP check before final commit:
   - src/app/(marketing)/pricing/page.tsx
----------------------------------------------------
[PASS] Ship Integrity Gate complete.
```

---

### Example 2: Fixing vs. Suppressing a DB N+1 Loop

#### Bad: Sequential `await` inside a loop (Flagged as `[WARN]`)

```ts
// src/app/actions/sync-users.ts
export async function deactivateUsers(userIds: string[]) {
  for (const id of userIds) {
    // Flagged: N database round-trips!
    await prisma.user.update({
      where: { id },
      data: { active: false },
    });
  }
}
```

#### Good: Batched query (Passes cleanly)

```ts
// src/app/actions/sync-users.ts
export async function deactivateUsers(userIds: string[]) {
  await prisma.user.updateMany({
    where: { id: { in: userIds } },
    data: { active: false },
  });
}
```

#### Legitimate Exception: Ordered seed script using `// ship-gate-ignore`

When sequential execution is genuinely intended (e.g., ordered parent-child upserts in a CLI seed tool), document why on the line right above the query:

```ts
for (const plan of defaultPlans) {
  // ship-gate-ignore: sequential upsert required to preserve foreign-key ordering in seed
  await prisma.plan.upsert({
    where: { slug: plan.slug },
    update: plan,
    create: plan,
  });
}
```

---

### Example 3: Adopting on a Legacy Codebase (`--diff-only` + `.shipgate.json`)

If you have an existing repository with legacy large assets in `public/legacy/` or admin seed scripts, you can adopt Ship Integrity Gate **today** without fixing years of backlog first:

1. Add a `.shipgate.json` at your repository root:

```json
{
  "maxAssetKb": 600,
  "ignorePaths": [
    "public/legacy/**",
    "src/scripts/seed/**"
  ],
  "rules": {
    "cves": "fail",
    "secrets": "fail",
    "publicAssets": "warn",
    "dbNPlusOne": "fail",
    "uiLcp": "info"
  }
}
```

2. Run with `--base origin/main` in Pull Requests (which automatically enables `--diff-only`):

```bash
python .agents/skills/ship-integrity-gate/scripts/ship_integrity_gate.py --base origin/main
```

**What happens:**
- **Dependency CVEs** still audit the full production lockfile.
- **Secrets, Public Assets, DB N+1 (promoted to `fail`!), and UI LCP** inspect **only** the files added or modified in the PR (`origin/main...HEAD` + local uncommitted edits). Untouched legacy files are untouched, while new N+1 loops or leaked secrets immediately block the PR.

---

### Example 4: Using with AI Coding Agents

When `.agents/skills/ship-integrity-gate/SKILL.md` is present locally or in `~/.agents/skills/`, compatible AI coding assistants (Antigravity, Claude Code, Cursor, Codex) automatically discover the skill and its procedure.

Example prompts you can give your agent:

- *"Run the ship integrity gate on my uncommitted changes and fix any warnings before we commit."*
- *"Audit this branch against `origin/main` in strict mode."*
- *"Do a pre-release security, asset size, and N+1 check on `../my-nextjs-app`."*

Behind the scenes, the agent invokes `ship_integrity_gate.py` with the appropriate `--cwd`, `--diff-only`, or `--base` flags, parses the structured findings, fixes N+1 queries or oversized assets, and re-runs the gate to confirm `[PASS]`.

---

### Example 5: Output Formats (`markdown`, `github`, `json`)

#### Markdown (`--format markdown` — ideal for PR comments & `$GITHUB_STEP_SUMMARY`)

```markdown
## Ship Integrity Gate — **FAIL** (`diff-only`)

| Check | Status | Details |
| :--- | :---: | :--- |
| 1. Dependency CVEs | `OK` | pnpm prod dependency audit passed (0 high/critical CVEs). |
| 2. Secret Shield | `FAIL` | 1 finding(s) |
| 3. Public Assets (> 500 KB) | `OK` | 0 oversized asset(s) |
| 4. DB N+1 Guard | `WARN` | 1 finding(s) |
| 5. UI LCP Check | `INFO` | 1 modified page(s) |

### Secret Findings
- `src/config/env.ts:12` — Secret API Key (sk-...)

### Potential DB N+1 Loops
- `src/server/sync.ts:34` — `await db.orders.update({ where: ... })`

### Modified UI Pages (LCP Advisory)
- `src/app/checkout/page.tsx`
```

#### GitHub Actions Annotations (`--format github` — inline PR file annotations)

```text
::error file=src/config/env.ts,line=12,title=Secret Shield::Potential secret detected: Secret API Key (sk-...)
::warning file=src/server/sync.ts,line=34,title=DB N+1 Guard::Potential awaited DB query inside loop: await db.orders.update({ where: ... })
::notice file=src/app/checkout/page.tsx,title=UI LCP Check::Modified UI page — verify LCP before final release
::notice title=Ship Integrity Gate::[FAIL] Gate complete.
```

#### Machine-Readable JSON (`--format json` or `--json`)

```json
{
  "gate": "ship-integrity-gate",
  "version": "1.0.0",
  "passed": true,
  "strict": false,
  "diff_only": true,
  "base_ref": "origin/main",
  "config_path": null,
  "root": "/workspace/my-app",
  "checks": {
    "dependency_cves": {
      "status": "OK",
      "message": "pnpm prod dependency audit passed (0 high/critical CVEs)."
    },
    "secrets": {
      "status": "OK",
      "message": "0 exposed secrets or tracked .env files.",
      "count": 0,
      "items": []
    },
    "public_assets": {
      "status": "OK",
      "message": "0 oversized static assets (> 500 KB).",
      "threshold_kb": 500,
      "count": 0,
      "items": []
    },
    "db_n_plus_one": {
      "status": "OK",
      "message": "0 obvious N+1 DB loop patterns detected.",
      "count": 0,
      "items": []
    },
    "ui_lcp_advisory": {
      "status": "INFO",
      "message": "1 modified UI page(s) pending LCP review.",
      "count": 1,
      "pages": ["src/app/dashboard/page.tsx"]
    }
  }
}
```

---

### Example 6: GitHub Actions, Pre-Commit Hooks & Python API

#### Complete GitHub Actions PR Workflow (`.github/workflows/ship-gate.yml`)

```yaml
name: Ship Integrity Gate

on:
  pull_request:
    branches: [main]

permissions:
  contents: read

jobs:
  ship-gate:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0 # Needed so origin/main...HEAD diff is available

      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"

      - name: Run Ship Integrity Gate (Annotations)
        run: |
          python .agents/skills/ship-integrity-gate/scripts/ship_integrity_gate.py \
            --base origin/main --strict --format github

      - name: Write PR Job Summary
        if: always()
        run: |
          python .agents/skills/ship-integrity-gate/scripts/ship_integrity_gate.py \
            --base origin/main --skip-cve --format markdown >> "$GITHUB_STEP_SUMMARY"
```

#### Fast Local Git Pre-Commit Hook (`.husky/pre-commit` or `.git/hooks/pre-commit`)

Skip the network CVE check locally for sub-second commits while still blocking leaked secrets, tracked `.env` files, heavy assets, and N+1 queries on touched files:

```sh
#!/usr/bin/env sh
python .agents/skills/ship-integrity-gate/scripts/ship_integrity_gate.py --diff-only --skip-cve
```

#### Programmatic Python API

You can also import and call `run_ship_integrity_gate` directly from custom build or evaluation scripts:

```python
from pathlib import Path
import sys

sys.path.insert(0, ".agents/skills/ship-integrity-gate/scripts")
from ship_integrity_gate import run_ship_integrity_gate

report = run_ship_integrity_gate(
    Path("."),
    diff_only=True,
    base_ref="origin/main",
    strict=True,
    emit_output=False,
)

if not report["passed"]:
    raise SystemExit(f"Gate failed: {report['checks']}")
```

---

## CLI Reference

| Flag | Description |
| :--- | :--- |
| `--cwd <path>` | Target repository root directory (default: `.`). |
| `--config <path>` | Path to a custom `.shipgate.json` (auto-loaded from `--cwd` root if present). |
| `--diff-only` | Restrict Secrets, Public Assets, N+1, and LCP to uncommitted/untracked Git changes (`CVEs` always run full-repo). |
| `--base <ref>` | Compare against a Git base ref (`<ref>...HEAD` unioned with local changes); implies `--diff-only`. |
| `--max-asset-kb <int>` | Override `public/` asset size threshold in KB (`>= 1`, default: `500`). Overrides `.shipgate.json`. |
| `--strict` | Fail-closed: exit `1` on **any** `WARN` (including offline/timeout CVE audits, heavy assets, or N+1 hits). |
| `--format <fmt>` | Output format: `text` (default), `json`, `markdown`, or `github`. |
| `--json` | Backwards-compatible shorthand for `--format json`. |
| `--skip-cve` | Skip the package manager network CVE check (ideal for offline or pre-commit runs). |
| `--delegate-rsi` | Delegate execution to `evals/rsi_orchestrator.py --sprint-gate` if present (cannot be combined with standalone flags). |

### Exit Codes

| Code | Meaning |
| :---: | :--- |
| `0` | **Passed** — No `FAIL` findings (and zero `WARN` findings when `--strict` is active). |
| `1` | **Failed** — At least one check returned `FAIL` (or `WARN` under `--strict`). |
| `2` | **Configuration / Usage Error** — Invalid CLI flags, missing `--cwd`/`--config`, or malformed `.shipgate.json`. |

---

## Configuration Reference (`.shipgate.json`)

Place an optional `.shipgate.json` file at the root of the target repository. Schema validation is **strict**: unknown keys or invalid types fail immediately with exit code `2` so typos never silently disable checks.

```json
{
  "maxAssetKb": 500,
  "ignorePaths": [
    "src/app/api/seed/**",
    "src/app/actions/demo-actions.ts",
    "public/images/hero-freight.jpg"
  ],
  "rules": {
    "cves": "fail",
    "secrets": "fail",
    "publicAssets": "warn",
    "dbNPlusOne": "warn",
    "uiLcp": "info"
  }
}
```

- **`maxAssetKb`** (`integer >= 1`, default `500`): Maximum size in KB for media files in `public/`.
- **`ignorePaths`** (`string[]`, default `[]`): Repository-relative POSIX glob patterns (`**`, `*`, `?`). Identical behavior on Windows, macOS, and Linux across Python 3.10–3.13+.
- **`rules`** (`object`): Override any check's severity to `"off"`, `"info"`, `"warn"`, or `"fail"`.

See [references/config-schema.md](.agents/skills/ship-integrity-gate/references/config-schema.md) for additional schema details.

---

## RSI Protocol Compatibility

Ship Integrity Gate was extracted to work standalone on **any** repository while remaining 100% compatible with projects running an RSI (`evals/rsi_orchestrator.py`) harness:

- Pass `--delegate-rsi` to hand off directly to `evals/rsi_orchestrator.py --sprint-gate` when present in a repo, automatically falling back to the standalone gate when absent.
- If your repository already runs a dedicated secret scanner (e.g., `evals/security_audit.py`), set `"secrets": "off"` in `.shipgate.json` to avoid duplicate scans.

---

## Project Structure

```text
.
├── .agents/
│   └── skills/
│       └── ship-integrity-gate/
│           ├── SKILL.md                        # Agent Skill manifest & instructions
│           ├── references/
│           │   └── config-schema.md            # .shipgate.json & CI quick reference
│           └── scripts/
│               ├── ship_integrity_gate.py      # Main CLI entrypoint & orchestrator
│               ├── gate_checks.py              # 5 core security & performance checks
│               ├── gate_config.py              # Config schema validator, POSIX globs & Git diff
│               ├── gate_formatters.py          # text, json, markdown & github formatters
│               └── test_ship_integrity_gate.py # Offline unit test suite (10 end-to-end tests)
├── .github/
│   └── workflows/
│       └── ci.yml                              # Multi-OS / Python 3.10–3.13 CI + dogfooding
├── .editorconfig
├── .gitignore
├── CHANGELOG.md
├── CONTRIBUTING.md
├── LICENSE
├── README.md
└── SECURITY.md
```

---

## Testing & Contributing

Run the offline unit test suite (covers package manager detection, secret shield non-bypassability, brace-aware multi-ORM N+1 detection, POSIX `**` globs, `--diff-only`/`--base`, `.shipgate.json` schema validation, `--strict` mode, and all output formatters):

```bash
python .agents/skills/ship-integrity-gate/scripts/test_ship_integrity_gate.py -v
```

Contributions are welcome! Please read [CONTRIBUTING.md](CONTRIBUTING.md) before opening a pull request, and see [SECURITY.md](SECURITY.md) to report security vulnerabilities privately.

---

## Author

Created and maintained by **Ismael Ch. Coulibaly**.

---

## License

Distributed under the [MIT License](LICENSE) — Copyright © 2026 **Ismael Ch. Coulibaly**.
