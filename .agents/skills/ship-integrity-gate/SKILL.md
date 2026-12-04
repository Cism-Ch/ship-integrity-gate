---
name: ship-integrity-gate
description: >-
  Run a standalone, RSI-compatible Ship Integrity Gate (production dependency
  CVEs, secret/tracked .env shield, oversized public/ assets, multi-ORM static
  DB N+1 loops, and modified UI page LCP review) before commits, PRs, sprint
  closure, or releases. Use when the user asks for a ship integrity gate,
  sprint-end gate, pre-commit security and performance check, or
  CVE/secret/asset/N+1/LCP audit on any repository with or without the RSI
  protocol installed.
---

# Ship Integrity Gate (v1)

Standalone, zero-dependency Python skill isolating pre-release / sprint-end
security and performance checks without modifying or requiring the RSI protocol
(`evals/rsi_orchestrator.py`). Ready to be extracted into a dedicated
**`Ship-Integrity-Gate`** repository.

## What It Checks

1. **Dependency CVEs (Blocking)** — Auto-detects `pnpm`, `bun`, `yarn` (v1
   Classic & v2+ Berry), or `npm` from lockfiles and audits production
   `high`/`critical` advisories. **Always runs full-repo** (never skipped by
   `--diff-only`).
2. **Secret & Tracked `.env` Shield (Blocking)** — Detects tracked `.env*`
   files in Git (excluding `.env.example`/`.sample`/`.template`) and exposed
   keys/credentials (`PEM`, `sk-...`, `AKIA...`, `ghp_...`, `xox...`, DB URIs
   with passwords, `NEXT_PUBLIC_*SECRET*`). Never bypassable via inline comments.
3. **Public Assets (Warning)** — Flags static media files larger than `500 KB`
   (configurable via `--max-asset-kb` or `.shipgate.json`) inside `public/`.
4. **DB N+1 Guard (Warning)** — Brace-aware scan of `src/` for awaited DB calls
   (`prisma.*`, `db.*`, `supabase.from(...)`, Mongoose async queries) inside
   sequential loops (`for`, `for await`, `while`, `.forEach(async`). Honors
   `// ship-gate-ignore` on the query or preceding line.
5. **UI LCP Check (Advisory)** — Lists non-deleted modified or untracked
   `src/app/**/page.{tsx,jsx}` and `app/**/page.{tsx,jsx}` files via Git.

## Usage

```bash
# Standard full-repo run
python .agents/skills/ship-integrity-gate/scripts/ship_integrity_gate.py

# Diff-only PR check (against origin/main) with GitHub Actions annotations
python .agents/skills/ship-integrity-gate/scripts/ship_integrity_gate.py --diff-only --base origin/main --format github

# Markdown summary (e.g., for $GITHUB_STEP_SUMMARY)
python .agents/skills/ship-integrity-gate/scripts/ship_integrity_gate.py --format markdown
```

### CLI Options

| Flag | Purpose |
| :--- | :--- |
| `--cwd <path>` | Target repository root directory (default: `.`). |
| `--config <path>` | Path to custom `.shipgate.json` (auto-loaded from repo root if present). |
| `--diff-only` | Filter Secrets, Public Assets, N+1, and LCP to modified Git files (CVEs stay full-repo). |
| `--base <ref>` | Git base ref for PR diffs (e.g. `origin/main`); implies `--diff-only`. |
| `--max-asset-kb <int>` | Override `public/` asset size threshold (`>= 1`, default: `500`). |
| `--strict` | Fail-closed: exit `1` on **any** `WARN` (including offline/timeout CVE audit). |
| `--format <fmt>` | Output format: `text` (default), `json`, `markdown`, or `github`. |
| `--json` | Backwards-compatible alias for `--format json`. |
| `--skip-cve` | Skip the package manager network CVE check. |
| `--delegate-rsi` | Delegate to `evals/rsi_orchestrator.py --sprint-gate` when present (exclusive with standalone flags). |

For `.shipgate.json` schema, glob rules, and CI integration snippets, read
[references/config-schema.md](./references/config-schema.md).

## Procedure

1. Run the gate (`--diff-only` for quick pre-commit checks, full-repo before releases).
2. Remediate any `[FAIL]` (CVEs or exposed secrets) before committing; review `[WARN]` items or explicitly document intentional exceptions in `.shipgate.json` / `// ship-gate-ignore` (N+1 only).
3. After modifying the skill scripts, run the offline test suite:
   ```bash
   python .agents/skills/ship-integrity-gate/scripts/test_ship_integrity_gate.py -v
   ```

## Author

Created by **Ismael Chonfoungo Coulibaly** — Licensed under the MIT License.
