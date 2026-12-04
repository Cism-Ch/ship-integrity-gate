# Ship Integrity Gate

[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/downloads/)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-zero-brightgreen.svg)](#requirements)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

A standalone, zero-dependency Python CLI and [Agent Skill](.agents/skills/ship-integrity-gate/SKILL.md) that runs pre-commit, PR, sprint-end, and pre-release security and performance checks on any repository—with or without the RSI protocol installed.

## Features (5 Integrity Checks)

| # | Check | Default Severity | Diff-Only Support | Description |
| :- | :--- | :--- | :--- | :--- |
| 1 | **Dependency CVEs** | `FAIL` (Blocking) | Always full-repo | Auto-detects `pnpm`, `bun`, `yarn` (v1 Classic & v2+ Berry), or `npm` from lockfiles and audits production `high`/`critical` advisories. |
| 2 | **Secret & Tracked `.env` Shield** | `FAIL` (Blocking) | Yes | Detects Git-tracked `.env*` files (excluding `.env.example`/`.sample`/`.template`) and exposed credentials (`PEM`, `sk-...`, `AKIA...`, `ghp_...`, `xox...`, DB URIs with passwords, `NEXT_PUBLIC_*SECRET*`). Never bypassable via inline comments. |
| 3 | **Public Assets** | `WARN` | Yes | Flags static media files larger than `500 KB` (configurable) inside `public/`. |
| 4 | **Multi-ORM DB N+1 Guard** | `WARN` | Yes | Brace-aware static scan of `src/` for awaited DB queries (`prisma.*`, `db.*`, `supabase.from(...)`, Mongoose async queries) inside sequential loops (`for`, `for await`, `while`, `.forEach(async)`). Supports `// ship-gate-ignore`. |
| 5 | **UI LCP Advisory** | `INFO` | Yes | Lists non-deleted modified or untracked `src/app/**/page.{tsx,jsx}` and `app/**/page.{tsx,jsx}` files via Git for LCP review. |

## Requirements

- **Python 3.10+** (standard library only — zero external packages)
- **Git** (for diff filtering, tracked `.env` detection, and UI LCP file discovery)

## Installation

### As an Agent Skill (Project-Level)

Copy `.agents/skills/ship-integrity-gate/` into your repository's `.agents/skills/` directory:

```bash
mkdir -p .agents/skills
cp -r path/to/ship-integrity-gate/.agents/skills/ship-integrity-gate .agents/skills/
```

### As a Global Agent Skill

Copy the skill folder into your global `~/.agents/skills/` directory so AI coding agents can invoke it across all projects:

```bash
mkdir -p ~/.agents/skills
cp -r path/to/ship-integrity-gate/.agents/skills/ship-integrity-gate ~/.agents/skills/
```

## Quick Start

```bash
# Full-repo audit
python .agents/skills/ship-integrity-gate/scripts/ship_integrity_gate.py

# Target a different repository
python .agents/skills/ship-integrity-gate/scripts/ship_integrity_gate.py --cwd /path/to/repo

# Fast diff-only PR check against origin/main with GitHub Actions annotations
python .agents/skills/ship-integrity-gate/scripts/ship_integrity_gate.py \
  --diff-only --base origin/main --format github

# Markdown report (great for $GITHUB_STEP_SUMMARY)
python .agents/skills/ship-integrity-gate/scripts/ship_integrity_gate.py --format markdown

# Strict fail-closed mode (exit 1 on any WARN, including offline CVE checks)
python .agents/skills/ship-integrity-gate/scripts/ship_integrity_gate.py --strict
```

## CLI Options

| Flag | Description |
| :--- | :--- |
| `--cwd <path>` | Target repository root directory (default: `.`). |
| `--config <path>` | Path to a custom `.shipgate.json` (auto-loaded from repo root if present). |
| `--diff-only` | Filter Secrets, Public Assets, N+1, and LCP to modified Git files (CVEs always run full-repo). |
| `--base <ref>` | Git base ref for PR diffs (e.g., `origin/main`); implies `--diff-only`. |
| `--max-asset-kb <int>` | Override `public/` asset size threshold (`>= 1`, default: `500`). |
| `--strict` | Fail-closed: exit `1` on **any** `WARN` (including offline/timeout CVE audits). |
| `--format <fmt>` | Output format: `text` (default), `json`, `markdown`, or `github`. |
| `--json` | Backwards-compatible alias for `--format json`. |
| `--skip-cve` | Skip the package manager network CVE audit. |
| `--delegate-rsi` | Delegate to `evals/rsi_orchestrator.py --sprint-gate` when present (mutually exclusive with standalone flags). |

### Exit Codes

- `0` — Gate passed (no blocking failures; no warnings in `--strict` mode).
- `1` — Gate failed (one or more `FAIL` checks, or `WARN` in `--strict` mode).
- `2` — Invalid CLI arguments or `.shipgate.json` schema validation error.

## Configuration (`.shipgate.json`)

Place an optional `.shipgate.json` at the root of the target repository (unknown keys or invalid types fail fast with exit code `2`):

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

### Inline Exclusion (`// ship-gate-ignore`)

Supported **only** by `dbNPlusOne` (on the query line or the line immediately above it):

```ts
for (const row of seedRows) {
  // ship-gate-ignore: one-time seed script
  await prisma.vehicle.upsert({ where: { id: row.id }, update: {}, create: row });
}
```

> Inline ignore comments are intentionally ignored by the Secret Shield and CVE audit so security checks cannot be silently bypassed in code.

See [references/config-schema.md](.agents/skills/ship-integrity-gate/references/config-schema.md) for the full configuration reference.

## GitHub Actions Integration

```yaml
- name: Run Ship Integrity Gate
  run: |
    python .agents/skills/ship-integrity-gate/scripts/ship_integrity_gate.py \
      --diff-only --base origin/main --format github

- name: Publish Ship Integrity Gate Summary
  if: always()
  run: |
    python .agents/skills/ship-integrity-gate/scripts/ship_integrity_gate.py \
      --diff-only --base origin/main --format markdown >> "$GITHUB_STEP_SUMMARY"
```

## Project Structure

```text
.
├── .agents/
│   └── skills/
│       └── ship-integrity-gate/
│           ├── SKILL.md
│           ├── references/
│           │   └── config-schema.md
│           └── scripts/
│               ├── ship_integrity_gate.py
│               ├── gate_checks.py
│               ├── gate_config.py
│               ├── gate_formatters.py
│               └── test_ship_integrity_gate.py
├── .github/
│   └── workflows/
│       └── ci.yml
├── .editorconfig
├── .gitignore
├── CHANGELOG.md
├── CONTRIBUTING.md
├── LICENSE
├── README.md
└── SECURITY.md
```

## Testing

Run the offline unit test suite:

```bash
python .agents/skills/ship-integrity-gate/scripts/test_ship_integrity_gate.py -v
```

## Contributing

Contributions are welcome! Please read [CONTRIBUTING.md](CONTRIBUTING.md) before submitting a pull request.

## Security

To report a security issue, please follow the instructions in [SECURITY.md](SECURITY.md).

## License

This project is licensed under the [MIT License](LICENSE).
