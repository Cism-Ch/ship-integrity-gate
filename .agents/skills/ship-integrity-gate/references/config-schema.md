# Ship Integrity Gate v2 — Configuration, Baseline & CI Reference

## `.shipgate.json` Schema (v2.2.0)

Place an optional `.shipgate.json` (strict RFC 8259 JSON — no comments or unknown
keys) at the root of the target repository, or generate one automatically via
`--init`. Unknown keys or invalid types fail fast with exit code `2`.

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
    "prisma/seed.ts",
    "public/images/hero-freight.jpg"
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

### Fields

- **`maxAssetKb`** (`integer >= 1`, default `500`): threshold for oversized
  `public/` media files. Overridden by `--max-asset-kb`.
- **`cveEngine`** (`"auto"` | `"osv"` | `"pm"`, default `"auto"`):
  - `"auto"`: queries **OSV.dev** for `package-lock.json`, `uv.lock`, `poetry.lock`,
    `requirements.txt`, `Cargo.lock`, and `go.mod`; preserves prod-only PM CLI
    audits for `pnpm`/`yarn`/`bun` when available, falling back to OSV.dev if the
    PM binary is missing.
  - `"osv"`: forces OSV.dev batch API across all text lockfiles.
  - `"pm"`: forces local CLI package manager auditors only.
- **`entropyThreshold`** (`number` in `[3.0, 6.0]`, default `4.2`): Shannon
  entropy threshold (bits/char) for high-entropy string literals assigned to
  `*SECRET*`, `*TOKEN*`, `*API_KEY*`, `*PRIVATE_KEY*`, or `*PASSWORD*` variables.
- **`baselinePath`** (`string`, optional): path to `.shipgate-baseline.json`
  generated via `--write-baseline`.
- **`workspaces`** (`string[]`, optional): monorepo subdirectory globs (e.g.
  `["apps/*", "packages/*"]`). Auto-detected from `pnpm-workspace.yaml` or root
  `package.json` `workspaces` when omitted.
- **`ignorePaths`** (`string[]`, default `[]`): POSIX glob patterns (`**`, `*`,
  `?`) matched against repository-relative forward-slash paths.
- **`rules`** (`object`): per-check severity override (`"off"` | `"info"` |
  `"warn"` | `"fail"`). Allowed keys: `cves`, `secrets`, `publicAssets`,
  `dbNPlusOne`, `uiLcp`, `serverSecurity`, `dbMigrations`, `envSync`,
  `runtimeHardening`.

## Inline Exclusions (`ship-gate-ignore`)

- **Supported** on:
  - `dbNPlusOne`, `uiLcp`, `serverSecurity` (Server Actions only), and `envSync`
    via `// ship-gate-ignore` on the target line or line immediately above.
  - `dbMigrations` via `-- ship-gate-ignore` in `.sql` files.
- **Intentionally ignored** on `cves`, `secrets`, `"use client"` boundary leaks,
  and webhook signature checks so critical security boundaries cannot be silently
  bypassed inline.

## Baseline & Ratchet Mode (`.shipgate-baseline.json`)

Freeze legacy warnings on existing repositories while blocking any new regression:

```bash
# Record current non-secret / non-CVE findings
python .agents/skills/ship-integrity-gate/scripts/ship_integrity_gate.py --write-baseline

# Enforce zero new warnings in CI
python .agents/skills/ship-integrity-gate/scripts/ship_integrity_gate.py \
  --baseline .shipgate-baseline.json --strict
```

- Fingerprints are line-number resilient and track **multiplicity counts** (adding
  a 2nd identical N+1 query in a file with `count: 1` still triggers a warning).
- `secrets` and `cves` can **never** be stored or suppressed in a baseline file.

## GitHub Actions & SARIF 2.1.0 Code Scanning

```yaml
permissions:
  contents: read
  security-events: write # Required when uploading SARIF to GitHub Code Scanning

steps:
  - uses: actions/checkout@v4
    with:
      fetch-depth: 0

  - name: Run Ship Integrity Gate
    uses: <owner>/ship-integrity-gate@v2
    with:
      base: origin/main
      strict: "true"
      sarif-file: shipgate.sarif

  - name: Upload SARIF to GitHub Security
    if: always()
    uses: github/codeql-action/upload-sarif@v3
    with:
      sarif_file: shipgate.sarif
```
