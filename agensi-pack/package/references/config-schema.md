# Ship Integrity Gate v2 — Configuration & Baseline Reference

## `.shipgate.json` Schema (v2.2.0)

Place an optional `.shipgate.json` (strict RFC 8259 JSON — no comments or
unknown keys) at the root of the target repository, or generate one via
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
  - `"auto"`: queries OSV.dev for `package-lock.json`, `uv.lock`, `poetry.lock`,
    `requirements.txt`, `Cargo.lock`, and `go.mod`; uses prod-only local PM CLI
    audits for `pnpm`, `yarn`, and `bun` when installed, falling back to OSV.dev
    if the binary is missing.
  - `"osv"`: forces OSV.dev batch API across all supported text lockfiles.
  - `"pm"`: forces local package manager CLI auditors only.
- **`entropyThreshold`** (`number` in `[3.0, 6.0]`, default `4.2`): Shannon
  entropy threshold (bits per character) for secret literals assigned to
  sensitive identifiers (`*SECRET*`, `*TOKEN*`, `*API_KEY*`, `*PRIVATE_KEY*`,
  `*PASSWORD*`).
- **`baselinePath`** (`string`, optional): path to `.shipgate-baseline.json`
  created via `--write-baseline`.
- **`workspaces`** (`string[]`, optional): explicit monorepo workspace globs or
  relative paths (e.g. `["apps/*", "packages/*"]`). When omitted, workspaces are
  auto-discovered from `pnpm-workspace.yaml` or `package.json` (`workspaces`).
- **`ignorePaths`** (`string[]`, default `[]`): POSIX glob patterns (`**`, `*`,
  `?`) matched against repository-relative forward-slash paths.
- **`rules`** (`object`): per-check severity override (`"off"`, `"info"`,
  `"warn"`, or `"fail"`). Allowed keys: `cves`, `secrets`, `publicAssets`,
  `dbNPlusOne`, `uiLcp`, `serverSecurity`, `dbMigrations`, `envSync`,
  `runtimeHardening`.

## Inline Exclusions (`ship-gate-ignore`)

- **Supported** on `dbNPlusOne`, `uiLcp`, `serverSecurity` (Server Actions
  only), and `envSync` via `// ship-gate-ignore` on the target line or the line
  immediately above it, and on `dbMigrations` via `-- ship-gate-ignore` in SQL
  files.
- **Intentionally ignored** on `cves`, `secrets`, `"use client"` server-module
  leaks, and webhook signature checks so critical security boundaries cannot be
  silently bypassed inline.

## Baseline & Ratchet Mode (`.shipgate-baseline.json`)

Snapshot legacy non-secret warnings on an existing codebase while blocking any
new regression:

- Fingerprints are line-number resilient and track multiplicity counts (adding a
  second identical N+1 query in a file with `count: 1` still triggers a
  warning).
- `cves` and `secrets` can never be written to or suppressed by a baseline file.

## Output Formats

- `text`: human-readable terminal report (`[OK]`, `[WARN]`, `[FAIL]`, `[SKIP]`).
- `json`: machine-readable JSON payload (`--json` alias supported).
- `markdown`: summary table suitable for PR comments and CI job summaries.
- `github`: native `::error`, `::warning`, and `::notice` workflow annotations.
- `sarif`: SARIF 2.1.0 JSON report with strict repo-relative POSIX URIs and zero
  raw secret snippets.
