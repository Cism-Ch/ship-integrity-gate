# Ship Integrity Gate — Configuration & CI Reference

## `.shipgate.json` Schema

Place an optional `.shipgate.json` at the root of the target repository (or pass
`--config <path>`). Unknown keys or invalid types fail fast with exit code `2`.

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

### Fields

- **`maxAssetKb`** (`integer >= 1`, default `500`): threshold for oversized
  `public/` media files. Overridden by `--max-asset-kb`.
- **`ignorePaths`** (`string[]`, default `[]`): POSIX glob patterns (`**`, `*`,
  `?`) matched against repository-relative forward-slash paths. Works identically
  across Python 3.10–3.13+ on Windows, macOS, and Linux.
- **`rules`** (`object`): per-check severity override (`"off"` | `"info"` |
  `"warn"` | `"fail"`). Allowed keys: `cves`, `secrets`, `publicAssets`,
  `dbNPlusOne`, `uiLcp`.
  - Tip: on repositories already running `evals/security_audit.py`, you can set
    `"secrets": "off"` to avoid duplicating secret scans if desired.

## Inline Exclusion (`// ship-gate-ignore`)

Supported **only** by the `dbNPlusOne` check (on the query line or the line
immediately above it):

```ts
for (const row of seedRows) {
  // ship-gate-ignore: one-time seed script
  await prisma.vehicle.upsert({ where: { id: row.id }, update: {}, create: row });
}
```

Inline ignore comments are **intentionally ignored** by the Secret Shield and
CVE audit so sensitive security checks cannot be silently bypassed in code.

## GitHub Actions Usage Example

```yaml
- name: Run Ship Integrity Gate
  run: |
    python .agents/skills/ship-integrity-gate/scripts/ship_integrity_gate.py \
      --diff-only --base origin/main --format github
```

For a PR job summary:

```yaml
- name: Ship Integrity Gate Summary
  run: |
    python .agents/skills/ship-integrity-gate/scripts/ship_integrity_gate.py \
      --diff-only --base origin/main --format markdown >> "$GITHUB_STEP_SUMMARY"
```
