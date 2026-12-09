# Master Security Ruleset — Modular Index

Generic, reusable security rule molds organized by category. Load only the
module(s) relevant to the current change to keep agent context lean (every file
in `references/rules/` is strictly `<= 80` lines and 100% portable).

| Category Module | Rule IDs | Automated Gate Coverage |
| :--- | :--- | :--- |
| [authentication.md](./rules/authentication.md) | `R-SEC-01`, `R-SEC-02`, `R-SEC-03`, `R-SEC-05`, `CWE-601` | Check 6 (`serverSecurity`) + Manual Review |
| [perimeter.md](./rules/perimeter.md) | `R-SEC-06`, `R-API-02` | Check 9 (`runtimeHardening`) + Manual Review |
| [database.md](./rules/database.md) | `R-DB-01`, `R-DB-02`, `R-DB-05`, `R-DB-06` | Checks 4, 6, 7, 9 + Live SQL Check |
| [api-storage.md](./rules/api-storage.md) | `R-API-03`, `R-API-04`, `R-API-05` | Check 6 (`serverSecurity`) + Manual Review |
| [runtime-supply-chain.md](./rules/runtime-supply-chain.md) | `R-SEC-04`, `R-AI-03`, `R-PAT-04`, HTTP Headers | Checks 1, 2, 8, 9 + Pre-Ship Gate |

## Loading Convention

- **Before editing Auth / Sessions / RBAC**: read `rules/authentication.md`.
- **Before editing Middleware / Proxy / Rate-Limits**: read `rules/perimeter.md`.
- **Before editing ORM / SQL Migrations / RLS**: read `rules/database.md`.
- **Before editing Webhooks / Payments / Object Storage**: read `rules/api-storage.md`.
- **Before editing `.env*` / `next.config.*` / Releases**: read `rules/runtime-supply-chain.md`.
- **Adding future categories**: create `references/rules/<category>.md` (`<= 80`
  lines) and register one row in the table above.
