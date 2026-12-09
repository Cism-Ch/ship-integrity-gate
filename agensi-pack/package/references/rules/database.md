# Database, RLS & Connection Pool Mold

Generic rules for schema validation, serverless-safe ORM connection pools,
PostgreSQL Row Level Security (RLS), and live database privilege verification.

## Rules

- **`[R-DB-01]` Strict Input Validation**
  - Validate 100% of external inputs with a server-side schema (e.g., Zod or
    Valibot) before any database read or write.
- **`[R-DB-02]` Singleton & Pool Bounds**
  - Instantiate ORM and database clients via a single shared singleton
    (`globalThis` pattern in dev/serverless) to avoid connection exhaustion.
  - Configure explicit pool bounds and timeouts (`max`,
    `connectionTimeoutMillis`, `idleTimeoutMillis`, `statement_timeout`) and
    enforce TLS/SSL in cloud environments.
- **`[R-DB-05]` Full RLS & Default Privilege Revocation**
  - Enable Row Level Security (`ENABLE ROW LEVEL SECURITY`) on every exposed
    `public` table, including internal migration and audit log tables (e.g.,
    `_prisma_migrations`, `security_events`).
  - Revoke all broad privileges from client roles (`anon`, `authenticated`,
    `PUBLIC`) and apply `ALTER DEFAULT PRIVILEGES IN SCHEMA public REVOKE ALL
    ON TABLES/SEQUENCES FROM anon, authenticated`.
  - On public catalog tables, grant only column-scoped read access
    (`GRANT SELECT (col1, col2, ...)`) so PII and private fields stay excluded.
- **`[R-DB-06]` Live SQL Verification Gate**
  - Before and after any RLS or privilege migration, query the target database
    directly against `pg_class.relrowsecurity` and
    `information_schema.role_table_grants`.
  - Required outcome: `0` public tables without RLS and `0` unintended write
    privileges exposed to `anon` or `authenticated`.

## Verification

- **Automated (Checks 4, 6, 7, 9)**: flags N+1 DB loops, missing input
  validation, destructive SQL, public tables missing `ENABLE ROW LEVEL
  SECURITY`, overly broad `GRANT` statements to `anon`/`authenticated`, and
  unbounded `prisma.ts` pools.
- **Live / Manual (`[R-DB-06]`)**: execute the `pg_class` and
  `role_table_grants` verification queries against the target database before
  promoting migrations.
