# Secrets, HTTP Headers, Runtime & Supply-Chain Mold

Generic rules for secret hygiene, runtime anti-pattern blocking, HTTP security
headers, and deterministic pre-ship verification.

## Rules

- **`[R-SEC-04]` & `[R-AI-03]` Secrets & `.env` Integrity**
  - Never commit secrets, API keys, private keys, or `.env*` files (only
    sanitized templates such as `.env.example` or `.env.schema`).
  - Never delete existing `.env*` entries during edits; comment out unused keys
    instead so local/ops recovery remains lossless.
  - Never expose secrets or service-role credentials in client-bundled prefixes
    (`NEXT_PUBLIC_*`, `VITE_*`, `PUBLIC_*`).
- **`[R-PAT-04]` Runtime Anti-Patterns Blockade**
  - Forbid `eval()`, `new Function()`, unsanitized HTML/XSS injection
    (`dangerouslySetInnerHTML` without an allowlist sanitizer), and hardcoded
    personal host paths (`C:\Users\...`, `/Users/...`, `/home/...`) in source
    code.
- **HTTP Security Headers (`next.config.*` / Server Config)**
  - Enforce `Content-Security-Policy`, `Strict-Transport-Security` (HSTS),
    `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`,
    `Referrer-Policy`, restrictive `Permissions-Policy`, and
    `poweredByHeader: false`.
- **Pre-Ship Deterministic Gate**
  - Before every commit or release, require a clean deterministic gate pass
    (`ship-integrity-gate --strict`: `0` secrets, `0` critical CVEs, `0` runtime
    anti-patterns), run the repository's security E2E suite when present, and
    perform an adversarial review (`response-integrity-auditor`) on any
    Auth, RLS, or DB Migration change.

## Verification

- **Automated (Checks 1, 2, 8, 9)**: audits production CVEs, secrets/`.env*`
  and `NEXT_PUBLIC_`/`VITE_`/`PUBLIC_` leaks, env template sync, runtime
  anti-patterns (`eval`, `new Function`, unsanitized HTML, host path leaks),
  and `next.config.*` security headers.
- **Manual / Audit**: verify CSP directive strictness, run project security E2E
  specs, and complete adversarial sign-off on high-risk changes.
