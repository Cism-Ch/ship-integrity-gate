# Authentication, Sessions & RBAC Mold

Generic rules for identity verification, authorization, secret-at-rest hygiene,
auth rate-limit precision, and safe post-login redirects.

## Rules

- **`[R-SEC-01]` Server-Side Auth & RBAC First**
  - Validate session and role/permissions on the server at the very top of every
    Server Action, mutating API route, and protected page.
  - Never trust client-supplied identity or ownership IDs (such as `userId`,
    `accountId`, `tenantId`, or profile IDs); derive them from the verified
    server session.
  - Block self-elevation of roles or privileges on sign-up and profile-update
    endpoints (whitelist editable fields via strict server schemas).
- **`[R-SEC-02]` Zero Sensitive Data Exposure**
  - Never return password hashes, session tokens, private keys, or sensitive
    PII/private document fields in client payloads or public API responses.
  - Use explicit field projections (`select`) rather than returning full ORM
    records to the client.
- **`[R-SEC-03]` Encryption at Rest**
  - Encrypt user-provided secrets, OAuth/API tokens, or sensitive credentials at
    rest using authenticated symmetric encryption (e.g., AES-256-GCM) with
    managed keys kept out of source control.
- **`[R-SEC-05]` Auth Rate-Limit Precision**
  - Never throttle read-only session probes (e.g., `GET /api/auth/get-session`)
    with an overly low global threshold (prevents false-positive `429` errors).
  - Apply strict rate limits on mutating auth endpoints (`/sign-in/*`,
    `/sign-up/*`, password reset/change flows).
  - Avoid `console.error` for expected `4xx` auth rejections (use structured
    warn/info logs).
- **Anti Open Redirect (`CWE-601`)**
  - Sanitize every redirect parameter (`callbackUrl`, `returnTo`, `next`,
    `redirectTo`): allow only internal relative paths starting with `/` and
    rejecting `//`, `\`, or external schemes.

## Verification

- **Automated (Check 6)**: flags unguarded Server Actions and mutating API
  routes, unsanitized `callbackUrl` redirects, and direct exposure of common
  sensitive fields (`passwordHash`, `privateKey`, `secretKey`, private doc URLs).
- **Manual / Audit**: verify role-escalation boundaries, AES-256 key handling,
  and session-read rate-limit exemptions before release.
