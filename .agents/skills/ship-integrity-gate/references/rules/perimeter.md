# Perimeter WAF, Anti-DDoS & Rate-Limiting Mold

Generic rules for edge/middleware request filtering, resilient distributed rate
limiting, and mutation abuse protection.

## Rules

- **`[R-SEC-06]` Perimeter WAF & Hybrid Rate-Limiting**
  - Include `/api/*` in the application proxy/middleware matcher (e.g.,
    `proxy.ts` or `middleware.ts`) so API routes are not bypassed by perimeter
    guards.
  - Immediately reject (`403`) common probe paths (`/.env`, `/.git`,
    `/wp-login.php`, `/wp-admin`, `/phpmyadmin`, path traversals `..`) and
    obvious SQLi/XSS signatures in query strings.
  - Enforce IP-based anti-DDoS limits and temporary brute-force quarantine while
    exempting read-only session checks (`GET /api/auth/get-session`) and
    cryptographically verified webhooks.
  - Back distributed rate limiters (e.g., Redis) with a bounded in-memory LRU
    fallback so transient store outages never silently disable protection.
- **`[R-API-02]` Form & Mutation Rate-Limiting**
  - Protect every state-changing Server Action and mutating API endpoint
    (bookings/orders, reviews, file uploads, checkout, CRUD mutations, profile
    or schedule edits, and admin actions) with a dedicated rate limit keyed by
    user/IP and action scope.

## Verification

- **Automated (Check 9)**: inspects `proxy.ts` / `middleware.ts` when present to
  flag matchers excluding `/api` from WAF checks or rules that inadvertently
  throttle `get-session`.
- **Manual / Audit**: verify Redis-to-LRU fallback behavior under simulated
  store failure, confirm `403` probe blocking, and verify per-mutation rate
  limits in security E2E tests.
