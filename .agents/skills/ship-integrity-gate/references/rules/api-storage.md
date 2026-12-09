# API, Webhooks, Object Storage & Business Integrity Mold

Generic rules for webhook authenticity, retry-safe idempotency, authenticated
object-storage proxying, and payment callback integrity.

## Rules

- **`[R-API-03]` Cryptographic Webhook Verification**
  - Verify cryptographic signatures before parsing or processing any incoming
    webhook payload.
  - Use constant-time HMAC comparison (`crypto.timingSafeEqual` with
    HMAC-SHA256/SHA512) or official provider verifiers (e.g., `receiver.verify`,
    `constructEvent`, `Webhook`).
- **`[R-API-04]` Idempotency**
  - Design webhooks, payment handlers, and background jobs to be strictly
    idempotent against duplicate deliveries and retries (persist processed event
    IDs or enforce unique DB constraints).
- **`[R-API-05]` Server-Side Object Proxy & Private Document Streaming**
  - Prefer authenticated server-side upload proxies (`PutObjectCommand` with
    strict MIME type, size limit, and rate limiting) over exposing raw bucket
    credentials or unrestricted upload URLs.
  - Serve private/KYC/user documents through authenticated server streaming
    (`GetObjectCommand`) with `Cache-Control: private, no-store` and
    `X-Content-Type-Options: nosniff`.
  - Reject path-traversal characters (`..`, `\`, `\0`) in object keys and
    enforce tenant/owner prefix checks (e.g., `<folder>/<ownerId>/...`).
- **Payment Callback Sanitization**
  - Validate every payment `callback_url` / `return_url` against the configured
    application origin allowlist before sending it to a payment provider.

## Verification

- **Automated (Check 6)**: flags webhook routes missing cryptographic signature
  verification (`verify` / `constructEvent` / `Webhook` / `timingSafeEqual`),
  mutating API routes missing auth/validation, and S3 upload/stream handlers
  lacking path-traversal guards or private streaming headers.
- **Manual / Audit**: confirm idempotency keys/constraints on retryable handlers
  and verify payment callback origin allowlisting.
