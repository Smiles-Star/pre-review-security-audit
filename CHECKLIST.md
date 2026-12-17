# 21-Point Pre-Review Security Audit Checklist

Use this checklist before an enterprise buyer security review, SOC 2 readiness check, or public SaaS/AI launch.

## 1. Authentication, Sessions & Access Control (IDOR)
- [ ] **01. Server-Side Object Authorization:** Every API endpoint verifies that the authenticated user/tenant owns the requested resource ID (no direct IDOR via predictable IDs or UUIDs).
- [ ] **02. Role & Admin Route Guards:** Admin, billing, and internal webhook routes enforce role checks in middleware/handlers, not just hidden UI navigation.
- [ ] **03. Hardened Session Cookies:** Session cookies set `Secure`, `HttpOnly`, and `SameSite=Lax` (or `Strict`), with short lifetimes and server-side revocation on logout/password reset.
- [ ] **04. Password & Brute-Force Protection:** Passwords use Argon2id/bcrypt/scrypt; login, OTP, and password-reset endpoints enforce lockout or progressive backoff.

## 2. Secrets & Supply-Chain Hygiene
- [ ] **05. Zero Committed Secrets:** Git history scanned for API keys, DB URLs, and private keys; GitHub Push Protection is enabled on every repository.
- [ ] **06. Environment & Debug Isolation:** `.env`, `.git`, source maps, Swagger/OpenAPI docs, and verbose stack traces are blocked in production.
- [ ] **07. Dependency & Lockfile Pinning:** Production dependencies use committed lockfiles (`package-lock.json`, `poetry.lock`, `uv.lock`) with automated vulnerability alerts (Dependabot/Renovate).
- [ ] **08. Pinned CI/CD Workflows:** GitHub Actions use least-privilege `GITHUB_TOKEN` (`contents: read`) and pin third-party actions to full commit SHAs.

## 3. Cloud, Database & Network IAM
- [ ] **09. Least-Privilege Cloud IAM:** Application runtime roles have scoped resource policies — no wildcard `*:*` or root credentials in production.
- [ ] **10. Private Data Stores:** Databases (Postgres, Redis, vector stores) are not publicly reachable on `0.0.0.0/0` and require TLS in transit.
- [ ] **11. Storage Bucket Access Control:** S3/GCS/R2 buckets block public ACLs by default; user uploads are served via short-lived signed URLs and never executed inline.
- [ ] **12. Automated Backups & Restore Test:** Encrypted automated backups exist in a separate failure domain and have been test-restored within the last 90 days.

## 4. HTTP Headers, CORS & Transport Security
- [ ] **13. HTTPS & HSTS Enforcement:** All HTTP traffic redirects to HTTPS with `Strict-Transport-Security: max-age=31536000; includeSubDomains`.
- [ ] **14. Strict CORS Policy:** `Access-Control-Allow-Origin` uses an explicit allowlist — never reflects arbitrary `Origin` headers or pairs `*` with `Access-Control-Allow-Credentials: true`.
- [ ] **15. Core Browser Defenses:** Production responses include `Content-Security-Policy`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY` (or CSP `frame-ancestors`), and `Referrer-Policy`.
- [ ] **16. Webhook Signature Verification:** Inbound webhooks (Stripe, GitHub, Slack, n8n) verify HMAC signatures and reject replayed/stale timestamps.

## 5. Rate Limiting & Abuse Resilience
- [ ] **17. Per-IP & Per-Tenant Rate Limits:** Auth endpoints, search queries, file uploads, and expensive LLM routes enforce strict rate limits and payload size caps.
- [ ] **18. Spend & Quota Circuit Breakers:** Hard monthly/daily billing caps and alerts are configured on cloud accounts and LLM API providers.

## 6. AI / LLM Security & Data Isolation
- [ ] **19. Tenant-Scoped Retrieval (RAG):** Vector database queries filter strictly by authenticated `tenant_id` / permissions before passing chunks into the model context.
- [ ] **20. Prompt Injection & Tool Boundaries:** Untrusted user/document input cannot invoke write/delete tools without explicit allowlists, schema validation, or human approval.
- [ ] **21. Zero-Retention & PII Controls:** Production LLM API agreements disable model training on client data, and logs scrub PII, tokens, and raw credentials.

---

Want a human engineer to review your architecture, IAM policies, and codebase against this checklist? Reach out at [smilesstar.com](https://smilesstar.com/?utm_source=github&utm_medium=repo_pre-review-security-audit).
