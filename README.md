# Pre-Review Security Audit

[![CI](https://github.com/Smiles-Star/pre-review-security-audit/actions/workflows/ci.yml/badge.svg)](https://github.com/Smiles-Star/pre-review-security-audit/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-111111.svg?style=flat-square)](LICENSE)

**Catch common web, cloud, and AI security gaps before a customer security review, penetration test, or production launch.**

Built for SaaS founders, AI product teams, and solo engineers who need a fast baseline check without installing heavy security suites. The repository combines a practical 21-point engineering checklist with a zero-dependency Python 3 CLI scanner (`scan.py`) that audits HTTP security headers, `security.txt`, sensitive file exposure (`.env`, `.git`), CORS configuration, and cookie flags in seconds.

**Tech Stack:** Python 3.9+ (standard library only, zero external packages).

## Quick Start

```bash
git clone https://github.com/Smiles-Star/pre-review-security-audit.git
cd pre-review-security-audit
python3 scan.py https://your-domain.com
```

JSON output for CI pipelines or reporting:

```bash
python3 scan.py https://your-domain.com --json
```

> **Authorization Notice:** Only run `scan.py` against domains and infrastructure you own or have explicit written authorization to test.

## What's Inside

- **`CHECKLIST.md`** — 21-point pre-review security checklist covering Auth & IDOR, Secrets Hygiene, Cloud IAM, Headers & CORS, Rate Limiting, and AI/LLM Data Isolation.
- **`scan.py`** — Non-destructive, zero-dependency Python CLI that checks:
  - Security headers (`Strict-Transport-Security`, `Content-Security-Policy`, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`)
  - Cookie flags (`Secure`, `HttpOnly`, `SameSite`)
  - Permissive CORS reflection or wildcard + credentials misconfigurations
  - `/.well-known/security.txt` disclosure presence
  - Publicly exposed sensitive paths (`/.env`, `/.git/HEAD`, `/.git/config`) with soft-404 filtering

## Running Tests

```bash
python3 -m unittest discover -s tests -v
```

## Need a Deeper Production Audit?

Automated checks catch surface misconfigurations, not broken authorization, cloud IAM privilege escalation, or AI prompt/tenant data leaks.

If your scan flagged gaps or you have an upcoming enterprise security review, [book a scoped pre-review audit with Smiles Star](https://smilesstar.com/?utm_source=github&utm_medium=repo_pre-review-security-audit) or email `hello@smilesstar.com`.
