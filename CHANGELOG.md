# Changelog

All notable changes to this project will be documented in this file.

## [1.0.0] - 2026-12-18

### Added
- 21-point Pre-Review Security Audit Checklist (`CHECKLIST.md`) covering Auth/IDOR, Secrets, Cloud IAM, Headers/CORS, Rate Limits, and AI/LLM Isolation.
- Zero-dependency Python 3 baseline scanner (`scan.py`) with terminal report and `--json` output.
- Unit test suite (`tests/test_scan.py`) and SHA-pinned GitHub Actions CI workflow.
