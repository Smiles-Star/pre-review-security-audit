#!/usr/bin/env python3
"""
Smiles Star — Pre-Review Security Audit CLI (Zero-Dependency)
Checks HTTP security headers, cookie flags, CORS posture, security.txt,
and common sensitive file exposures on domains you are authorized to test.
"""

import argparse
import json
import re
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Dict, List, Optional, Tuple

USER_AGENT = "SmilesStar-PreReview-Scanner/1.0 (+https://github.com/Smiles-Star/pre-review-security-audit)"
DEFAULT_TIMEOUT = 10

REQUIRED_HEADERS = {
    "strict-transport-security": {
        "label": "Strict-Transport-Security (HSTS)",
        "penalty": 12,
        "advice": "Add 'Strict-Transport-Security: max-age=31536000; includeSubDomains'.",
    },
    "content-security-policy": {
        "label": "Content-Security-Policy (CSP)",
        "penalty": 12,
        "advice": "Define a strict Content-Security-Policy to mitigate XSS and injection.",
    },
    "x-content-type-options": {
        "label": "X-Content-Type-Options",
        "penalty": 8,
        "advice": "Set 'X-Content-Type-Options: nosniff'.",
    },
    "x-frame-options": {
        "label": "Clickjacking Protection (X-Frame-Options / CSP frame-ancestors)",
        "penalty": 8,
        "advice": "Set 'X-Frame-Options: DENY' or CSP 'frame-ancestors' directive.",
    },
    "referrer-policy": {
        "label": "Referrer-Policy",
        "penalty": 6,
        "advice": "Set 'Referrer-Policy: strict-origin-when-cross-origin' or stricter.",
    },
    "permissions-policy": {
        "label": "Permissions-Policy",
        "penalty": 6,
        "advice": "Restrict unused browser APIs with a Permissions-Policy header.",
    },
}

ENV_LINE_RE = re.compile(r"^[A-Z0-9_]{3,}\s*=\s*.+", re.MULTILINE)


def normalize_url(raw_url: str) -> str:
    url = raw_url.strip()
    if not url:
        raise ValueError("Target URL cannot be empty.")
    if not re.match(r"^https?://", url, re.IGNORECASE):
        url = f"https://{url}"
    parsed = urllib.parse.urlparse(url)
    if not parsed.netloc:
        raise ValueError(f"Invalid target URL: {raw_url}")
    return f"{parsed.scheme}://{parsed.netloc}{parsed.path or '/'}"


def fetch(
    url: str,
    headers: Optional[Dict[str, str]] = None,
    timeout: int = DEFAULT_TIMEOUT,
    read_bytes: int = 8192,
) -> Tuple[int, Dict[str, str], List[str], str, str]:
    req_headers = {"User-Agent": USER_AGENT}
    if headers:
        req_headers.update(headers)
    req = urllib.request.Request(url, headers=req_headers, method="GET")
    context = ssl.create_default_context()
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=context) as resp:
            status = resp.status
            final_url = resp.geturl()
            raw_headers = {k.lower(): v for k, v in resp.headers.items()}
            cookies = resp.headers.get_all("Set-Cookie") or []
            body = resp.read(read_bytes).decode("utf-8", errors="ignore")
            return status, raw_headers, cookies, body, final_url
    except urllib.error.HTTPError as err:
        raw_headers = {k.lower(): v for k, v in err.headers.items()} if err.headers else {}
        cookies = err.headers.get_all("Set-Cookie") if err.headers else []
        body = err.read(read_bytes).decode("utf-8", errors="ignore") if err.fp else ""
        return err.code, raw_headers, cookies or [], body, err.geturl()


def evaluate_headers(headers: Dict[str, str], final_url: str) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    if not final_url.lower().startswith("https://"):
        findings.append(
            {
                "check": "HTTPS Enforcement",
                "status": "FAIL",
                "penalty": 15,
                "detail": f"Final URL is not HTTPS ({final_url}).",
            }
        )
    else:
        findings.append(
            {
                "check": "HTTPS Enforcement",
                "status": "PASS",
                "penalty": 0,
                "detail": "Site serves over HTTPS.",
            }
        )

    csp = headers.get("content-security-policy", "")
    for key, meta in REQUIRED_HEADERS.items():
        value = headers.get(key)
        if key == "x-frame-options" and not value and "frame-ancestors" in csp.lower():
            findings.append(
                {
                    "check": meta["label"],
                    "status": "PASS",
                    "penalty": 0,
                    "detail": "Protected via CSP frame-ancestors.",
                }
            )
            continue

        if key == "x-content-type-options" and value and value.strip().lower() != "nosniff":
            findings.append(
                {
                    "check": meta["label"],
                    "status": "FAIL",
                    "penalty": meta["penalty"],
                    "detail": f"Unexpected value '{value}'. {meta['advice']}",
                }
            )
            continue

        if value:
            findings.append(
                {
                    "check": meta["label"],
                    "status": "PASS",
                    "penalty": 0,
                    "detail": "Present.",
                }
            )
        else:
            findings.append(
                {
                    "check": meta["label"],
                    "status": "FAIL",
                    "penalty": meta["penalty"],
                    "detail": f"Missing. {meta['advice']}",
                }
            )
    return findings


def evaluate_cookies(cookies: List[str]) -> Dict[str, Any]:
    if not cookies:
        return {
            "check": "Cookie Flags",
            "status": "PASS",
            "penalty": 0,
            "detail": "No Set-Cookie headers returned on landing request.",
        }

    issues: List[str] = []
    for raw_cookie in cookies:
        name = raw_cookie.split("=", 1)[0].strip()
        lower = raw_cookie.lower()
        missing = []
        if "secure" not in lower:
            missing.append("Secure")
        if "httponly" not in lower:
            missing.append("HttpOnly")
        if "samesite" not in lower:
            missing.append("SameSite")
        if missing:
            issues.append(f"{name} missing {', '.join(missing)}")

    if issues:
        return {
            "check": "Cookie Flags",
            "status": "WARN",
            "penalty": 8,
            "detail": "; ".join(issues[:3]),
        }
    return {
        "check": "Cookie Flags",
        "status": "PASS",
        "penalty": 0,
        "detail": f"All {len(cookies)} cookie(s) set Secure, HttpOnly, and SameSite.",
    }


def evaluate_cors(headers: Dict[str, str], probe_origin: str) -> Dict[str, Any]:
    acao = headers.get("access-control-allow-origin", "").strip()
    acac = headers.get("access-control-allow-credentials", "").strip().lower()

    if acao == probe_origin:
        return {
            "check": "CORS Posture",
            "status": "FAIL",
            "penalty": 15,
            "detail": f"Reflects arbitrary Origin ({probe_origin}). Restrict to an explicit allowlist.",
        }
    if acao == "*" and acac == "true":
        return {
            "check": "CORS Posture",
            "status": "FAIL",
            "penalty": 15,
            "detail": "Wildcard Access-Control-Allow-Origin paired with Allow-Credentials: true.",
        }
    return {
        "check": "CORS Posture",
        "status": "PASS",
        "penalty": 0,
        "detail": f"No arbitrary origin reflection detected (ACAO: '{acao or 'not set'}').",
    }


def check_security_txt(base_origin: str, timeout: int) -> Dict[str, Any]:
    for path in ("/.well-known/security.txt", "/security.txt"):
        try:
            status, _, _, body, _ = fetch(f"{base_origin}{path}", timeout=timeout)
            if status == 200 and "contact:" in body.lower():
                return {
                    "check": "security.txt",
                    "status": "PASS",
                    "penalty": 0,
                    "detail": f"Found valid disclosure policy at {path}.",
                }
        except Exception:
            continue
    return {
        "check": "security.txt",
        "status": "WARN",
        "penalty": 5,
        "detail": "No valid /.well-known/security.txt found.",
    }


def looks_like_html(body: str) -> bool:
    sample = body.lstrip()[:200].lower()
    return sample.startswith("<!doctype") or sample.startswith("<html") or "<head" in sample


def check_sensitive_paths(base_origin: str, timeout: int) -> List[Dict[str, Any]]:
    probes = [
        ("/.env", "Exposed .env File", lambda b: not looks_like_html(b) and bool(ENV_LINE_RE.search(b))),
        ("/.git/HEAD", "Exposed .git/HEAD", lambda b: "ref: refs/" in b),
        ("/.git/config", "Exposed .git/config", lambda b: "[core]" in b and not looks_like_html(b)),
    ]
    results: List[Dict[str, Any]] = []
    for path, label, matcher in probes:
        try:
            status, _, _, body, _ = fetch(f"{base_origin}{path}", timeout=timeout)
            if status == 200 and matcher(body):
                results.append(
                    {
                        "check": label,
                        "status": "FAIL",
                        "penalty": 25,
                        "detail": f"Accessible at {base_origin}{path} — block immediately and rotate secrets.",
                    }
                )
            else:
                results.append(
                    {
                        "check": label,
                        "status": "PASS",
                        "penalty": 0,
                        "detail": f"Not publicly exposed (HTTP {status}).",
                    }
                )
        except Exception:
            results.append(
                {
                    "check": label,
                    "status": "PASS",
                    "penalty": 0,
                    "detail": "Blocked or unreachable.",
                }
            )
    return results


def calculate_score(findings: List[Dict[str, Any]]) -> Tuple[int, str]:
    total_penalty = sum(int(item.get("penalty", 0)) for item in findings)
    score = max(0, 100 - total_penalty)
    if score >= 90:
        grade = "A"
    elif score >= 80:
        grade = "B"
    elif score >= 65:
        grade = "C"
    elif score >= 50:
        grade = "D"
    else:
        grade = "F"
    return score, grade


def run_scan(raw_url: str, timeout: int = DEFAULT_TIMEOUT) -> Dict[str, Any]:
    target_url = normalize_url(raw_url)
    probe_origin = "https://cors-audit-check.invalid"
    status, headers, cookies, _, final_url = fetch(
        target_url,
        headers={"Origin": probe_origin},
        timeout=timeout,
    )
    parsed_final = urllib.parse.urlparse(final_url)
    base_origin = f"{parsed_final.scheme}://{parsed_final.netloc}"

    findings: List[Dict[str, Any]] = []
    findings.extend(evaluate_headers(headers, final_url))
    findings.append(evaluate_cookies(cookies))
    findings.append(evaluate_cors(headers, probe_origin))
    findings.append(check_security_txt(base_origin, timeout))
    findings.extend(check_sensitive_paths(base_origin, timeout))

    score, grade = calculate_score(findings)
    return {
        "target": target_url,
        "final_url": final_url,
        "http_status": status,
        "score": score,
        "grade": grade,
        "findings": findings,
    }


def print_report(report: Dict[str, Any]) -> None:
    print("=" * 72)
    print("SMILES STAR // PRE-REVIEW SECURITY AUDIT REPORT")
    print("=" * 72)
    print(f"Target    : {report['final_url']} (HTTP {report['http_status']})")
    print(f"Score     : {report['score']}/100 (Grade {report['grade']})")
    print("-" * 72)
    for item in report["findings"]:
        tag = f"[{item['status']:4}]"
        print(f"{tag} {item['check']}: {item['detail']}")
    print("-" * 72)
    failed = sum(1 for f in report["findings"] if f["status"] != "PASS")
    if failed:
        print(
            f"Summary   : {failed} gap(s) flagged. Review CHECKLIST.md or book a scoped"
            " audit at https://smilesstar.com/?utm_source=github&utm_medium=scan_cli"
        )
    else:
        print("Summary   : Baseline HTTP checks passed. Proceed to deep auth/IAM review in CHECKLIST.md.")
    print("=" * 72)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Zero-dependency baseline security audit scanner for web apps you are authorized to test."
    )
    parser.add_argument("url", help="Target domain or URL (e.g., https://example.com)")
    parser.add_argument("--timeout", type=int, default=DEFAULT_TIMEOUT, help="Request timeout in seconds (default: 10)")
    parser.add_argument("--json", action="store_true", dest="as_json", help="Output machine-readable JSON")
    args = parser.parse_args()

    try:
        report = run_scan(args.url, timeout=args.timeout)
    except Exception as exc:
        print(f"Error scanning {args.url}: {exc}", file=sys.stderr)
        return 1

    if args.as_json:
        print(json.dumps(report, indent=2))
    else:
        print_report(report)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
