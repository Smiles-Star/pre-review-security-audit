import unittest

import scan


class TestSecurityScanner(unittest.TestCase):
    def test_normalize_url_adds_https(self):
        self.assertEqual(scan.normalize_url("example.com"), "https://example.com/")
        self.assertEqual(scan.normalize_url("https://example.com/app"), "https://example.com/app")

    def test_evaluate_headers_full_pass(self):
        headers = {
            "strict-transport-security": "max-age=31536000",
            "content-security-policy": "default-src 'self'; frame-ancestors 'none'",
            "x-content-type-options": "nosniff",
            "referrer-policy": "strict-origin-when-cross-origin",
            "permissions-policy": "geolocation=()",
        }
        findings = scan.evaluate_headers(headers, "https://example.com/")
        self.assertTrue(all(f["status"] == "PASS" for f in findings))

    def test_evaluate_cookies_flags_missing(self):
        result = scan.evaluate_cookies(["session=abc123; Path=/"])
        self.assertEqual(result["status"], "WARN")
        self.assertGreater(result["penalty"], 0)

    def test_evaluate_cors_detects_reflection(self):
        probe = "https://cors-audit-check.invalid"
        result = scan.evaluate_cors({"access-control-allow-origin": probe}, probe)
        self.assertEqual(result["status"], "FAIL")

    def test_calculate_score_clamps_to_zero(self):
        score, grade = scan.calculate_score([{"penalty": 150}])
        self.assertEqual(score, 0)
        self.assertEqual(grade, "F")


if __name__ == "__main__":
    unittest.main()
