import unittest
from unittest.mock import patch

from http_tls_auditor import (
    TLSResult,
    evaluate_headers,
    render_markdown,
    resolve_public_host,
    validate_url,
    AuditReport,
)


class HttpTlsAuditorTests(unittest.TestCase):
    def test_validate_https_url(self):
        self.assertEqual(validate_url("https://example.com"), ("example.com", "https", 443))

    def test_validate_custom_http_port(self):
        self.assertEqual(validate_url("http://example.com:8080/path"), ("example.com", "http", 8080))

    def test_rejects_unsupported_or_incomplete_urls(self):
        for url in ("ftp://example.com", "example.com", "https://", "https://user:pass@example.com"):
            with self.subTest(url=url):
                with self.assertRaises(ValueError):
                    validate_url(url)

    @patch("http_tls_auditor.socket.getaddrinfo")
    def test_resolves_public_address(self, mock_getaddrinfo):
        mock_getaddrinfo.return_value = [
            (2, 1, 6, "", ("93.184.216.34", 443))
        ]
        self.assertEqual(resolve_public_host("example.com", 443), ["93.184.216.34"])

    @patch("http_tls_auditor.socket.getaddrinfo")
    def test_rejects_private_resolution(self, mock_getaddrinfo):
        mock_getaddrinfo.return_value = [
            (2, 1, 6, "", ("127.0.0.1", 443))
        ]
        with self.assertRaises(ValueError):
            resolve_public_host("bad.example", 443)

    def test_scores_all_secure_https_headers(self):
        headers = {
            "Content-Security-Policy": "default-src 'self'; object-src 'none'",
            "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
            "X-Frame-Options": "DENY",
            "X-Content-Type-Options": "nosniff",
        }
        tls = TLSResult(True, True, "TLSv1.3", "CN=Test CA", "Dec 31 23:59:59 2030 GMT", 1000, "OK")
        checks, score, possible = evaluate_headers(headers, True, tls)
        self.assertEqual(score, 100.0)
        self.assertEqual(possible, 100)
        self.assertTrue(all(c.status in ("PRESENT", "VALID") for c in checks))

    def test_missing_headers_reduce_score(self):
        checks, score, possible = evaluate_headers({}, False, TLSResult(False))
        self.assertEqual(possible, 55)
        self.assertEqual(score, 0)
        self.assertEqual(len(checks), 5)

    def test_http_marks_hsts_and_tls_not_applicable(self):
        checks, _, possible = evaluate_headers({}, False, TLSResult(False))
        statuses = {c.name: c.status for c in checks}
        self.assertEqual(statuses["Strict-Transport-Security"], "N/A")
        self.assertEqual(statuses["TLS certificate"], "N/A")
        self.assertEqual(possible, 55)

    def test_markdown_report_contains_findings_and_notes(self):
        checks, score, possible = evaluate_headers({}, False, TLSResult(False))
        report = AuditReport(
            "http://example.com/", 200, {}, TLSResult(False),
            checks, score, possible, ["Redirect not followed."]
        )
        markdown = render_markdown(report)
        self.assertIn("Security posture score", markdown)
        self.assertIn("Remediation recommendations", markdown)
        self.assertIn("Redirect not followed.", markdown)


if __name__ == "__main__":
    unittest.main()
