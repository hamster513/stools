import gzip
import io
import json
import ssl
import sys
import unittest
from dataclasses import asdict
from datetime import datetime, timedelta, timezone
from email.message import Message
from pathlib import Path
from unittest.mock import patch
from urllib.error import HTTPError
from urllib.parse import urlsplit

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

sys.path.insert(0, str(Path(__file__).parents[1] / "web_stack_fingerprint"))
from fingerprint import Config, NoRedirect, scan_urls
from tls_info import describe_certificate

FIXTURES = Path(__file__).parents[1] / "web_stack_fingerprint" / "tests" / "fixtures"


class Response(io.BytesIO):
    def __init__(
        self, status, body=b"", content_type="text/html", content_encoding=None, location=None
    ):
        super().__init__(body)
        self.status = status
        self.headers = Message()
        self.headers["Content-Type"] = content_type
        self.headers["Server"] = "nginx"
        if content_encoding:
            self.headers["Content-Encoding"] = content_encoding
        if location:
            self.headers["Location"] = location


class FakeOpener:
    def __init__(self):
        self.calls = []

    def open(self, request, timeout):
        path = urlsplit(request.full_url).path
        self.calls.append(path)
        if path == "/redirect":
            return Response(302, location="/ok")
        if path == "/http-error-redirect":
            headers = Message()
            headers["Location"] = "/ok"
            raise HTTPError(request.full_url, 302, "Found", headers, None)
        if path == "/http-error-no-headers":
            raise HTTPError(request.full_url, 302, "Found", None, None)
        if path == "/chain":
            return Response(301, location="/redirect")
        if path == "/loop":
            return Response(302, location="/loop")
        if path == "/foreign":
            return Response(302, location="https://foreign.example/")
        if path == "/userinfo":
            return Response(302, location="http://user:secret@authorized.example/ok")
        if path == "/no-location":
            return Response(302)
        if path == "/not-modified":
            return Response(304, location="/ok")
        if path == "/with-token":
            return Response(302, location="/ok?token=secret")
        if path == "/to-nested":
            return Response(302, location="/nested/page")
        if path == "/nested/page":
            return Response(200, b'<script src="app.js"></script>')
        if path == "/nested/app.js":
            return Response(200, (FIXTURES / "app.js").read_bytes(), "application/javascript")
        if path == "/third-js-page":
            return Response(
                200,
                b'<script src="/plain1.js"></script>'
                b'<script src="/plain2.js"></script>'
                b'<script src="/script.js"></script>',
            )
        if path in ("/plain1.js", "/plain2.js"):
            return Response(200, b"window.app = {};", "application/javascript")
        if path == "/error":
            return Response(503)
        if path == "/script.js":
            return Response(200, (FIXTURES / "app.js").read_bytes(), "application/javascript")
        if path == "/known":
            return Response(
                200, b'<div id="__NEXT_DATA__"></div><script src="/script.js"></script>'
            )
        if path == "/binary":
            return Response(200, b"binary", "application/octet-stream")
        if path == "/external":
            return Response(200, b'<script src="https://cdn.example.invalid/app.js"></script>')
        if path == "/gzip":
            return Response(
                200, gzip.compress((FIXTURES / "page.html").read_bytes()), content_encoding="gzip"
            )
        if path == "/brotli":
            return Response(200, b"compressed", content_encoding="br")
        return Response(200, (FIXTURES / "page.html").read_bytes())


class ScannerTests(unittest.TestCase):
    def setUp(self):
        self.base = "http://authorized.example"
        self.opener = FakeOpener()
        self.patch = patch("fingerprint.build_opener", return_value=self.opener)
        self.patch.start()

    def tearDown(self):
        self.patch.stop()

    def test_default_limits_match_example_config(self):
        defaults = Config()
        example = json.loads((FIXTURES.parents[1] / "config.example.json").read_text())
        expected = {
            "max_total_requests": 300,
            "max_requests_per_site": 12,
            "max_script_fetches": 3,
            "min_interval_seconds": 2,
        }
        self.assertEqual({name: getattr(defaults, name) for name in expected}, expected)
        self.assertEqual(example, asdict(defaults))

    def test_third_js_is_reached_under_default_budget(self):
        site = scan_urls([self.base + "/third-js-page"], Config(min_interval_seconds=0))["sites"][0]
        self.assertEqual(
            self.opener.calls, ["/third-js-page", "/plain1.js", "/plain2.js", "/script.js"]
        )
        self.assertIn("Vue.js", {item["name"] for item in site["technologies"]})

    def test_redirect_is_followed_but_error_is_not_analyzed(self):
        results = scan_urls(
            [self.base + "/redirect", self.base + "/error"],
            Config(min_interval_seconds=0, max_script_fetches=0),
        )
        self.assertEqual([r["status"] for r in results["sites"]], [200, 503])
        self.assertEqual(self.opener.calls, ["/redirect", "/ok", "/error"])
        self.assertEqual(results["sites"][0]["final_url"], self.base + "/ok")
        self.assertEqual(len(results["sites"][0]["redirects"]), 1)
        self.assertFalse(results["sites"][1]["technologies"])
        self.assertIsNone(NoRedirect().redirect_request(None, None, 302, "", {}, self.base + "/ok"))

    def test_two_redirects_end_at_200(self):
        site = scan_urls(
            [self.base + "/chain"], Config(min_interval_seconds=0, max_script_fetches=0)
        )["sites"][0]
        self.assertEqual(self.opener.calls, ["/chain", "/redirect", "/ok"])
        self.assertEqual(site["status"], 200)
        self.assertEqual([hop["status"] for hop in site["redirects"]], [301, 302])

    def test_urllib_redirect_exception_is_followed(self):
        site = scan_urls(
            [self.base + "/http-error-redirect"],
            Config(max_script_fetches=0, min_interval_seconds=0),
        )["sites"][0]
        self.assertEqual(self.opener.calls, ["/http-error-redirect", "/ok"])
        self.assertEqual(site["status"], 200)

    def test_urllib_redirect_without_headers_stops_cleanly(self):
        site = scan_urls(
            [self.base + "/http-error-no-headers"],
            Config(max_script_fetches=0, min_interval_seconds=0),
        )["sites"][0]
        self.assertEqual(self.opener.calls, ["/http-error-no-headers"])
        self.assertEqual(site["error"], "redirect_location_missing")

    def test_redirect_limit_stops_before_third_request(self):
        site = scan_urls(
            [self.base + "/chain"],
            Config(max_redirects=1, max_script_fetches=0, min_interval_seconds=0),
        )["sites"][0]
        self.assertEqual(self.opener.calls, ["/chain", "/redirect"])
        self.assertEqual(site["status"], 302)
        self.assertEqual(site["error"], "redirect_limit_exceeded")

    def test_redirect_loop_and_foreign_host_stop_before_request(self):
        results = scan_urls(
            [self.base + "/loop", self.base + "/foreign", self.base + "/userinfo"],
            Config(min_interval_seconds=0, max_script_fetches=0),
        )
        self.assertEqual(self.opener.calls, ["/loop", "/foreign", "/userinfo"])
        self.assertEqual(
            [s["error"] for s in results["sites"]],
            ["redirect_loop", "redirect_blocked", "redirect_invalid_url"],
        )
        self.assertNotIn("secret", json.dumps(results))

    def test_missing_location_and_other_3xx_stop(self):
        results = scan_urls(
            [self.base + "/no-location", self.base + "/not-modified"],
            Config(min_interval_seconds=0),
        )
        self.assertEqual(self.opener.calls, ["/no-location", "/not-modified"])
        self.assertEqual([s["status"] for s in results["sites"]], [302, 304])
        self.assertEqual(
            [s["error"] for s in results["sites"]], ["redirect_location_missing", "unhandled_3xx"]
        )

    def test_redirect_budget_keeps_last_observed_status(self):
        site = scan_urls(
            [self.base + "/redirect"],
            Config(
                max_total_requests=1,
                max_requests_per_site=1,
                max_script_fetches=0,
                min_interval_seconds=0,
            ),
        )["sites"][0]
        self.assertEqual(self.opener.calls, ["/redirect"])
        self.assertEqual(site["status"], 302)
        self.assertEqual(site["error"], "request_budget_exhausted")
        self.assertEqual(site["final_url"], self.base + "/redirect")

    def test_redirect_query_is_not_exposed_in_json(self):
        site = scan_urls(
            [self.base + "/with-token"], Config(max_script_fetches=0, min_interval_seconds=0)
        )["sites"][0]
        self.assertEqual(site["status"], 200)
        self.assertNotIn("secret", json.dumps(site))

    def test_js_url_uses_final_redirect_destination(self):
        site = scan_urls(
            [self.base + "/to-nested"], Config(max_script_fetches=1, min_interval_seconds=0)
        )["sites"][0]
        self.assertEqual(self.opener.calls, ["/to-nested", "/nested/page", "/nested/app.js"])
        self.assertIn("Vue.js", {item["name"] for item in site["technologies"]})

    def test_html_and_bounded_js_evidence(self):
        results = scan_urls([self.base + "/ok"], Config(min_interval_seconds=0))
        site = results["sites"][0]
        names = {t["name"] for t in site["technologies"]}
        self.assertTrue({"Nginx", "WordPress", "Vue.js"} <= names)
        self.assertEqual(self.opener.calls, ["/ok", "/script.js"])
        self.assertEqual(results["requests_used"], 2)
        self.assertIsNone(site["tls"])
        self.assertTrue(all(0 < t["confidence"] < 1 for t in site["technologies"]))
        self.assertTrue(all(t["evidence"] for t in site["technologies"]))
        self.assertTrue(
            all(
                e["transport_verified"] is None for t in site["technologies"] for e in t["evidence"]
            )
        )

    def test_shared_budget_blocks_second_script_and_site(self):
        config = Config(max_total_requests=2, max_requests_per_site=2, min_interval_seconds=0)
        results = scan_urls([self.base + "/ok", self.base + "/ok"], config)
        self.assertEqual(self.opener.calls, ["/ok", "/script.js"])
        self.assertEqual(results["requests_used"], 2)
        self.assertEqual(results["sites"][1]["error"], "request_budget_exhausted")

    def test_browser_unavailable_does_not_make_requests(self):
        with patch.dict(sys.modules, {"playwright": None, "playwright.sync_api": None}):
            results = scan_urls(
                [self.base + "/known"], Config(min_interval_seconds=0), browser=True
            )
        self.assertEqual(self.opener.calls, ["/known"])
        self.assertEqual(results["sites"][0]["browser"]["status"], "playwright_unavailable")

    def test_js_limit_is_reported_as_partial_analysis(self):
        results = scan_urls(
            [self.base + "/ok"], Config(max_total_requests=1, min_interval_seconds=0)
        )
        self.assertEqual(self.opener.calls, ["/ok"])
        self.assertEqual(results["sites"][0]["limitations"], ["js_request_budget_exhausted"])

    def test_cross_origin_script_is_never_fetched(self):
        results = scan_urls([self.base + "/external"], Config(min_interval_seconds=0))
        self.assertEqual(self.opener.calls, ["/external"])
        self.assertEqual(results["requests_used"], 1)

    def test_oversized_html_is_not_analyzed(self):
        results = scan_urls([self.base + "/ok"], Config(max_body_bytes=10, min_interval_seconds=0))
        self.assertEqual(self.opener.calls, ["/ok"])
        self.assertEqual(results["sites"][0]["error"], "body_limit_exceeded")
        self.assertFalse(results["sites"][0]["technologies"])

    def test_gzip_html_is_analyzed_with_same_body_cap(self):
        results = scan_urls([self.base + "/gzip"], Config(min_interval_seconds=0))
        self.assertIn("WordPress", {item["name"] for item in results["sites"][0]["technologies"]})

    def test_unsupported_encoding_is_reported(self):
        results = scan_urls([self.base + "/brotli"], Config(min_interval_seconds=0))
        self.assertEqual(results["sites"][0]["error"], "unsupported_content_encoding")
        self.assertFalse(results["sites"][0]["technologies"])

    def test_invalid_non_http_url_never_requested(self):
        results = scan_urls(["file:///etc/passwd"], Config(min_interval_seconds=0))
        self.assertEqual(results["requests_used"], 0)
        self.assertEqual(results["sites"][0]["error"], "invalid_url")

    def test_known_frontend_does_not_fetch_js(self):
        results = scan_urls([self.base + "/known"], Config(min_interval_seconds=0))
        self.assertEqual(self.opener.calls, ["/known"])
        self.assertIn("Next.js", {item["name"] for item in results["sites"][0]["technologies"]})

    def test_non_html_200_is_not_analyzed(self):
        results = scan_urls([self.base + "/binary"], Config(min_interval_seconds=0))
        self.assertEqual(self.opener.calls, ["/binary"])
        self.assertEqual(results["sites"][0]["error"], "non_html_response")
        self.assertFalse(results["sites"][0]["technologies"])

    def test_url_credentials_and_bad_port_rejected(self):
        results = scan_urls(
            ["https://user:secret@example.com", "https://example.com:bad"],
            Config(min_interval_seconds=0),
        )
        self.assertEqual(self.opener.calls, [])
        self.assertEqual(
            [site["error"] for site in results["sites"]], ["invalid_url", "invalid_url"]
        )


class TLSTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        key = ec.generate_private_key(ec.SECP256R1())
        now = datetime.now(timezone.utc)
        certificate = (
            x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "room.example")]))
            .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Test Issuer")]))
            .public_key(key.public_key())
            .serial_number(123)
            .not_valid_before(now - timedelta(days=1))
            .not_valid_after(now + timedelta(days=30))
            .add_extension(
                x509.SubjectAlternativeName([x509.DNSName("room.example")]), critical=False
            )
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .sign(key, hashes.SHA256())
        )
        cls.der = certificate.public_bytes(serialization.Encoding.DER)
        cls.fingerprint = certificate.fingerprint(hashes.SHA256()).hex(":").upper()
        alternate = (
            x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "other.example")]))
            .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Test Issuer")]))
            .public_key(key.public_key())
            .serial_number(124)
            .not_valid_before(now - timedelta(days=1))
            .not_valid_after(now + timedelta(days=30))
            .sign(key, hashes.SHA256())
        )
        cls.alternate_der = alternate.public_bytes(serialization.Encoding.DER)

    def setUp(self):
        self.fail_verification = False
        self.fail_verification_on_attempts = set()
        self.generic_tls_error = False
        self.der_by_attempt = {}
        self.attempts = []
        self.endpoints = []
        self.gets = []

        class FakeSocket:
            def __init__(inner, der):
                inner.der = der

            def getpeercert(inner, binary_form=False):
                self.assertTrue(binary_form)
                return inner.der

            def version(inner):
                return "TLSv1.3"

            def cipher(inner):
                return ("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256)

        class FakeConnection:
            def __init__(inner, host, port=None, timeout=None, context=None):
                self.attempts.append(context.verify_mode)
                self.endpoints.append((host, port))
                inner.attempt_number = len(self.attempts)
                inner.context = context
                inner.sock = None

            def connect(inner):
                if self.generic_tls_error:
                    raise ssl.SSLError("unsupported protocol")
                if inner.context.verify_mode != ssl.CERT_NONE and (
                    self.fail_verification
                    or inner.attempt_number in self.fail_verification_on_attempts
                ):
                    raise ssl.SSLCertVerificationError(1, "certificate verify failed")
                inner.sock = FakeSocket(self.der_by_attempt.get(inner.attempt_number, self.der))

            def request(inner, method, path, headers=None):
                self.gets.append((method, path))
                inner.path = path

            def getresponse(inner):
                if inner.path == "/redirect":
                    return Response(302, location="/ok")
                if inner.path == "/downgrade":
                    return Response(302, location="http://room.example/")
                if inner.path == "/port-change":
                    return Response(302, location="https://room.example:9443/")
                if inner.path == "/foreign":
                    return Response(302, location="https://foreign.example/")
                if inner.path == "/script.js":
                    return Response(
                        200, (FIXTURES / "app.js").read_bytes(), "application/javascript"
                    )
                return Response(200, (FIXTURES / "page.html").read_bytes())

            def close(inner):
                pass

        self.patcher = patch("fingerprint.HTTPSConnection", FakeConnection)
        self.patcher.start()

    def tearDown(self):
        self.patcher.stop()

    def config(self, **changes):
        settings = {
            "max_sites": 1,
            "max_total_requests": 3,
            "max_requests_per_site": 3,
            "max_script_fetches": 0,
            "min_interval_seconds": 0,
        }
        settings.update(changes)
        return Config(**settings)

    def test_certificate_fields_are_normalized_offline(self):
        info = describe_certificate(self.der, "TLSv1.3", ("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256))
        self.assertEqual(info["subject"], "CN=room.example")
        self.assertEqual(info["issuer"], "CN=Test Issuer")
        self.assertEqual(info["subject_alt_names"], ["room.example"])
        self.assertEqual(info["extended_key_usage"], ["serverAuth"])
        self.assertEqual(info["sha256_fingerprint"], self.fingerprint)
        self.assertEqual(info["public_key_algorithm"], "EC")
        self.assertEqual(info["public_key_bits"], 256)
        self.assertTrue(info["not_before_utc"].endswith("+00:00"))
        self.assertTrue(info["not_after_utc"].endswith("+00:00"))
        self.assertEqual(info["tls_version"], "TLSv1.3")
        self.assertEqual(info["cipher_suite"], "TLS_AES_256_GCM_SHA384")
        self.assertEqual(info["cipher_bits"], 256)

    def test_certificate_keeps_every_san_name_beyond_thirty(self):
        names = [f'site-{number}.example.org' for number in range(65)] + ['*.example.net']
        key = ec.generate_private_key(ec.SECP256R1())
        now = datetime.now(timezone.utc)
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, names[0])])
        cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject)
            .public_key(key.public_key()).serial_number(456).not_valid_before(now - timedelta(days=1))
            .not_valid_after(now + timedelta(days=30)).add_extension(
                x509.SubjectAlternativeName([x509.DNSName(name) for name in names]), critical=False)
            .sign(key, hashes.SHA256()))
        info = describe_certificate(cert.public_bytes(serialization.Encoding.DER), 'TLSv1.3', None)
        self.assertEqual(info['subject_alt_names'], names)
        self.assertFalse(info['subject_alt_names_truncated'])

    def test_unparseable_certificate_has_explicit_error(self):
        info = describe_certificate(b"invalid DER", "TLSv1.2", ("test_cipher", "TLSv1.2", 128))
        self.assertEqual(info["certificate_error"], "certificate_parse_failed")
        self.assertIsNone(info["sha256_fingerprint"])
        self.assertEqual(info["tls_version"], "TLSv1.2")

    def test_oversized_certificate_is_not_parsed(self):
        info = describe_certificate(b"x" * 65537, "TLSv1.3", None)
        self.assertEqual(info["certificate_error"], "certificate_too_large")

    def test_certificate_parser_error_does_not_stop_html_scan(self):
        def faulty_parser(der, version, cipher):
            if der:
                raise ValueError("bad certificate extension")
            return describe_certificate(der, version, cipher)

        with patch("fingerprint.describe_certificate", side_effect=faulty_parser):
            site = scan_urls(["https://room.example/"], self.config())["sites"][0]
        self.assertEqual(site["status"], 200)
        self.assertEqual(site["tls"]["certificate_error"], "certificate_parse_failed")
        self.assertIn("WordPress", {item["name"] for item in site["technologies"]})

    def test_valid_tls_has_metadata_and_one_attempt(self):
        site = scan_urls(["https://room.example/"], self.config())["sites"][0]
        self.assertEqual(site["status"], 200)
        self.assertEqual(site["requests_used"], 1)
        self.assertEqual(len(self.gets), 1)
        self.assertEqual(site["tls"]["verification_status"], "verified")
        self.assertEqual(site["tls"]["sha256_fingerprint"], self.fingerprint)
        self.assertTrue(
            all(e["transport_verified"] for t in site["technologies"] for e in t["evidence"])
        )

    def test_https_custom_port_and_path_are_preserved(self):
        site = scan_urls(["https://room.example:8443/portal?view=1"], self.config())["sites"][0]
        self.assertEqual(site["status"], 200)
        self.assertEqual(self.endpoints, [("room.example", 8443)])
        self.assertEqual(self.gets, [("GET", "/portal?view=1")])

    def test_invalid_tls_retries_once_and_marks_evidence(self):
        self.fail_verification = True
        site = scan_urls(["https://room.example/"], self.config())["sites"][0]
        self.assertEqual(site["status"], 200)
        self.assertEqual(site["requests_used"], 2)
        self.assertEqual(len(self.attempts), 2)
        self.assertEqual(len(self.gets), 1)
        self.assertEqual(site["tls"]["verification_status"], "failed")
        self.assertTrue(site["tls"]["verification_error"])
        self.assertEqual(site["tls"]["sha256_fingerprint"], self.fingerprint)
        self.assertTrue(
            all(
                e["transport_verified"] is False
                for t in site["technologies"]
                for e in t["evidence"]
            )
        )

    def test_no_retry_when_shared_budget_exhausted(self):
        self.fail_verification = True
        config = Config(
            max_sites=1,
            max_total_requests=1,
            max_requests_per_site=3,
            max_script_fetches=0,
            min_interval_seconds=0,
        )
        site = scan_urls(["https://room.example/"], config)["sites"][0]
        self.assertEqual(site["error"], "request_budget_exhausted")
        self.assertEqual(site["requests_used"], 1)
        self.assertEqual(len(self.attempts), 1)
        self.assertEqual(self.gets, [])

    def test_generic_tls_error_is_not_bypassed(self):
        self.generic_tls_error = True
        site = scan_urls(["https://room.example/"], self.config())["sites"][0]
        self.assertEqual(site["error"], "SSLError")
        self.assertEqual(len(self.attempts), 1)
        self.assertEqual(self.gets, [])

    def test_https_redirect_keeps_tls_for_each_hop(self):
        site = scan_urls(["https://room.example/redirect"], self.config())["sites"][0]
        self.assertEqual(site["status"], 200)
        self.assertEqual(site["tls"]["verification_status"], "verified")
        self.assertEqual(site["redirects"][0]["tls"]["verification_status"], "verified")
        self.assertEqual(self.gets, [("GET", "/redirect"), ("GET", "/ok")])
        self.assertTrue(site["technologies"])

    def test_invalid_tls_redirect_consumes_four_attempts(self):
        self.fail_verification = True
        site = scan_urls(
            ["https://room.example/redirect"],
            self.config(max_total_requests=6, max_requests_per_site=6),
        )["sites"][0]
        self.assertEqual(site["status"], 200)
        self.assertEqual(site["requests_used"], 4)
        self.assertEqual(site["redirects"][0]["tls"]["verification_status"], "failed")
        self.assertEqual(site["tls"]["verification_status"], "failed")
        self.assertTrue(
            all(
                e["transport_verified"] is False
                for t in site["technologies"]
                for e in t["evidence"]
            )
        )

    def test_unsafe_tls_redirects_are_not_requested(self):
        for path in ("downgrade", "port-change", "foreign"):
            with self.subTest(path=path):
                self.gets.clear()
                site = scan_urls(["https://room.example/" + path], self.config())["sites"][0]
                self.assertEqual(site["status"], 302)
                self.assertEqual(site["error"], "redirect_blocked")
                self.assertEqual(self.gets, [("GET", "/" + path)])

    def test_http_to_https_default_port_upgrade_is_allowed(self):
        class UpgradeOpener:
            def open(inner, request, timeout):
                return Response(301, location="https://room.example/")

        with patch("fingerprint.build_opener", return_value=UpgradeOpener()):
            site = scan_urls(["http://room.example/"], self.config())["sites"][0]
        self.assertEqual(site["status"], 200)
        self.assertEqual(site["requests_used"], 2)
        self.assertIsNone(site["redirects"][0]["tls"])
        self.assertEqual(site["tls"]["verification_status"], "verified")

    def test_js_tls_failure_marks_only_js_evidence(self):
        self.fail_verification_on_attempts = {2}
        config = Config(
            max_sites=1,
            max_total_requests=3,
            max_requests_per_site=3,
            max_script_fetches=1,
            min_interval_seconds=0,
        )
        site = scan_urls(["https://room.example/"], config)["sites"][0]
        self.assertEqual(site["requests_used"], 3)
        self.assertIn("js_tls_unverified", site["limitations"])
        evidence = {item["name"]: item["evidence"] for item in site["technologies"]}
        self.assertTrue(all(entry["transport_verified"] for entry in evidence["WordPress"]))
        self.assertFalse(evidence["Vue.js"][0]["transport_verified"])

    def test_changed_js_certificate_is_reported(self):
        self.der_by_attempt = {2: self.alternate_der}
        config = Config(
            max_sites=1,
            max_total_requests=2,
            max_requests_per_site=2,
            max_script_fetches=1,
            min_interval_seconds=0,
        )
        site = scan_urls(["https://room.example/"], config)["sites"][0]
        self.assertIn("js_certificate_changed", site["limitations"])
        self.assertEqual(site["tls"]["sha256_fingerprint"], self.fingerprint)


if __name__ == "__main__":
    unittest.main()
