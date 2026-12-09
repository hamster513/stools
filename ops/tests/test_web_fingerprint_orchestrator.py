import json
import sys
import threading
import unittest
from email.message import Message
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import ClassVar
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).parents[1] / "web_stack_fingerprint"))
from fingerprint import Config
from replay_runner import _parse_whatweb
from scanner import (
    Settings,
    _allowed_scan_redirect,
    load_settings,
    main,
    normalize_technologies,
    scan_urls,
)


class FixtureHandler(BaseHTTPRequestHandler):
    paths: ClassVar[list[str]] = []

    def do_GET(self):
        self.paths.append(self.path)
        if self.path == "/redirect":
            self.send_response(302)
            self.send_header("Location", "/ok")
            self.end_headers()
            return
        if self.path == "/other-port":
            self.send_response(302)
            self.send_header("Location", "http://127.0.0.1:1/ok")
            self.end_headers()
            return
        if self.path == "/unavailable":
            self.send_response(503)
            self.end_headers()
            return
        if self.path == "/bad.js":
            self.send_response(404)
            self.end_headers()
            return
        if self.path == "/plain":
            body = b"plain response"
            kind = "text/plain"
        elif self.path == "/with-scripts":
            body = b'<html><script src="/bad.js"></script><script src="/good.js"></script></html>'
            kind = "text/html"
        elif self.path == "/good.js":
            body = b"document.title='ready'"
            kind = "application/javascript"
        else:
            body = b"<html><head><title>Fixture</title></head><body></body></html>"
            kind = "text/html"
        self.send_response(200)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_):
        pass


def settings(**overrides):
    request = Config(
        max_sites=10,
        max_total_requests=10,
        max_requests_per_site=3,
        max_redirects=2,
        max_script_fetches=0,
        max_body_bytes=1024,
        max_script_bytes=1024,
        timeout_seconds=2,
        min_interval_seconds=0,
    )
    options = {"enable_browser": False, "enable_retirejs": False, **overrides}
    return Settings(request=request, allowed_cidrs=("127.0.0.0/8",), **options)


class OrchestratorTests(unittest.TestCase):
    def setUp(self):
        FixtureHandler.paths = []
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), FixtureHandler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.base = f"http://127.0.0.1:{self.server.server_port}"
        self.replay_calls = []

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()

    def replay(self, response, _settings):
        self.replay_calls.append(len(response["body"]))
        return {
            "tools": {
                "httpx": {
                    "technologies": ["Nextcloud:32.0.14", "PHP", "MySQL"],
                    "title": "Fixture",
                },
                "whatweb": {"technologies": [{"name": "Nextcloud", "version": None}]},
            }
        }

    def test_allowed_redirect_ends_at_200_then_tools_run_once(self):
        result = scan_urls([self.base + "/redirect"], settings(), replay=self.replay)
        site = result["sites"][0]
        self.assertEqual(FixtureHandler.paths, ["/redirect", "/ok"])
        self.assertEqual(self.replay_calls, [61])
        self.assertEqual(result["http_requests"], 2)
        self.assertEqual(site["scan_status"], "completed")
        self.assertEqual(site["http"]["status_code"], 200)
        self.assertEqual(site["http"]["title"], "Fixture")
        self.assertEqual(site["technologies"][0]["name"], "Nextcloud")
        self.assertNotIn("MySQL", [item["name"] for item in site["technologies"]])

    def test_foreign_redirect_is_reported_without_requesting_destination(self):
        visited = []
        def fake_get(url, budget, _site_requests, _settings, _byte_limit=None):
            visited.append(url)
            budget.total += 1
            return {'status': 302, 'location': 'https://main.example.net/welcome?private=value',
                    'headers': Message(), 'body': b''}
        with patch('scanner._scoped_get', side_effect=fake_get):
            result = scan_urls(['https://promo.example.org/'], settings(), replay=self.replay)
        site = result['sites'][0]
        self.assertEqual(visited, ['https://promo.example.org/'])
        self.assertEqual(site['skip_reason'], 'redirect_out_of_scope')
        self.assertEqual(site['http']['redirects'], [{'status_code': 302,
            'from_url': 'https://promo.example.org/', 'to_url': 'https://main.example.net/welcome', 'followed': False}])
        self.assertEqual(self.replay_calls, [])

    def test_www_redirect_reaches_200_in_one_scan(self):
        visited = []

        def fake_get(url, budget, _site_requests, _settings, _byte_limit=None):
            visited.append(url)
            budget.total += 1
            headers = Message()
            if url == "https://platformst.ru/":
                return {
                    "status": 301,
                    "location": "https://www.platformst.ru/",
                    "headers": headers,
                    "body": b"",
                }
            headers["Content-Type"] = "text/html"
            return {"status": 200, "headers": headers, "body": b"<html></html>"}

        with patch("scanner._scoped_get", side_effect=fake_get):
            result = scan_urls(
                ["https://platformst.ru/"], settings(), replay=self.replay
            )
        site = result["sites"][0]
        self.assertEqual(
            visited, ["https://platformst.ru/", "https://www.platformst.ru/"]
        )
        self.assertEqual(result["http_requests"], 2)
        self.assertEqual(site["http"]["status_code"], 200)
        self.assertEqual(site["final_url"], "https://www.platformst.ru/")
        self.assertEqual(site["scan_status"], "completed")

    def test_each_target_has_its_own_byte_budget_including_resume(self):
        config = settings(max_bytes_per_target=70)
        urls = [self.base + '/ok', self.base + '/ok?second=1']
        first = scan_urls(urls[:1], config, replay=self.replay)
        resumed = scan_urls(urls, config, replay=self.replay, existing={0: first['sites'][0]})
        self.assertEqual([s['scan_status'] for s in resumed['sites']], ['completed', 'completed'])
        self.assertEqual(resumed['bytes_downloaded'], 122)
        self.assertEqual(FixtureHandler.paths, ['/ok', '/ok?second=1'])

    def test_scope_redirect_can_target_domain_in_another_batch(self):
        visited = []
        def fake_get(url, budget, *_args, **_kwargs):
            visited.append(url)
            budget.total += 1
            headers = Message()
            headers['Content-Type'] = 'text/html'
            if url == 'https://online.example.org/':
                return {'status': 302, 'location': 'https://main.example.net/', 'headers': headers}
            return {'status': 200, 'headers': headers, 'body': b'<html></html>'}
        with patch('scanner._scoped_get', side_effect=fake_get):
            result = scan_urls(['https://online.example.org/'], settings(), replay=self.replay,
                              scope_urls=['https://online.example.org/', 'https://main.example.net/'])
        self.assertEqual(visited, ['https://online.example.org/', 'https://main.example.net/'])
        self.assertEqual(result['sites'][0]['scan_status'], 'completed')
        self.assertEqual(result['sites'][0]['final_url'], 'https://main.example.net/')

    def test_target_byte_limit_does_not_stop_next_target_or_run_partial_html(self):
        result = scan_urls([self.base + '/ok', self.base + '/plain'],
                          settings(max_bytes_per_target=30), replay=self.replay)
        self.assertEqual(result['sites'][0]['skip_reason'], 'site_byte_limit')
        self.assertEqual(result['sites'][1]['skip_reason'], 'non_html_response')
        self.assertEqual(FixtureHandler.paths, ['/ok', '/plain'])
        self.assertEqual(self.replay_calls, [])

    def test_javascript_limit_preserves_static_detection_and_next_site(self):
        config = settings(enable_browser=True, max_bytes_per_target=80)
        config = Settings(**{**config.__dict__, 'request': Config(**{**config.request.__dict__, 'max_script_fetches': 2})})
        result = scan_urls([self.base + '/with-scripts', self.base + '/ok'], config, replay=self.replay)
        first, second = result['sites']
        self.assertEqual(first['scan_status'], 'partial')
        self.assertIn('site_byte_limit', first['errors'])
        self.assertTrue(first['technologies'])
        self.assertEqual(second['scan_status'], 'completed')
        self.assertEqual(second['scan_metrics']['bytes_downloaded'], 61)

    def test_error_status_never_runs_tools(self):
        result = scan_urls([self.base + "/unavailable"], settings(), replay=self.replay)
        site = result["sites"][0]
        self.assertEqual(FixtureHandler.paths, ["/unavailable"])
        self.assertEqual(self.replay_calls, [])
        self.assertEqual(site["scan_status"], "skipped")
        self.assertEqual(site["skip_reason"], "non_200_response")

    def test_non_html_200_never_runs_tools(self):
        result = scan_urls([self.base + "/plain"], settings(), replay=self.replay)
        self.assertEqual(FixtureHandler.paths, ["/plain"])
        self.assertEqual(result["sites"][0]["skip_reason"], "non_html_response")
        self.assertEqual(self.replay_calls, [])

    def test_script_attempt_limit_counts_failed_fetches(self):
        baseline = settings()
        request = Config(
            **{
                **baseline.request.__dict__,
                "max_script_fetches": 1,
                "max_requests_per_site": 3,
            }
        )
        replay_calls = []

        def replay(response, _settings):
            replay_calls.append(response.get("_adaptive", False))
            return {"tools": {"httpx": {"technologies": []}}}

        result = scan_urls(
            [self.base + "/with-scripts"],
            Settings(request=request, allowed_cidrs=("127.0.0.0/8",)),
            replay=replay,
        )
        self.assertEqual(FixtureHandler.paths, ["/with-scripts", "/bad.js"])
        self.assertEqual(replay_calls, [False, True])
        self.assertEqual(result["http_requests"], 2)

    def test_detected_cms_still_downloads_javascript(self):
        baseline = settings()
        request = Config(**{**baseline.request.__dict__, "max_script_fetches": 2})
        result = scan_urls([self.base + "/with-scripts"], Settings(request=request, allowed_cidrs=("127.0.0.0/8",)), replay=self.replay)
        self.assertEqual(FixtureHandler.paths, ["/with-scripts", "/bad.js", "/good.js"])
        self.assertEqual(len(self.replay_calls), 2)
        self.assertIn("Nextcloud", [x["name"] for x in result["sites"][0]["technologies"]])

    def test_static_detection_survives_dom_replacement(self):
        def replay(response, _settings):
            technologies = [{"name": "React", "version": "18.3.1"}] if response.get("_adaptive") else [{"name": "WordPress", "version": "6.7.1"}]
            return {"tools": {"enthec": {"technologies": technologies}}}
        result = scan_urls([self.base + "/with-scripts"], settings(enable_browser=True), replay=replay)
        self.assertEqual({x["name"] for x in result["sites"][0]["technologies"]}, {"WordPress", "React"})

    def test_other_port_redirect_is_blocked_before_request(self):
        result = scan_urls([self.base + "/other-port"], settings(), replay=self.replay)
        self.assertEqual(FixtureHandler.paths, ["/other-port"])
        self.assertEqual(result["sites"][0]["skip_reason"], "redirect_out_of_scope")

    def test_budget_stops_redirect_chain(self):
        limited = settings()
        request = Config(**{**limited.request.__dict__, "max_requests_per_site": 1})
        result = scan_urls(
            [self.base + "/redirect"],
            Settings(request=request, allowed_cidrs=("127.0.0.0/8",)),
            replay=self.replay,
        )
        self.assertEqual(FixtureHandler.paths, ["/redirect"])
        self.assertEqual(result["sites"][0]["skip_reason"], "request_budget_exhausted")
        self.assertEqual(self.replay_calls, [])

    def test_private_destination_requires_explicit_scope(self):
        result = scan_urls(
            [self.base + "/ok"],
            Settings(request=settings().request),
            replay=self.replay,
        )
        self.assertEqual(FixtureHandler.paths, [])
        self.assertEqual(result["sites"][0]["skip_reason"], "destination_out_of_scope")

    def test_resume_reuses_record_without_repeating_request(self):
        first = scan_urls([self.base + "/ok"], settings(), replay=self.replay)
        previous = first["sites"][0]
        FixtureHandler.paths = []
        second = scan_urls(
            [self.base + "/ok", self.base + "/unavailable"],
            settings(),
            replay=self.replay,
            existing={0: previous},
            scan_id=first["scan_id"],
        )
        self.assertEqual(FixtureHandler.paths, ["/unavailable"])
        self.assertEqual(second["http_requests"], 2)
        self.assertEqual(second["sites"][0], previous)

    def test_interruption_before_first_request(self):
        result = scan_urls(
            [self.base + "/ok"],
            settings(),
            replay=self.replay,
            stop_requested=lambda: True,
        )
        self.assertEqual(result["scan_status"], "aborted")
        self.assertEqual(result["http_requests"], 0)
        self.assertEqual(FixtureHandler.paths, [])

    def test_cli_writes_jsonl_then_resume_without_rescan(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            targets = root / "targets.txt"
            config = root / "config.yaml"
            output = root / "result.json"
            jsonl = root / "result.jsonl"
            targets.write_text(self.base + "/ok\n")
            config.write_text("scope:\n  allowed_cidrs: [127.0.0.0/8]\n")
            args = [
                "--input",
                str(targets),
                "--config",
                str(config),
                "--output",
                str(output),
                "--jsonl",
                str(jsonl),
                "--confirm-authorized",
            ]
            self.assertEqual(main(args), 0)
            original = json.loads(output.read_text())
            self.assertEqual(len(jsonl.read_text().splitlines()), 1)
            self.assertEqual(FixtureHandler.paths, ["/ok"])
            FixtureHandler.paths = []
            self.assertEqual(main(args + ["--resume"]), 0)
            resumed = json.loads(output.read_text())
            self.assertEqual(FixtureHandler.paths, [])
            self.assertEqual(resumed["scan_id"], original["scan_id"])
            self.assertEqual(len(jsonl.read_text().splitlines()), 1)
            self.assertEqual(len(list(root.glob("result.json.archive.*"))), 1)


class NormalizationTests(unittest.TestCase):
    def test_www_redirect_only_allows_exact_safe_pair(self):
        origin = "https://platformst.ru/"
        self.assertTrue(_allowed_scan_redirect(origin, "https://www.platformst.ru/"))
        self.assertTrue(_allowed_scan_redirect("https://www.platformst.ru/", origin))
        self.assertFalse(_allowed_scan_redirect(origin, "https://other.ru/"))
        self.assertFalse(
            _allowed_scan_redirect(origin, "https://www.platformst.ru:8443/")
        )
        self.assertFalse(_allowed_scan_redirect(origin, "http://www.platformst.ru/"))
        self.assertFalse(
            _allowed_scan_redirect(origin, "https://www.www.platformst.ru/")
        )

    def test_listed_redirect_does_not_expand_ports_schemes_or_subdomains(self):
        scope = {'main.example.net'}
        origin = 'https://online.example.org/'
        self.assertTrue(_allowed_scan_redirect(origin, 'https://MAIN.example.net./', scope))
        for destination in ('http://main.example.net/', 'https://main.example.net:8443/',
                            'https://main.example.net.evil.org/', 'https://child.main.example.net/',
                            'https://user@main.example.net/', 'file://main.example.net/a'):
            self.assertFalse(_allowed_scan_redirect(origin, destination, scope), destination)

    def test_new_and_legacy_byte_settings_are_per_target(self):
        self.assertEqual(load_settings().max_bytes_per_target, 100 * 1024 * 1024)
        with TemporaryDirectory() as directory:
            path = Path(directory) / 'config.yaml'
            for field in ('max_bytes_per_target', 'max_total_bytes'):
                path.write_text(f'scan:\n  {field}: 1234\n')
                self.assertEqual(load_settings(path).max_bytes_per_target, 1234)

    def test_whatweb_metadata_is_not_reported_as_technology(self):
        payload = json.dumps(
            [
                {
                    "plugins": {
                        "Cookies": {},
                        "Email": {},
                        "Script": {},
                        "Open-Graph-Protocol": {"version": ["website"]},
                        "Nginx": {"version": ["1.24"]},
                    }
                }
            ]
        )
        result = _parse_whatweb(payload)
        self.assertEqual(result["technologies"], [{"name": "Nginx", "version": "1.24"}])

    def test_shared_match_does_not_inflate_confidence(self):
        tools = {
            "httpx": {"technologies": ["WordPress:6.7", "MySQL"]},
            "whatweb": {"technologies": [{"name": "WordPress", "version": "6.7"}]},
        }
        result = normalize_technologies(tools, False)
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0]["version"], "6.7")
        self.assertEqual(result[0]["confidence_score"], 70)
        self.assertEqual(result[0]["sources"], ["httpx", "whatweb"])
        self.assertFalse(result[0]["evidence"][0]["transport_verified"])

    def test_conflicting_versions_are_reported(self):
        tools = {
            "httpx": {"technologies": ["WordPress:6.7"]},
            "whatweb": {"technologies": [{"name": "WordPress", "version": "6.8"}]},
        }
        result = normalize_technologies(tools, True)
        self.assertEqual(result[0]["version_conflicts"], ["6.8"])
        self.assertEqual(result[0]["version_confidence"], 25)

    def test_yaml_config_is_loaded(self):
        with TemporaryDirectory() as directory:
            path = Path(directory) / "config.yaml"
            path.write_text(
                "scan:\n  max_requests_per_target: 4\nscope:\n  allowed_cidrs: [127.0.0.0/8]\n"
            )
            result = load_settings(path)
        self.assertEqual(result.request.max_requests_per_site, 4)
        self.assertEqual(result.allowed_cidrs, ("127.0.0.0/8",))

    def test_cli_cannot_raise_safe_limits(self):
        with self.assertRaisesRegex(ValueError, "cannot increase"):
            load_settings(max_requests=3001)
        with TemporaryDirectory() as directory:
            path = Path(directory) / "config.yaml"
            path.write_text("scan:\n  requests_per_second: 2\n")
            with self.assertRaisesRegex(ValueError, "requests_per_second"):
                load_settings(path)


if __name__ == "__main__":
    unittest.main()
