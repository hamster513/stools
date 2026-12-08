"""Real pinned signatures on bounded local fixtures; no target network scans."""

import base64
import json
import os
import shutil
import subprocess
import sys
import unittest
from email.message import Message
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).parents[1] / "web_stack_fingerprint"))
from detector_bridge import readiness, run_detectors
from fingerprint import Config
from replay_runner import _render_browser
from scanner import Settings, _download_scripts, normalize_technologies, run_replay


def request(**extra):
    return {
        "enthec": True,
        "retirejs": True,
        "original_url": "https://example.test/",
        "headers": [],
        **extra,
    }


@unittest.skipUnless(shutil.which("node"), "Node is required for real detector tests")
class DetectorTests(unittest.TestCase):
    def detect(self, body, observations=None, **extra):
        tools = run_detectors(request(**extra), body, observations)
        self.assertFalse(any(t.get("error") for t in tools.values()), tools)
        return tools, {t["name"]: t for t in normalize_technologies(tools, True)}

    def test_headers_meta_and_non_vulnerable_javascript(self):
        tools, found = self.detect(
            b'<meta name="generator" content="WordPress 6.7.1"><script>/*! jQuery v3.7.1 | (c) OpenJS Foundation */</script>',
            headers=[["Server", "nginx/1.26.3"]],
        )
        self.assertEqual(found["WordPress"]["version"], "6.7.1")
        self.assertEqual(found["Nginx"]["version"], "1.26.3")
        self.assertEqual(found["jQuery"]["version"], "3.7.1")
        self.assertNotIn("MySQL", found)
        self.assertEqual(tools["retirejs"]["engine"]["version"], "6.1.0")
        self.assertTrue(readiness()["databases_verified"])

    def test_real_js_and_dom_signatures_versions_and_exclusion(self):
        signals = [
            {"name": "React", "type": "js", "key": "React.version", "value": "18.3.1"},
            {
                "name": "Angular",
                "type": "dom.attributes.ng-version",
                "key": "[ng-version]",
                "value": "19.0.2",
            },
            {
                "name": "AngularJS",
                "type": "js",
                "key": "angular.version.full",
                "value": "1.8.3",
            },
        ]
        _, found = self.detect(b"<html></html>", {"signals": signals})
        self.assertEqual(found["React"]["version"], "18.3.1")
        self.assertEqual(found["Angular"]["version"], "19.0.2")
        self.assertNotIn("AngularJS", found)

    def test_requires_and_blank_negative_control(self):
        _, found = self.detect(b'<meta name="generator" content="WooCommerce 9.5.1">')
        self.assertNotIn("WooCommerce", found)
        _, found = self.detect(
            b'<meta name="generator" content="WordPress 6.7.1"><meta name="generator" content="WooCommerce 9.5.1">'
        )
        self.assertEqual(found["WooCommerce"]["version"], "9.5.1")
        _, found = self.detect(b"<html><title>A plain page</title></html>")
        self.assertEqual(found, {})

    def test_retire_cached_content_filename_and_inline(self):
        scripts = [
            {
                "url": "https://cdn.jsdelivr.net/jquery-3.6.4.min.js?token=hidden",
                "body_b64": base64.b64encode(
                    b"/*! jQuery v3.7.1 | (c) OpenJS Foundation */"
                ).decode(),
            }
        ]
        _, found = self.detect(b"<html></html>", scripts=scripts)
        item = found["jQuery"]
        self.assertEqual(
            {item["version"], *item["version_conflicts"]}, {"3.6.4", "3.7.1"}
        )
        self.assertNotIn("hidden", json.dumps(item))
        self.assertEqual(item["version_confidence"], 25)

    def test_retire_official_core_hash_fallback(self):
        root = Path(__file__).parents[1] / "web_stack_fingerprint"
        code = """
const r=require(process.argv[1]), c=require('node:crypto');
const body='window.fixture=42;\\n';
const sha1=s=>c.createHash('sha1').update(s).digest('hex');
const repo={fixture:{extractors:{hashes:{[sha1(body)]:'1.2.3'}},vulnerabilities:[]}};
process.stdout.write(JSON.stringify(r.scanFileContent(body,repo,{sha1})));
"""
        result = subprocess.run(
            ["node", "-e", code, str(root / "retire-core.cjs")],
            capture_output=True,
            text=True,
            check=True,
            timeout=5,
        )
        detected = json.loads(result.stdout)
        self.assertEqual(
            [(x["component"], x["version"], x["detection"]) for x in detected],
            [("fixture", "1.2.3", "hash")],
        )

    def test_shared_signature_family_does_not_inflate_confidence(self):
        tools, _ = self.detect(b'<meta name="generator" content="WordPress 6.7.1">')
        before = normalize_technologies(tools, True)
        tools["httpx"] = {"technologies": ["WordPress:6.7.1"]}
        after = normalize_technologies(tools, True)
        self.assertEqual(
            next(x for x in before if x["name"] == "WordPress")["confidence_score"],
            next(x for x in after if x["name"] == "WordPress")["confidence_score"],
        )


class ScriptScopeTests(unittest.TestCase):
    def test_only_exact_https_cdn_or_same_origin_never_follow_redirect(self):
        settings = Settings(request=Config(max_script_fetches=12))
        site = {
            "scan_metrics": {"http_requests": 0, "bytes_downloaded": 0},
            "resource_requests": [],
            "errors": [],
        }
        budget = type("Budget", (), {"total": 0})()
        visited = []

        def get(url, *_args):
            visited.append(url)
            budget.total += 1
            headers = Message()
            headers["Content-Type"] = "application/javascript"
            return {
                "status": 302,
                "headers": headers,
                "body": b"",
                "location": "https://evil.test/payload",
            }

        html = "".join(
            '<script src="' + u + '"></script>'
            for u in [
                "/a.js",
                "https://cdn.jsdelivr.net/jquery.js",
                "https://cdn.jsdelivr.net.evil.test/a.js",
                "http://cdn.jsdelivr.net/b.js",
                "https://cdn.jsdelivr.net:444/c.js",
                "https://random.test/a.js",
            ]
        )
        with patch("scanner._scoped_get", side_effect=get):
            scripts, _, _ = _download_scripts(
                html, "https://example.test/", budget, site, settings, 0
            )
        self.assertEqual(
            visited, ["https://example.test/a.js", "https://cdn.jsdelivr.net/jquery.js"]
        )
        self.assertEqual(scripts, [])
        self.assertEqual(
            len([x for x in site["resource_requests"] if x.get("skipped")]), 4
        )

    def test_invalid_cdn_configuration_rejected(self):
        for host in ("*", "*.example.org", "https://example.org", "host:123"):
            with self.assertRaises(ValueError):
                Settings(request=Config(), allowed_script_hosts=(host,))


@unittest.skipUnless(
    os.environ.get("STOOLS_TEST_BROWSER") == "1",
    "Explicit isolated browser test environment required",
)
class BrowserIntegrationTests(unittest.TestCase):
    def test_cached_scripts_runtime_dom_and_blocked_egress(self):
        body = b"""<html><meta name="generator" content="WordPress 6.7.1"><script src="https://cdn.jsdelivr.net/library.js"></script>
<script>window.React={version:'18.3.1'};document.addEventListener('DOMContentLoaded',()=>{document.body.setAttribute('ng-version','19.0.2');fetch('https://outside.test/blocked?secret=value').catch(()=>{});});</script><body></body></html>"""
        scripts = [
            {
                "url": "https://cdn.jsdelivr.net/library.js",
                "body_b64": base64.b64encode(
                    b'/*! jQuery v3.7.1 | (c) OpenJS Foundation */\nwindow.jQuery={fn:{jquery:"3.7.1"}};'
                ).decode(),
            }
        ]
        req = request(scripts=scripts)
        rendered = _render_browser(req, body, 15)
        self.assertNotIn("error", rendered, rendered)
        self.assertEqual(rendered["runtime"]["playwright"], "1.65.1")
        self.assertIn("https://outside.test/blocked", rendered["blocked_resources"])
        self.assertNotIn("secret", json.dumps(rendered["blocked_resources"]))
        tools = run_detectors(req, rendered["html"], rendered["observations"], 15)
        found = {x["name"]: x for x in normalize_technologies(tools, True)}
        for name, version in {
            "WordPress": "6.7.1",
            "React": "18.3.1",
            "Angular": "19.0.2",
            "jQuery": "3.7.1",
        }.items():
            self.assertEqual(found[name]["version"], version)
        self.assertEqual(set(found["jQuery"]["sources"]), {"enthec", "retirejs"})

    @unittest.skipUnless(
        os.environ.get("STOOLS_TEST_NAMESPACE") == "1", "Linux user namespace required"
    )
    def test_complete_replay_process_inside_network_namespace(self):
        headers = Message()
        headers["Content-Type"] = "text/html"
        result = run_replay(
            {
                "body": b'<meta name="generator" content="WordPress 6.7.1"><script>window.React={version:"18.3.1"}</script>',
                "headers": headers,
                "_adaptive": True,
                "_original_url": "https://example.test/",
            },
            Settings(
                request=Config(),
                enable_httpx=False,
                enable_whatweb=False,
                tool_timeout_seconds=15,
            ),
        )
        self.assertNotIn("error", result, result)
        self.assertFalse(any(x.get("error") for x in result["tools"].values()), result)
        names = {x["name"] for x in normalize_technologies(result["tools"], True)}
        self.assertTrue({"WordPress", "React"} <= names)
