"""Run installed fingerprint tools against one cached response without network egress.

This program must be started inside a fresh Linux user/network namespace.
It accepts a JSON request on stdin and writes one small JSON result to stdout.
"""

import base64
import json
import os
import subprocess
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

from detector_bridge import ROOT, run_detectors
from browser_broker import request_resource

MAX_INPUT_BYTES = 150 * 1024 * 1024
MAX_TOOL_OUTPUT_BYTES = 512 * 1024
MAX_RESPONSE_BYTES = 512 * 1024
SKIP_PLUGINS = {
    "Cookies",
    "Country",
    "Email",
    "HTML5",
    "HTTPServer",
    "HttpOnly",
    "IP",
    "MetaGenerator",
    "Open-Graph-Protocol",
    "Script",
    "Strict-Transport-Security",
    "Title",
    "UncommonHeaders",
    "X-Frame-Options",
    "X-XSS-Protection",
}
HOP_HEADERS = {
    "connection",
    "content-encoding",
    "content-length",
    "location",
    "transfer-encoding",
}


def _limited_run(command, timeout, env, output_path=None):
    with tempfile.TemporaryFile() as stdout:
        process = subprocess.Popen(
            command, stdout=stdout, stderr=subprocess.DEVNULL, env=env
        )
        try:
            code = process.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()
            return {"error": "timeout"}
        stdout.seek(0)
        out = stdout.read(MAX_TOOL_OUTPUT_BYTES + 1)
        if len(out) > MAX_TOOL_OUTPUT_BYTES:
            return {"error": "output_limit"}
        if code:
            return {"error": "exit_code", "exit_code": code}
        if output_path is not None:
            if (
                not output_path.exists()
                or output_path.stat().st_size > MAX_TOOL_OUTPUT_BYTES
            ):
                return {"error": "output_missing_or_large"}
            out = output_path.read_bytes()
        try:
            return {"data": out.decode("utf-8")}
        except UnicodeDecodeError:
            return {"error": "invalid_utf8"}


def _clean_env(home):
    env = {
        key: value
        for key, value in os.environ.items()
        if not key.lower().endswith("_proxy")
    }
    env["HOME"] = home
    env["XDG_CONFIG_HOME"] = home
    env["NO_PROXY"] = "127.0.0.1,localhost"
    env["no_proxy"] = env["NO_PROXY"]
    return env


def _parse_httpx(payload):
    try:
        rows = [
            json.loads(line) for line in payload.splitlines() if line.startswith("{")
        ]
    except (ValueError, TypeError):
        return {"error": "invalid_json"}
    if len(rows) != 1 or not isinstance(rows[0], dict):
        return {"error": "unexpected_record_count"}
    row = rows[0]
    tech = row.get("tech") or []
    if not isinstance(tech, list):
        return {"error": "invalid_technologies"}
    return {
        "technologies": [item[:120] for item in tech if isinstance(item, str)][:100],
        "title": row.get("title") if isinstance(row.get("title"), str) else None,
        "server": row.get("webserver")
        if isinstance(row.get("webserver"), str)
        else None,
        "status_code": row.get("status_code"),
    }


def _parse_whatweb(payload):
    try:
        rows = json.loads(payload)
    except ValueError:
        return {"error": "invalid_json"}
    if not isinstance(rows, list) or len(rows) != 1 or not isinstance(rows[0], dict):
        return {"error": "unexpected_record_count"}
    plugins = rows[0].get("plugins") or {}
    if not isinstance(plugins, dict):
        return {"error": "invalid_plugins"}
    technologies = []
    for name, details in plugins.items():
        if not isinstance(name, str) or name in SKIP_PLUGINS:
            continue
        versions = details.get("version") if isinstance(details, dict) else None
        version = versions[0] if isinstance(versions, list) and versions else None
        technologies.append(
            {
                "name": name[:120],
                "version": version[:80] if isinstance(version, str) else None,
            }
        )
    return {
        "technologies": technologies[:100],
        "status_code": rows[0].get("http_status"),
    }


def _run_httpx(url, timeout, env, handler, binary):
    handler.hits = 0
    output = _limited_run(
        [
            binary,
            "-u",
            url,
            "-sc",
            "-title",
            "-td",
            "-server",
            "-json",
            "-silent",
            "-duc",
            "-nfs",
            "-retries",
            "0",
            "-t",
            "1",
            "-timeout",
            str(timeout),
        ],
        timeout + 5,
        env,
    )
    result = _parse_httpx(output["data"]) if "data" in output else output
    if handler.hits != 1:
        result = {"error": "unexpected_replay_requests"}
    return result, handler.hits


def _run_whatweb(url, timeout, env, handler, binary, home, label):
    handler.hits = 0
    log_path = Path(home) / f"whatweb_{label}.json"
    output = _limited_run(
        [
            binary,
            url,
            "--aggression=1",
            "--max-threads=1",
            "--follow-redirect=never",
            "--wait=1",
            "--colour=never",
            f"--log-json={log_path}",
        ],
        timeout + 5,
        env,
        log_path,
    )
    result = _parse_whatweb(output["data"]) if "data" in output else output
    if handler.hits != 1:
        result = {"error": "unexpected_replay_requests"}
    return result, handler.hits


def _render_browser(request, body, timeout):
    original_url = request.get("original_url")
    if not isinstance(original_url, str) or urlsplit(original_url).scheme not in (
        "http",
        "https",
    ):
        return {"error": "invalid_original_url"}
    try:
        from playwright.sync_api import TimeoutError as PlaywrightTimeoutError
        from playwright.sync_api import sync_playwright
    except ImportError:
        return {"error": "playwright_unavailable"}
    resources = {original_url: (body, "text/html")}
    resource_headers = {}
    for item in request.get("scripts", [])[:12]:
        if not isinstance(item, dict) or not isinstance(item.get("url"), str):
            continue
        try:
            script = base64.b64decode(item["body_b64"], validate=True)
        except (KeyError, ValueError):
            continue
        if len(script) <= 5 * 1024 * 1024:
            resources[item["url"]] = (script, "application/javascript")
            resource_headers[item["url"]] = item.get("headers", {})

    blocked_resources = set()
    fetched_scripts, loaded_resources = [], []

    def route_request(route):
        method = route.request.method
        resource = resources.get(route.request.url)
        if (resource is None and method == "GET" and request.get("network_broker")
                and route.request.resource_type in ("script", "stylesheet", "xhr", "fetch")):
            reply = request_resource({"url": route.request.url, "method": method,
                                      "resource_type": route.request.resource_type})
            if not reply.get("error") and reply.get("status") == 200:
                payload = base64.b64decode(reply.get("body_b64", ""), validate=True)
                content_type = reply.get("content_type", "application/octet-stream")
                if len(payload) <= 5 * 1024 * 1024:
                    resource = (payload, content_type)
                    resources[route.request.url] = resource
                    resource_headers[route.request.url] = reply.get("headers", {})
                    parts = urlsplit(route.request.url)
                    clean_url = parts._replace(query="", fragment="", netloc=parts.netloc).geturl()
                    loaded_resources.append({"url": clean_url, "type": route.request.resource_type, "status": 200})
                    if route.request.resource_type == "script":
                        fetched_scripts.append({"url": route.request.url, "body_b64": reply["body_b64"]})
        if method not in ("GET", "HEAD") or resource is None:
            if len(blocked_resources) < 200:
                parts = urlsplit(route.request.url)
                blocked_resources.add(
                    parts._replace(
                        query="", fragment="", netloc=parts.hostname or ""
                    ).geturl()
                )
            route.abort()
            return
        payload, content_type = resource
        route.fulfill(
            status=200,
            body=b"" if method == "HEAD" else payload,
            content_type=content_type,
            headers=resource_headers.get(route.request.url, {}),
        )

    try:
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(
                headless=True,
                args=["--no-sandbox", "--disable-background-networking"],
                timeout=timeout * 1000,
            )
            try:
                context = browser.new_context(
                    service_workers="block", accept_downloads=False
                )
                context.route("**/*", route_request)
                context.route_web_socket("**/*", lambda websocket: websocket.close())
                page = context.new_page()
                page.goto(
                    original_url, wait_until="domcontentloaded", timeout=(40 if request.get("network_broker") else timeout) * 1000
                )
                observations_timeout = False
                try:
                    page.wait_for_load_state(
                        "networkidle", timeout=min(timeout * 1000, 3000)
                    )
                except PlaywrightTimeoutError:
                    observations_timeout = True
                observations = {}
                if request.get("enthec"):
                    technologies = json.loads(
                        (ROOT / "enthec-technologies.json").read_text()
                    )["technologies"]
                    probes = {
                        name: {
                            key: value
                            for key, value in rule.items()
                            if key in ("js", "dom")
                        }
                        for name, rule in technologies.items()
                        if rule.get("js") or rule.get("dom")
                    }
                    observations = page.evaluate(
                        (ROOT / "browser_probes.js").read_text(), probes
                    )
                from importlib.metadata import version

                runtime = {
                    "playwright": version("playwright"),
                    "chromium": browser.version,
                    "settle_timeout": observations_timeout,
                }
                links = page.locator("a[href]").evaluate_all("nodes => nodes.slice(0, 500).map(n => n.href)")
                html = page.content()
                title = page.title()[:200]
                context.close()
            finally:
                browser.close()
        encoded = html.encode("utf-8")
        if len(encoded) > 5 * 1024 * 1024:
            return {"error": "dom_limit"}
        return {
            "html": encoded,
            "title": title,
            "observations": observations,
            "runtime": runtime,
            "blocked_resources": sorted(blocked_resources),
            "scripts": fetched_scripts,
            "loaded_resources": loaded_resources,
            "links": links,
        }
    except Exception as exc:  # noqa: BLE001 - optional browser failures become partial results
        return {"error": "browser_" + type(exc).__name__}


def main():
    try:
        raw = sys.stdin.buffer.readline(MAX_INPUT_BYTES + 1)
        if len(raw) > MAX_INPUT_BYTES:
            raise ValueError("input_limit")
        request = json.loads(raw)
        body = base64.b64decode(request["body_b64"], validate=True)
        headers = request["headers"]
        if len(body) > 5 * 1024 * 1024 or not isinstance(headers, list):
            raise ValueError("invalid_response")
        timeout = min(max(int(request.get("tool_timeout_seconds", 10)), 1), 30)
        subprocess.run(
            ["ip", "link", "set", "lo", "up"],
            check=True,
            capture_output=True,
            timeout=3,
        )
    except (
        OSError,
        ValueError,
        KeyError,
        TypeError,
        subprocess.SubprocessError,
    ) as exc:
        print(json.dumps({"error": type(exc).__name__}))
        return 2

    class ReplayHandler(BaseHTTPRequestHandler):
        hits = 0
        cached_body = body

        def do_GET(self):
            ReplayHandler.hits += 1
            if ReplayHandler.hits > 1 or self.path != "/":
                self.send_error(429)
                return
            self.send_response_only(200)
            for name, value in headers[:100]:
                if (
                    isinstance(name, str)
                    and isinstance(value, str)
                    and name.lower() not in HOP_HEADERS
                    and "\n" not in value
                    and "\r" not in value
                    and len(value) <= 4096
                ):
                    self.send_header(name, value)
            self.send_header("Content-Length", str(len(ReplayHandler.cached_body)))
            self.end_headers()
            self.wfile.write(ReplayHandler.cached_body)

        def log_message(self, *_):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), ReplayHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    url = f"http://127.0.0.1:{server.server_port}/"
    result = {"tools": {}, "replay_requests": {}}
    detector_body = body
    observations = None
    try:
        with tempfile.TemporaryDirectory() as home:
            env = _clean_env(home)
            for name, enabled in (
                ("httpx", request.get("httpx")),
                ("whatweb", request.get("whatweb")),
            ):
                if not enabled:
                    continue
                if name == "httpx":
                    tool_result, hits = _run_httpx(
                        url,
                        timeout,
                        env,
                        ReplayHandler,
                        request.get("httpx_binary", "httpx-toolkit"),
                    )
                else:
                    tool_result, hits = _run_whatweb(
                        url,
                        timeout,
                        env,
                        ReplayHandler,
                        request.get("whatweb_binary", "whatweb"),
                        home,
                        "static",
                    )
                result["tools"][name] = tool_result
                result["replay_requests"][name] = hits
            if request.get("browser"):
                rendered = _render_browser(request, body, timeout)
                if "html" not in rendered:
                    result["tools"]["browser"] = rendered
                else:
                    ReplayHandler.cached_body = rendered["html"]
                    detector_body = rendered["html"]
                    observations = rendered.get("observations")
                    request["scripts"] = request.get("scripts", []) + rendered.get("scripts", [])
                    result["page_links"] = rendered.get("links", [])
                    result["tools"]["browser"] = {
                        "status": "completed",
                        "title": rendered["title"],
                        "runtime": rendered["runtime"],
                        "blocked_resources": rendered["blocked_resources"],
                        "loaded_resources": rendered.get("loaded_resources", []),
                        "observations_truncated": bool(
                            (observations or {}).get("truncated")
                        ),
                    }
                    for name in ("httpx", "whatweb"):
                        if not request.get("enable_" + name, True):
                            continue
                        if name == "httpx":
                            tool_result, hits = _run_httpx(
                                url,
                                timeout,
                                env,
                                ReplayHandler,
                                request.get("httpx_binary", "httpx-toolkit"),
                            )
                        else:
                            tool_result, hits = _run_whatweb(
                                url,
                                timeout,
                                env,
                                ReplayHandler,
                                request.get("whatweb_binary", "whatweb"),
                                home,
                                "dom",
                            )
                        result["tools"][name + "_dom"] = tool_result
                        result["replay_requests"][name + "_dom"] = hits
            result["tools"].update(
                run_detectors(request, detector_body, observations, timeout)
            )
    except OSError as exc:
        result["error"] = type(exc).__name__
    finally:
        server.shutdown()
        server.server_close()
    payload = json.dumps(result, ensure_ascii=False)
    if len(payload) > MAX_RESPONSE_BYTES:
        print(json.dumps({"error": "output_limit"}))
        return 2
    print(payload)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
