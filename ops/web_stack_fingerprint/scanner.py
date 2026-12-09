"""Bounded Python orchestrator for installed web fingerprinting tools."""

import argparse
import base64
import ipaddress
import json
import os
import re
import shutil
import signal
import socket
import subprocess
import sys
import time
import uuid
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch
from urllib.parse import urljoin, urlsplit, urlunsplit

from browser_broker import exchange
from page_discovery import action_url, page_links
from web_resources import source_map_url, source_map_versions

from fingerprint import (
    REDIRECT_STATUSES,
    Budget,
    Config,
    PageParser,
    allowed_redirect,
    public_url,
    same_origin,
    valid_url,
)

MAX_REPLAY_OUTPUT_BYTES = 512 * 1024
STOP_REQUESTED = False
ACTIVE_REPLAY_PROCESS = None
INFERRED_DATABASES = {"mysql", "mariadb", "postgresql", "sqlite", "mongodb", "redis"}
CATEGORIES = {
    "nginx": "web_server",
    "apache": "web_server",
    "apache http server": "web_server",
    "iis": "web_server",
    "cloudflare": "cdn",
    "wordpress": "cms",
    "drupal": "cms",
    "joomla": "cms",
    "ghost": "cms",
    "moodle": "cms",
    "mediawiki": "cms",
    "nextcloud": "application_server",
    "owncloud": "application_server",
    "magento": "e_commerce",
    "shopify": "e_commerce",
    "php": "backend_language",
    "python": "backend_language",
    "asp.net": "backend_framework",
    "react": "frontend_framework",
    "vue.js": "frontend_framework",
    "vue": "frontend_framework",
    "angular": "frontend_framework",
    "next.js": "frontend_framework",
    "jquery": "javascript_library",
    "mysql": "database",
    "mariadb": "database",
    "postgresql": "database",
    "sqlite": "database",
    "mongodb": "database",
    "redis": "database",
    "hsts": "security_policy",
}


def utc_now():
    return datetime.now(timezone.utc).isoformat()


@dataclass(frozen=True)
class Settings:
    request: Config
    max_bytes_per_target: int = 100 * 1024 * 1024
    max_duration_per_site: float = 120
    max_pages_per_target: int = 5
    max_source_maps: int = 2
    allowed_cidrs: tuple[str, ...] = ()
    tool_timeout_seconds: int = 10
    httpx_binary: str = "httpx-toolkit"
    whatweb_binary: str = "whatweb"
    enable_httpx: bool = True
    enable_whatweb: bool = True
    enable_browser: bool = True
    enable_retirejs: bool = True
    enable_enthec: bool = True
    allowed_script_hosts: tuple[str, ...] = (
        "cdn.jsdelivr.net",
        "cdnjs.cloudflare.com",
        "code.jquery.com",
        "ajax.googleapis.com",
        "unpkg.com",
    )

    def __post_init__(self):
        if type(self.max_pages_per_target) is not int or not 1 <= self.max_pages_per_target <= 5:
            raise ValueError("max_pages_per_target must be between 1 and 5")
        if type(self.max_source_maps) is not int or not 0 <= self.max_source_maps <= 2:
            raise ValueError("max_source_maps must be between 0 and 2")
        if type(self.max_bytes_per_target) is not int or self.max_bytes_per_target < 1 or self.max_duration_per_site <= 0:
            raise ValueError("byte and duration limits must be positive")
        if not 1 <= self.tool_timeout_seconds <= 30:
            raise ValueError("tool_timeout_seconds must be between 1 and 30")
        if len(self.allowed_script_hosts) > 32 or any(
            not re.fullmatch(r"[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?", host)
            for host in self.allowed_script_hosts
        ):
            raise ValueError(
                "allowed_script_hosts must contain at most 32 exact hostnames"
            )
        for cidr in self.allowed_cidrs:
            ipaddress.ip_network(cidr, strict=False)


def default_settings():
    return Settings(
        request=Config(
            max_sites=100,
            max_total_requests=3000,
            max_requests_per_site=30,
            max_redirects=2,
            max_script_fetches=12,
            max_body_bytes=5 * 1024 * 1024,
            max_script_bytes=5 * 1024 * 1024,
            timeout_seconds=10,
            min_interval_seconds=1,
        )
    )


def load_settings(path=None, max_requests=None, timeout=None):
    defaults = default_settings()
    data = {}
    if path:
        try:
            import yaml
        except ImportError as exc:
            raise ValueError("PyYAML is required for --config") from exc
        data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        if not isinstance(data, dict):
            raise ValueError("configuration must be a mapping")
    scan = data.get("scan", {})
    tools = data.get("tools", {})
    scope = data.get("scope", {})
    browser = data.get("browser", {})
    if not all(isinstance(item, dict) for item in (scan, tools, scope, browser)):
        raise ValueError("scan, tools, scope and browser must be mappings")
    limits = {
        "max_sites": (scan.get("max_sites", 100), 100),
        "max_total_requests": (scan.get("max_total_requests", 3000), 3000),
        "max_requests_per_target": (scan.get("max_requests_per_target", 30), 30),
        "max_redirects": (scan.get("max_redirects", 2), 2),
        "max_script_fetches": (scan.get("max_script_fetches", 12), 12),
        "max_html_bytes": (
            scan.get("max_html_bytes", 5 * 1024 * 1024),
            5 * 1024 * 1024,
        ),
        "max_js_bytes": (scan.get("max_js_bytes", 5 * 1024 * 1024), 5 * 1024 * 1024),
        "max_bytes_per_target": (
            scan.get("max_bytes_per_target", scan.get("max_total_bytes", defaults.max_bytes_per_target)),
            100 * 1024 * 1024,
        ),
        "max_duration_per_target": (scan.get("max_duration_per_target", 120), 120),
        "timeout": (scan.get("timeout", 10), 10),
    }
    for name, (value, safe_max) in limits.items():
        if (
            not isinstance(value, (int, float))
            or isinstance(value, bool)
            or value > safe_max
            or value < 0
        ):
            raise ValueError(f"{name} exceeds safe profile or is invalid")
    rate = scan.get("requests_per_second", 1)
    if (
        not isinstance(rate, (int, float))
        or isinstance(rate, bool)
        or not 0 < rate <= 1
    ):
        raise ValueError("requests_per_second must be between 0 and 1")
    if max_requests is not None and (
        max_requests < 1 or max_requests > limits["max_total_requests"][0]
    ):
        raise ValueError("--max-requests cannot increase the configured budget")
    if timeout is not None and (timeout <= 0 or timeout > limits["timeout"][0]):
        raise ValueError("--timeout cannot increase the configured timeout")
    request = Config(
        max_sites=limits["max_sites"][0],
        max_total_requests=(
            max_requests
            if max_requests is not None
            else limits["max_total_requests"][0]
        ),
        max_requests_per_site=scan.get(
            "max_requests_per_target", defaults.request.max_requests_per_site
        ),
        max_redirects=scan.get("max_redirects", defaults.request.max_redirects),
        max_script_fetches=limits["max_script_fetches"][0],
        max_body_bytes=scan.get("max_html_bytes", defaults.request.max_body_bytes),
        max_script_bytes=scan.get("max_js_bytes", defaults.request.max_script_bytes),
        timeout_seconds=timeout if timeout is not None else limits["timeout"][0],
        min_interval_seconds=1 / rate,
        max_url_length=defaults.request.max_url_length,
    )
    return Settings(
        request=request,
        max_bytes_per_target=limits["max_bytes_per_target"][0],
        max_pages_per_target=scan.get("max_pages_per_target", defaults.max_pages_per_target),
        max_source_maps=scan.get("max_source_maps", defaults.max_source_maps),
        max_duration_per_site=scan.get(
            "max_duration_per_target", defaults.max_duration_per_site
        ),
        allowed_cidrs=tuple(scope.get("allowed_cidrs", ())),
        tool_timeout_seconds=tools.get(
            "timeout_seconds", defaults.tool_timeout_seconds
        ),
        httpx_binary=tools.get("httpx_binary", defaults.httpx_binary),
        whatweb_binary=tools.get("whatweb_binary", defaults.whatweb_binary),
        enable_httpx=tools.get("httpx", True),
        enable_whatweb=tools.get("whatweb", True),
        enable_browser=browser.get("enabled", True),
        enable_retirejs=tools.get("retirejs", True),
        enable_enthec=tools.get("enthec", True),
        allowed_script_hosts=tuple(
            scope.get("allowed_script_hosts", defaults.allowed_script_hosts)
        ),
    )


def _permitted_ip(address, networks):
    ip = ipaddress.ip_address(address)
    return ip.is_global or any(ip in network for network in networks)


def _scope_host(url):
    try:
        return (urlsplit(url).hostname or "").rstrip(".").lower().encode("idna").decode("ascii")
    except (ValueError, UnicodeError):
        return ""


def _allowed_scan_redirect(url, target, scope_hosts=()):
    if not valid_url(url, 4096) or not valid_url(target, 4096):
        return False
    if allowed_redirect(url, target):
        return True
    first, second = urlsplit(url), urlsplit(target)
    first_host, second_host = _scope_host(url), _scope_host(target)
    if second_host not in scope_hosts:
        if first_host.startswith("www.") and first_host[4:] == second_host:
            base_host = second_host
        elif second_host.startswith("www.") and second_host[4:] == first_host:
            base_host = first_host
        else:
            return False
        if not base_host or base_host.startswith("www."):
            return False
        try:
            ipaddress.ip_address(base_host)
        except ValueError:
            pass
        else:
            return False
    first_port = first.port or (443 if first.scheme == "https" else 80)
    second_port = second.port or (443 if second.scheme == "https" else 80)
    return (first.scheme == second.scheme and first_port == second_port) or (
        first.scheme == "http" and second.scheme == "https"
        and first_port == 80 and second_port == 443
    )


def _scoped_get(url, budget, site_requests, settings, byte_limit=None):
    parsed = urlsplit(url)
    host = parsed.hostname
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    original_getaddrinfo = socket.getaddrinfo
    try:
        answers = original_getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except (OSError, ValueError):
        return {"error": "dns_error"}
    networks = [
        ipaddress.ip_network(item, strict=False) for item in settings.allowed_cidrs
    ]
    allowed = [
        answer[4][0] for answer in answers if _permitted_ip(answer[4][0], networks)
    ]
    if not allowed:
        return {"error": "destination_out_of_scope"}
    pinned_ip = allowed[0]

    def pinned_getaddrinfo(query_host, query_port, *args, **kwargs):
        if str(query_host).lower() == host.lower():
            return original_getaddrinfo(pinned_ip, query_port, *args, **kwargs)
        return original_getaddrinfo(query_host, query_port, *args, **kwargs)

    with patch("socket.getaddrinfo", side_effect=pinned_getaddrinfo):
        return budget.get(
            url, site_requests, byte_limit or settings.request.max_body_bytes
        )


def _tool_environment():
    if not sys.platform.startswith("linux") or not all(
        shutil.which(tool) for tool in ("unshare", "ip")
    ):
        return False
    try:
        return (
            subprocess.run(
                ["unshare", "-Urn", sys.executable, "-c", "pass"],
                capture_output=True,
                timeout=3,
                check=False,
            ).returncode
            == 0
        )
    except (OSError, subprocess.TimeoutExpired):
        return False


def _tool_version(binary, flag, pattern):
    resolved = shutil.which(binary)
    if not resolved:
        return {"path": None, "version": None, "compatible": False}
    try:
        completed = subprocess.run(
            [resolved, flag], capture_output=True, timeout=3, check=False
        )
        output = (completed.stdout + completed.stderr)[:8192].decode("utf-8", "replace")
        match = re.search(pattern, output, re.IGNORECASE)
        return {
            "path": resolved,
            "version": match.group(1) if match else None,
            "compatible": completed.returncode == 0 and match is not None,
        }
    except (OSError, subprocess.TimeoutExpired):
        return {"path": resolved, "version": None, "compatible": False}


def run_replay(response, settings):
    global ACTIVE_REPLAY_PROCESS
    if not _tool_environment():
        return {"error": "network_namespace_unavailable", "tools": {}}
    adaptive = response.get("_adaptive", False)
    request = {
        "body_b64": base64.b64encode(response["body"]).decode("ascii"),
        "headers": [[name, value] for name, value in response["headers"].items()],
        "tool_timeout_seconds": settings.tool_timeout_seconds,
        "httpx_binary": settings.httpx_binary,
        "whatweb_binary": settings.whatweb_binary,
        "httpx": not adaptive
        and settings.enable_httpx
        and shutil.which(settings.httpx_binary) is not None,
        "whatweb": not adaptive
        and settings.enable_whatweb
        and shutil.which(settings.whatweb_binary) is not None,
        "browser": adaptive and settings.enable_browser,
        "enable_httpx": settings.enable_httpx,
        "enable_whatweb": settings.enable_whatweb,
        "retirejs": adaptive and settings.enable_retirejs,
        "enthec": settings.enable_enthec,
        "original_url": response.get("_original_url"),
        "scripts": response.get("_scripts", []),
        "network_broker": adaptive and callable(response.get("_fetch_resource")),
    }
    input_data = json.dumps(request).encode("utf-8")
    command = [
        "unshare",
        "-Urn",
        sys.executable,
        str(Path(__file__).with_name("replay_runner.py")),
    ]
    try:
        process = subprocess.Popen(
            command,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
        ACTIVE_REPLAY_PROCESS = process
        try:
            if request["network_broker"]:
                return exchange(process, request, response["_fetch_resource"],
                                min(settings.max_duration_per_site, 4 * settings.tool_timeout_seconds + 40),
                                MAX_REPLAY_OUTPUT_BYTES)
            output, _ = process.communicate(
                input=input_data, timeout=4 * settings.tool_timeout_seconds + 20
            )
        except subprocess.TimeoutExpired:
            os.killpg(process.pid, signal.SIGKILL)
            process.communicate()
            return {"error": "replay_timeout", "tools": {}}
        finally:
            ACTIVE_REPLAY_PROCESS = None
        if len(output) > MAX_REPLAY_OUTPUT_BYTES or process.returncode:
            return {"error": "replay_failed", "tools": {}}
        result = json.loads(output)
        if not isinstance(result, dict):
            return {"error": "invalid_replay_json", "tools": {}}
        for name in ("httpx", "whatweb"):
            if (
                not adaptive
                and settings.__dict__["enable_" + name]
                and not request[name]
            ):
                result.setdefault("tools", {})[name] = {"error": "tool_unavailable"}
        return result
    except (OSError, subprocess.TimeoutExpired, ValueError):
        return {"error": "replay_failed", "tools": {}}


def _split_technology(raw):
    if ":" in raw:
        name, version = raw.rsplit(":", 1)
        if re.fullmatch(r"[0-9][A-Za-z0-9._+-]{0,79}", version):
            return name, version
    return raw, None


def normalize_technologies(tool_results, transport_verified, page_url=None):
    found = {}
    sources = []
    for source in ("httpx", "httpx_dom"):
        result = tool_results.get(source, {})
        for raw in result.get("technologies", []) if isinstance(result, dict) else []:
            if isinstance(raw, str):
                name, version = _split_technology(raw)
                sources.append((name, version, source))
    for source in ("whatweb", "whatweb_dom"):
        result = tool_results.get(source, {})
        for item in result.get("technologies", []) if isinstance(result, dict) else []:
            if isinstance(item, dict) and isinstance(item.get("name"), str):
                sources.append((item["name"], item.get("version"), source))
    details = {}
    category_map = {
        "CMS": "cms",
        "Web servers": "web_server",
        "Programming languages": "backend_language",
        "CDN": "cdn",
        "JavaScript libraries": "javascript_library",
        "JavaScript frameworks": "frontend_framework",
        "Web frameworks": "backend_framework",
        "Ecommerce": "e_commerce",
        "Databases": "database",
    }
    for source in ("enthec", "retirejs", "source_map"):
        result = tool_results.get(source, {})
        for detected in (
            result.get("technologies", []) if isinstance(result, dict) else []
        ):
            if not isinstance(detected, dict) or not isinstance(
                detected.get("name"), str
            ):
                continue
            name = detected["name"]
            if detected.get("inferred") and (
                name.casefold() in INFERRED_DATABASES
                or "Databases" in detected.get("categories", [])
            ):
                continue
            detail_key = (name.strip().casefold(), source)
            if detail_key in details:
                previous = details[detail_key]
                details[detail_key] = {
                    **previous,
                    "evidence": previous.get("evidence", [])
                    + detected.get("evidence", []),
                    "inferred": bool(previous.get("inferred"))
                    and bool(detected.get("inferred")),
                    "categories": list(
                        dict.fromkeys(
                            previous.get("categories", [])
                            + detected.get("categories", [])
                        )
                    ),
                }
            else:
                details[detail_key] = detected
            for version in dict.fromkeys(
                [detected.get("version"), *detected.get("versions", [])]
            ):
                sources.append((name, version, source))
    for name, version, source in sources:
        key = name.strip().casefold()
        if not key or len(key) > 120:
            continue
        if key in INFERRED_DATABASES and source.startswith("httpx"):
            continue
        item = found.setdefault(
            key,
            {
                "id": re.sub(r"[^a-z0-9]+", "-", key).strip("-"),
                "name": name.strip(),
                "category": CATEGORIES.get(key, "unknown"),
                "version": None,
                "version_confidence": None,
                "confidence_score": 65,
                "confidence_level": "medium",
                "sources": [],
                "evidence": [],
                "version_conflicts": [],
                "versions": [],
                "version_observations": [],
            },
        )
        detail = details.get((key, source), {})
        if detail:
            if item["category"] == "unknown":
                item["category"] = next(
                    (
                        category_map[c]
                        for c in detail.get("categories", [])
                        if c in category_map
                    ),
                    re.sub(
                        r"[^a-z0-9]+",
                        "_",
                        detail.get("categories", ["unknown"])[0].lower(),
                    ).strip("_")
                    if detail.get("categories")
                    else "unknown",
                )
            item["categories"] = list(
                dict.fromkeys(item.get("categories", []) + detail.get("categories", []))
            )
            item["inferred"] = bool(detail.get("inferred")) and item.get(
                "inferred", not item["sources"]
            )
            for evidence in detail.get("evidence", [])[:20]:
                evidence = {**evidence, "transport_verified": transport_verified}
                if evidence not in item["evidence"]:
                    item["evidence"].append(evidence)
        if source not in item["sources"]:
            item["sources"].append(source)
            if not detail:
                item["evidence"].append(
                    {
                        "type": "tool_match",
                        "source": source,
                        "signal": "technology_reported_without_exact_rule",
                        "transport_verified": transport_verified,
                    }
                )
        if isinstance(version, str) and version and len(version) <= 80:
            if version not in item["versions"]:
                item["versions"].append(version)
            if item["version"] is None:
                item["version"] = version
                item["version_confidence"] = 60
            proofs = [e for e in detail.get("evidence", []) if e.get("version") == version]
            for proof in proofs or [{}]:
                observation = {"version": version, "source": source, "page": page_url,
                    "resource": proof.get("resource") or page_url,
                    "kind": proof.get("kind") or "page_signature"}
                if proof.get("map"):
                    observation["map"] = proof["map"]
                if observation not in item["version_observations"]:
                    item["version_observations"].append(observation)
        if source.startswith("whatweb"):
            item["confidence_score"] = max(item["confidence_score"], 70)
            item["confidence_level"] = "medium"
    for item in found.values():
        resources = {}
        for observation in item["version_observations"]:
            resources.setdefault(observation["resource"], set()).add(observation["version"])
        conflicts = set().union(*(versions for versions in resources.values() if len(versions) > 1)) if resources else set()
        item["versions"].sort()
        item["version_conflicts"] = sorted(conflicts - {item["version"]})
        if item["version_conflicts"]:
            item["version_confidence"] = 25
    return sorted(
        found.values(), key=lambda item: (item["category"], item["name"].casefold())
    )


def _unknown_components(technologies):
    categories = {item["category"] for item in technologies}
    return [
        name
        for name in (
            "cms",
            "application_server",
            "backend_language",
            "backend_framework",
            "database",
        )
        if name not in categories
    ]


def _download_scripts(html, page_url, budget, site, settings, total_bytes):
    parser = PageParser()
    parser.feed(html)
    scripts = []
    seen = set()
    attempted = 0
    halted = False
    for src in parser.scripts[:1000]:
        if attempted >= settings.request.max_script_fetches:
            site["resource_requests"].append({"skipped": "script_count_limit"})
            break
        script_url = urljoin(page_url, src)
        if script_url in seen or not valid_url(
            script_url, settings.request.max_url_length
        ):
            continue
        seen.add(script_url)
        origin = urlsplit(script_url)
        if not same_origin(page_url, script_url) and not (
            origin.scheme == "https"
            and origin.hostname in settings.allowed_script_hosts
            and origin.port in (None, 443)
        ):
            if len(site["resource_requests"]) < 200:
                site["resource_requests"].append(
                    {
                        "url": public_url(script_url),
                        "skipped": "script_host_not_allowed",
                    }
                )
            continue
        remaining = settings.max_bytes_per_target - site["scan_metrics"]["bytes_downloaded"]
        if remaining <= 0:
            site["errors"].append("site_byte_limit")
            halted = True
            break
        attempted += 1
        before = budget.total
        script = _scoped_get(
            script_url,
            budget,
            site["scan_metrics"]["http_requests"],
            settings,
            min(settings.request.max_script_bytes, remaining),
        )
        site["scan_metrics"]["http_requests"] += budget.total - before
        script_bytes = len(script.get("body", b""))
        total_bytes += script_bytes
        site["scan_metrics"]["bytes_downloaded"] += script_bytes
        site["resource_requests"].append(
            {
                "url": public_url(script_url),
                "status_code": script.get("status"),
                "error": script.get("error"),
                "tls": script.get("tls"),
            }
        )
        if script.get("error") == "request_budget_exhausted" or script.get(
            "status"
        ) in (429, 503):
            site["errors"].append("js_budget_or_rate_stop")
            halted = True
            break
        if script.get("error") == "body_limit_exceeded":
            site["errors"].append("site_byte_limit" if remaining <= settings.request.max_script_bytes
                                  else "script_body_limit_exceeded")
            halted = True
            if remaining <= settings.request.max_script_bytes:
                break
        if site["scan_metrics"]["bytes_downloaded"] > settings.max_bytes_per_target:
            site["errors"].append("site_byte_limit")
            halted = True
            break
        if script.get("status") != 200 or "body" not in script:
            continue
        kind = script["headers"].get_content_type()
        if kind not in (
            "application/javascript",
            "text/javascript",
            "application/x-javascript",
            "text/plain",
        ):
            continue
        scripts.append(
            {
                "url": script_url,
                "body_b64": base64.b64encode(script["body"]).decode("ascii"),
                "source_map": script["headers"].get("SourceMap") or script["headers"].get("X-SourceMap"),
                "headers": {k: v for k, v in script["headers"].items() if k.lower() in
                            ("access-control-allow-origin", "access-control-allow-credentials", "access-control-expose-headers")},
            }
        )
    return scripts, total_bytes, halted


def _resource_fetcher(page_url, budget, site, settings, scope_hosts, started, scripts):
    cache = {item["url"]: {**item, "status": 200, "content_type": "application/javascript"} for item in scripts}

    def fetch(request):
        url = request.get("url")
        kind = request.get("resource_type")
        if (request.get("method") != "GET" or kind not in ("script", "stylesheet", "xhr", "fetch", "source_map")
                or not valid_url(url, settings.request.max_url_length)):
            return {"error": "resource_not_allowed"}
        origin = urlsplit(url)
        allowed = same_origin(page_url, url) or _allowed_scan_redirect(page_url, url, scope_hosts) or (
            kind in ("script", "stylesheet", "source_map") and origin.scheme == "https"
            and origin.hostname in settings.allowed_script_hosts and origin.port in (None, 443))
        if not allowed or action_url(url):
            return {"error": "resource_out_of_scope"}
        if url in cache:
            return cache[url]
        error = None
        if STOP_REQUESTED:
            error = "interrupted"
        elif time.monotonic() - started >= settings.max_duration_per_site:
            error = "duration_limit"
        remaining = settings.max_bytes_per_target - site["scan_metrics"]["bytes_downloaded"]
        if remaining <= 0:
            error = "site_byte_limit"
        if error:
            if error not in site["errors"]: site["errors"].append(error)
            return {"error": error}
        before = budget.total
        response = _scoped_get(url, budget, site["scan_metrics"]["http_requests"], settings,
                               min(remaining, 2 * 1024 * 1024 if kind == "source_map" else settings.request.max_script_bytes))
        site["scan_metrics"]["http_requests"] += budget.total - before
        body = response.get("body", b"")
        site["scan_metrics"]["bytes_downloaded"] += len(body)
        record = {"url": public_url(url), "type": kind, "status_code": response.get("status"), "error": response.get("error")}
        if len(site["resource_requests"]) < 200: site["resource_requests"].append(record)
        if response.get("error") or response.get("status") != 200:
            error = response.get("error") or "resource_non_200"
            if kind != "source_map" and error not in site["errors"]: site["errors"].append(error)
            return {"error": error, "status": response.get("status")}
        headers = response["headers"]
        reply = {"url": url, "status": 200, "body_b64": base64.b64encode(body).decode("ascii"),
                 "content_type": headers.get_content_type(),
                 "source_map": headers.get("SourceMap") or headers.get("X-SourceMap"),
                 "headers": {k: v for k, v in headers.items() if k.lower() in
                             ("access-control-allow-origin", "access-control-allow-credentials", "access-control-expose-headers")}}
        cache[url] = reply
        if kind == "script": scripts.append(reply)
        return reply
    return fetch


def _source_maps(scripts, fetch, limit):
    maps, technologies, seen = [], [], set()
    for script in list(scripts):
        if len(maps) >= limit: break
        url = source_map_url(script)
        if not url or url in seen: continue
        seen.add(url)
        result = fetch({"url": url, "method": "GET", "resource_type": "source_map"})
        maps.append({"url": public_url(url), "script": public_url(script["url"]), "status": result.get("status"), "error": result.get("error")})
        if result.get("status") == 200 and not result.get("error"):
            technologies.extend(source_map_versions(base64.b64decode(result["body_b64"]), url, script["url"]))
    return {"maps": maps, "technologies": technologies}


def scan_urls(
    urls,
    settings=None,
    replay=run_replay,
    on_site=None,
    existing=None,
    scan_id=None,
    scan_started_at=None,
    stop_requested=None,
    scope_urls=None,
    _budget=None,
    _crawl=True,
):
    settings = settings or default_settings()
    if len(urls) > settings.request.max_sites:
        raise ValueError("URL count exceeds max_sites")
    scope_urls = urls if scope_urls is None else scope_urls
    if len(scope_urls) > 20000 or not set(urls).issubset(scope_urls):
        raise ValueError("input URLs must belong to the authorized scope (at most 20000 URLs)")
    scope_hosts = {_scope_host(url) for url in scope_urls if valid_url(url, settings.request.max_url_length)} - {""}
    existing = existing or {}
    stop_requested = stop_requested or (lambda: False)
    scan_id = scan_id or str(uuid.uuid4())
    scan_started_at = scan_started_at or utc_now()
    budget = _budget or Budget(settings.request)
    sites = []
    if _budget is None:
        budget.total = sum(site["scan_metrics"]["http_requests"] for site in existing.values())
    total_bytes = sum(
        site["scan_metrics"]["bytes_downloaded"] for site in existing.values()
    )
    interrupted = False
    for index, original_url in enumerate(urls):
        if index in existing:
            sites.append(existing[index])
            continue
        if stop_requested():
            interrupted = True
            break
        started = time.monotonic()
        site = {
            "input_index": index,
            "target": public_url(original_url)
            if valid_url(original_url, settings.request.max_url_length)
            else None,
            "final_url": None,
            "scan_status": "skipped",
            "skip_reason": None,
            "http": {
                "status_code": None,
                "title": None,
                "server": None,
                "redirects": [],
            },
            "tls": None,
            "technologies": [],
            "unknown_components": [],
            "scan_metrics": {
                "http_requests": 0,
                "bytes_downloaded": 0,
                "duration_ms": 0,
                "browser_used": False,
            },
            "tools": {},
            "resource_requests": [],
            "errors": [],
            "started_at": utc_now(),
            "finished_at": None,
        }
        sites.append(site)
        if not valid_url(original_url, settings.request.max_url_length):
            site["skip_reason"] = "invalid_url"
            site["finished_at"] = utc_now()
            if on_site:
                on_site(site)
            continue
        current_url = urlunsplit((*urlsplit(original_url)[:4], ""))
        seen = {current_url}
        response = {}
        discovered = []
        while True:
            if stop_requested():
                site["scan_status"] = "aborted"
                site["skip_reason"] = "interrupted"
                interrupted = True
                break
            if time.monotonic() - started > settings.max_duration_per_site:
                site["skip_reason"] = "duration_limit"
                break
            remaining = settings.max_bytes_per_target - site["scan_metrics"]["bytes_downloaded"]
            if remaining <= 0:
                site["skip_reason"] = "site_byte_limit"
                break
            before = budget.total
            response = _scoped_get(
                current_url, budget, site["scan_metrics"]["http_requests"], settings,
                min(settings.request.max_body_bytes, remaining),
            )
            site["scan_metrics"]["http_requests"] += budget.total - before
            if stop_requested():
                site["scan_status"] = "aborted"
                site["skip_reason"] = "interrupted"
                interrupted = True
                break
            status = response.get("status")
            response_bytes = len(response.get("body", b""))
            total_bytes += response_bytes
            site["scan_metrics"]["bytes_downloaded"] += response_bytes
            if status is not None:
                site["http"]["status_code"] = status
                site["final_url"] = public_url(current_url)
                site["tls"] = response.get("tls")
            if (
                response.get("tls")
                and response["tls"].get("verification_status") == "failed"
                and "tls_unverified" not in site["errors"]
            ):
                site["errors"].append("tls_unverified")
            if response.get("error"):
                site["skip_reason"] = (
                    "site_byte_limit" if response["error"] == "body_limit_exceeded"
                    and remaining <= settings.request.max_body_bytes else response["error"]
                )
                break
            if site["scan_metrics"]["bytes_downloaded"] > settings.max_bytes_per_target:
                site["skip_reason"] = "site_byte_limit"
                break
            if status in REDIRECT_STATUSES:
                location = response.get("location")
                if not location:
                    site["skip_reason"] = "redirect_location_missing"
                    break
                try:
                    target = urljoin(current_url, location)
                    target = urlunsplit((*urlsplit(target)[:4], ""))
                except ValueError:
                    site["skip_reason"] = "redirect_invalid_url"
                    break
                if not valid_url(target, settings.request.max_url_length):
                    site["skip_reason"] = "redirect_invalid_url"
                    break
                redirect = {
                    "status_code": status,
                    "from_url": public_url(current_url),
                    "to_url": public_url(target),
                    "followed": False,
                }
                site["http"]["redirects"].append(redirect)
                if not _allowed_scan_redirect(current_url, target, scope_hosts):
                    site["skip_reason"] = "redirect_out_of_scope"
                    break
                if target in seen:
                    site["skip_reason"] = "redirect_loop"
                    break
                if len(site["http"]["redirects"]) > settings.request.max_redirects:
                    site["skip_reason"] = "redirect_limit"
                    break
                redirect["followed"] = True
                seen.add(target)
                current_url = target
                continue
            if status != 200:
                site["skip_reason"] = (
                    "non_200_response" if status is not None else "request_failed"
                )
                break
            if "body" not in response:
                site["skip_reason"] = "body_unavailable"
                break
            if response["headers"].get_content_type() not in (
                "text/html",
                "application/xhtml+xml",
            ):
                site["skip_reason"] = "non_html_response"
                break
            site["http"]["server"] = response["headers"].get("Server")
            response["_original_url"] = current_url
            html = response["body"].decode("utf-8", errors="replace")
            discovered = page_links(html, current_url)
            replay_result = replay(response, settings)
            if stop_requested():
                site["scan_status"] = "aborted"
                site["skip_reason"] = "interrupted"
                interrupted = True
                break
            site["tools"] = replay_result.get("tools", {})
            if replay_result.get("error") or any(
                isinstance(value, dict) and value.get("error")
                for value in site["tools"].values()
            ):
                site["scan_status"] = "partial"
                site["errors"].append(replay_result.get("error") or "tool_error")
            else:
                site["scan_status"] = "completed"
            httpx = site["tools"].get("httpx", {})
            if isinstance(httpx, dict):
                site["http"]["title"] = httpx.get("title")
                site["http"]["server"] = site["http"]["server"] or httpx.get("server")
            verified = (
                site["tls"]["verification_status"] == "verified"
                if site["tls"]
                else None
            )
            site["technologies"] = normalize_technologies(site["tools"], verified, public_url(current_url))
            site["unknown_components"] = _unknown_components(site["technologies"])
            if settings.enable_browser or settings.enable_retirejs:
                charset = response["headers"].get_content_charset() or "utf-8"
                try:
                    html = response["body"].decode(charset, errors="replace")
                except LookupError:
                    html = response["body"].decode("utf-8", errors="replace")
                scripts, total_bytes, halted = _download_scripts(
                    html, current_url, budget, site, settings, total_bytes
                )
                if halted:
                    site["scan_status"] = "partial"
                if scripts or not halted:
                    before_dynamic = site["scan_metrics"]["bytes_downloaded"]
                    fetch = _resource_fetcher(current_url, budget, site, settings, scope_hosts, started, scripts)
                    adaptive = {
                        **response,
                        "_adaptive": True,
                        "_original_url": current_url,
                        "_scripts": scripts,
                        "_fetch_resource": fetch,
                    }
                    adaptive_result = replay(adaptive, settings)
                    discovered = page_links(html, current_url, adaptive_result.get("page_links", []))
                    site["tools"]["source_map"] = _source_maps(scripts, fetch, settings.max_source_maps)
                    total_bytes += site["scan_metrics"]["bytes_downloaded"] - before_dynamic
                    if site["errors"]: site["scan_status"] = "partial"
                    for tool, tool_result in adaptive_result.get("tools", {}).items():
                        previous = site["tools"].get(tool, {})
                        if (
                            tool in ("enthec", "retirejs")
                            and isinstance(tool_result, dict)
                            and isinstance(previous, dict)
                        ):
                            tool_result = {
                                **previous,
                                **tool_result,
                                "technologies": previous.get("technologies", [])
                                + tool_result.get("technologies", []),
                            }
                        site["tools"][tool] = tool_result
                    site["scan_metrics"]["browser_used"] = "browser" in site["tools"]
                    if adaptive_result.get("error") or any(
                        isinstance(value, dict) and value.get("error")
                        for value in adaptive_result.get("tools", {}).values()
                    ):
                        site["scan_status"] = "partial"
                        site["errors"].append(
                            adaptive_result.get("error") or "adaptive_tool_error"
                        )
                    site["technologies"] = normalize_technologies(
                        site["tools"], verified, public_url(current_url)
                    )
                    site["unknown_components"] = _unknown_components(
                        site["technologies"]
                    )
            break
        site["page_links"] = discovered
        if _crawl and discovered and site["scan_status"] in ("completed", "partial"):
            pages, pending = [], list(discovered)
            seen_pages = {original_url, site["final_url"]}
            source_maps_used = len(site["tools"].get("source_map", {}).get("maps", []))
            while pending and len(pages) < settings.max_pages_per_target - 1 and not stop_requested():
                next_url = pending.pop(0)
                if next_url in seen_pages: continue
                seen_pages.add(next_url)
                remaining_bytes = settings.max_bytes_per_target - site["scan_metrics"]["bytes_downloaded"]
                remaining_requests = min(settings.request.max_requests_per_site - site["scan_metrics"]["http_requests"],
                                         settings.request.max_total_requests - budget.total)
                remaining_time = settings.max_duration_per_site - (time.monotonic() - started)
                if remaining_bytes <= 0 or remaining_requests <= 0 or remaining_time <= 0:
                    site["scan_status"] = "partial"
                    site["errors"].append("page_collection_limit")
                    break
                child_request = replace(settings.request, max_total_requests=remaining_requests,
                                        max_requests_per_site=remaining_requests)
                child_settings = replace(settings, request=child_request, max_bytes_per_target=remaining_bytes,
                                         max_duration_per_site=remaining_time, max_source_maps=max(0, settings.max_source_maps-source_maps_used))
                child_budget = Budget(child_request); child_budget.last_started = budget.last_started
                child_result = scan_urls([next_url], child_settings, replay=replay,
                    scope_urls=[*scope_urls, next_url], stop_requested=stop_requested, _budget=child_budget, _crawl=False)
                budget.total += child_budget.total; budget.last_started = child_budget.last_started
                total_bytes += child_result["bytes_downloaded"]
                if not child_result["sites"]: break
                child = child_result["sites"][0]; pages.append(child)
                source_maps_used += len(child["tools"].get("source_map", {}).get("maps", []))
                for field in ("http_requests", "bytes_downloaded"):
                    site["scan_metrics"][field] += child["scan_metrics"][field]
                site["scan_metrics"]["browser_used"] |= child["scan_metrics"]["browser_used"]
                if child["final_url"]: seen_pages.add(child["final_url"])
                pending.extend(url for url in child.get("page_links", []) if same_origin(site["final_url"], url) and url not in seen_pages)
                if child["scan_status"] != "completed":
                    site["scan_status"] = "partial"
                    if "page_collection_partial" not in site["errors"]: site["errors"].append("page_collection_partial")
            site["pages"] = pages
            site["page_coverage"] = {"checked": 1 + len(pages), "limit": settings.max_pages_per_target,
                                     "more_links": any(url not in seen_pages for url in pending)}
            if stop_requested():
                interrupted = True
                site["scan_status"] = "aborted"
                if "interrupted" not in site["errors"]: site["errors"].append("interrupted")
        site["finished_at"] = utc_now()
        site["scan_metrics"]["duration_ms"] = int((time.monotonic() - started) * 1000)
        if on_site:
            on_site(site)
        if interrupted:
            break
    return {
        "schema_version": "1.0",
        "scan_id": scan_id,
        "started_at": scan_started_at,
        "finished_at": utc_now(),
        "scan_status": "aborted" if interrupted else "completed",
        "http_requests": budget.total,
        "bytes_downloaded": total_bytes,
        "sites": sites,
    }


def _read_urls(path):
    urls = []
    seen = set()
    for line in path.read_text(encoding="utf-8").splitlines():
        url = line.strip()
        if url and not url.startswith("#") and url not in seen:
            urls.append(url)
            seen.add(url)
    return urls


def _archive_existing(path):
    if path.exists():
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        archive = path.with_name(path.name + f".archive.{stamp}.{uuid.uuid4().hex[:6]}")
        path.rename(archive)
        return archive
    return None


def _read_resume(path, urls, max_url_length):
    if not path.exists():
        raise ValueError("resume JSONL does not exist")
    existing = {}
    scan_id = None
    scan_started_at = None
    with path.open(encoding="utf-8") as handle:
        for line in handle:
            if not line.strip():
                continue
            record = json.loads(line)
            index = record.get("input_index")
            if (
                type(index) is not int
                or index < 0
                or index >= len(urls)
                or index in existing
            ):
                raise ValueError("resume JSONL has invalid or duplicate input_index")
            expected = (
                public_url(urls[index])
                if valid_url(urls[index], max_url_length)
                else None
            )
            if (
                record.get("target") != expected
                or record.get("schema_version") != "1.0"
            ):
                raise ValueError("resume JSONL does not match the input list")
            if scan_id and record.get("scan_id") != scan_id:
                raise ValueError("resume JSONL contains multiple scan IDs")
            scan_id = record.get("scan_id")
            scan_started_at = scan_started_at or record.get("scan_started_at")
            existing[index] = {
                key: value
                for key, value in record.items()
                if key not in ("schema_version", "scan_id", "scan_started_at")
            }
    return existing, scan_id, scan_started_at


def _stop_handler(_signum, _frame):
    global STOP_REQUESTED
    STOP_REQUESTED = True
    process = ACTIVE_REPLAY_PROCESS
    if process is not None and process.poll() is None:
        try:
            os.killpg(process.pid, signal.SIGTERM)
        except ProcessLookupError:
            pass


def main(argv=None):
    global STOP_REQUESTED
    STOP_REQUESTED = False
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, help="authorized URL list")
    parser.add_argument("--scope-input", type=Path, help="full authorized URL list, including other batches")
    parser.add_argument("--config", type=Path, help="YAML configuration")
    parser.add_argument("--output", type=Path, help="aggregated JSON output")
    parser.add_argument("--jsonl", type=Path, help="one JSON record per URL")
    parser.add_argument("--resume", action="store_true")
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--no-browser", action="store_true")
    parser.add_argument("--profile", choices=["safe"], default="safe")
    parser.add_argument("--max-requests", type=int)
    parser.add_argument("--timeout", type=float)
    parser.add_argument("--confirm-authorized", action="store_true")
    args = parser.parse_args(argv)
    try:
        settings = load_settings(args.config, args.max_requests, args.timeout)
        if args.no_browser:
            settings = replace(settings, enable_browser=False)
        if args.check:
            readiness = {
                "namespace": _tool_environment(),
                "httpx": _tool_version(
                    settings.httpx_binary,
                    "-version",
                    r"Current Version:\s*v?([0-9][0-9.]*)",
                ),
                "whatweb": _tool_version(
                    settings.whatweb_binary,
                    "--version",
                    r"WhatWeb version\s+([0-9][0-9.]*)",
                ),
            }
            from detector_bridge import readiness as detector_readiness

            readiness["detectors"] = detector_readiness()
            if settings.enable_browser:
                try:
                    from importlib.metadata import version

                    from playwright.sync_api import sync_playwright

                    with sync_playwright() as playwright:
                        readiness["browser"] = (
                            version("playwright") == "1.65.1"
                            and Path(playwright.chromium.executable_path).is_file()
                        )
                except Exception:  # noqa: BLE001 - optional dependency preflight
                    readiness["browser"] = False
            print(json.dumps(readiness, ensure_ascii=False))
            return (
                0
                if all(
                    (
                        readiness["namespace"],
                        readiness.get("browser", True),
                        all(readiness["detectors"].values())
                        if (settings.enable_enthec or settings.enable_retirejs)
                        else True,
                        readiness["httpx"]["compatible"],
                        readiness["whatweb"]["compatible"],
                    )
                )
                else 1
            )
        if not args.input:
            parser.error("--input is required")
        urls = _read_urls(args.input)
        scope_urls = _read_urls(args.scope_input) if args.scope_input else urls
        if len(scope_urls) > 20000 or not set(urls).issubset(scope_urls):
            raise ValueError("input URLs must belong to the authorized scope (at most 20000 URLs)")
        if len(urls) > settings.request.max_sites:
            raise ValueError("URL count exceeds max_sites")
        if args.dry_run:
            print(
                json.dumps(
                    {
                        "targets": [
                            public_url(url)
                            if valid_url(url, settings.request.max_url_length)
                            else None
                            for url in urls
                        ],
                        "count": len(urls),
                    },
                    ensure_ascii=False,
                )
            )
            return 0
        if not args.confirm_authorized:
            parser.error("--confirm-authorized is required for scanning")
        jsonl_path = args.jsonl or (
            args.output.with_suffix(".jsonl") if args.output else None
        )
        if args.resume and jsonl_path is None:
            raise ValueError("--resume requires --jsonl or --output")
        if args.output and jsonl_path and args.output == jsonl_path:
            raise ValueError("JSON and JSONL paths must be different")
        if args.resume:
            existing, scan_id, scan_started_at = _read_resume(
                jsonl_path, urls, settings.request.max_url_length
            )
        else:
            existing, scan_id, scan_started_at = {}, None, None
            if args.output:
                _archive_existing(args.output)
            if jsonl_path:
                _archive_existing(jsonl_path)
        scan_id = scan_id or str(uuid.uuid4())
        scan_started_at = scan_started_at or utc_now()
        signal.signal(signal.SIGINT, _stop_handler)
        signal.signal(signal.SIGTERM, _stop_handler)

        def append_site(site):
            if jsonl_handle is None:
                return
            jsonl_handle.write(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "scan_id": scan_id,
                        "scan_started_at": scan_started_at,
                        **site,
                    },
                    ensure_ascii=False,
                )
                + "\n"
            )
            jsonl_handle.flush()
            os.fsync(jsonl_handle.fileno())

        jsonl_handle = (
            jsonl_path.open("a" if args.resume else "w", encoding="utf-8")
            if jsonl_path
            else None
        )
        try:
            result = scan_urls(
                urls,
                settings,
                on_site=append_site,
                existing=existing,
                scan_id=scan_id,
                scan_started_at=scan_started_at,
                stop_requested=lambda: STOP_REQUESTED,
                scope_urls=scope_urls,
            )
        finally:
            if jsonl_handle:
                jsonl_handle.close()
        payload = json.dumps(result, indent=2, ensure_ascii=False) + "\n"
        if args.output:
            if args.resume:
                _archive_existing(args.output)
            temporary = args.output.with_name(args.output.name + ".tmp")
            temporary.write_text(payload, encoding="utf-8")
            temporary.replace(args.output)
        else:
            sys.stdout.write(payload)
        return 0
    except (OSError, ValueError, TypeError) as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    raise SystemExit(main())
