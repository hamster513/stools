#!/usr/bin/env python3
"""Sequential, bounded technology fingerprinting for authorized web URLs."""

import argparse
import json
import math
import re
import ssl
import sys
import time
import zlib
from dataclasses import dataclass
from datetime import datetime, timezone
from html.parser import HTMLParser
from http.client import HTTPSConnection
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urljoin, urlsplit, urlunsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

from tls_info import describe_certificate

FRONTENDS = {"Angular", "Next.js", "Nuxt", "React", "SvelteKit", "Vue.js"}
REDIRECT_STATUSES = {301, 302, 303, 307, 308}
REQUEST_HEADERS = {
    "User-Agent": "WebStackFingerprint/1.0 (authorized, bounded)",
    "Accept": "text/html, application/javascript, text/javascript;q=0.9, */*;q=0.1",
    "Accept-Encoding": "identity",
}


@dataclass(frozen=True)
class Config:
    max_sites: int = 100
    max_total_requests: int = 300
    max_requests_per_site: int = 12
    max_redirects: int = 2
    max_script_fetches: int = 3
    max_body_bytes: int = 524288
    max_script_bytes: int = 262144
    timeout_seconds: float = 10
    min_interval_seconds: float = 2
    max_url_length: int = 2048

    def __post_init__(self):
        for name in (
            "max_sites",
            "max_total_requests",
            "max_requests_per_site",
            "max_body_bytes",
            "max_script_bytes",
            "max_url_length",
        ):
            if type(getattr(self, name)) is not int or getattr(self, name) < 1:
                raise ValueError(f"{name} must be a positive integer")
        if type(self.max_script_fetches) is not int or self.max_script_fetches < 0:
            raise ValueError("max_script_fetches must be a nonnegative integer")
        if type(self.max_redirects) is not int or self.max_redirects < 0:
            raise ValueError("max_redirects must be a nonnegative integer")
        if (
            not math.isfinite(self.timeout_seconds)
            or not math.isfinite(self.min_interval_seconds)
            or self.timeout_seconds <= 0
            or self.min_interval_seconds < 0
        ):
            raise ValueError("timeout_seconds must be positive; min_interval_seconds nonnegative")


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, request, response, code, message, headers, new_url):
        return None


class Budget:
    def __init__(self, config):
        self.config = config
        self.total = 0
        self.last_started = None
        self.opener = build_opener(ProxyHandler({}), NoRedirect())

    def _reserve(self, site_requests):
        if (
            self.total >= self.config.max_total_requests
            or site_requests >= self.config.max_requests_per_site
        ):
            return False
        if self.last_started is not None:
            wait = self.config.min_interval_seconds - (time.monotonic() - self.last_started)
            if wait > 0:
                time.sleep(wait)
        self.total += 1
        self.last_started = time.monotonic()
        return True

    @staticmethod
    def _read_response(response, byte_limit, tls=None):
        status = response.status
        result = {"status": status, "tls": tls}
        if status != 200:
            if status in REDIRECT_STATUSES:
                result["location"] = response.headers.get("Location")
            return result
        headers = response.headers
        body = response.read(byte_limit + 1)
        if len(body) > byte_limit:
            return {**result, "error": "body_limit_exceeded"}
        encoding = headers.get("Content-Encoding", "identity").strip().lower()
        if encoding == "gzip":
            try:
                decoder = zlib.decompressobj(16 + zlib.MAX_WBITS)
                body = decoder.decompress(body, byte_limit + 1)
                if len(body) > byte_limit:
                    return {**result, "error": "body_limit_exceeded"}
                if not decoder.eof or decoder.unused_data:
                    return {**result, "error": "invalid_content_encoding"}
            except zlib.error:
                return {**result, "error": "invalid_content_encoding"}
        elif encoding not in ("", "identity"):
            return {**result, "error": "unsupported_content_encoding"}
        return {**result, "headers": headers, "body": body}

    def _get_https(self, url, site_requests, byte_limit):
        parsed = urlsplit(url)
        path = urlunsplit(("", "", parsed.path or "/", parsed.query, ""))
        path = quote(path, safe="/?%&=;:@+,$-_.!~*'()[]")
        verification_error = None
        attempts = 0
        for verify in (True, False):
            if not verify and verification_error is None:
                break
            if not self._reserve(site_requests + attempts):
                tls = describe_certificate(None, None, None)
                tls.update(
                    verification_status="failed" if verification_error else "not_attempted",
                    verification_error=verification_error,
                )
                return {"error": "request_budget_exhausted", "tls": tls}
            attempts += 1
            context = ssl.create_default_context()
            if not verify:
                context.check_hostname = False
                context.verify_mode = ssl.CERT_NONE
            connection = HTTPSConnection(
                parsed.hostname, parsed.port, timeout=self.config.timeout_seconds, context=context
            )
            try:
                connection.connect()
                socket = connection.sock
                version, cipher = socket.version(), socket.cipher()
                try:
                    tls = describe_certificate(
                        socket.getpeercert(binary_form=True), version, cipher
                    )
                except Exception:  # noqa: BLE001 - malformed peer certificates must not stop HTTP analysis
                    tls = describe_certificate(None, version, cipher)
                    tls["certificate_error"] = "certificate_parse_failed"
                tls.update(
                    verification_status="verified" if verify else "failed",
                    verification_error=verification_error,
                )
                connection.request("GET", path, headers=REQUEST_HEADERS)
                response = connection.getresponse()
                return self._read_response(response, byte_limit, tls)
            except ssl.SSLCertVerificationError as exc:
                verification_error = (getattr(exc, "verify_message", None) or str(exc))[:200]
                if verify:
                    continue
                return {
                    "error": "SSLCertVerificationError",
                    "tls": {
                        **describe_certificate(None, None, None),
                        "verification_status": "failed",
                        "verification_error": verification_error,
                    },
                }
            except (OSError, TimeoutError, ValueError, UnicodeError) as exc:
                tls = describe_certificate(None, None, None)
                tls.update(
                    verification_status="failed" if verification_error else "unavailable",
                    verification_error=verification_error,
                )
                return {"error": type(exc).__name__, "tls": tls}
            finally:
                connection.close()
        raise AssertionError("unreachable TLS attempt state")

    def get(self, url, site_requests, byte_limit):
        if urlsplit(url).scheme == "https":
            return self._get_https(url, site_requests, byte_limit)
        try:
            request = Request(url, headers=REQUEST_HEADERS)
        except (ValueError, UnicodeError):
            return {"error": "invalid_url"}
        if not self._reserve(site_requests):
            return {"error": "request_budget_exhausted"}
        try:
            with self.opener.open(request, timeout=self.config.timeout_seconds) as response:
                return self._read_response(response, byte_limit)
        except HTTPError as exc:
            result = {"status": exc.code}
            if exc.code in REDIRECT_STATUSES:
                result["location"] = exc.headers.get("Location") if exc.headers else None
            exc.close()
            return result
        except (URLError, OSError, TimeoutError, ValueError, UnicodeError) as exc:
            return {"error": type(exc).__name__}


class PageParser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.scripts = []
        self.generator = ""

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == "script":
            if attrs.get("src"):
                self.scripts.append(attrs["src"])
        elif tag == "meta" and (attrs.get("name") or "").lower() == "generator":
            self.generator = attrs.get("content") or ""


def valid_url(url, max_length):
    if (
        not isinstance(url, str)
        or len(url) > max_length
        or any(c.isspace() or ord(c) < 32 for c in url)
    ):
        return False
    try:
        parsed = urlsplit(url)
        port = parsed.port
        return (
            parsed.scheme in ("http", "https")
            and bool(parsed.hostname)
            and parsed.username is None
            and parsed.password is None
            and (port is None or port > 0)
        )
    except ValueError:
        return False


def public_url(url):
    parsed = urlsplit(url)
    return urlunsplit((parsed.scheme, parsed.netloc, parsed.path, "", ""))


def same_origin(url, other):
    first, second = urlsplit(url), urlsplit(other)
    return (
        first.scheme,
        first.hostname,
        first.port or (443 if first.scheme == "https" else 80),
    ) == (second.scheme, second.hostname, second.port or (443 if second.scheme == "https" else 80))


def allowed_redirect(url, target):
    if same_origin(url, target):
        return True
    first, second = urlsplit(url), urlsplit(target)
    return (
        first.scheme == "http"
        and second.scheme == "https"
        and first.hostname == second.hostname
        and (first.port or 80) == 80
        and (second.port or 443) == 443
    )


def add_evidence(found, name, source, signal, weight, version=None):
    item = found.setdefault(name, {"name": name, "version": None, "evidence": []})
    if version and not item["version"]:
        item["version"] = version
    evidence = {"source": source, "signal": signal, "weight": weight}
    if evidence not in item["evidence"]:
        item["evidence"].append(evidence)


def inspect_headers(headers, found):
    server = " ".join(headers.get_all("Server", []))
    powered = " ".join(headers.get_all("X-Powered-By", []))
    for pattern, name in (
        (r"\bnginx\b", "Nginx"),
        (r"\bApache(?:/|\b)", "Apache HTTP Server"),
        (r"\bcloudflare\b", "Cloudflare"),
    ):
        if re.search(pattern, server, re.IGNORECASE):
            add_evidence(found, name, "header", "Server", 0.8)
    for pattern, name in (
        (r"\bPHP(?:/|\b)", "PHP"),
        (r"\bExpress\b", "Express"),
        (r"\bASP\.NET\b", "ASP.NET"),
    ):
        if re.search(pattern, powered, re.IGNORECASE):
            add_evidence(found, name, "header", "X-Powered-By", 0.75)
    if headers.get("X-Drupal-Cache") or headers.get("X-Generator", "").lower().startswith("drupal"):
        add_evidence(found, "Drupal", "header", "Drupal-specific header", 0.8)
    if headers.get("X-AspNet-Version"):
        add_evidence(found, "ASP.NET", "header", "X-AspNet-Version", 0.9)
    if headers.get("CF-Ray"):
        add_evidence(found, "Cloudflare", "header", "CF-Ray", 0.9)


def inspect_text(text, found, source):
    patterns = (
        (r"(?:/wp-content/|/wp-includes/)", "WordPress", "WordPress asset path", 0.72),
        (
            r"(?:/sites/default/files/|drupal-settings-json)",
            "Drupal",
            "Drupal asset or settings",
            0.7,
        ),
        (r"(?:/media/system/js/|com_content/)", "Joomla", "Joomla asset path", 0.65),
        (r"(?:__NEXT_DATA__|/_next/(?:static|image)/)", "Next.js", "Next.js marker", 0.94),
        (r"(?:__NUXT__|/_nuxt/)", "Nuxt", "Nuxt marker", 0.9),
        (r"(?:__sveltekit/|sveltekit:start)", "SvelteKit", "SvelteKit marker", 0.9),
        (r"(?:ng-version=|\bangular\.module\(|\bng-app=)", "Angular", "Angular marker", 0.8),
        (
            r"(?:data-reactroot|react-dom(?:\.production|\.development)?|__REACT_DEVTOOLS_GLOBAL_HOOK__)",
            "React",
            "React marker",
            0.78,
        ),
        (
            r"(?:__VUE_DEVTOOLS_GLOBAL_HOOK__|data-v-[0-9a-f]{6,8}|vue\.runtime(?:\.min)?\.js)",
            "Vue.js",
            "Vue marker",
            0.8,
        ),
        (
            r"(?:jquery(?:-|\.)\d|jquery\.min\.js|jQuery\.fn\.jquery)",
            "jQuery",
            "jQuery marker",
            0.75,
        ),
        (r"(?:bootstrap(?:\.bundle)?(?:\.min)?\.(?:css|js))", "Bootstrap", "Bootstrap asset", 0.7),
    )
    for pattern, name, signal, weight in patterns:
        if re.search(pattern, text, re.IGNORECASE):
            add_evidence(found, name, source, signal, weight)


def inspect_html(html, found):
    parser = PageParser()
    parser.feed(html)
    inspect_text(html, found, "html")
    if parser.generator:
        for name in ("WordPress", "Drupal", "Joomla"):
            match = re.match(rf"{name}\s*([0-9]+(?:\.[0-9]+)*)?", parser.generator, re.IGNORECASE)
            if match:
                add_evidence(found, name, "html_meta", "generator", 0.93, match.group(1))
    return parser


def inspect_browser(html):
    """Optional DOM check of captured HTML; browser context has no network or JS."""
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        return {"status": "playwright_unavailable", "dom_signals": []}
    try:
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(args=["--disable-background-networking"])
            try:
                context = browser.new_context(java_script_enabled=False, service_workers="block")
                context.set_offline(True)
                context.route("**/*", lambda route: route.abort())
                page = context.new_page()
                page.set_content(html, wait_until="domcontentloaded", timeout=5000)
                signals = []
                if page.locator("[ng-version]").count():
                    signals.append("ng-version")
                if page.locator("[data-reactroot]").count():
                    signals.append("data-reactroot")
                context.close()
            finally:
                browser.close()
        return {"status": "completed_offline", "dom_signals": signals}
    except Exception as exc:  # noqa: BLE001 - optional browser failure must not stop the scan
        return {"status": "browser_error:" + type(exc).__name__, "dom_signals": []}


def finish_technologies(found):
    result = []
    for item in found.values():
        remaining = 1.0
        for evidence in item["evidence"]:
            remaining *= 1 - evidence["weight"]
        item["confidence"] = round(min(0.99, 1 - remaining), 2)
        item["evidence"].sort(key=lambda evidence: (evidence["source"], evidence["signal"]))
        result.append(item)
    return sorted(result, key=lambda item: (-item["confidence"], item["name"]))


def scan_urls(urls, config=None, browser=False):
    config = config or Config()
    if len(urls) > config.max_sites:
        raise ValueError("URL count exceeds max_sites")
    budget = Budget(config)
    sites = []
    for index, url in enumerate(urls):
        site = {
            "input_index": index,
            "url": public_url(url) if valid_url(url, config.max_url_length) else None,
            "final_url": public_url(url) if valid_url(url, config.max_url_length) else None,
            "redirects": [],
            "status": None,
            "error": None,
            "requests_used": 0,
            "limitations": [],
            "tls": None,
            "technologies": [],
        }
        sites.append(site)
        if not valid_url(url, config.max_url_length):
            site["error"] = "invalid_url"
            continue
        current_url = urlunsplit((*urlsplit(url)[:4], ""))
        seen_urls = {current_url}
        while True:
            before = budget.total
            response = budget.get(current_url, site["requests_used"], config.max_body_bytes)
            site["requests_used"] += budget.total - before
            if response.get("status") is not None:
                site["status"] = response["status"]
                site["tls"] = response.get("tls")
                site["final_url"] = public_url(current_url)
            elif site["status"] is None:
                site["tls"] = response.get("tls")
            site["error"] = response.get("error")
            attempt_tls = response.get("tls")
            if attempt_tls and attempt_tls["verification_status"] == "failed":
                if "tls_unverified" not in site["limitations"]:
                    site["limitations"].append("tls_unverified")
                if (
                    site["error"] == "request_budget_exhausted"
                    and "tls_retry_budget_exhausted" not in site["limitations"]
                ):
                    site["limitations"].append("tls_retry_budget_exhausted")
            status = response.get("status")
            if status not in REDIRECT_STATUSES:
                if status is not None and 300 <= status < 400:
                    site["error"] = "unhandled_3xx"
                break
            location = response.get("location")
            if not location:
                site["error"] = "redirect_location_missing"
                break
            if len(location) > config.max_url_length or any(
                char.isspace() or ord(char) < 32 for char in location
            ):
                site["error"] = "redirect_invalid_url"
                break
            try:
                target = urljoin(current_url, location)
                target = urlunsplit((*urlsplit(target)[:4], ""))
            except ValueError:
                site["error"] = "redirect_invalid_url"
                break
            if not valid_url(target, config.max_url_length):
                site["error"] = "redirect_invalid_url"
                break
            site["redirects"].append(
                {
                    "status": status,
                    "from_url": public_url(current_url),
                    "to_url": public_url(target),
                    "tls": attempt_tls,
                }
            )
            if len(site["redirects"]) > config.max_redirects:
                site["error"] = "redirect_limit_exceeded"
                break
            if not allowed_redirect(current_url, target):
                site["error"] = "redirect_blocked"
                break
            if target in seen_urls:
                site["error"] = "redirect_loop"
                break
            seen_urls.add(target)
            current_url = target
        if response.get("status") != 200 or "body" not in response:
            continue
        headers = response["headers"]
        content_type = headers.get_content_type()
        if content_type not in ("text/html", "application/xhtml+xml"):
            site["error"] = "non_html_response"
            continue
        charset = headers.get_content_charset() or "utf-8"
        try:
            html = response["body"].decode(charset, errors="replace")
        except LookupError:
            html = response["body"].decode("utf-8", errors="replace")
        found = {}
        inspect_headers(headers, found)
        parsed = inspect_html(html, found)
        initial_verified = (
            (site["tls"]["verification_status"] == "verified") if site["tls"] else None
        )
        transport_by_source = {}
        if not (FRONTENDS & found.keys()):
            fetched = 0
            seen_scripts = set()
            for src in parsed.scripts:
                if fetched >= config.max_script_fetches:
                    break
                script_url = urljoin(current_url, src)
                if (
                    script_url in seen_scripts
                    or not valid_url(script_url, config.max_url_length)
                    or not same_origin(current_url, script_url)
                ):
                    continue
                seen_scripts.add(script_url)
                fetched += 1
                before = budget.total
                script = budget.get(script_url, site["requests_used"], config.max_script_bytes)
                if script.get("error") == "request_budget_exhausted":
                    site["limitations"].append("js_request_budget_exhausted")
                    break
                site["requests_used"] += budget.total - before
                script_tls = script.get("tls")
                source = "same_origin_js:" + public_url(script_url)
                transport_by_source[source] = (
                    script_tls["verification_status"] == "verified" if script_tls else None
                )
                if (
                    script_tls
                    and script_tls["verification_status"] != "verified"
                    and "js_tls_unverified" not in site["limitations"]
                ):
                    site["limitations"].append("js_tls_unverified")
                if (
                    script_tls
                    and site["tls"]
                    and script_tls["sha256_fingerprint"]
                    and site["tls"]["sha256_fingerprint"]
                    and script_tls["sha256_fingerprint"] != site["tls"]["sha256_fingerprint"]
                    and "js_certificate_changed" not in site["limitations"]
                ):
                    site["limitations"].append("js_certificate_changed")
                if script.get("status") == 200 and "body" in script:
                    kind = script["headers"].get_content_type()
                    if kind in (
                        "application/javascript",
                        "text/javascript",
                        "application/x-javascript",
                        "text/plain",
                    ):
                        inspect_text(
                            script["body"].decode("utf-8", errors="replace"), found, source
                        )
                if FRONTENDS & found.keys():
                    break
        for technology in found.values():
            for evidence in technology["evidence"]:
                evidence["transport_verified"] = transport_by_source.get(
                    evidence["source"], initial_verified
                )
        if browser:
            site["browser"] = inspect_browser(html)
        site["technologies"] = finish_technologies(found)
    return {
        "schema_version": 3,
        "scanned_at": datetime.now(timezone.utc).isoformat(),
        "requests_used": budget.total,
        "request_limit": config.max_total_requests,
        "sites": sites,
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--urls", required=True, type=Path, help="newline-delimited authorized HTTP(S) URLs"
    )
    parser.add_argument("--config", type=Path, help="JSON limits file")
    parser.add_argument("--output", type=Path, help="JSON output path (stdout by default)")
    parser.add_argument(
        "--browser", action="store_true", help="optional offline Chromium DOM check"
    )
    parser.add_argument(
        "--confirm-authorized",
        action="store_true",
        help="confirm authorization to request all listed URLs",
    )
    args = parser.parse_args(argv)
    if not args.confirm_authorized:
        parser.error("--confirm-authorized is required")
    try:
        settings = json.loads(args.config.read_text()) if args.config else {}
        config = Config(**settings)
        urls = [
            line.strip()
            for line in args.urls.read_text().splitlines()
            if line.strip() and not line.lstrip().startswith("#")
        ]
        result = scan_urls(urls, config, browser=args.browser)
        payload = json.dumps(result, indent=2, ensure_ascii=False) + "\n"
        if args.output:
            args.output.write_text(payload)
        else:
            sys.stdout.write(payload)
    except (OSError, ValueError, TypeError) as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    main()
