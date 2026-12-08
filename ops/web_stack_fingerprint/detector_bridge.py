"""Bounded local adapters for pinned technology signatures; no network access."""

import json
import os
import shutil
import subprocess
from html.parser import HTMLParser
from http.cookies import CookieError, SimpleCookie
from pathlib import Path
from urllib.parse import urljoin

ROOT = Path(__file__).resolve().parent
MAX_OUTPUT = 512 * 1024


class Signals(HTMLParser):
    def __init__(self, url):
        super().__init__(convert_charrefs=True)
        self.url = url
        self.data = {
            "url": url,
            "meta": {},
            "scriptSrc": [],
            "scripts": "",
            "css": "",
            "text": "",
        }
        self.tag = None

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag in ("script", "style"):
            self.tag = tag
        if tag == "script" and attrs.get("src"):
            self.data["scriptSrc"].append(urljoin(self.url, attrs["src"]))
        if tag == "meta" and (attrs.get("name") or attrs.get("property")):
            key = (attrs.get("name") or attrs["property"]).lower()
            self.data["meta"].setdefault(key, []).append(attrs.get("content", ""))

    def handle_endtag(self, tag):
        if tag == self.tag:
            self.tag = None

    def handle_data(self, data):
        key = {"script": "scripts", "style": "css"}.get(self.tag, "text")
        self.data[key] += data + "\n"


def static_signals(request, body):
    parser = Signals(request.get("original_url") or "https://invalid.invalid/")
    html = body.decode("utf-8", errors="replace")
    parser.feed(html)
    data = {**parser.data, "html": html, "headers": {}, "cookies": {}}
    for key, value in request.get("headers", []):
        data["headers"].setdefault(key.lower(), []).append(value)
        if key.lower() == "set-cookie":
            cookie = SimpleCookie()
            try:
                cookie.load(value)
                for name, morsel in cookie.items():
                    data["cookies"].setdefault(name.lower(), []).append(morsel.value)
            except CookieError:
                continue
    return data


def run_detectors(request, body, observations=None, timeout=10):
    enabled = [name for name in ("enthec", "retirejs") if request.get(name)]
    if not enabled:
        return {}
    if not shutil.which("node"):
        return {name: {"error": "node_unavailable"} for name in enabled}
    payload = {name: True for name in enabled}
    payload.update(
        static=static_signals(request, body),
        scripts=request.get("scripts", []),
        observations=observations or {},
    )
    try:
        # Bounded by the enclosing replay process as well as this per-tool timeout.
        result = subprocess.run(
            ["node", "--max-old-space-size=256", str(ROOT / "detector_adapter.cjs")],
            input=json.dumps(payload).encode(),
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=timeout,
            env={"PATH": os.environ.get("PATH", "/usr/bin:/bin")},
            check=True,
        )
        if len(result.stdout) > MAX_OUTPUT:
            raise ValueError("output_limit")
        data = json.loads(result.stdout)
        if not isinstance(data, dict):
            raise TypeError("invalid_output")
        return data
    except (OSError, ValueError, TypeError, subprocess.SubprocessError) as exc:
        return {name: {"error": "detector_" + type(exc).__name__} for name in enabled}


def readiness():
    try:
        versions = json.loads((ROOT / "detector-versions.json").read_text())
        import hashlib

        verified = all(
            hashlib.sha256((ROOT / name).read_bytes()).hexdigest() == digest
            for name, digest in versions["sha256"].items()
        )
        return {"node": bool(shutil.which("node")), "databases_verified": verified}
    except (OSError, ValueError, KeyError):
        return {"node": bool(shutil.which("node")), "databases_verified": False}
