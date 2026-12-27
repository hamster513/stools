"""Read-only, authenticated HTTPS origin for pre-published STools data."""

import base64
import hashlib
import json
import os
import re
import sqlite3
import stat
import time
from collections import Counter
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from threading import Lock

import uvicorn
from fastapi import FastAPI, Request
from starlette.concurrency import run_in_threadpool
from starlette.responses import Response, StreamingResponse

from .access import DIGEST, KeyStore, init_usage, iso_time, record_use, tls_options

MIB = 1024**2
GIB = 1024**3
CATALOG_LIMIT = 4 * MIB
RANGE = re.compile(r"bytes=(\d{0,19})-(\d{0,19})", re.ASCII)


@dataclass(frozen=True)
class Caps:
    # Each tuple is (global, per direct peer address, per system).
    requests: tuple[int, int, int] = (600, 240, 120)
    simultaneous: tuple[int, int, int] = (12, 4, 2)
    hourly_bytes: tuple[int, int, int] = (512 * GIB, 128 * GIB, 64 * GIB)
    failures: tuple[int, int] = (120, 12)


DEFAULT_CAPS = Caps()


class Throttled(Exception):
    pass


class Quotas:
    """Single uvicorn event loop. Never reset in-flight counts at a window boundary."""

    def __init__(self, caps: Caps):
        self.caps = caps
        self.requests = Counter()
        self.simultaneous = Counter()
        self.failures = Counter()
        self.volume = Counter()
        self.minute = self.hour = -1

    def refresh(self):
        now = int(time.monotonic())
        if self.minute != now // 60:
            self.minute = now // 60
            self.requests.clear()
            self.failures.clear()
        if self.hour != now // 3600:
            self.hour = now // 3600
            self.volume.clear()

    @contextmanager
    def slots(self, *labels):
        self.refresh()
        for level, value in labels:
            index = (level, value)
            if (
                self.requests[index] >= self.caps.requests[level]
                or self.simultaneous[index] >= self.caps.simultaneous[level]
                or level < 2
                and self.failures[index] >= self.caps.failures[level]
            ):
                raise Throttled
        self.requests.update(labels)
        self.simultaneous.update(labels)
        try:
            yield
        finally:
            for index in labels:
                self.simultaneous[index] -= 1
                if not self.simultaneous[index]:
                    del self.simultaneous[index]

    def reserve(self, labels, size: int):
        # Charge before streaming. Disconnects cannot be used to bypass the limit.
        self.refresh()
        if any(self.volume[label] + size > self.caps.hourly_bytes[label[0]] for label in labels):
            raise Throttled
        for label in labels:
            self.volume[label] += size


class AccessGuard:
    def __init__(self, app, store: KeyStore, quotas: Quotas):
        self.app, self.store, self.quotas = app, store, quotas

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        request = Request(scope)
        base = ((0, ""), (1, request.client.host if request.client else ""))
        try:
            with self.quotas.slots(*base):
                auth = request.headers.getlist("authorization")
                scheme, _, token = auth[0].partition(" ") if len(auth) == 1 else ("", "", "")
                try:
                    grant = (
                        await run_in_threadpool(self.store.authenticate, token)
                        if scheme.lower() == "bearer" and scope["scheme"] == "https"
                        else None
                    )
                except (OSError, sqlite3.Error):
                    return await Response(status_code=503)(scope, receive, send)
                if grant is None:
                    self.quotas.failures.update(base)
                    error = Response(status_code=401, headers={"WWW-Authenticate": "Bearer"})
                    return await error(scope, receive, send)
                system = (2, grant.system_id)
                with self.quotas.slots(system):
                    request.state.labels = (*base, system)
                    request.state.grant = grant
                    # Hold slots through the last body chunk, including cancellation.
                    return await self.app(scope, receive, send)
        except Throttled:
            error = Response(status_code=429, headers={"Retry-After": "60"})
            return await error(scope, receive, send)


class PublishedCatalog:
    """Parse each published revision once, even during concurrent downloads."""

    def __init__(self, root: Path):
        self.root = root
        self.lock = Lock()
        self.version = self.hashes = None
        self.data = b""

    def _read(self):
        # The publisher replaces the catalog atomically. Open on each request
        # so a missing publication can never fall back to a cached copy.
        flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
        with os.fdopen(os.open(self.root / "catalog.json", flags), "rb") as stream:
            info = os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode) or not 0 < info.st_size <= CATALOG_LIMIT:
                raise ValueError("invalid catalog size")
            version = (info.st_ino, info.st_size, info.st_ctime_ns, info.st_mtime_ns)
            if version != self.version:
                data = stream.read(CATALOG_LIMIT + 1)
                if len(data) != info.st_size:
                    raise ValueError("incomplete catalog")
                self.data = data
                self.hashes = None
                self.version = version
        return self.data

    def read(self):
        with self.lock:
            return self._read()

    def open_object(self, digest: str):
        with self.lock:
            data = self._read()
            if self.hashes is None:
                envelope = json.loads(data)
                if not base64.b64decode(envelope["signature"], validate=True):
                    raise ValueError("missing signature")
                payload = json.loads(base64.b64decode(envelope["payload"], validate=True))
                self.hashes = {
                    item["sha256"] for items in payload["datasets"].values() for item in items
                }
            if digest not in self.hashes:
                return None

        directory = os.open(self.root / "objects", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            fd = os.open(digest, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                os.close(fd)
                raise ValueError("not a file")
            return os.fdopen(fd, "rb")
        finally:
            os.close(directory)


def byte_interval(header: str, size: int) -> tuple[int, int]:
    """Return one half-open range, rejecting multipart, empty or unsatisfiable requests."""
    match = RANGE.fullmatch(header)
    if not match or not any(match.groups()):
        raise ValueError
    start, end = match.groups()
    if not start:
        first, stop = max(0, size - int(end)), size
    else:
        first, stop = int(start), min(size, int(end) + 1) if end else size
    if first >= stop:
        raise ValueError
    return first, stop


def chunks(stream, remaining: int):
    while remaining:
        block = stream.read(min(remaining, 256 * 1024))
        if not block:
            raise OSError("incomplete object")
        remaining -= len(block)
        yield block


class PackageResponse(StreamingResponse):
    def __init__(self, stream, length, **options):
        self.stream = stream
        super().__init__(chunks(stream, length), **options)

    async def __call__(self, scope, receive, send):
        try:
            await super().__call__(scope, receive, send)
        finally:
            self.stream.close()


def create_app(root: Path, store: KeyStore, usage: Path, caps: Caps = DEFAULT_CAPS) -> FastAPI:
    init_usage(usage)
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None, redirect_slashes=False)
    quotas = Quotas(caps)
    catalog = PublishedCatalog(root)
    app.add_middleware(AccessGuard, store=store, quotas=quotas)

    @app.api_route("/v1/catalog", methods=["GET", "HEAD"])
    @app.api_route("/v1/packages/{digest}", methods=["GET", "HEAD"])
    async def download(request: Request):
        digest = request.path_params.get("digest")
        if digest is not None and not DIGEST.fullmatch(digest):
            return Response(status_code=404)
        path = f"/v1/packages/{digest}" if digest else "/v1/catalog"
        if (
            request.scope["raw_path"] != path.encode()
            or request.scope["query_string"]
            or "transfer-encoding" in request.headers
            or request.headers.get("content-length", "0") != "0"
        ):
            return Response(status_code=400)

        stream = None
        try:
            if digest is not None:
                stream = await run_in_threadpool(catalog.open_object, digest)
                if stream is None:
                    return Response(status_code=404)
                size = os.fstat(stream.fileno()).st_size
                etag = f'"{digest}"'
            else:
                data = await run_in_threadpool(catalog.read)
                size = len(data)
                etag = f'"{hashlib.sha256(data).hexdigest()}"'
            grant = request.state.grant
            headers = {
                "Cache-Control": "private, no-store",
                "X-Content-Type-Options": "nosniff",
                "X-Key-Expires-At": iso_time(grant.expires_at),
                "Content-Type": "application/octet-stream" if stream else "application/json",
                "Accept-Ranges": "bytes",
                "ETag": etag,
            }
            status, first, stop = 200, 0, size
            ranges = request.headers.getlist("range")
            if ranges and request.headers.get("if-range", etag) == etag:
                try:
                    first, stop = byte_interval(",".join(ranges), size)
                except ValueError:
                    headers["Content-Range"] = f"bytes */{size}"
                    return Response(status_code=416, headers=headers)
                status = 206
                headers["Content-Range"] = f"bytes {first}-{stop - 1}/{size}"
            length = stop - first
            headers["Content-Length"] = str(length)
            quotas.reserve(request.state.labels, 0 if request.method == "HEAD" else length)
            await run_in_threadpool(record_use, usage, grant.key_id)
            if request.method == "HEAD":
                return Response(status_code=status, headers=headers)
            if stream is None:
                return Response(data[first:stop], status_code=status, headers=headers)
            stream.seek(first)
            response = PackageResponse(stream, length, status_code=status, headers=headers)
            stream = None  # Response owns the descriptor until completion or disconnect.
            return response
        except (
            OSError,
            sqlite3.Error,
            ValueError,
            KeyError,
            TypeError,
            AttributeError,
            RecursionError,
        ):
            return Response(status_code=503)
        finally:
            if stream is not None:
                stream.close()

    return app


if __name__ == "__main__":
    os.umask(0o077)
    uvicorn.run(
        create_app(
            Path(os.environ["STOOLS_PACKAGES"]),
            KeyStore.from_env(),
            Path(os.environ["STOOLS_USAGE_DB"]),
        ),
        host="0.0.0.0",
        port=8443,
        limit_concurrency=64,
        **tls_options(),
    )
