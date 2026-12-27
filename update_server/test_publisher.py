"""Offline publication tests. No network, real Ed25519 keys and real package formats."""
import base64
import gzip
import hashlib
import io
import json
import tarfile
import zipfile
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from urllib.request import Request

import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from . import publish_sources as feeds
from . import publisher as pub


def _key(path):
    key = Ed25519PrivateKey.generate()
    path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                       serialization.NoEncryption()))
    return key


@pytest.fixture
def config(tmp_path):
    path = tmp_path / "signing.pem"
    _key(path)
    return pub.Settings(root=tmp_path / "packages", signing_key=path, sources=("nvd",), reserve=0)


def _catalog(job):
    envelope = json.loads(job.catalog.read_bytes())
    payload = base64.b64decode(envelope["payload"], validate=True)
    job.key.public_key().verify(base64.b64decode(envelope["signature"], validate=True), payload)
    state = json.loads(payload)
    objects = pub._objects(state["datasets"])
    assert {path.name for path in job.objects.iterdir()} == set(objects)
    for digest, size in objects.items():
        path = job.objects / digest
        assert path.stat().st_size == size and pub._digest(path) == digest
        assert path.stat().st_mode & 0o777 == 0o600
    assert not list(job.root.glob(".build-*"))
    return state


def test_nvd_real_baseline_delta_and_rotation_converge(config, monkeypatch):
    now = datetime(2003, 5, 1, 13, tzinfo=UTC)
    monkeypatch.setattr(pub, "_utcnow", lambda: now)
    stamp = "2003-05-01T10:00:00.1234567"

    def download(self, url, target, **kwargs):
        first = "2002" in url
        ids = ["CVE-1999-1234", "CVE-2002-1000"] if first else ["CVE-2003-4000"]
        doc = {"timestamp": stamp if first else "2003-05-01T12:30:00Z",
               "vulnerabilities": [{"cve": {"id": cve}} for cve in ids], "totalResults": len(ids)}
        target.write_bytes(gzip.compress(json.dumps(doc).encode()))

    def fetch(self, url, headers):
        assert url.startswith(feeds.ref_updates.NVD_API)
        page = {"vulnerabilities": [{"cve": {"id": "CVE-2003-4000", "lastModified": pub._iso(now)}}],
                "totalResults": 1, "startIndex": 0}
        return feeds.ref_updates.HttpResponse(200, {}, json.dumps(page).encode())

    monkeypatch.setattr(feeds.Transport, "_download", download)
    monkeypatch.setattr(feeds.ref_updates.HttpClient, "__call__", fetch)
    job = pub.Publisher(config)
    assert job.run(once=True)
    initial, = _catalog(job)["datasets"]["nvd"]
    assert initial["target"] == {"years": [1999, 2002, 2003], "cursor": "2003-05-01T10:00:00.123456Z"}
    now += timedelta(hours=1)
    assert job.run(once=True)
    first, delta = _catalog(job)["datasets"]["nvd"]
    assert first == initial and delta["base"] == initial["target"]
    with zipfile.ZipFile(job.objects / delta["sha256"]) as archive:
        entry, = json.loads(archive.read(feeds.ref_updates.MANIFEST_NAME))["sources"]
        assert entry["base"] == delta["base"] and entry["target"] == delta["target"]
        assert entry["mode"] == "delta" and len(entry["files"]) == 1

    # Annual snapshots lag the prior API cursor. Both generations must converge.
    stamp = "2003-05-01T12:00:00Z"
    now += timedelta(hours=1)
    assert job.run(once=True, force_full=True)
    first, delta, bridge, full, catchup = _catalog(job)["datasets"]["nvd"]
    assert bridge["base"] == delta["target"]
    assert catchup["base"] == full["target"]
    assert bridge["target"] == catchup["target"]
    assert catchup["target"]["cursor"] == pub._iso(now)


@pytest.mark.parametrize("stamp", [None, "invalid", "2099-01-01T00:00:00Z"])
def test_nvd_no_guessing_from_file_age_or_clock(tmp_path, stamp):
    path = tmp_path / "nvd.gz"
    doc = {"timestamp": stamp, "vulnerabilities": [{"cve": {"id": "CVE-2002-1111"}}]}
    path.write_bytes(gzip.compress(json.dumps(doc).encode()))
    with pytest.raises(ValueError):
        feeds._nvd_year(path, 2002, datetime(2026, 1, 1, tzinfo=UTC))


def _github_tar(target, revision, items, *, link=False):
    with tarfile.open(target, "w:gz", pax_headers={"comment": revision}) as archive:
        for path, body in items:
            info = tarfile.TarInfo("advisory-database-main/" + path)
            info.size = len(body)
            if link:
                info.type = tarfile.SYMTYPE
                info.linkname = "outside"
            archive.addfile(info, io.BytesIO(body))


def test_ghsa_compact_snapshot_preserves_data_and_commit(config, monkeypatch):
    codes = ["GHSA-2345-6789-cfgh", "GHSA-2345-6789-cfgj"]
    items = [(f"advisories/{kind}/2026/01/{code}/{code}.json", json.dumps({"id": code}).encode())
             for kind, code in zip(("github-reviewed", "unreviewed"), codes, strict=True)]
    revision = "f" * 40

    def download(self, url, target, **kwargs):
        assert url == "https://codeload.github.com/github/advisory-database/tar.gz/refs/heads/main"
        assert kwargs["limit"] <= feeds.max_bytes("ghsa")
        _github_tar(target, revision, [("README.md", b"unrelated"), *items])

    monkeypatch.setattr(feeds.Transport, "_download", download)
    job = pub.Publisher(replace(config, sources=("ghsa",)))
    assert job.run(once=True)
    entry, = _catalog(job)["datasets"]["ghsa"]
    assert entry["target"] == {"revision": revision}
    with zipfile.ZipFile(job.objects / entry["sha256"]) as outer:
        assert outer.namelist() == ["advisory-database.zip"]
        with zipfile.ZipFile(io.BytesIO(outer.read(outer.namelist()[0]))) as inner:
            assert inner.comment.decode() == revision
            assert len(inner.infolist()) == 2
            for path, body in items:
                assert inner.read("advisory-database-main/" + path) == body


@pytest.mark.parametrize("problem", ["traversal", "duplicate", "link", "oversize", "truncated"])
def test_ghsa_rejects_bad_tar(tmp_path, problem, monkeypatch):
    code = "GHSA-2345-6789-cfgh"
    path = f"advisories/unreviewed/2026/01/{code}/{code}.json"
    member = ("../" + path if problem == "traversal" else path, json.dumps({"id": code}).encode())
    source = tmp_path / "input.tar.gz"
    _github_tar(source, "b" * 40, [member] * (2 if problem == "duplicate" else 1), link=problem == "link")
    if problem == "oversize":
        monkeypatch.setattr(feeds.ghsa, "MAX_MEMBER_BYTES", 8)
    elif problem == "truncated":
        source.write_bytes(source.read_bytes()[:-7])
    with pytest.raises((ValueError, EOFError, tarfile.TarError, OSError)):
        feeds._compact_ghsa(source, tmp_path / "out.zip")


def test_ghsa_deletion_noop_and_rejection_of_wrong_or_missing_revision(config, monkeypatch):
    identifier = "GHSA-2345-6789-cfgh"
    source_path = f"advisories/github-reviewed/2025/03/{identifier}/{identifier}.json"
    revision = "a" * 40

    def download(self, url, target, **kwargs):
        _github_tar(target, revision, [(source_path, json.dumps({"id": identifier}).encode())])

    def changes(self, base):
        return "b" * 40, [], [] if base == "b" * 40 else [source_path]

    monkeypatch.setattr(feeds.Transport, "_download", download)
    monkeypatch.setattr(feeds.ref_updates.GitAdvisorySource, "changes", changes)
    job = pub.Publisher(replace(config, sources=("ghsa",)))
    assert job.run(once=True)
    assert job.run(once=True)
    old = _catalog(job)["datasets"]["ghsa"]
    full, delta = old
    assert full["target"] == delta["base"] == {"revision": revision}
    assert delta["target"] == {"revision": "b" * 40}
    with zipfile.ZipFile(job.objects / delta["sha256"]) as archive:
        entry, = json.loads(archive.read(feeds.ref_updates.MANIFEST_NAME))["sources"]
        assert entry["deleted_ids"] == [identifier]
    assert job.run(once=True)  # Git reports the same tip.
    for revision in ["", "c" * 40]:
        assert not job.run(once=True, force_full=True)
        state = _catalog(job)
        assert state["datasets"]["ghsa"] == old
        assert state["status"]["ghsa"]["state"] == "error"


def _trends(path, *, count=1, invalid=False):
    page = {"protocol_version": 2, "collector_id": "collector", "epoch": "one", "until_seq": count}
    rows = [{"seq": seq} for seq in range(1, count + 1)]
    raw = json.dumps({**page, "next_cursor": count, "events": rows, "has_more": False}).encode() + b"\n"
    manifest = {**page, "after": 0, "sha256": "wrong" if invalid else hashlib.sha256(raw).hexdigest()}
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("manifest.json", json.dumps(manifest))
        archive.writestr("pages.jsonl", raw)


def test_cli_schedule_validates_trends_and_preserves_last_good(config, monkeypatch, tmp_path):
    source = tmp_path / "input.zip"
    _trends(source, count=2)
    for name, value in {"STOOLS_PACKAGES": config.root, "STOOLS_SIGNING_KEY": config.signing_key,
                        "STOOLS_SOURCES": "trends", "STOOLS_TRENDS_BUNDLE": source,
                        "STOOLS_RESERVE_BYTES": "0", "STOOLS_FEED_INTERVAL_SECONDS": "120"}.items():
        monkeypatch.setenv(name, str(value))
    assert pub.main(["--once"]) == 0
    job = pub.Publisher(pub.Settings.from_env(None))
    first = _catalog(job)
    assert first["sequence"] == 1
    assert job.run() and _catalog(job) == first  # recent check survives restart
    _trends(source, count=1)
    assert pub.main(["--once"]) == 1  # valid but older
    _trends(source, count=3, invalid=True)
    assert pub.main(["--once"]) == 1
    state = _catalog(job)
    assert state["datasets"] == first["datasets"] and state["status"]["trends"]["state"] == "error"
    _trends(source, count=3)
    assert pub.main(["--once"]) == 0
    assert _catalog(job)["datasets"] != first["datasets"]


def test_key_rotation_requires_old_public_key_and_rejects_tampering(config, tmp_path):
    source = tmp_path / "input.zip"
    _trends(source)
    cfg = replace(config, sources=("trends",), trends=source)
    original = pub.Publisher(cfg)
    assert original.run(once=True)
    previous = tmp_path / "previous.pub"
    previous.write_bytes(original.key.public_key().public_bytes(serialization.Encoding.PEM,
                                                               serialization.PublicFormat.SubjectPublicKeyInfo))
    _key(cfg.signing_key)
    with pytest.raises(InvalidSignature):
        pub.Publisher(cfg).run(once=True)
    job = pub.Publisher(replace(cfg, previous_key=previous))
    assert job.run(once=True)
    assert _catalog(job)["sequence"] == 2
    envelope = json.loads(job.catalog.read_bytes())
    envelope["payload"] = base64.b64encode(b"{}").decode()
    job.catalog.write_text(json.dumps(envelope))
    with pytest.raises(InvalidSignature):
        job.run(once=True)


def test_isolated_failures_partial_status_and_no_credential_leak(config, monkeypatch, caplog):
    def download(self, url, target, **kwargs):
        if url == feeds.MITRE:
            target.write_bytes(b'{"type":"bundle","objects":[{"type":"attack-pattern"}]}')
            return
        raise OSError("private-upstream-secret")

    def intel(name, output, *args, **kwargs):
        with zipfile.ZipFile(output, "x") as archive:
            archive.writestr("manifest.json", "{}")
            archive.writestr("items.jsonl", "{}")
        return {"status": "partial", "items": 1}

    monkeypatch.setattr(feeds.Transport, "_download", download)
    monkeypatch.setattr(feeds.offline_sources, "intel_archive", intel)
    job = pub.Publisher(replace(config, sources=("kev", "mitre", "news", "sigma")))
    assert not job.run(once=True)
    state = _catalog(job)
    assert set(state["datasets"]) == {"mitre", "news"}
    assert state["status"]["news"]["state"] == "partial"
    assert state["status"]["kev"]["state"] == state["status"]["sigma"]["state"] == "error"
    assert "private-upstream-secret" not in caplog.text + json.dumps(state)


def test_quota_and_disk_floor_leave_last_good_active(config, tmp_path):
    source = tmp_path / "input.zip"
    _trends(source)
    cfg = replace(config, sources=("trends",), trends=source)
    job = pub.Publisher(cfg)
    assert job.run(once=True)
    old = _catalog(job)
    _trends(source, count=50)
    for limited in (replace(cfg, quota=10), replace(cfg, reserve=10**18)):
        assert not pub.Publisher(limited).run(once=True)
        assert _catalog(job)["datasets"] == old["datasets"]


def test_interrupted_commit_keeps_signed_catalog_and_cleans_orphans(config, monkeypatch, tmp_path):
    source = tmp_path / "input.zip"
    _trends(source)
    job = pub.Publisher(replace(config, sources=("trends",), trends=source))
    assert job.run(once=True)
    before = job.catalog.read_bytes()
    _trends(source, count=4)
    replace_file = pub.os.replace

    def crash(src, dst):
        if dst == job.catalog:
            raise OSError("simulated failure")
        return replace_file(src, dst)

    with monkeypatch.context() as context:
        context.setattr(pub.os, "replace", crash)
        with pytest.raises(OSError):
            job.run(once=True)
    assert job.catalog.read_bytes() == before
    stale = job.root / ".build-interrupted"
    stale.mkdir()
    (stale / "cache").write_bytes(b"partial")
    assert job.run(once=True)
    assert _catalog(job)["sequence"] == 2


def test_fixed_sources_and_redirects():
    assert len(feeds.SOURCES) == 15
    for invalid in ("", "nvd,ghsa,nvd", "https://example.com", "../secret"):
        with pytest.raises(ValueError):
            pub.selection(invalid)
    with pytest.raises(ValueError):
        feeds.Redirects().redirect_request(Request(feeds.MITRE), None, 301, "", {}, "https://other.invalid/file")


def test_empty_snapshot_does_not_replace_valid_kev(config, monkeypatch):
    rows = [{"cveID": "CVE-2025-1111"}]

    def download(self, url, target, **kwargs):
        target.write_text(json.dumps({"vulnerabilities": rows}))

    monkeypatch.setattr(feeds.Transport, "_download", download)
    job = pub.Publisher(replace(config, sources=("kev",)))
    assert job.run(once=True)
    old = _catalog(job)["datasets"]
    assert job.run(once=True)
    assert _catalog(job)["datasets"] == old
    rows.clear()
    assert not job.run(once=True)
    assert _catalog(job)["datasets"] == old


def test_transport_retries_truncation_and_connection_failure_only(monkeypatch, tmp_path):
    failures = [ValueError("incomplete_response"), TimeoutError()]
    delays = []

    def interrupted(self, url, target, **kwargs):
        if failures:
            raise failures.pop(0)
        return {}

    monkeypatch.setattr(feeds.offline_http.Transport, "_download", interrupted)
    monkeypatch.setattr(feeds.time, "sleep", delays.append)
    transport = feeds.Transport()
    target = tmp_path / "output"
    assert transport._download(feeds.MITRE, target, limit=1) == {}
    assert delays == [1, 2]
    failures.append(ValueError("response_too_large"))
    with pytest.raises(ValueError):
        transport._download(feeds.MITRE, target, limit=1)
    assert delays == [1, 2]
