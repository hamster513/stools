"""Build packages exclusively from STools' fixed, offline-kit sources."""
from __future__ import annotations

import csv
import gzip
import hashlib
import json
import os
import tarfile
import time
import zipfile
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from http.client import IncompleteRead
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import build_opener

import ghsa
import ijson
import offline_download
import offline_http
import offline_sources
import os_lifecycle_archive
import ref_updates
import trivy_db_archive
import vendor_oval_archive

MiB = 1024**2
SOURCES = (*offline_download.DATASETS, "mitre", "trends")
CHAINS = ("nvd", "ghsa")
INTEL = ("news", "sigma", "elastic")
LIMITS = {"mitre": 120 * MiB, "os-lifecycle": MiB, **dict.fromkeys(INTEL, 64 * MiB)}
MITRE = "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json"


def max_bytes(name: str) -> int:
    return LIMITS.get(name, ref_updates.MAX_BUNDLE_BYTES)


def filename(name: str, mode: str) -> str:
    return f"{name}-{mode}.{'json' if name == 'mitre' else 'zip'}"


@dataclass(frozen=True)
class Package:
    path: Path
    target: dict | None = None
    status: str = "ok"


class Redirects(offline_http.Redirects):
    """Only allow same-host HTTPS redirects and the official registry CDNs."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        source, target = urlsplit(req.full_url), urlsplit(newurl)
        cdns = {("ghcr.io", "pkg-containers.githubusercontent.com"),
                ("mirror.gcr.io", "storage.googleapis.com")}
        if target.scheme != "https" or (source.netloc != target.netloc and (source.netloc, target.netloc) not in cdns):
            raise ValueError("unapproved upstream redirect")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


class Transport(offline_http.Transport):
    def __init__(self):
        super().__init__(lang="en")
        self.opener = build_opener(Redirects())

    def _download(self, url, target, **kwargs):
        if urlsplit(url).scheme != "https":
            raise ValueError("upstream must use HTTPS")
        for attempt in range(3):
            try:
                return super()._download(url, target, **kwargs)
            except (URLError, TimeoutError, ConnectionError, IncompleteRead, ValueError) as exc:
                if isinstance(exc, ValueError) and str(exc) != "incomplete_response":
                    raise
                if isinstance(exc, HTTPError) and exc.code not in {408, 429, 500, 502, 503, 504}:
                    raise
                if attempt == 2:
                    raise
                time.sleep(2**attempt)


def _bounded_chunks(stream, limit):
    while chunk := stream.read(1024 * 1024):
        limit -= len(chunk)
        if limit < 0:
            raise ValueError("uncompressed source exceeds limit")
        yield chunk


def _nvd_year(path: Path, year: int, now: datetime) -> tuple[set[int], str]:
    # Match record_full_checkpoint: the 2002 file also holds 1999–2001 CVEs.
    years = set()
    stamp = expected = None
    rows = 0
    identifiers = set()
    with gzip.open(path) as source:
        for key, event, value in ijson.parse(ijson.from_iter(_bounded_chunks(source, 1024 * MiB))):
            if key == "timestamp":
                if stamp is not None or event != "string":
                    raise ValueError("invalid NVD timestamp")
                stamp = datetime.fromisoformat(value)
                if stamp.tzinfo is None:
                    stamp = stamp.replace(tzinfo=UTC)
            elif key == "totalResults":
                expected = value
            elif key == "vulnerabilities.item" and event == "start_map":
                rows += 1
            elif key == "vulnerabilities.item.cve.id":
                match = ref_updates.CVE_ID.fullmatch(value) if event == "string" else None
                if not match or max(2002, int(match[1])) != year:
                    raise ValueError("invalid CVE year")
                years.add(int(match[1]))
                if value in identifiers:
                    raise ValueError("duplicate CVE identifier")
                identifiers.add(value)
    if (not years or not stamp or stamp > now + timedelta(minutes=5)
            or expected not in (None, rows) or rows != len(identifiers)):
        raise ValueError("incomplete NVD feed")
    return years, stamp.astimezone(UTC).isoformat().replace("+00:00", "Z")


def _has_rows(name, path):
    """Do not replace an importable snapshot with empty but well-formed headers."""
    if name == "attack":
        return ref_updates._has_attack_mapping(path.name, path.read_bytes())
    if name == "epss":
        with gzip.open(path, "rt", encoding="utf-8-sig") as stream:
            sample = stream.read(65536)
        rows = csv.DictReader(line for line in sample.splitlines() if not line.startswith("#"))
        return any(ref_updates.CVE_ID.fullmatch(row.get("cve") or "") for row in rows)
    if name == "exploitdb":
        with path.open(encoding="utf-8-sig", newline="") as stream:
            return any((row.get("id") or "").isdigit() for row in csv.DictReader(stream))
    with path.open("rb") as stream:
        if name == "kev":
            return any(ref_updates.CVE_ID.fullmatch(cve) for cve in ijson.items(stream, "vulnerabilities.item.cveID"))
        return any(isinstance(record, dict) for _, record in ijson.kvitems(stream, ""))


GHSA_TARBALL = "https://codeload.github.com/github/advisory-database/tar.gz/refs/heads/main"


class _LimitedGzip(gzip.GzipFile):
    """Bound the stream including PAX headers, padding and skipped members."""

    def read(self, size=-1):
        if not 0 <= size <= ghsa.MAX_MEMBER_BYTES:
            raise ValueError("invalid tar read size")
        block = super().read(size)
        if self.tell() > ghsa.MAX_TOTAL_BYTES:
            raise ValueError("GHSA tar exceeds uncompressed limit")
        return block


class _TarEntry(tarfile.TarInfo):
    @classmethod
    def frombuf(cls, buf, encoding, errors):
        entry = super().frombuf(buf, encoding, errors)
        if not 0 <= entry.size <= ghsa.MAX_MEMBER_BYTES:
            raise ValueError("oversized tar entry")
        return entry


def _compact_ghsa(source: Path, target: Path) -> tuple[dict, int]:
    """GitHub's ZIP exceeds 500 MiB due to one directory entry per advisory.

    Stream its Git archive instead, keeping the original OSV bytes and names.
    Never extract paths to disk. The native reader validates the resulting ZIP.
    """
    prefix = "advisory-database-main/"
    count = entries = 0
    with _LimitedGzip(source, "rb") as stream, zipfile.ZipFile(
        target, "x", compression=zipfile.ZIP_DEFLATED, compresslevel=6
    ) as out:
        with tarfile.open(fileobj=stream, mode="r|", tarinfo=_TarEntry) as archive:
            revision = archive.pax_headers.get("comment", "")
            checkpoint = {"revision": revision}
            ref_updates.validate_checkpoint("ghsa", checkpoint)
            out.comment = revision.encode("ascii")
            while (member := archive.next()) is not None:
                # On Python 3.12 even stream readers cache all TarInfo objects.
                archive.members.clear()
                entries += 1
                if entries > ghsa.MAX_ENTRIES or not 0 <= member.size <= ghsa.MAX_MEMBER_BYTES:
                    raise ValueError("GHSA tar entry limit exceeded")
                if not (member.isdir() or member.isfile()) or member.issparse():
                    raise ValueError("unsupported tar entry")
                if member.name == prefix[:-1] and member.isdir():
                    continue
                if not member.name.startswith(prefix):
                    raise ValueError("unexpected GHSA root")
                path = ref_updates._path(member.name[len(prefix):])
                if member.isdir() or not path.endswith(".json") or not path.startswith(
                    ("advisories/github-reviewed/", "advisories/unreviewed/")
                ):
                    continue
                ref_updates._advisory_id(path)
                if member.name in out.NameToInfo:
                    raise ValueError("duplicate GHSA path")
                handle = archive.extractfile(member)
                if handle is None:
                    raise ValueError("missing advisory data")
                with handle:
                    data = handle.read(ghsa.MAX_MEMBER_BYTES + 1)
                if len(data) != member.size:
                    raise ValueError("incomplete GHSA member")
                out.writestr(member.name, data)
                if target.stat().st_size > max_bytes("ghsa"):
                    raise ValueError("GHSA package exceeds size limit")
                count += 1
        # A TAR end marker can precede the gzip trailer. Verify the CRC too.
        while block := stream.read(MiB):
            if block.strip(b"\0"):
                raise ValueError("unexpected data after end of GHSA tar")
    if not count or target.stat().st_size > max_bytes("ghsa"):
        raise ValueError("empty or oversized GHSA snapshot")
    return checkpoint, count


class FullTransport(Transport):
    """Inspect each native file before the offline kit wraps and removes it."""

    def __init__(self, name: str, now: datetime):
        super().__init__()
        self.name, self.now = name, now
        self.remaining = 16 * MiB if name == "kev" else max_bytes(name)
        self.has_rows = False
        self.stamps: dict[int, str] = {}
        self.target = None

    def download(self, url, target, *, limit, **kwargs):
        if self.name == "ghsa":
            packed = target.with_suffix(".tar.gz")
            result = super().download(GHSA_TARBALL, packed, limit=min(limit, self.remaining), **kwargs)
            self.target, count = _compact_ghsa(packed, target)
            if sum(1 for _ in ghsa.iter_advisories(target)) != count:
                raise ValueError("missing GHSA data after packaging")
            return result
        result = super().download(url, target, limit=min(limit, self.remaining), **kwargs)
        self.remaining -= target.stat().st_size
        if self.name == "nvd":
            year = int(target.name.removesuffix(".json.gz").split("-")[-1])
            years, stamp = _nvd_year(target, year, self.now)
            self.stamps.update(dict.fromkeys(years, stamp))
            self.target = {"years": sorted(self.stamps), "cursor": min(self.stamps.values(), key=datetime.fromisoformat)}
        elif not self.has_rows:
            self.has_rows = _has_rows(self.name, target)
        return result


def _check_mitre(path: Path):
    kind = None
    has_pattern = False
    with path.open("rb") as stream:
        for key, _, value in ijson.parse(stream):
            if key == "type":
                kind = value
            if key == "objects.item.type" and value == "attack-pattern":
                has_pattern = True
    if kind != "bundle" or not has_pattern:
        raise ValueError("invalid MITRE enterprise bundle")


def _check_trends(path: Path) -> dict:
    with zipfile.ZipFile(path) as archive:
        if (sorted(archive.namelist()) != ["manifest.json", "pages.jsonl"]
                or sum(item.file_size for item in archive.infolist()) > max_bytes("trends")
                or archive.getinfo("manifest.json").file_size > 65536):
            raise ValueError("invalid collector bundle")
        manifest = json.loads(archive.read("manifest.json"))
        snapshot = manifest.get("format") == "snapshot-v1" and manifest["protocol_version"] == 3
        protocol = manifest["event_protocol_version" if snapshot else "protocol_version"]
        if protocol not in (1, 2) or manifest["after"] != 0:
            raise ValueError("expected collector full export")
        fields = ["collector_id", "epoch", "until_seq"]
        if snapshot:
            fields += ["snapshot_id", "baseline_seq"]
        digest = hashlib.sha256()
        cursor = 0
        with archive.open("pages.jsonl") as stream:
            while line := stream.readline(8 * MiB + 1):
                if len(line) > 8 * MiB:
                    raise ValueError("collector page exceeds limit")
                digest.update(line)
                page = json.loads(line)
                if page["protocol_version"] != protocol or any(page[key] != manifest[key] for key in fields):
                    raise ValueError("inconsistent collector pages")
                for event in page["events"]:
                    cursor += 1
                    if event["seq"] != cursor:
                        raise ValueError("non-contiguous collector event")
                if page["next_cursor"] != cursor or page["has_more"] != (cursor < page["until_seq"]):
                    raise ValueError("invalid collector cursor")
        if not cursor or cursor != manifest["until_seq"] or digest.hexdigest() != manifest["sha256"]:
            raise ValueError("invalid collector checksum or missing events")
        return manifest


def _copy_trends(source, output, previous, min_time):
    with source.open("rb") as stream, output.open("xb") as dest:
        if os.fstat(stream.fileno()).st_mtime < min_time.timestamp():
            raise ValueError("collector export is stale")
        for chunk in _bounded_chunks(stream, max_bytes("trends")):
            dest.write(chunk)
    manifest = _check_trends(output)
    status = manifest.get("source_status", "ok")
    if status not in ("ok", "partial"):
        raise ValueError("collector reports unavailable sources")
    if previous:
        with zipfile.ZipFile(previous) as archive:
            old = json.loads(archive.read("manifest.json"))
        if (old["collector_id"], old["epoch"]) == (manifest["collector_id"], manifest["epoch"]):
            if manifest.get("baseline_seq", manifest["until_seq"]) < old.get("baseline_seq", old["until_seq"]):
                raise ValueError("collector export is older than published state")
            if old["sha256"] == manifest["sha256"] and old.get("source_status", "ok") == status:
                return Package(previous, status=status)
    return Package(output, status=status)


def _quiet(message):
    pass


def _unchanged(name, previous, output):
    """Compare contents without ZIP timestamps. Preserve the published object on a no-op."""
    with zipfile.ZipFile(previous) as old, zipfile.ZipFile(output) as new:
        if sorted(old.namelist()) != sorted(new.namelist()):
            return False
        for member in old.namelist():
            if name in (*INTEL, "os-lifecycle") and member in ("manifest.json", os_lifecycle_archive.MANIFEST_NAME):
                a, b = json.loads(old.read(member)), json.loads(new.read(member))
                a.pop("generated_at", None)
                b.pop("generated_at", None)
                if a != b:
                    return False
                continue
            left, right = old.getinfo(member), new.getinfo(member)
            if (left.file_size, left.CRC) != (right.file_size, right.CRC):
                return False
            with old.open(member) as a, new.open(member) as b:
                while data := a.read(MiB):
                    if data != b.read(len(data)):
                        return False
    return True


def full(name: str, work: Path, now: datetime, previous: Path | None,
         trends: Path | None, min_time: datetime) -> Package | None:
    output = work / filename(name, "full")
    transport = Transport()
    cache = work / "cache"
    if name == "trends":
        if not trends:
            raise ValueError("missing collector export path")
        return _copy_trends(trends, output, previous, min_time)
    if name == "mitre":
        transport.download(MITRE, output, limit=max_bytes(name), timeout=120)
        _check_mitre(output)
        return Package(output)
    if name in ref_updates.SOURCES:
        transport = FullTransport(name, now)
        result = offline_sources.full_reference(name, output, transport, now, _quiet, lang="en")
        if name in CHAINS:
            ref_updates.validate_checkpoint(name, transport.target)
            return Package(output, transport.target)
        if not transport.has_rows:
            raise ValueError("empty reference snapshot")
    elif name in INTEL:
        result = offline_sources.intel_archive(name, output, transport, "full", None, now, cache, _quiet, lang="en")
        if not result.get("items"):
            raise ValueError("empty news or rules archive")
    elif name == "trivy":
        active = None
        if previous:
            with zipfile.ZipFile(previous) as archive:
                active, _ = trivy_db_archive.layer_descriptor(archive.read(trivy_db_archive.MANIFEST))
        result = trivy_db_archive.download_database(output, cache, transport, _quiet, "en", active_digest=active)
        if result["status"] == "unchanged":
            return None
    elif name == "oval":
        result = vendor_oval_archive.download_archive(output, cache, transport, _quiet)
    elif name == "os-lifecycle":
        def fetch(url):
            if url not in os_lifecycle_archive.FETCH_URLS:
                raise ValueError("unknown OS lifecycle source")
            return transport.fetch(url, os_lifecycle_archive.MAX_SOURCE_BYTES, 60)

        catalog = os_lifecycle_archive.collect(fetch)
        output.write_bytes(os_lifecycle_archive.encode_archive(catalog))
        result = {"status": "partial" if any(item["error"] for item in catalog["sources"]) else "ok"}
    else:
        raise ValueError("unsupported source")
    status = result["status"]
    # News upserts items. Lifecycle replaces successful providers independently.
    if status != "ok" and not (status == "partial" and name in ("news", "os-lifecycle")):
        raise ValueError("incomplete source")
    if previous and _unchanged(name, previous, output):
        return Package(previous, status=status)
    return Package(output, status=status)


def updates(name: str, work: Path, now: datetime, base: dict, http) -> Package | None:
    state = {"format": "stools-reference-state", "version": 1, "sources": {name: base}}
    output = work / filename(name, "updates")
    manifest, next_state = ref_updates.build_update_bundle(
        output, state, [name], work / "cache", now=now,
        http=http,
    )
    entry, = manifest["sources"]
    target = next_state["sources"][name]
    if entry["name"] != name or entry["base"] != base or entry["target"] != target:
        raise ValueError("invalid incremental package")
    if target == base:
        return None
    return Package(output, target)
