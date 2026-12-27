"""Scheduled, single-writer publisher for the read-only STools update mirror."""
from __future__ import annotations

import argparse
import base64
import fcntl
import hashlib
import json
import logging
import os
import shutil
import tempfile
import time
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path

import ref_updates
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from . import publish_sources as feeds
from .publish_sources import CHAINS, SOURCES, MiB

LOG = logging.getLogger("publisher")
MAX_CATALOG = 4 * MiB
MAX_GENERATION = 1024
GiB = 1024 * MiB


def selection(value: str) -> tuple[str, ...]:
    names = tuple(item.strip() for item in value.split(","))
    if not set(names) <= set(SOURCES) or len(names) != len(set(names)):
        raise ValueError("unknown or duplicate source")
    return names


def _optional_path(key):
    return Path(os.environ[key]) if os.environ.get(key) else None


@dataclass(frozen=True)
class Settings:
    root: Path
    signing_key: Path
    sources: tuple[str, ...] = SOURCES
    previous_key: Path | None = None
    trends: Path | None = None
    interval: int = 21600
    feed_interval: int = 21600
    full_days: int = 30
    quota: int = 10 * GiB
    reserve: int = 3 * GiB

    @classmethod
    def from_env(cls, sources):
        if not os.getenv("STOOLS_PACKAGES") or not os.getenv("STOOLS_SIGNING_KEY"):
            raise ValueError("missing output or signing key path")
        interval = int(os.getenv("STOOLS_INTERVAL_SECONDS", "21600"))
        return cls(
            root=Path(os.environ["STOOLS_PACKAGES"]),
            signing_key=Path(os.environ["STOOLS_SIGNING_KEY"]),
            sources=selection(os.getenv("STOOLS_SOURCES", ",".join(SOURCES)) if sources is None else sources),
            previous_key=_optional_path("STOOLS_PREVIOUS_SIGNING_PUBLIC_KEY"),
            trends=_optional_path("STOOLS_TRENDS_BUNDLE"),
            interval=interval,
            feed_interval=int(os.getenv("STOOLS_FEED_INTERVAL_SECONDS", str(interval))),
            full_days=int(os.getenv("STOOLS_FULL_DAYS", "30")),
            quota=int(os.getenv("STOOLS_QUOTA_BYTES", str(10 * GiB))),
            reserve=int(os.getenv("STOOLS_RESERVE_BYTES", str(3 * GiB))),
        )

    def __post_init__(self):
        if (min(self.interval, self.feed_interval) < 60 or min(self.full_days, self.quota) < 1
                or self.reserve < 0 or self.signing_key.resolve().is_relative_to(self.root.resolve())):
            raise ValueError("invalid intervals, storage limits or signing key location")
        selection(",".join(self.sources))

    def seconds(self, name):
        return self.feed_interval if name in ("news", "trends") else self.interval


def _utcnow():
    return datetime.now(UTC).replace(microsecond=0)


def _iso(when):
    return when.isoformat().replace("+00:00", "Z")


def _encode(data):
    return json.dumps(data, separators=(",", ":"), sort_keys=True).encode()


def _sync(directory):
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def _objects(datasets):
    return {entry["sha256"]: entry["size"] for chain in datasets.values() for entry in chain}


def _latest_generation(entries):
    start = max(index for index, entry in enumerate(entries) if entry["mode"] == "full")
    return entries[start:]


class Publisher:
    def __init__(self, cfg: Settings):
        self.cfg = cfg
        self.root = cfg.root
        self.objects = self.root / "objects"
        self.catalog = self.root / "catalog.json"
        self.key = serialization.load_pem_private_key(cfg.signing_key.read_bytes(), password=None)
        if not isinstance(self.key, Ed25519PrivateKey):
            raise TypeError("expected an Ed25519 private key")
        self.verified = {}

    def _read(self):
        if not self.catalog.exists():
            return {"version": 1, "sequence": 0, "datasets": {}, "status": {}}
        with self.catalog.open("rb") as stream:
            raw = stream.read(MAX_CATALOG + 1)
        if len(raw) > MAX_CATALOG:
            raise ValueError("catalog exceeds limit")
        envelope = json.loads(raw)
        payload = base64.b64decode(envelope["payload"], validate=True)
        signature = base64.b64decode(envelope["signature"], validate=True)
        try:
            self.key.public_key().verify(signature, payload)
        except InvalidSignature:
            if not self.cfg.previous_key:
                raise
            previous = serialization.load_pem_public_key(self.cfg.previous_key.read_bytes())
            if not isinstance(previous, Ed25519PublicKey):
                raise TypeError("invalid previous public key")
            previous.verify(signature, payload)
        # A stopped publisher must be able to refresh its own expired catalog.
        state = json.loads(payload)
        if (state["version"] != 1 or type(state["sequence"]) is not int or state["sequence"] < 1
                or set(state["datasets"]) - set(SOURCES)):
            raise ValueError("invalid stored catalog")
        for chain in state["datasets"].values():
            if not chain or any(not ref_updates.SHA256.fullmatch(item["sha256"]) for item in chain):
                raise ValueError("invalid stored object")
        return state

    def _write(self, state, work, now):
        lifetime = max(172800, 3 * max(self.cfg.interval, self.cfg.feed_interval))
        new = {**state, "sequence": state["sequence"] + 1, "created_at": _iso(now),
               "expires_at": _iso(now + timedelta(seconds=lifetime))}
        payload = _encode(new)
        raw = _encode({"payload": base64.b64encode(payload).decode(),
                       "signature": base64.b64encode(self.key.sign(payload)).decode()})
        if len(raw) > MAX_CATALOG:
            raise ValueError("catalog exceeds limit")
        staged = work / "catalog.json"
        with staged.open("xb") as stream:
            os.fchmod(stream.fileno(), 0o600)
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        _sync(self.objects)
        os.replace(staged, self.catalog)
        _sync(self.root)
        return new

    def _collect(self, state):
        active = _objects(state["datasets"])
        for path in self.objects.iterdir():
            if ref_updates.SHA256.fullmatch(path.name) and path.name not in active:
                path.unlink()
                self.verified.pop(path.name, None)

    def _valid(self, entry):
        digest = entry["sha256"]
        path = self.objects / digest
        if path.is_symlink() or not path.is_file():
            return False
        info = path.stat()
        if info.st_size != entry["size"]:
            return False
        if self.verified.get(digest) != info.st_ctime_ns:
            if _digest(path) != digest:
                return False
            self.verified[digest] = info.st_ctime_ns
        return True

    def _store(self, name, package, now, base=None):
        if name in CHAINS:
            ref_updates.validate_checkpoint(name, package.target)
        if base is not None and name == "nvd" and (
            datetime.fromisoformat(package.target["cursor"]) <= datetime.fromisoformat(base["cursor"])
            or not set(base["years"]) <= set(package.target["years"])
        ):
            raise ValueError("NVD cursor or year coverage regressed")
        path = package.path
        size = path.stat().st_size
        if not 0 < size <= feeds.max_bytes(name):
            raise ValueError("invalid object size")
        digest = _digest(path)
        mode = "updates" if base is not None else "full"
        entry = {"mode": mode, "base": base, "target": package.target, "sha256": digest, "size": size,
                 "filename": feeds.filename(name, mode), "created_at": _iso(now)}
        if not self._valid(entry):
            with path.open("rb") as stream:
                os.fchmod(stream.fileno(), 0o600)
                os.fsync(stream.fileno())
            target = self.objects / digest
            os.replace(path, target)
            self.verified[digest] = target.stat().st_ctime_ns
        return entry

    def _refresh(self, name, old, work, now, force_full):
        if not all(self._valid(entry) for entry in old):
            # Never extend a broken chain from an unverified object.
            old = []
        generation = _latest_generation(old) if old else []
        incremental = name in CHAINS and bool(generation)
        if incremental:
            age = now - datetime.fromisoformat(generation[0]["created_at"])
            force_full |= age >= timedelta(days=self.cfg.full_days) or len(generation) >= MAX_GENERATION
        http = ref_updates.HttpClient(opener=feeds.Transport().open)

        def extend(base):
            with tempfile.TemporaryDirectory(dir=work) as folder:
                delta = feeds.updates(name, Path(folder), now, base, http)
                if delta is None:
                    return []
                entry = self._store(name, delta, now, base)
            if name == "ghsa" and any(item["target"] == entry["target"] for item in old):
                raise ValueError("GHSA returned an older revision")
            return [entry]

        if incremental and not force_full:
            return old + extend(old[-1]["target"]), "ok"

        previous = self.objects / old[-1]["sha256"] if old and not incremental else None
        min_time = now - timedelta(seconds=max(86400, 3 * self.cfg.feed_interval))
        package = feeds.full(name, work, now, previous, self.cfg.trends, min_time)
        if package is None:
            if not old:
                raise ValueError("initial full package is missing")
            return old, "ok"
        if package.path == previous:
            return old, package.status
        fresh = self._store(name, package, now)
        if not incremental:
            if old and fresh["sha256"] == old[-1]["sha256"]:
                return old, package.status
            return [fresh], package.status

        # Keep two generations meeting at one checkpoint. A native NVD feed
        # can predate our last delta, so catch both branches up to the same UTC
        # instant. For GHSA verify the old->new Git diff ends at the ZIP commit.
        tip = old[-1]["target"]
        if fresh["target"] == tip:
            return (generation if len(generation) > 1 else []) + [fresh], "ok"
        bridge = extend(tip)
        catchup = extend(fresh["target"]) if name == "nvd" else []
        if not bridge or bridge[-1]["target"] != (catchup or [fresh])[-1]["target"]:
            raise ValueError("full and incremental checkpoints disagree")
        return generation + bridge + [fresh] + catchup, "ok"

    def _admit(self, datasets, name, entries):
        candidate = {**datasets, name: entries}
        if sum(_objects(candidate).values()) > self.cfg.quota:
            # Drop the older generation only as a unit. The active full plus
            # every delta required to reach the tip must always fit together.
            candidate[name] = _latest_generation(entries)
        if (sum(_objects(candidate).values()) > self.cfg.quota
                or shutil.disk_usage(self.root).free < self.cfg.reserve):
            raise ValueError("storage quota exceeded")
        return candidate

    def _publish_one(self, state, name, force_full):
        now = _utcnow()
        datasets = state["datasets"]
        with tempfile.TemporaryDirectory(prefix=".build-", dir=self.root) as folder:
            work = Path(folder)
            try:
                # Reserve headroom for compressed files, validated source
                # copies and one output. All scratch/cache dies with this job.
                scratch = 2 * GiB if name in (*CHAINS, "oval", "trivy") else 2 * feeds.max_bytes(name)
                if shutil.disk_usage(self.root).free < self.cfg.reserve + scratch:
                    raise ValueError("insufficient free disk space")
                entries, status = self._refresh(name, datasets.get(name, []), work, now, force_full)
                datasets = self._admit(datasets, name, entries)
            except Exception as exc:  # noqa: BLE001 - isolate each supplier, including parser failures
                # Never expose upstream URLs, response content or credentials.
                LOG.warning("%s failed (%s), keeping prior publication", name, type(exc).__name__)
                status = "error"
            finished = _utcnow()
            statuses = {**state["status"], name: {"state": status, "checked_at": _iso(finished)}}
            new = self._write({**state, "datasets": datasets, "status": statuses}, work, finished)
        self._collect(new)
        LOG.log(logging.INFO if status == "ok" else logging.WARNING, "%s %s, sequence %s", name, status, new["sequence"])
        return new

    def run(self, *, once=False, force_full=False) -> bool:
        self.root.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.objects.mkdir(mode=0o700, exist_ok=True)
        with (self.root / ".publisher.lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            state = self._read()
            for stale in self.root.glob(".build-*"):
                if stale.is_dir() and not stale.is_symlink():
                    shutil.rmtree(stale)
            self._collect(state)
            healthy = True
            for name in self.cfg.sources:
                last = state["status"].get(name)
                if not once and not force_full and last:
                    age = (_utcnow() - datetime.fromisoformat(last["checked_at"])).total_seconds()
                    if 0 <= age < self.cfg.seconds(name):
                        continue
                state = self._publish_one(state, name, force_full)
                healthy &= state["status"][name]["state"] != "error"
            return healthy


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--once", action="store_true", help="check selected datasets now, then exit")
    parser.add_argument("--full", action="store_true", help="rotate NVD/GHSA baselines on this pass")
    parser.add_argument("--sources", help="comma-separated subset of " + ",".join(SOURCES))
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    try:
        cfg = Settings.from_env(args.sources)
        publisher = Publisher(cfg)
    except (KeyError, OSError, TypeError, ValueError):
        parser.error("check publisher settings, source IDs and signing key")
    force_full = args.full
    while True:
        try:
            ok = publisher.run(once=args.once, force_full=force_full)
        except Exception as exc:  # noqa: BLE001 - retry transient filesystem failures on schedule
            LOG.error("could not update catalog (%s)", type(exc).__name__)
            ok = False
        if args.once:
            return 0 if ok else 1
        force_full = False
        time.sleep(min(cfg.seconds(name) for name in cfg.sources))


if __name__ == "__main__":
    raise SystemExit(main())
