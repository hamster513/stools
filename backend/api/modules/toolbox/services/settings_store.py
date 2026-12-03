"""Durable rule snapshot on the API data volume; never contains the HMAC key."""
from __future__ import annotations

import fcntl
import hashlib
import json
import os
import tempfile
from contextlib import contextmanager
from pathlib import Path

from pydantic import BaseModel, Field

from api.modules.toolbox.services.dictionaries import RulesError, parse_subnets

FIELDS = ('words', 'subnets', 'retention_days')


class WordIn(BaseModel):
    word: str = Field(min_length=1, max_length=255)
    alias: str = Field(default='', max_length=255)


class SubnetIn(BaseModel):
    cidr: str = Field(max_length=64)
    to: str = Field(max_length=64)


class ToolboxSettingsIn(BaseModel):
    words: list[WordIn] = Field(default_factory=list, max_length=1000)
    subnets: list[SubnetIn] = Field(default_factory=list, max_length=1000)
    retention_days: int = Field(default=7, ge=0, le=3650)
    revision: str | None = Field(default=None, pattern=r'^[a-f0-9]{64}$')


class SettingsStoreError(Exception):
    pass


def values(row):
    return {name: getattr(row, name) for name in FIELDS}


def revision(data):
    encoded = json.dumps({name: data[name] for name in FIELDS}, sort_keys=True).encode()
    return hashlib.sha256(encoded).hexdigest()


def validate(data):
    parse_subnets(data['subnets'])
    for field in ('word', 'alias'):
        items = [w[field].lower() for w in data['words'] if w[field]]
        if len(items) != len(set(items)):
            raise RulesError(f'повторяется {field} в списке слов')


def backup_path(data_dir: Path) -> Path:
    return data_dir / 'toolbox' / 'settings.json'


@contextmanager
def guard(data_dir: Path):
    """Keep the DB commit and snapshot publication ordered across API processes."""
    folder = backup_path(data_dir).parent
    try:
        folder.mkdir(parents=True, exist_ok=True, mode=0o700)
        fd = os.open(folder / 'settings.lock', os.O_CREAT | os.O_RDWR, 0o600)
        with os.fdopen(fd, 'w') as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            yield
    except OSError as exc:
        raise SettingsStoreError from exc


def load(data_dir: Path):
    path = backup_path(data_dir)
    try:
        with path.open('rb') as stream:
            raw = stream.read(2_000_001)
        if len(raw) > 2_000_000:
            raise ValueError('oversized snapshot')
        data = json.loads(raw)
        if set(data) != {'version', *FIELDS} or data['version'] != 1:
            raise ValueError('invalid snapshot schema')
        parsed = ToolboxSettingsIn.model_validate(data).model_dump(exclude={'revision'})
        validate(parsed)
        return parsed
    except FileNotFoundError:
        return None
    except (OSError, ValueError, TypeError) as exc:
        raise SettingsStoreError from exc


@contextmanager
def prepared(data_dir: Path, data):
    """Write/fsync before DB commit; publish only after commit and before success."""
    path = backup_path(data_dir)
    tmp = None
    try:
        fd, name = tempfile.mkstemp(prefix='.settings-', dir=path.parent)
        tmp = Path(name)
        with os.fdopen(fd, 'w') as stream:
            json.dump({'version': 1, **{name: data[name] for name in FIELDS}}, stream, ensure_ascii=False)
            stream.flush()
            os.fsync(stream.fileno())

        def publish():
            os.replace(tmp, path)
            directory = os.open(path.parent, os.O_RDONLY)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)

        yield publish
    except OSError as exc:
        raise SettingsStoreError from exc
    finally:
        if tmp is not None:
            tmp.unlink(missing_ok=True)
