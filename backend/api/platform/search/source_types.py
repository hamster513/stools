"""Explicit public fields exported by a module into the local search index."""

from collections.abc import Callable, Iterable
from dataclasses import dataclass
from pathlib import Path

from sqlalchemy.orm import Session


@dataclass(frozen=True)
class FileGap:
    """An expected snapshot was unavailable; other snapshots can still be searched."""


@dataclass(frozen=True)
class Source:
    key: str
    area: str
    label: str
    tables: tuple[str, ...]
    sql: str = ""
    level: str = "read"
    requires: tuple[str, ...] = ()
    loader: Callable[[Session, Path], Iterable[dict | FileGap]] | None = None
