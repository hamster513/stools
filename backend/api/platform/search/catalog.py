"""Module-owned projections; adding a source also registers its import dependencies."""

import hashlib
import inspect
import re
from functools import lru_cache

from .exposed_hosts import SOURCE as EXPOSED
from .source_types import Source
from .sources_intel import SOURCES as INTEL
from .sources_inventory import SOURCES as INVENTORY

SOURCES = (*INVENTORY, *INTEL, EXPOSED)
BY_KEY = {source.key: source for source in SOURCES}
assert len(BY_KEY) == len(SOURCES)
assert all(re.fullmatch(r"[a-z0-9_.-]+", s.key) for s in SOURCES)
assert all(re.fullmatch(r"[a-z][a-z0-9_]*", t) for s in SOURCES for t in s.tables)


@lru_cache(maxsize=16)
def _module_source(loader):
    # Helpers that redact or parse a file are part of its projection, too.
    return inspect.getsource(inspect.getmodule(loader))


@lru_cache(maxsize=512)
def signature(source: Source) -> str:
    fields = (
        source.sql,
        source.area,
        source.level,
        *source.requires,
        *source.tables,
        _module_source(source.loader) if source.loader else "",
    )
    return hashlib.sha256("\0".join(fields).encode()).hexdigest()
