"""One OS label and family for list filters, counters and exports."""
from __future__ import annotations

import re
from typing import Any

from sqlalchemy import case, func, select

from api.modules.assets.models import Asset, LifecycleIdentity

# Match explicit names, never infer an OS family from the hostname or the EoL status.
_FAMILIES = {
    "windows": r"\b(windows|winnt|win32|win64)\b",
    "macos": r"^(apple )?(mac ?os( x)?|os x|darwin|mac)\b",
    "network": r"^(cisco )?(ios[ -]?(xe|xr)|nx-?os|asa|junos|routeros|fortios|pan-os|arista eos|huawei vrp)\b",
    "mobile": r"^(apple )?(android|ios|ipados)\b",
    "linux": (r"\b(linux|debian|ubuntu|centos|fedora|sles|suse|opensuse|red ?hat|rhel|alpine|alma ?linux|"
              r"rocky|red ?os|ред ?ос|astra|астра линукс|альт|altlinux|alt linux|oraclelinux|amazonlinux|"
              r"archlinux|linuxmint|mint|gentoo|kali)\b"),
    "unix": r"\b(unix|aix|hp-ux|solaris|sunos|freebsd|openbsd|netbsd|bsd)\b",
}
TYPES = (*_FAMILIES, "other", "unknown")
_EMPTY = ("", "-", "—", "unknown", "неизвестно", "нет данных", "n/a", "na", "none", "null")


def label() -> Any:
    # Not every asset has a version or a lifecycle row. Fall back to the registry name.
    name = func.btrim(func.coalesce(func.nullif(LifecycleIdentity.release_label, ""), Asset.os))
    return case((func.lower(name).in_(_EMPTY), ""), else_=name)


def family(name: Any) -> Any:
    # PostgreSQL spells a word boundary as \y, Python as \b.
    return case((name == "", "unknown"),
                *((func.lower(name).regexp_match(pattern.replace(r"\b", r"\y")), kind)
                  for kind, pattern in _FAMILIES.items()), else_="other")


def type_counts(counts: dict[str, int]) -> dict[str, int]:
    """Classify distinct names only, without retrieving every host for the counters."""
    result = dict.fromkeys(TYPES, 0)
    for name, count in counts.items():
        kind = next((key for key, pattern in _FAMILIES.items() if re.search(pattern, name.lower())), "other")
        result[kind if name else "unknown"] += count
    return result


def ids(names: frozenset[str] | None, types: frozenset[str] | None) -> Any:
    rows = (select(Asset.id, label().label("name")).outerjoin(
        LifecycleIdentity, LifecycleIdentity.asset_id == Asset.id).where(Asset.merged_into.is_(None)).subquery())
    stmt = select(rows.c.id)
    if names:
        stmt = stmt.where(func.lower(rows.c.name).in_({s.strip().lower() for s in names}))
    if types:
        stmt = stmt.where(family(rows.c.name).in_(types))
    return stmt


def group_names(counts: dict[str, int]) -> dict[str, int]:
    """Merge spelling variants by case, preserving one original spelling for display."""
    result: dict[str, int] = {}
    labels: dict[str, str] = {}
    for value, n in sorted(counts.items()):
        display = labels.setdefault(value.lower(), value)
        result[display] = result.get(display, 0) + n
    return result
