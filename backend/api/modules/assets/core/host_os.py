"""Operating system release reported for one asset."""
import datetime as dt
import re
from collections.abc import Iterable

from .matching import Observed

_PRIORITY = {"vm": 3, "ad": 2, "inventoryfeed": 1}
_UNKNOWN = {"", "-", "—", "n/a", "na", "none", "null", "unknown", "неизвестно", "нет данных"}
_FAMILIES = {"linux", "gnu/linux", "unix", "windows", "microsoft windows"}
_ARCH = re.compile(
    r"\b(?:x86(?:[-_ ]?64)?|i[3-6]86|amd64|x64|x32|ia64|aarch64|arm64|armv\d+\w*|"
    r"ppc64(?:le)?|s390x|riscv64|(?:32|64)[\s-]*(?:bits?|бит\w*|разряд\w*))\b", re.IGNORECASE,
)
_NUMBER = re.compile(r"(?<![\w.])v?\d+(?:\.\d+)*(?!\w)", re.IGNORECASE)
_EPOCH = dt.datetime.min.replace(tzinfo=dt.UTC)


def has_embedded_release(name: str) -> bool:
    return bool(_NUMBER.search(_ARCH.sub(" ", name)))


def os_release_label(name: str, raw_version: object = None) -> str:
    name = name.strip()
    if name.casefold() in _UNKNOWN:
        name = ""
    name_without_arch = _ARCH.sub(" ", name)
    has_release = _NUMBER.search(name_without_arch)
    version = raw_version.strip() if isinstance(raw_version, str) else ""
    version_text = _ARCH.sub(" ", version).strip(" ()[]").casefold()
    if (version_text in _UNKNOWN or version_text in _FAMILIES
            or (not has_release and version_text == name_without_arch.strip().casefold())):
        return name if has_release else ""
    if not name or version.casefold().startswith(name.casefold() + " "):
        return version
    if re.search(r"(?<![\w.])" + re.escape(version) + r"(?!\w)", name_without_arch, re.IGNORECASE):
        return name
    return f"{name} · {version}" if has_release else f"{name} {version}"


def reported_os(rows: Iterable[Observed]) -> dict[str, str] | None:
    current = (row for row in rows if row.source in _PRIORITY and row.gone_at is None)
    for row in sorted(current, key=lambda r: (_PRIORITY[r.source], r.seen_at or _EPOCH, r.source_key), reverse=True):
        name = row.extra.get("os_name") if row.source == "vm" else None
        version = row.extra.get("os_version") if row.source in ("vm", "ad") else None
        if label := os_release_label(name if isinstance(name, str) and name else row.os, version):
            return {"source": row.source, "label": label}
    return None
