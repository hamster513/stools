"""Conservative joins between an inventory release and a vendor calendar."""
from __future__ import annotations

import re
from collections import defaultdict
from collections.abc import Iterable

from api.modules.assets.core.host_os import reported_os
from api.modules.assets.core.matching import Observed

_RELEASE = r"(?:\s+(?:linux|gnu/linux|server|workstation|enterprise|lts|release|версия|se|standard|ос))*[\s·()/,:-]+v?"
_LINUX = (
    ("centos-stream", r"centos(?: linux)? stream", r"\d+"),
    ("centos", r"centos(?!.*\bstream\b)", r"\d+"),
    ("rhel", r"red hat enterprise linux|rhel", r"\d+"),
    ("debian", r"debian", r"\d+"),
    ("ubuntu", r"ubuntu", r"\d{2}\.\d{2}"),
    ("redos", r"ред\s*ос|red\s*os", r"\d+(?:\.\d+)?"),
    ("astra", (r"astra linux special edition|astra linux se|astra linux специального назначения|"
               r"астра линукс специального назначения"), r"\d+\.\d+"),
)
_CLIENT = re.compile(r"(10|11)-(\d{2}h[12]|\d{4})(?:-(w|e|e-lts|iot-lts|iot))?$")
_BUILD = re.compile(r"(?:\b(?:10\.0|6\.[0-3]|5\.[12])\.(\d{4,6})\b|"
                    r"(?:\bbuild\s*|\bсборк[аи]\s*|\()\s*(\d{4,6})\b)")


def _client_key(major: str, release: str, build: str, edition: str) -> str:
    return f"{major}/{release}/{build}/{edition}"


def _linux_cycle(product: str, version: str) -> str:
    parts = version.split(".")
    if product in ("ubuntu", "astra", "redos", "rhel") or product == "debian" and int(parts[0]) <= 6:
        if product == "redos" and parts[1:2] == ["0"]:
            return parts[0]
        return ".".join(parts[:2])
    return parts[0]


def identify(label: str) -> tuple[str, str]:
    name = " ".join(label.casefold().split())
    name = re.split(r"\b(?:based on|compatible with|совместим\w* с|на базе)\b", name, maxsplit=1)[0]
    name = re.sub(r"^(?:(?:операционная система|ос|gnu/linux|linux|microsoft|canonical)\s+)+", "", name).lstrip("«\"")
    if not name.startswith("windows"):
        for product, family, version in _LINUX:
            m = re.match(r"(?:" + family + r")\b" + _RELEASE + "(" + version + r")\b", name)
            if m:
                number = re.match(r"\d+(?:\.\d+)*", name[m.start(1):])
                assert number is not None
                release = _linux_cycle(product, number[0])
                additional = re.search(r"·\s*v?(\d+(?:\.\d+)*)\b", name[m.end():])
                if additional and _linux_cycle(product, additional[1]) != release:
                    detail = _linux_cycle(product, additional[1])
                    if product == "rhel" and "." not in release and detail.startswith(release + "."):
                        release = detail
                    else:
                        return "", ""
                if product == "astra":
                    part = re.search(r"русб\.\s*(\d{5}-\d{2})(?!\d)", name)
                    if part and part[1] != "10015-01":
                        return "", ""
                    if not part:
                        release = "se/" + release
                return product, release
        return "", ""
    match = _BUILD.search(name)
    build = next((v for v in match.groups() if v), "") if match else ""
    sp = re.search(r"\b(?:sp|service pack)\s*(\d+)", name)
    suffix = f"-sp{sp[1]}" if sp else ""
    if "server" in name:
        year = re.search(r"\b(20\d{2})\s*(r2)?\b", name)
        if year:
            cycle = year[1] + ("-r2" if year[2] else "") + suffix
            return "windows-server", cycle + ("/" + build if build else "")
        return ("windows-server", "build/" + build) if build else ("", "")
    major = re.search(r"windows\s+(11|10|8\.1|8|7|vista|xp)\b", name)
    if not major:
        return "", ""
    if major[1] not in ("10", "11"):
        return "windows", {"vista": "6", "xp": "5"}.get(major[1], major[1]) + suffix
    tag = re.search(r"\b(\d{2}h[12]|1[5-9]\d{2}|2004)\b", name)
    release = tag[1] if tag else ""
    home_pro = bool(re.search(r"\b(home|pro(?:fessional)?|профессиональн\w*|домашн\w*)\b", name))
    enterprise = not home_pro and bool(re.search(r"\b(enterprise|education|корпоративн\w*|образовательн\w*)", name))
    lts = bool(re.search(r"\blts[cb]?\b", name))
    if "iot" in name:
        edition = "iot-lts" if lts else "iot"
    elif lts:
        edition = "e-lts" if enterprise else "lts"
    else:
        edition = "e" if enterprise else "w" if home_pro else "any"
    return ("windows", _client_key(major[1], release, build, edition)) if release or build else ("", "")


def release_aliases(product: str, rows: Iterable[tuple[str, str | None]]) -> dict[str, str]:
    candidates: dict[str, set[str]] = defaultdict(set)
    for cycle, build in rows:
        if product == "rhel" and "." not in cycle:
            continue  # Major alone cannot determine a point-release support stream.
        candidates[cycle].add(cycle)
        if product == "debian":
            candidates[cycle.split(".")[0]].add(cycle)
        if product == "astra":
            candidates["se/" + cycle].add(cycle)
        if product == "windows-server" and build:
            # 17763 is used by both Server 2019 LTSC and 1809 SAC.
            if build != "17763" and not cycle.endswith(("-sac", "-ac")):
                candidates["build/" + build].add(cycle)
            candidates[cycle + "/" + build].add(cycle)
        match = _CLIENT.fullmatch(cycle) if product == "windows" else None
        if not match:
            continue
        major, release, variant = match.groups()
        editions = {variant} if variant else {"any", "w", "e"}
        if variant in ("iot-lts", "e-lts"):
            editions.add("lts")
        for edition in editions:
            candidates[_client_key(major, release, "", edition)].add(cycle)
            if build:
                candidates[_client_key(major, "", build, edition)].add(cycle)
                candidates[_client_key(major, release, build, edition)].add(cycle)
    return {key: next(iter(matches)) for key, matches in candidates.items() if len(matches) == 1}


def inventory_identity(observations: Iterable[Observed]) -> tuple[str, str, dict[str, str] | None]:
    rows = list(observations)
    primary = reported_os(rows)
    if not primary:
        return "", "", None
    product, key = identify(primary["label"])
    # Inventory may call all feature releases "Windows 10". Consult the next
    # active source for an actual release only if it corroborates that product.
    generic = re.fullmatch(r"(?:microsoft\s+)?windows\s+(10|11|20\d{2}(?:\s+r2)?)", primary["label"], re.IGNORECASE)
    if not product and generic:
        generation = generic[1].lower().replace(" ", "-")
        for source in {"vm": ("ad", "inventoryfeed"), "ad": ("inventoryfeed",)}.get(primary["source"], ()):
            other = reported_os(r for r in rows if r.source == source)
            if other:
                family, match = identify(other["label"])
                if family in ("windows", "windows-server") and match.split("/")[0] == generation:
                    return family, match, other
    return product, key, primary
