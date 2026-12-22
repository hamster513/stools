"""Обезличенные данные, отдельная область без обращений к SIEM и Assets."""

from collections.abc import Iterator
from typing import Any

TARGETS: list[dict[str, Any]] = [
    {
        "id": i,
        "name": name,
        "fqdn": f"{name}.example.invalid",
        "ip": f"192.0.2.{i}",
        "uuid": "",
        "os": "Windows Server",
        "dc": i == 1,
    }
    for i, name in enumerate(("dc-demo", "srv-demo", "silent-demo"), 1)
]


def sample(index: int, ts: int, step: int) -> Iterator[dict[str, Any]]:
    for asset, vendor, product, subsystem, generator, n in (
        (1, "Microsoft", "Windows", "Security", "agent", 3700 + 300 * index),
        (1, "Microsoft", "Windows", "PowerShell", "agent", 0 if index == 2 else 550),
        (2, "Microsoft", "Windows", "Security", "agent", 200 + index * 6),
        (0, "Demo", "Gateway", "System", "agent", 15),
        (0, "SIEM", "Correlation", "", "correlationengine", 12),
    ):
        if n:
            target = TARGETS[asset - 1] if asset else {}
            yield {
                "host": target.get("fqdn", ""),
                "ip": target.get("ip", ""),
                "uuid": "",
                "vendor": vendor,
                "product": product,
                "subsystem": subsystem,
                "generator": generator,
                "count": n,
                "first_ms": ts * 1000 + 100,
                "last_ms": (ts + step) * 1000 - 100,
            }
