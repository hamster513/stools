"""TheWASP 1.3. Only explicitly projected snapshot data crosses the service boundary."""
from __future__ import annotations

import threading
import time
from collections import deque
from datetime import datetime, timedelta
from ipaddress import ip_address
from typing import Annotated, Literal

from fastapi import HTTPException
from pydantic import (
    AwareDatetime,
    BaseModel,
    ConfigDict,
    Field,
    StringConstraints,
    field_validator,
    model_validator,
)

State = Literal["ready", "forbidden", "disabled", "unavailable", "unsupported"]
Negative = Literal["not_found", "ambiguous", "not_configured", "error"]
METHODS = {"capabilities": None, "siem-coverage": "siem_coverage", "network-path": "network_path",
           "firewall-access": "firewall_access"}
MAX_EVENTS = 9_007_199_254_740_991
MAX_BYTES = 2_000_000
PATHS = frozenset(f"/api/integrations/irp/v1/{name}" for name in METHODS)
RATE = 120
_recent: deque[float] = deque()
_lock = threading.Lock()


def check_rate() -> None:
    # One service principal per installation. Per-process budget, no token/IP storage.
    with _lock:
        now = time.monotonic()
        while _recent and _recent[0] <= now - 60:
            _recent.popleft()
        if len(_recent) >= RATE:
            raise HTTPException(429, "rate_limit", headers={"Retry-After": str(int(_recent[0] + 60 - now) + 1)})
        _recent.append(now)


class Empty(BaseModel, extra="forbid"):
    pass


class Result(BaseModel):
    model_config = ConfigDict(json_schema_serialization_defaults_required=True)
    contract_version: Literal["1.3"] = "1.3"


class Capabilities(Result):
    capabilities: dict[str, State] = Field(description="One state per supported scope. Missing means unsupported.")


class Address(Empty):
    source_ip: str = Field(max_length=45)

    @field_validator("source_ip", "target_ip", check_fields=False)
    @classmethod
    def validate_ip(cls, value: str) -> str:
        if "%" in value:
            raise ValueError("scoped address")
        ip_address(value)
        return value


class Flow(Address):
    target_ip: str = Field(max_length=45)
    protocol: Literal["tcp", "udp"]
    target_port: int = Field(strict=True, ge=1, le=65535)


# Validate timestamps without normalizing the strings that the client compares.
TimeText = Annotated[str, StringConstraints(max_length=40, pattern=(
    r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,6})?(Z|[+-]([01]\d|2[0-3]):[0-5]\d)$"
))]


class Period(Address):
    start: TimeText
    end: TimeText

    @model_validator(mode="after")
    def interval(self) -> Period:
        if not timedelta(0) < datetime.fromisoformat(self.end) - datetime.fromisoformat(self.start) <= timedelta(days=7):
            raise ValueError("invalid period")
        return self


class ContextMissing(Result):
    status: Negative
    query: Period | Flow


class Reading(Result):
    status: Literal["ok"] = "ok"
    as_of: AwareDatetime


class SiemCoverage(Reading):
    query: Period
    decision: Literal["complete", "partial", "none"]
    checked_windows: int = Field(ge=0, le=10080)
    expected_windows: int = Field(ge=1, le=10080)
    events: int | None = Field(ge=0, le=MAX_EVENTS)


class Path(Reading):
    query: Flow
    decision: Literal["reachable", "blocked", "unknown"]


class Firewall(Reading):
    query: Flow
    decision: Literal["allow", "deny", "unknown"]
