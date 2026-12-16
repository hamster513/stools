"""Public schema and read-only handlers for the two TheWASP 1.2 methods."""

from __future__ import annotations

from typing import Annotated, Any, Literal

from fastapi import HTTPException, Response
from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, StringConstraints
from starlette.datastructures import MutableHeaders
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from api.modules.vm.services import irp_feed_store as store
from api.settings import Settings

MAX_BYTES = 2_000_000
Key = Annotated[str, StringConstraints(min_length=1, max_length=512)]


class FeedError(BaseModel):
    detail: str


ERRORS: dict[int | str, dict[str, Any]] = {
    401: {"model": FeedError, "description": "Service Bearer missing or invalid"},
    403: {"model": FeedError, "description": "vm_findings scope required or Origin rejected"},
    409: {"model": FeedError, "description": "snapshot_expired — restart with limit"},
    413: {"model": FeedError, "description": "Request or result too large"},
    422: {"model": FeedError, "description": "Invalid request or cursor"},
    503: {"model": FeedError, "description": "Service authentication or snapshot unavailable"},
}


class NoStore:
    """Cover early Origin/body-limit/validation failures as well as successful responses."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http" or scope["path"].rstrip("/") not in {
            "/api/integrations/irp/v1/vm-findings",
            "/api/integrations/irp/v1/vm-finding-details",
        }:
            return await self.app(scope, receive, send)

        async def send_private(message: Message) -> None:
            if message["type"] == "http.response.start":
                MutableHeaders(scope=message)["Cache-Control"] = "no-store"
            await send(message)

        await self.app(scope, receive, send_private)


class Start(BaseModel, extra="forbid"):
    limit: int = Field(strict=True, ge=1, le=1000)


class Continue(BaseModel, extra="forbid"):
    cursor: str = Field(min_length=1, max_length=2048)


class DetailRequest(BaseModel, extra="forbid"):
    snapshot_id: str = Field(min_length=1, max_length=256)
    keys: list[Key] = Field(min_length=1, max_length=20)


class Coverage(BaseModel):
    asset_id: str
    source: Literal["vm", "sbom"]
    observed_at: AwareDatetime
    time_source: str
    complete: bool
    reason: str
    scan_at: AwareDatetime | None
    scan_id: str | None
    inventory_checked: bool | None = None
    scan_status: str | None = None


class Component(BaseModel):
    product: str = Field(min_length=1, max_length=250)
    installed_version: str | None = Field(max_length=150)
    fixed_version: str | None = Field(max_length=150)
    evidence: str = Field(max_length=500)


class Finding(BaseModel):
    model_config = ConfigDict(extra="allow")
    key: Key
    asset_id: str | None
    mapping: Literal["matched", "unmatched", "ambiguous"]
    host: str = Field(min_length=1, max_length=255, pattern=r"^[^\r\n]+$")
    ip: str | None = Field(max_length=64)
    cve: str = Field(pattern=r"^CVE-[0-9]{4}-[0-9]{4,20}$")
    source: Literal["vm", "sbom"]
    sources: list[Literal["vm", "sbom"]]
    status: str
    observed_at: AwareDatetime
    revision: str
    risk: int = Field(ge=0, le=100)
    level: Literal["critical", "high", "medium", "low"]
    cvss: float | None = Field(ge=0, le=10)
    epss: float | None = Field(ge=0, le=1)
    kev: bool | None
    published: bool | None
    zone_marked: bool
    model_version: str
    stored_model_version: str | None
    time_source: Literal["import", "sbom_scan"]
    fqdn: str | None
    addresses: list[str]
    zone: str | None
    internet_access: bool | None
    confidential_data: bool | None
    criticality: str | None
    os: str | None
    risk_until: str | None
    components_unknown_reason: str | None = None
    component_count: int | None = None
    components_truncated: bool | None = None
    components: list[Component] | None = Field(default=None, max_length=100)
    evidence: list[dict[str, Any]]


class Page(BaseModel):
    contract_version: Literal["1.2"] = "1.2"
    snapshot_id: str
    as_of: AwareDatetime
    expires_at: AwareDatetime
    source_states: dict[str, Any]
    complete: Literal[True] = True
    items: list[Finding]
    coverage: list[Coverage]
    next_cursor: str | None


class Detail(BaseModel):
    model_config = ConfigDict(extra="allow")
    key: Key
    status: Literal["ok"]
    revision: str
    floor: int = Field(ge=0, le=100)
    reasons: list[str] = Field(max_length=40)
    missing: list[str] = Field(max_length=40)
    asset: dict[str, Any]
    description: str
    cve_context: dict[str, Any]
    finding_status: str
    evidence: list[dict[str, Any]]
    components: list[dict[str, Any]] | None = None
    risk_view: dict[str, Any]
    service_exposed: bool | None
    vector: str | None


class Missing(BaseModel):
    key: Key
    status: Literal["not_found"]


class Details(BaseModel):
    contract_version: Literal["1.2"] = "1.2"
    snapshot_id: str
    items: list[Detail | Missing]


def _encode(model: BaseModel) -> bytes:
    return model.model_dump_json(exclude_unset=True).encode()


def page(payload: Start | Continue, settings: Settings) -> Response:
    position = (
        store.Position(limit=payload.limit) if isinstance(payload, Start) else store.decode(payload.cursor, settings)
    )
    with store.open_snapshot(settings, position.snapshot) as snapshot:
        result = Page(
            contract_version="1.2", complete=True, items=[], coverage=[], next_cursor=None, **snapshot.header
        )
        position.snapshot = result.snapshot_id
        # Reserve space for the signed cursor and JSON delimiters. Never advance past a rejected row.
        budget = MAX_BYTES - len(_encode(result)) - 2050
        more = False
        for seq, row in snapshot.coverage(position.coverage, position.limit + 1):
            coverage = Coverage.model_validate(row)
            size = len(_encode(coverage)) + 1
            if len(result.coverage) == position.limit or size > budget:
                more = True
                break
            result.coverage.append(coverage)
            position.coverage = seq
            budget -= size
        for asset, cve, row in snapshot.findings(position.asset, position.cve, position.limit + 1):
            item = Finding.model_validate(row)
            size = len(_encode(item)) + 1
            if len(result.items) == position.limit or size > budget:
                more = True
                break
            result.items.append(item)
            position.asset, position.cve = asset, cve
            budget -= size
        if more:
            if not (result.items or result.coverage):
                raise HTTPException(413, "finding_too_large")
            result.next_cursor = store.encode(position, settings)
        content = _encode(result)
        if len(content) >= MAX_BYTES:
            raise HTTPException(413, "page_too_large")
        return Response(content, media_type="application/json")


def details(payload: DetailRequest, settings: Settings) -> Response:
    with store.open_snapshot(settings, payload.snapshot_id) as snapshot:
        result = Details(contract_version="1.2", snapshot_id=payload.snapshot_id, items=[])
        size = len(_encode(result))
        for key in payload.keys:
            raw = snapshot.detail(key)
            item = Detail.model_validate(raw) if raw else Missing(key=key, status="not_found")
            size += len(_encode(item)) + 1
            if size >= MAX_BYTES:
                raise HTTPException(413, "details_too_large")
            result.items.append(item)
        return Response(_encode(result), media_type="application/json")
