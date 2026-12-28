"""Versioned STools boundary for the independently deployed IRP."""
from __future__ import annotations

from collections.abc import Callable, Coroutine, Iterator
from secrets import compare_digest
from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.routing import APIRoute
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel
from sqlalchemy import case, select, text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session
from starlette.concurrency import run_in_threadpool

from api import irp_config
from api.db.base import get_sessionmaker
from api.db.models import AccessGroup, AccessMembership, AccessRoleLevel, AppUser
from api.deps import get_current_user, get_db
from api.platform.services.access import access_for, allows
from api.routers import irp_context as ctx
from api.routers import irp_vm_feed as feed
from api.routers.irp_discovery import capabilities
from api.routers.irp_enrichment import EnrichmentRequest, EnrichmentResult, enrich
from api.routers.irp_network import firewall_access, network_path
from api.routers.irp_owners import OwnersRequest, OwnersResponse, asset_owners
from api.routers.irp_siem_coverage import coverage
from api.routers.irp_software import AssetSearchRequest, AssetSearchResponse, search_assets
from api.settings import Settings, get_settings

router = APIRouter(prefix="/api/integrations/irp/v1", tags=["TheWASP integration"])
VERSION = "1.0"
NO_STORE = {"Cache-Control": "no-store"}
BEARER = HTTPBearer(auto_error=False)


def _session_user(
    request: Request, db: Session = Depends(get_db), settings: Settings = Depends(get_settings),
) -> AppUser:
    try:
        return get_current_user(request, db, settings)
    except HTTPException as exc:
        exc.headers = {**(exc.headers or {}), **NO_STORE}
        raise


def _service_policy(credentials: HTTPAuthorizationCredentials) -> tuple[Settings, frozenset[str]]:
    with get_sessionmaker()() as db:
        policy = irp_config.load(db, get_settings())
    settings = policy.settings
    token = settings.irp_service_token.get_secret_value()
    if not token:
        raise HTTPException(503, "service authentication not configured")
    if not compare_digest(credentials.credentials.encode(), token.encode()):
        raise HTTPException(401, "invalid service bearer", headers={"WWW-Authenticate": "Bearer"})
    return settings, frozenset(policy.scopes)


@router.get("/session")
def session(
    response: Response, user: AppUser = Depends(_session_user), db: Session = Depends(get_db),
) -> dict[str, object]:
    response.headers.update(NO_STORE)
    return {
        "contract_version": VERSION,
        "user": {"id": str(user.id), "login": user.login, "display_name": user.display_name,
                 "theme": "light" if user.theme == "light" else "dark"},
        "access": {"irp": access_for(db, user.id)["irp"]},
    }


@router.get("/users")
def users(
    response: Response,
    limit: Annotated[int, Query(ge=1, le=100)] = 100,
    user: AppUser = Depends(_session_user),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    if not allows(access_for(db, user.id), "irp", "write"):
        raise HTTPException(403, "IRP write access required", headers=NO_STORE)
    response.headers.update(NO_STORE)
    assignable = (
        select(AccessMembership.user_id)
        .join(AccessGroup, AccessGroup.id == AccessMembership.group_id)
        .join(AccessRoleLevel, AccessRoleLevel.role_id == AccessGroup.role_id)
        .where(AccessMembership.user_id == AppUser.id, AccessRoleLevel.area == "irp",
               AccessRoleLevel.level.in_(("write", "admin")))
        .exists()
    )
    email = case((AppUser.auth_source == "oidc", AppUser.email)).label("email")
    rows = db.execute(
        select(AppUser.id, AppUser.login, AppUser.display_name, email)
        .where(AppUser.is_active.is_(True), assignable)
        .order_by(AppUser.login).limit(limit + 1)
    ).all()
    return {
        "contract_version": VERSION,
        "items": [
            {"id": str(row.id), "login": row.login, "display_name": row.display_name, "email": row.email}
            for row in rows[:limit]
        ],
        "truncated": len(rows) > limit,
    }


class EnrichmentResponse(BaseModel):
    contract_version: str = VERSION
    results: list[EnrichmentResult]


class _EnrichmentRoute(APIRoute):
    require_feed = False
    context = False

    def get_route_handler(self) -> Callable[[Request], Coroutine[Any, Any, Response]]:
        handle = super().get_route_handler()

        async def authenticate(request: Request) -> Response:
            # FastAPI's handler decodes JSON before it resolves route dependencies.
            credentials = await BEARER(request)
            if credentials is None:
                raise HTTPException(401, "service bearer required", headers={"WWW-Authenticate": "Bearer"})
            try:
                settings, scopes = await run_in_threadpool(_service_policy, credentials)
            except SQLAlchemyError:
                raise HTTPException(503, "service_unavailable") from None
            request.state.irp_enrichment_scopes = scopes
            if self.context:
                request.state.irp_context_settings = settings
                required = ctx.METHODS[self.path.rsplit("/", 1)[-1]]
                if required and required not in scopes:
                    raise HTTPException(403, "scope_required")
                ctx.check_rate()
            if self.require_feed:
                if "vm_findings" not in scopes:
                    raise HTTPException(403, "vm_findings_scope_required")
                request.state.feed_settings = settings
            try:
                response = await handle(request)
            except RequestValidationError:
                if self.require_feed or self.context:
                    raise HTTPException(422, "invalid_request") from None
                raise
            except SQLAlchemyError:
                if self.context:
                    raise HTTPException(503, "service_unavailable") from None
                raise
            if self.context and len(response.body) > ctx.MAX_BYTES:
                raise HTTPException(413, "response_too_large")
            response.headers.update(NO_STORE)
            return response

        return authenticate


service_router = APIRouter(route_class=_EnrichmentRoute)


# Advertise bearer auth in OpenAPI alongside the typed request body.
@service_router.post("/enrichment", dependencies=[Depends(BEARER)])
def enrichment(
    request: Request,
    payload: EnrichmentRequest,
    db: Session = Depends(get_db),
) -> EnrichmentResponse:
    scopes: frozenset[str] = request.state.irp_enrichment_scopes
    return EnrichmentResponse(results=enrich(db, payload, scopes))


@service_router.post("/asset-owners", dependencies=[Depends(BEARER)])
def owners(request: Request, payload: OwnersRequest, db: Session = Depends(get_db)) -> OwnersResponse:
    return asset_owners(db, payload, request.state.irp_enrichment_scopes)


@service_router.post("/asset-search", dependencies=[Depends(BEARER)])
def asset_search(request: Request, payload: AssetSearchRequest, db: Session = Depends(get_db)) -> AssetSearchResponse:
    return search_assets(db, payload, request.state.irp_enrichment_scopes)


router.include_router(service_router)


class _FeedRoute(_EnrichmentRoute):
    require_feed = True


feed_router = APIRouter(route_class=_FeedRoute, dependencies=[Depends(BEARER)], responses=feed.ERRORS)


@feed_router.post("/vm-findings", response_model=feed.Page)
def vm_findings(request: Request, payload: feed.Start | feed.Continue) -> Response:
    """Read an immutable snapshot. Requires the explicit vm_findings scope."""
    return feed.page(payload, request.state.feed_settings)


@feed_router.post("/vm-finding-details", response_model=feed.Details)
def vm_finding_details(request: Request, payload: feed.DetailRequest) -> Response:
    """Read ordered contexts from the specified snapshot with vm_findings."""
    return feed.details(payload, request.state.feed_settings)


router.include_router(feed_router)


class _ContextRoute(_EnrichmentRoute):
    context = True


context_router = APIRouter(route_class=_ContextRoute, dependencies=[Depends(BEARER)], responses={
    **{code: feed.ERRORS[code] for code in (401, 413, 503)},
    403: {"model": feed.FeedError, "description": "Required service scope missing or Origin rejected"},
    422: {"model": feed.FeedError, "description": "Invalid request"},
    429: {"model": feed.FeedError, "description": "Service rate limit exceeded",
          "headers": {"Retry-After": {"schema": {"type": "integer"}, "description": "Seconds to wait"}}},
})


def _context_db() -> Iterator[Session]:
    with get_sessionmaker()() as db:
        db.execute(text("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY"))
        db.execute(text("SET LOCAL statement_timeout = '4s'"))
        yield db


@context_router.post("/capabilities")
def discovery(request: Request, payload: ctx.Empty, db: Session = Depends(_context_db)) -> ctx.Capabilities:
    """Effective permissions and local snapshot readiness. Send an empty JSON object."""
    return capabilities(db, request.state.irp_context_settings, request.state.irp_enrichment_scopes)


def _reading(request: Request, query: ctx.Period | ctx.Flow, read: Callable[[], ctx.Reading | ctx.ContextMissing]
             ) -> ctx.Reading | ctx.ContextMissing:
    try:
        result = read()
    except (ValueError, TypeError, KeyError, AttributeError, OverflowError):
        result = ctx.ContextMissing(query=query, status="error")
    request.state.irp_result = result.status
    return result


@context_router.post("/siem-coverage", response_model=ctx.SiemCoverage | ctx.ContextMissing)
def siem(request: Request, payload: ctx.Period, db: Session = Depends(_context_db)) -> ctx.Reading | ctx.ContextMissing:
    """Requires siem_coverage. One IP, half-open interval up to seven days, no rounding."""
    return _reading(request, payload, lambda: coverage(db, payload))


@context_router.post("/network-path", response_model=ctx.Path | ctx.ContextMissing)
def path(request: Request, payload: ctx.Flow, db: Session = Depends(_context_db)) -> ctx.Reading | ctx.ContextMissing:
    """Requires network_path. Only a matching saved evaluation can prove reachability."""
    return _reading(request, payload, lambda: network_path(db, payload))


@context_router.post("/firewall-access", response_model=ctx.Firewall | ctx.ContextMissing)
def firewall(request: Request, payload: ctx.Flow, db: Session = Depends(_context_db)) -> ctx.Reading | ctx.ContextMissing:
    """Requires firewall_access. External side of a publication, public IPv4 source."""
    return _reading(request, payload, lambda: firewall_access(db, payload))


router.include_router(context_router)
