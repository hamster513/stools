"""Registry, application evidence, impact and review queues for the current live Radar dataset."""
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, ConfigDict, Field, field_validator
from sqlalchemy import select
from sqlalchemy.orm import Session

from api.db.models import AppUser
from api.deps import get_current_user
from api.modules.assets.core.external_dns import fqdn
from api.modules.assets.services.external_collection import registry_names
from api.platform.radar_bundle.runtime import radar_db
from api.platform.services.access import Access, allows
from api.rbac import current_access
from api.timeutil import utcnow

from . import application_threats
from .application_service import Row, app_data, lock
from .application_views import Portfolio, includes
from .models import RadarApplication

Database = Annotated[Session, Depends(radar_db)]
Rights = Annotated[Access, Depends(current_access)]
User = Annotated[AppUser, Depends(get_current_user)]


def _live(db: Database, access: Rights, request: Request) -> None:
    if db.info.get('radar_package'):
        raise HTTPException(409, 'Приложения недоступны в диагностическом срезе')
    if not allows(access, 'radar', 'read' if request.method == 'GET' else 'write'):
        raise HTTPException(403, 'Недостаточно прав Радара')


router = APIRouter(prefix='/applications', dependencies=[Depends(_live)])


class Binding(BaseModel):
    model_config = ConfigDict(extra='forbid', str_strip_whitespace=True)
    domain: str = Field(max_length=254)
    port: int | None = Field(default=None, ge=1, le=65535, strict=True)
    path: str = Field(default='/', min_length=1, max_length=512)

    @field_validator('domain')
    @classmethod
    def domain_name(cls, value: str) -> str:
        name = fqdn(value)
        if not isinstance(name, str) or not name:
            raise ValueError('Укажите полное доменное имя')
        return name

    @field_validator('path')
    @classmethod
    def path_prefix(cls, value: str) -> str:
        if (not value.startswith('/') or '//' in value or any(c in value for c in '?\\#')
                or any(c.isspace() or not c.isprintable() for c in value) or {'.', '..'}.intersection(value.split('/'))):
            raise ValueError('Укажите однозначный префикс пути без параметров')
        return value.rstrip('/') or '/'


class Draft(BaseModel):
    model_config = ConfigDict(extra='forbid', str_strip_whitespace=True)
    name: str = Field(min_length=1, max_length=200)
    owner: str = Field(default='', max_length=200)
    infrastructure_owner: str = Field(default='', max_length=200)
    department: str = Field(default='', max_length=200)
    criticality: Literal['critical', 'high', 'medium', 'low', 'unknown'] = 'unknown'
    bindings: list[Binding] = Field(default_factory=list, max_length=500)
    revision: int | None = Field(default=None, ge=1)


class Explanation(BaseModel):
    domain: str = Field(max_length=253)
    name: str = Field(max_length=512)
    version: str | None = Field(default=None, max_length=256)
    id: str = Field(max_length=40)


def _save(db: Session, body: Draft, actor: str, request: Request, app_id: int | None = None) -> Row:
    lock(db)
    if app_id is None:
        row = RadarApplication(revision=1)
    else:
        saved = db.get(RadarApplication, app_id)
        if saved is None:
            raise HTTPException(404, 'Приложение не найдено')
        row = saved
        if body.revision != row.revision:
            raise HTTPException(409, 'Приложение изменилось. Обновите карточку.')
        row.revision += 1
    existing = {b['domain'] for b in (row.data or {}).get('bindings', [])}
    names = {b.domain for b in body.bindings} - existing
    inventory = registry_names().subquery()
    if names and names - set(db.scalars(select(inventory.c.name).where(inventory.c.name.in_(names)))):
        raise HTTPException(422, 'Выберите домен из реестра External domains')
    keys = {(b.domain, b.port, b.path) for b in body.bindings}
    if len(keys) != len(body.bindings):
        raise HTTPException(422, 'Повтор привязки домена, порта и пути')
    for other in db.scalars(select(RadarApplication).where(RadarApplication.id != (app_id or 0))):
        if other.data['name'].casefold() == body.name.casefold():
            raise HTTPException(409, 'Приложение с таким названием уже есть')
        if any((b['domain'], b['port'], b['path']) in keys for b in other.data['bindings']):
            raise HTTPException(409, 'Такая привязка уже есть у другого приложения')
    row.data = body.model_dump(exclude={'revision'})
    row.updated_by = actor
    row.updated_at = utcnow()
    db.add(row)
    db.flush()
    request.state.audit_summary = f'Приложение №{row.id}, редакция {row.revision}, привязок {len(keys)}'
    result = app_data(row)
    # The queue commits the settings and the pending refresh together.
    run_id = application_threats.request_refresh(db)
    if run_id is None:
        raise HTTPException(409, 'Источник Радара изменился')
    db.commit()
    return result


@router.post('')
def create(body: Draft, db: Database, user: User, request: Request) -> Row:
    return _save(db, body, user.login, request)


@router.put('/{app_id}')
def update(app_id: int, body: Draft, db: Database, user: User, request: Request) -> Row:
    return _save(db, body, user.login, request, app_id)


@router.post('/refresh')
def recalculate(db: Database, user: User, access: Rights) -> Row:
    run = application_threats.request_refresh(db, actor=user.login, user_id=user.id, access=access)
    return {'message': 'Пересчёт в общей очереди', 'run_id': run}


@router.post('/explain')
def explain(body: Explanation, db: Database, access: Rights) -> dict[str, str]:
    if not allows(access, 'vm', 'write'):
        raise HTTPException(403, 'Для использования помощника нужна запись в VM')
    portfolio = Portfolio(db, access)
    for row in portfolio.threats(body.id):
        if (row['domain'], row['name'], row['version']) == (body.domain, body.name, body.version):
            return {'text': application_threats.explain(db, row)}
    raise HTTPException(404, 'Бюллетень отсутствует для выбранного компонента')


@router.get('/summary')
def summary(db: Database, access: Rights) -> Row:
    return Portfolio(db, access).summary()


@router.get('/domain/{name}')
def domain_detail(name: str, db: Database, access: Rights, sample: int | None = Query(None, gt=0)) -> Row:
    domain = fqdn(name)
    if not domain:
        raise HTTPException(422, 'Некорректное имя домена')
    portfolio = Portfolio(db, access)
    if sample:
        evidence = portfolio.sample(domain, sample)
        portfolio.data.setdefault(domain, {'facts': []})
    result = portfolio.detail(domain=domain)
    if sample:
        result['sample'] = evidence
    return result


@router.get('/{app_id}')
def app_detail(app_id: int, db: Database, access: Rights) -> Row:
    return Portfolio(db, access).detail(app_id=app_id)


@router.get('')
def listing(db: Database, access: Rights, view: Literal['apps', 'domains', 'issues', 'threats'] = 'apps',
            q: str = Query('', max_length=255), domain: str = Query('', max_length=254),
            technology: str = Query('', max_length=512), bulletin: str = Query('', max_length=40),
            filter: str = Query('', max_length=32), app: int | None = Query(None, gt=0),
            finding: str = Query('', max_length=64), scope: int | None = Query(None, ge=0, le=15),
            offset: int = Query(0, ge=0), limit: int = Query(50, ge=1, le=200)) -> dict[str, Any]:
    portfolio = Portfolio(db, access)
    if view == 'issues':
        rows = portfolio.issues
    elif view == 'threats':
        rows = portfolio.threats(bulletin)
    else:
        rows = portfolio.summaries(view, technology)
    domain = domain.strip().casefold().rstrip('.')
    term = q.strip().casefold()
    found = []
    for row in rows:
        if finding:
            if row.get('key') != finding or scope is not None and row.get('scope') != scope:
                continue
        elif not portfolio.matches(view, row, filter):
            continue
        if domain and row.get('domain') != domain and not any(b['domain'] == domain for b in row.get('bindings', [])):
            continue
        if app and row.get('id') != app and not any(a['id'] == app for a in row.get('apps', [])):
            continue
        if term and not includes(row, term):
            continue
        if technology and view == 'threats' and row['name'].casefold() != technology.casefold():
            continue
        found.append(row)
    return {'items': found[offset:offset + limit], 'total': len(found), 'at': portfolio.at}
