"""Shared workflow adapter. The scope encodes every permission required by the evidence."""
from collections.abc import Iterable
from datetime import datetime

from fastapi import HTTPException
from sqlalchemy import select
from sqlalchemy.orm import Session

from api.platform.findings.adapters import CurrentFinding
from api.platform.radar_bundle.runtime import active_package
from api.platform.services.access import Access, allows

from .models import RadarIssue

AREAS = {'assets': 1, 'vm': 2, 'ad': 4, 'ksc': 8}


def scope_for(requires: Iterable[str]) -> int:
    return sum(AREAS[area] for area in set(requires))


def readable(access: Access) -> int:
    return scope_for(a for a in AREAS if allows(access, a, 'read'))


def visible_scopes(db: Session, access: Access) -> list[int]:
    if not allows(access, 'radar', 'read') or active_package(db) is not None:
        return []
    mask = readable(access)
    return [s for s in range(16) if not s & ~mask]


def check_scope(db: Session, access: Access, scope: int, keys: Iterable[str] = ()) -> None:
    if scope not in visible_scopes(db, access):
        raise HTTPException(403, 'Нет доступа к источнику замечания')
    selected = set(keys)
    if selected and selected != set(db.scalars(select(RadarIssue.key).where(
            RadarIssue.scope == scope, RadarIssue.key.in_(selected)))):
        raise HTTPException(404, 'Замечание отсутствует')


class RadarFindings:
    module = 'radar'

    def scopes(self, db: Session) -> Iterable[int]:
        return db.scalars(select(RadarIssue.scope).distinct()).all()

    def has_scope(self, db: Session, scope_id: int) -> bool:
        return 0 <= scope_id < 16

    def current(self, db: Session, scope_id: int) -> list[CurrentFinding]:
        return [CurrentFinding(row.key, row.data['title'], row.data['severity'])
                for row in db.scalars(select(RadarIssue).where(RadarIssue.scope == scope_id,
                    RadarIssue.resolved_at.is_(None), RadarIssue.frozen.is_(False)))]

    def frozen_keys(self, db: Session, scope_id: int, keys: Iterable[str]) -> set[str]:
        return set(db.scalars(select(RadarIssue.key).where(RadarIssue.scope == scope_id,
                              RadarIssue.key.in_(keys), RadarIssue.frozen.is_(True))))

    def first_seen_many(self, db: Session, scope_id: int, keys: Iterable[str]) -> dict[str, datetime]:
        return {key: first for key, first in db.execute(select(RadarIssue.key, RadarIssue.first_seen)
                .where(RadarIssue.scope == scope_id, RadarIssue.key.in_(keys)))}

    def first_seen(self, db: Session, scope_id: int, key: str) -> datetime | None:
        return self.first_seen_many(db, scope_id, [key]).get(key)

    def link(self, scope_id: int, key: str) -> str:
        return f'/radar/applications?view=issues&finding={key}&scope={scope_id}'
