"""Attach the highest open finding to its subject, including subjects reached through graph edges."""
import json
from itertools import chain

from sqlalchemy import and_, case, or_, select
from sqlalchemy.orm import Session

from api.modules.ad.core.checks import CHECK_BY_CODE
from api.modules.ad.core.findings import SEVERITY_RANK
from api.modules.ad.models import AdFinding, AdSnapshot
from api.modules.assets.models import AssetUser, AssetUserObservation
from api.modules.vm.services.query import level_of
from api.modules.vm.services.settings import load_settings
from api.platform.findings.core import OPEN
from api.platform.findings.models import FindingState
from api.platform.services.access import Access, allows
from api.platform.services.host_risk import host_risk_scores

from .models import Dossier, GraphRisk


def _count(n: int, one: str, many: str) -> str:
    return f"{n} {one if n % 10 == 1 and n % 100 != 11 else many}"


def _host_risks(db: Session, ids: set[int], *, include_vm: bool) -> dict[int, GraphRisk]:
    levels = load_settings(db).weights.levels
    risks = {}
    scores = host_risk_scores(ids, levels.critical, include_vm=include_vm, counts=levels, as_of=db.info.get("radar_as_of"))
    for row in db.execute(scores):
        if row.eol:
            reason = f"EoL · поддержка ОС завершена · риск {'≥ ' if not include_vm else ''}{row.score}"
            if include_vm and row.total:
                reason += f" · {row.total} CVE"
            risks[row.asset_id] = GraphRisk(source="Assets + VM" if include_vm and row.total else "Assets",
                                            state="open", level="critical", reason=reason)
            continue
        if row.score is None:
            risks[row.asset_id] = GraphRisk(source="VM", state="clear", reason="Открытых уязвимостей нет")
            continue
        level = level_of(row.score, levels)
        counts = []
        if row.critical:
            counts.append(_count(row.critical, "критическая", "критических"))
        if row.high:
            counts.append(_count(row.high, "высокая", "высоких"))
        reason = " · ".join(counts) if counts else f"{'Средний' if level == 'medium' else 'Низкий'} риск · {row.total} CVE"
        risks[row.asset_id] = GraphRisk(source="VM", state="open", level=level, reason=reason)
    return risks


def _ad_reason(check: str, details_json: str) -> str:
    if check in ("AdminPasswordAge", "SmartcardPassword"):
        try:
            details = json.loads(details_json)
        except (ValueError, TypeError):
            details = None
        age = details.get("password_age_days") if isinstance(details, dict) else None
        if type(age) is int and age >= 0:
            return f"Пароль не менялся {age:,} дн.".replace(",", " ")
    spec = CHECK_BY_CODE.get(check)
    return spec.title if spec else check


def _user_risks(db: Session, ids: set[int]) -> dict[int, GraphRisk]:
    obs = AssetUserObservation
    accounts = db.execute(
        select(AssetUser.id, AssetUser.sid, obs.seen_at, obs.data["domain_id"].as_string().label("domain_id"))
        .outerjoin(obs, and_(obs.user_id == AssetUser.id, obs.source == "ad",
                             obs.source_key == AssetUser.sid, obs.gone_at.is_(None)))
        .where(AssetUser.id.in_(ids), AssetUser.local.is_(False), AssetUser.merged_into.is_(None))
    ).all()
    if not accounts:
        return {}
    # Use the same latest snapshot ordering as AD, including equal collection times.
    snap = AdSnapshot
    latest = {str(s.domain_id): s for s in db.execute(
        select(snap.domain_id, snap.id, snap.collected_at, snap.unchecked_json).distinct(snap.domain_id)
        .order_by(snap.domain_id, snap.collected_at.desc(), snap.id.desc())
    )}
    risks = {}
    by_sid = {u.sid: u.id for u in accounts if u.sid}
    for user in accounts:
        current = latest.get(user.domain_id)
        if user.domain_id is None:
            reason = "Нет привязки к снимку AD"
        elif current is None:
            reason = "Нет снимка домена AD"
        elif user.seen_at != current.collected_at:
            reason = "Ожидается сверка с последним снимком AD"
        elif current.unchecked_json.strip() != "{}":
            reason = "По выполненным проверкам находок нет"
        else:
            risks[user.id] = GraphRisk(source="AD", state="clear", reason="Открытых находок AD нет")
            continue
        risks[user.id] = GraphRisk(source="AD", state="unknown", reason=reason)

    if not by_sid or not latest:
        return risks

    finding, state = AdFinding, FindingState
    rank = case(SEVERITY_RANK, value=finding.severity, else_=100)
    # Fetch details only for the winning finding for each SID. Its workflow is scoped to the reporting domain.
    winners = (
        select(finding.id).join(snap, snap.id == finding.snapshot_id)
        .outerjoin(state, and_(state.module == "ad", state.scope_id == snap.domain_id, state.key == finding.key))
        .where(finding.snapshot_id.in_([s.id for s in latest.values()]), finding.identity_sid.in_(by_sid),
               finding.severity.in_(SEVERITY_RANK),
               or_(state.id.is_(None), and_(state.present.is_(True), state.status.in_(OPEN))))
        .distinct(finding.identity_sid)
        .order_by(finding.identity_sid, rank, finding.check, finding.key, finding.id)
    )
    for row in db.execute(select(finding.identity_sid, finding.severity, finding.check, finding.details_json)
                          .where(finding.id.in_(winners))):
        risks[by_sid[row.identity_sid]] = GraphRisk(source="AD", state="open", level=row.severity.lower(),
                                                   reason=_ad_reason(row.check, row.details_json))
    return risks


def enrich_graph_risks(db: Session, dossier: Dossier, access: Access) -> None:
    rows = chain((row for section in dossier.sections for row in section.items),
                 dossier.external_access.nodes if dossier.external_access else ())
    entities = [dossier.entity, *(row.target for row in rows if row.target is not None)]
    include_vm = allows(access, "vm", "read")
    for kind, permission in (("host", "assets"), ("user", "ad")):
        if not allows(access, permission, "read"):
            continue
        subjects = {}
        unknown = GraphRisk(source="VM", state="unknown", reason="Нет данных VM") if kind == "host" and include_vm else None
        for entity in entities:
            if entity.kind != kind:
                continue
            entity.risk = unknown
            prefix, _, key = entity.id.partition(":")
            if prefix == kind and key.isdecimal():
                subjects.setdefault(int(key), []).append(entity)
        if subjects:
            risks = _host_risks(db, set(subjects), include_vm=include_vm) if kind == "host" else _user_risks(db, set(subjects))
            for subject_id, risk in risks.items():
                for entity in subjects[subject_id]:
                    entity.risk = risk
