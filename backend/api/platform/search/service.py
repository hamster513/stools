"""Bounded, local entity dossier backed by existing collected inventories."""

from pathlib import Path
from urllib.parse import urlencode

from fastapi import HTTPException
from sqlalchemy import func, or_, select
from sqlalchemy.orm import aliased

from api.modules.ad.models import AdDomain
from api.modules.assets.models import Asset, AssetGroup, AssetObservation, AssetUser, AssetUserHost
from api.modules.toolbox.services.lookup import lookup
from api.modules.toolbox.services.lookup_types import facts, identity, ip_list_contains, parse_query
from api.modules.vm.models import VmImport
from api.modules.vm.risk_models import RiskHost as VmHost
from api.modules.vm.risk_models import RiskHostCve as VmHostCve
from api.modules.vm.risk_models import asset_risk_host_ids
from api.modules.vm.sbom_models import HostSbomScan
from api.modules.vm.services.settings import load_settings
from api.platform.services.access import allows

from . import exposure, ksc_groups, policies, relations
from .finding_software import finding_software
from .graph_risk import enrich_graph_risks
from .models import Dossier, Row, SearchResult, Section
from .observations import observations

MODELS = {"host": Asset, "user": AssetUser, "group": AssetGroup}


def candidate_rows(db, q, kind):
    found = []
    if kind in ("auto", "host", "ip"):
        try:
            normalized, parsed = parse_query(q, "auto" if kind == "auto" else kind)
        except ValueError:
            pass
        else:
            if parsed != "cve":
                condition = identity(
                    normalized,
                    "host" if parsed == "name" else parsed,
                    name=Asset.name_key,
                    fqdn=Asset.fqdn,
                    domain=Asset.domain,
                    ip=Asset.ip,
                    dialect=db.get_bind().dialect.name,
                )
                if parsed == "ip":
                    secondary = select(AssetObservation.asset_id).where(
                        AssetObservation.gone_at.is_(None),
                        or_(
                            AssetObservation.ip == normalized,
                            ip_list_contains(AssetObservation.ips, normalized, db.get_bind().dialect.name),
                        ),
                    )
                    condition = or_(condition, Asset.id.in_(secondary), ip_list_contains(
                        Asset.preserved_ips, normalized, db.get_bind().dialect.name))
                found.extend(
                    db.scalars(
                        select(Asset)
                        .where(Asset.merged_into.is_(None), condition)
                        .order_by(Asset.id)
                        .limit(21)
                    )
                )
    if kind in ("auto", "user", "group"):
        lower = q.casefold()
        qualified = lower
        if "\\" in lower:
            domain, name = lower.split("\\", 1)
            dns = db.scalar(
                select(AdDomain.dns_root).where(func.lower(AdDomain.netbios) == domain).limit(1)
            )
            qualified = f"{dns.lower()}\\{name}" if dns else lower
        if kind in ("auto", "user"):
            condition = or_(
                *(
                    func.lower(c) == lower
                    for c in (AssetUser.sam, AssetUser.upn, AssetUser.sid, AssetUser.display_name)
                ),
                func.lower(AssetUser.name_key) == qualified,
            )
            found.extend(
                db.scalars(
                    select(AssetUser)
                    .where(AssetUser.merged_into.is_(None), condition)
                    .order_by(AssetUser.id)
                    .limit(21)
                )
            )
        if kind in ("auto", "group"):
            condition = or_(
                func.lower(AssetGroup.name) == lower,
                func.lower(AssetGroup.sid) == lower,
                func.lower(AssetGroup.domain + "\\" + AssetGroup.name) == qualified,
            )
            found.extend(
                db.scalars(
                    select(AssetGroup)
                    .where(AssetGroup.gone_at.is_(None), condition)
                    .order_by(AssetGroup.id)
                    .limit(21)
                )
            )
    return found


def vulnerabilities(db, obj, access):
    section = Section(
        id="vulnerabilities",
        title="Уязвимости",
        note="Находки MaxPatrol и CVE, подтверждённые бюллетенем производителя для пакетов SBOM, включая находки с решениями аналитика.",
    )
    if not allows(access, "vm", "read"):
        section.note = "Нет доступа к VM."
        return section
    if isinstance(obj, AssetGroup):
        section.note = "Уязвимости относятся к хостам. Откройте досье участника группы."
        return section
    host_ids = [obj.id]
    if isinstance(obj, AssetUser):
        sources = [s for s in ("ad", "ksc", "vm") if allows(access, s, "read")]
        host_ids = select(AssetUserHost.asset_id).where(
            AssetUserHost.user_id == obj.id,
            AssetUserHost.source.in_(sources),
            AssetUserHost.gone_at.is_(None),
        )
        section.note = "Уязвимости связанных хостов, не самой учётной записи. " + section.note
    # Keep the complete scope in SQL; limiting it would hide high-risk hosts from both totals and ranking.
    risk_hosts = asset_risk_host_ids(host_ids)
    if db.execute(risk_hosts.limit(1)).first() is None:
        section.note += " Нет подтверждённой связи с инвентарём VM."
        return section
    condition = VmHostCve.host_id.in_(risk_hosts)
    high_threshold = load_settings(db).weights.levels.high
    total, unique, risk, high_count = db.execute(
        select(func.count(), func.count(func.distinct(VmHostCve.cve_id)), func.max(VmHostCve.risk),
               func.count().filter(VmHostCve.risk >= high_threshold))
        .where(condition)
    ).one()
    section.high_risk_count = high_count
    section.note = (
        f"Пар хост–CVE: {total}; уникальных CVE: {unique}; максимальный риск: {risk if risk is not None else 'нет данных'}. "
        + section.note
    )
    # Rank only this dossier's findings. With a plain join PostgreSQL can walk
    # the global risk index looking for 101 rows even when the host has fewer.
    matched = select(VmHostCve).where(condition).cte("dossier_findings").prefix_with("MATERIALIZED")
    finding = aliased(VmHostCve, matched)
    pairs = db.execute(
        select(finding, HostSbomScan.scan_at)
        .outerjoin(HostSbomScan, HostSbomScan.asset_id == finding.sbom_asset_id)
        .order_by(finding.risk.desc(), finding.host_id, finding.cve_id)
        .limit(101)
    ).all()
    page_hosts = {v.host_id for v, _ in pairs}
    names = {h.id: h.hostname or h.ip for h in db.execute(
        select(VmHost.id, VmHost.hostname, VmHost.ip).where(VmHost.id.in_(page_hosts)).limit(101)
    )} if page_hosts else {}
    section.software_by_finding = finding_software(
        db, host_ids, [v for v, _ in pairs[:100] if v.risk >= high_threshold],
        ksc_read=allows(access, "ksc", "read"),
    )
    imported = db.scalar(
        select(VmImport.finished_at)
        .order_by(VmImport.finished_at.desc(), VmImport.id.desc())
        .limit(1)
    )
    return relations.fill(
        section,
        [
            Row(
                id=f"{v.host_id}:{v.cve_id}",
                title=v.cve_id,
                href="/vm/vulns?" + urlencode({"host_id": v.host_id, "cve": v.cve_id, "status": "all"}),
                source="SBOM" if v.sbom_asset_id is not None else "VM",
                observed_at=scan_at if v.sbom_asset_id is not None else imported,
                reason=names.get(v.host_id, str(v.host_id)),
                facts=facts(Риск=v.risk),
            )
            for v, scan_at in pairs
        ],
    )


def dossier(db, obj, access, data_dir, *, all_host_users=False):
    sections = [observations(db, obj, access), relations.groups(db, obj, access, data_dir)]
    if isinstance(obj, AssetGroup):
        sections.append(relations.members(db, obj, access))
    else:
        sections.append(relations.devices(db, obj, access, all_host_users=all_host_users))
    sections.extend(
        [
            policies.ad_policies(db, obj, access, data_dir),
            policies.antivirus(db, obj, access),
            vulnerabilities(db, obj, access),
        ]
    )
    graph = None
    if isinstance(obj, Asset) and allows(access, "radar", "read"):
        external, graph = exposure.asset_exposure(db, access, asset=obj)
        sections.insert(1, external)
    return Dossier(
        entity=relations.entity(obj),
        external_access=graph,
        sections=sections,
        notes=[
            "Сведения получены из сохранённых снимков. Пустой раздел означает отсутствие доступных подтверждений, а не отсутствие связи."
        ],
    )


def search(db, payload, access, data_dir: Path):
    q = payload.query.strip()
    if not q or any(ord(c) < 32 for c in q):
        raise HTTPException(422, "Введите идентификатор или имя объекта.")
    package_id = db.info.get("radar_package")
    result = SearchResult(query=q, radar_package=package_id)
    if payload.entity_id and payload.entity_id.startswith("kscgroup:"):
        if not allows(access, "ksc", "read"):
            raise HTTPException(403, "Нет доступа к AV.")
        _, sid, gid = payload.entity_id.split(":")
        candidates = ksc_groups.find(db, q, (int(sid), int(gid)))
        if not candidates:
            raise HTTPException(404, "Группа KSC не найдена в последнем снимке.")
    elif payload.entity_id:
        if not allows(access, "assets", "read"):
            raise HTTPException(403, "Нет доступа к реестру Assets.")
        kind, id_ = payload.entity_id.split(":")
        obj = db.get(MODELS[kind], int(id_))
        if obj is None or getattr(obj, "merged_into", None) or getattr(obj, "gone_at", None):
            raise HTTPException(404, "Объект не найден.")
        candidates = [obj]
    else:
        candidates = candidate_rows(db, q, payload.kind) if allows(access, "assets", "read") else []
    if (
        not payload.entity_id
        and payload.kind in ("auto", "group")
        and allows(access, "ksc", "read")
    ):
        candidates.extend(ksc_groups.find(db, q))
    result.has_more = len(candidates) > 20
    result.matches = [
        ksc_groups.entity(o) if isinstance(o, ksc_groups.ManagementGroup) else relations.entity(o)
        for o in candidates[:20]
    ]
    if len(candidates) == 1:
        obj = candidates[0]
        result.dossier = (
            ksc_groups.dossier(db, obj, access)
            if isinstance(obj, ksc_groups.ManagementGroup)
            else dossier(db, obj, access, data_dir, all_host_users=bool(payload.entity_id and payload.all_host_users))
        )
    elif len(candidates) > 1 and payload.radar_address and payload.kind == "ip" and allows(access, "radar", "read"):
        # A shared NAT/VIP address has its own evidence. Keep every matching asset distinct.
        result.dossier = exposure.radar_dossier(db, access, q)
    elif not candidates:
        if payload.kind in ("user", "group"):
            if not allows(access, "assets", "read"):
                result.notes.append("Нет доступа к Assets для поиска пользователей и групп.")
        else:
            try:
                normalized, kind = parse_query(q, payload.kind)
            except ValueError:
                if payload.kind != "auto":
                    raise HTTPException(422, "Проверьте идентификатор и выбранный тип запроса.")
            else:
                if kind in ("ip", "name", "host", "domain") and allows(access, "radar", "read"):
                    result.dossier = exposure.radar_dossier(db, access, normalized)
                if not package_id and not (payload.radar_address and kind == "ip" and result.dossier):
                    result.groups = lookup(db, normalized, kind, access).groups
    if result.dossier is not None:
        enrich_graph_risks(db, result.dossier, access)
    return result
