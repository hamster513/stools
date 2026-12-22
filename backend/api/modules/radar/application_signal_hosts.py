"""Batch terminal-host evidence for Radar. A host package does not identify an application."""
from collections import defaultdict
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session, defer

from api.modules.assets.models import Asset
from api.modules.assets.models import AssetObservation as Observation
from api.modules.assets.services.os_lifecycle import states_query
from api.modules.ksc.models import KscSnapshot
from api.modules.ksc.software_models import KscSoftware, KscSoftwareInventory
from api.modules.radar.publication_hosts import enrich_host_risk, exact_destination_assets
from api.modules.radar.technology_catalog import ALIASES, _name, _version
from api.modules.vm.sbom_models import HostSbomScan, VmPackageHost
from api.modules.vm.services.software import latest_snapshot_ids
from api.timeutil import utcnow

Row = dict[str, Any]
Link = tuple[Row, str, list[Row]]
ASSETS = ['assets']
VM = ['assets', 'vm']
SBOM = ['assets', 'vm', 'ksc']


def _inventory(db: Session, ids: set[int], wanted: set[str]) -> dict[int, dict[str, set[str]]]:
    """Compare exact names against the same package inputs used to assemble the host SBOM."""
    inventory: dict[int, dict[str, set[str]]] = defaultdict(lambda: defaultdict(set))
    if not ids or not wanted:
        return inventory
    names = wanted | {k for k, alias in ALIASES.items() if alias.casefold() in wanted}
    pkg = func.jsonb_array_elements(VmPackageHost.packages).table_valued('value')
    name = pkg.c.value.op('->>')('name')
    version = pkg.c.value.op('->>')('version')
    mp = (select(Observation.asset_id, name, version).select_from(Observation)
          .join(VmPackageHost, VmPackageHost.source_key == Observation.source_key)
          .join(pkg, func.jsonb_typeof(pkg.c.value) == 'object')
          .where(Observation.asset_id.in_(ids), Observation.source == 'vm', Observation.gone_at.is_(None),
                 func.lower(func.trim(name)).in_(names)))
    ksc = (select(Observation.asset_id, KscSoftware.name, KscSoftware.version).select_from(Observation)
           .join(KscSnapshot, KscSnapshot.id.in_(latest_snapshot_ids()))
           .join(KscSoftwareInventory, KscSoftwareInventory.snapshot_id == KscSnapshot.id)
           .join(KscSoftware, KscSoftware.inventory_id == KscSoftwareInventory.id)
           .where(Observation.asset_id.in_(ids), Observation.source == 'ksc', Observation.gone_at.is_(None),
                  Observation.source_key == func.concat(KscSnapshot.server_id, ':', KscSoftwareInventory.host_id),
                  KscSoftwareInventory.status == 'complete', func.lower(func.trim(KscSoftware.name)).in_(names)))
    for asset_id, product, value in db.execute(mp.union(ksc)):
        inventory[asset_id][_name(product).casefold()].add(_version(value) or '')
    return inventory


def _compare(route: Row, asset: Row, scan: HostSbomScan, technologies: list[Row],
             versions: dict[str, set[str]]) -> None:
    if not scan.scan_at:
        return
    # KSC software contributes to this view, so both source permissions are required.
    external: dict[str, set[str]] = defaultdict(set)
    for obj in technologies:
        external[_name(obj['name'])].add(_version(obj.get('version')) or '')
    for product, observed in sorted(external.items()):
        local = versions.get(product.casefold(), set())
        if local:
            route['facts'].append({
                'source': 'SBOM', 'label': f"{asset['name']} · {product}", 'requires': SBOM,
                'value': 'Инвентаризация хоста · ' + ', '.join(v or 'без версии' for v in sorted(local)),
                'at': scan.scan_at.isoformat(), 'confirmed': route['status'] != 'ambiguous',
            })
        if scan.status != 'ready' or scan.prepared_target != scan.target or route['status'] == 'ambiguous':
            continue
        if not local:
            code, title = 'sbom_unmatched', 'Компонент не сопоставлен с инвентаризацией хоста'
            detail = f'{product} · в источниках SBOM нет точного совпадения имени. Состав приложения требует проверки.'
        elif '' not in local | observed and not observed.issubset(local):
            code, title = 'version_mismatch', 'Разные версии во внешнем отчёте и инвентаризации хоста'
            detail = (f'{product} · снаружи {", ".join(sorted(observed))}, на хосте {", ".join(sorted(local))}. '
                      'Проверьте принадлежность пакета приложению.')
        else:
            continue
        route['issues'].append({'code': code, 'source': 'SBOM', 'requires': SBOM,
                                'title': title, 'severity': 'info' if not local else 'medium',
                                'subject': f'{asset["id"]}/{product.casefold()}', 'component': product,
                                'detail': f"{asset['name']} · {detail}"})


def annotate_hosts(db: Session, links: list[Link]) -> None:
    if not links:
        return
    matches = exact_destination_assets(db, {(r['address'], owner) for r, owner, _ in links})
    hosts = {a['id']: a for _, a in matches.values() if a}
    ids = set(hosts)
    enrich_host_risk(db, list(hosts.values()), include_vm=True, counts=True)
    obs: dict[int, dict[str, Any]] = defaultdict(dict)
    scans: dict[int, HostSbomScan] = {}
    if ids:
        for asset_id, os, last in db.execute(select(Asset.id, Asset.os, Asset.last_seen).where(Asset.id.in_(ids))):
            hosts[asset_id].update(os=os, last=last)
        lifecycle = states_query().subquery().c
        states = select(lifecycle.asset_id, lifecycle.status, lifecycle.source_checked_at).where(lifecycle.asset_id.in_(ids))
        for asset_id, support, checked in db.execute(states):
            hosts[asset_id].update(support=support, support_at=checked)
        current = (select(Observation.asset_id, Observation.source, func.max(Observation.seen_at))
                   .where(Observation.asset_id.in_(ids), Observation.source.in_(['ad', 'ksc', 'vm']),
                          Observation.gone_at.is_(None)).group_by(Observation.asset_id, Observation.source))
        for asset_id, source, seen in db.execute(current):
            obs[asset_id][source] = seen
        scans = {s.asset_id: s for s in db.scalars(select(HostSbomScan).where(
            HostSbomScan.asset_id.in_(ids)).options(
                # Do not fetch the full per-host vulnerability report.
                defer(HostSbomScan.findings), defer(HostSbomScan.vendor_summary)))}
    wanted = {_name(o['name']).casefold() for _, _, technologies in links for o in technologies}
    inventory = _inventory(db, set(scans), wanted)
    cutoff = utcnow() - timedelta(days=30)
    for route, owner, technologies in links:
        key = (owner or route['address']).lower().rstrip('.')
        duplicate, candidate = matches.get(key, (False, None))
        uncertain = route['status'] == 'ambiguous'
        if not candidate:
            message = 'Несколько совпадений по адресу' if duplicate else 'Точного совпадения нет'
            route['facts'].append({'source': 'Assets', 'label': key, 'value': message,
                                   'requires': ASSETS, 'confirmed': False})
            if not uncertain:
                route['issues'].append({'code': 'asset_ambiguous' if duplicate else 'asset_missing',
                                        'title': 'Проверить привязку к Assets', 'detail': f'{key} · {message}',
                                        'source': 'Assets', 'subject': key, 'severity': 'info', 'requires': ASSETS})
            continue
        asset_id = candidate['id']
        host, scan, seen = hosts[asset_id], scans.get(asset_id), obs[asset_id]
        _host_evidence(route, key, host, scan, seen, cutoff)
        if scan and scan.status in ('ready', 'partial') and scan.scan_at and scan.scan_at >= cutoff:
            _compare(route, host, scan, technologies, inventory[asset_id])


def _host_evidence(route: Row, key: str, host: Row, scan: HostSbomScan | None, seen: Row, cutoff: datetime) -> None:
    asset_id = host['id']
    uncertain = route['status'] == 'ambiguous'
    label = host['name'] or key

    def fact(source: str, field: str, value: str, requires: list[str], at: datetime | None, check: str | None = None) -> None:
        route['facts'].append({'source': source, 'label': field, 'value': value, 'requires': requires,
                               'at': at.isoformat() if at else None, 'confirmed': bool(check and not uncertain),
                               **({'check': check} if check and not uncertain else {})})

    def issue(source: str, code: str, title: str, detail: str, severity: str, requires: list[str]) -> None:
        if not uncertain:
            route['issues'].append({'source': source, 'code': code, 'title': title,
                                    'detail': f'{label} · {detail}', 'requires': requires,
                                    'severity': severity, 'subject': str(asset_id)})

    fact('Assets', 'Сервер', f'{label} (#{asset_id}) · {host["os"] or "ОС неизвестна"}',
         ASSETS, host['last'], 'assets')
    support = {'supported': 'Поддерживается', 'limited': 'Ограниченная поддержка', 'ending': 'Завершается',
               'eol': 'Завершена'}.get(host.get('support', ''))
    fact('Assets', 'Поддержка ОС', support or 'Нет точных данных', ASSETS, host.get('support_at'),
         'os' if support else None)
    if host.get('os_eol'):
        issue('Assets', 'os_eol', 'Поддержка ОС завершена', host['os'], 'critical', ASSETS)
    for source in ('ad', 'ksc'):
        if source in seen:
            fact(source.upper(), 'Наблюдение хоста', label, ['assets', source], seen[source], source)
    at = seen.get('vm') or (scan.scan_at if scan else None)
    if host.get('vm_level'):
        value = (f'{host["vm_level"]} · критических {host["vm_critical"]}, высоких {host["vm_high"]}')
        fact('VM', 'Уязвимости хоста', value, VM, at, 'vm' if at and at >= cutoff else None)
        if host['vm_level'] in ('critical', 'high', 'medium', 'low') and host['vm_score']:
            issue('VM', 'vm_' + host['vm_level'], 'Открытые уязвимости хоста', value, host['vm_level'], VM)
        if not at or at < cutoff:
            issue('VM', 'vm_stale', 'Проверить актуальность VM',
                  'Результаты старше 30 дней или дата неизвестна', 'info', VM)
    else:
        issue('VM', 'vm_missing', 'Нет подтверждённых результатов VM', 'Проверить охват сервера', 'info', VM)
    if scan and scan.scan_at and scan.status in ('ready', 'partial'):
        complete = scan.status == 'ready' and scan.target == scan.prepared_target and scan.scan_at >= cutoff
        fact('SBOM', 'Состав хоста', f'{label} · компонентов {scan.components or 0} · ' + (
            'полный отчёт' if complete else 'неполный или устаревший отчёт'), SBOM, scan.scan_at, 'sbom' if complete else None)
    else:
        issue('SBOM', 'sbom_missing', 'Нет готового SBOM хоста',
              'Состав приложения по хосту не установлен', 'info', SBOM)
