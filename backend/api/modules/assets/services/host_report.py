"""Canonical host inventory and VM findings, without changing source records."""
from collections import defaultdict

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from api.modules.assets.models import AssetObservation
from api.modules.ksc.models import KscHost, KscSnapshot
from api.modules.ksc.software_models import KscSoftware, KscSoftwareInventory
from api.modules.vm.models import VmCve
from api.modules.vm.risk_models import RiskHost, RiskHostCve, asset_risk_host_ids
from api.modules.vm.sbom_models import VmHostCoverage, VmPackageFeed, VmPackageHost
from api.modules.vm.services.query import (
    StatusFilter,
    base_select,
    level_bounds,
    level_of,
    status_conditions,
)
from api.modules.vm.services.settings import load_settings
from api.modules.vm.services.software import latest_snapshot_ids
from api.platform.findings.core import OPEN


def _observations(db, asset_id):
    return list(db.execute(select(AssetObservation.source, AssetObservation.source_key).where(
        AssetObservation.asset_id == asset_id, AssetObservation.gone_at.is_(None),
        AssetObservation.source.in_(('ksc', 'vm'))).distinct()))


def software_report(db: Session, asset_id: int, q='', source=None, limit=50, offset=0):
    observations = _observations(db, asset_id)
    sources, rows = [], []
    snapshots = {s.server_id: s for s in db.execute(select(KscSnapshot.id, KscSnapshot.server_id, KscSnapshot.collected_at)
                 .where(KscSnapshot.id.in_(latest_snapshot_ids())))}
    for system, key in observations:
        if system != 'ksc':
            continue
        server, sep, host = key.partition(':')
        if not sep or not server.isascii() or not server.isdecimal() or int(server) not in snapshots:
            continue
        snap = snapshots[int(server)]
        inv = db.scalar(select(KscSoftwareInventory).where(KscSoftwareInventory.snapshot_id == snap.id,
                         KscSoftwareInventory.host_id == host))
        if inv is None and not db.scalar(select(KscHost.id).where(KscHost.snapshot_id == snap.id, KscHost.host_id == host).limit(1)):
            continue
        sid = 'ksc:' + key
        sources.append({'id': sid, 'source': 'ksc', 'label': f'KSC #{server} · {inv.host_name if inv else host}',
                        'collected_at': snap.collected_at, 'status': inv.status if inv else 'not_collected',
                        'error': inv.error if inv else None})
        if inv:
            for s in db.execute(select(KscSoftware.id, KscSoftware.name, KscSoftware.version, KscSoftware.publisher)
                                .where(KscSoftware.inventory_id == inv.id).order_by(KscSoftware.id)):
                rows.append({'name': s.name, 'version': s.version, 'publisher': s.publisher, 'arch': '',
                             'kind': 'application', 'source': sid, 'key': f'{sid}:{s.id}'})
    keys = {key for system, key in observations if system == 'vm'}
    feeds = {f.kind: f for f in db.scalars(select(VmPackageFeed))} if keys else {}
    package_hosts = list(db.scalars(select(VmPackageHost).where(VmPackageHost.source_key.in_(keys))
                                   .order_by(VmPackageHost.kind, VmPackageHost.source_key))) if keys else []
    present = set()
    for host in package_hosts:
        sid = f'vm:{host.kind}:{host.source_key}'
        present.add(host.kind)
        feed = feeds.get(host.kind)
        sources.append({'id': sid, 'source': 'vm', 'label': f'VM · {"Linux-пакеты" if host.kind == "unix" else "приложения"} · {host.hostname}',
                        'collected_at': feed.collected_at if feed and feed.collected_at else host.changed_at,
                        'status': 'stale' if feed and feed.error else 'complete', 'error': feed.error if feed else None})
        for index, p in enumerate(host.packages):
            rows.append({'name': p.get('name', ''), 'version': p.get('version', ''), 'publisher': p.get('publisher', ''),
                         'arch': p.get('arch', ''), 'kind': 'package' if host.kind == 'unix' else 'application',
                         'source': sid, 'key': f'{sid}:{index}'})
    if keys and not package_hosts:
        sources.append({'id': 'vm:missing', 'source': 'vm', 'label': 'VM · инвентарь ПО', 'collected_at': None,
                        'status': 'not_collected', 'error': None})
    for kind, feed in feeds.items():
        if feed.error and kind not in present:
            sources.append({'id': 'vm:error:' + kind, 'source': 'vm', 'label': f'VM · {kind}',
                            'collected_at': feed.collected_at, 'status': 'error', 'error': feed.error})
    items = consolidate(rows)
    summary = {'total': len(items), 'ksc': sum(any(s.startswith('ksc:') for s in r['sources']) for r in items),
               'vm': sum(any(s.startswith('vm:') for s in r['sources']) for r in items),
               'packages': sum('package' in r['kinds'] for r in items)}
    needle = q.strip().casefold()
    filtered = [r for r in items if (not source or any(s.startswith(source + ':') for s in r['sources']))
                and (not needle or needle in ' '.join([r['name'], r['version'], r['publisher']]).casefold())]
    return {'summary': summary, 'sources': sources, 'total': len(filtered), 'items': filtered[offset:offset + limit]}


def consolidate(rows):
    """No fuzzy product matching. Missing publisher joins a single unambiguous publisher only."""
    publishers = defaultdict(set)
    for row in rows:
        for field in ('name', 'version', 'publisher', 'arch'):
            row[field] = (row[field] or '').strip()
        if row['publisher']:
            publishers[(row['name'].casefold(), row['version'])].add(row['publisher'].casefold())
    grouped = {}
    for row in rows:
        name, version, publisher = row['name'].casefold(), row['version'], row['publisher'].casefold()
        known = publishers[(name, version)]
        vendor = publisher or (next(iter(known)) if len(known) == 1 else '')
        key = (name or row['key'], version, vendor)
        item = grouped.setdefault(key, {'name': row['name'], 'version': version, 'publisher': row['publisher'],
                                        'architectures': set(), 'kinds': set(), 'sources': set()})
        if row['publisher']:
            item['publisher'] = row['publisher']
        if row['arch']:
            item['architectures'].add(row['arch'])
        item['kinds'].add(row['kind']); item['sources'].add(row['source'])
    result = [{**item, **{k: sorted(item[k]) for k in ('architectures', 'kinds', 'sources')}} for item in grouped.values()]
    return sorted(result, key=lambda r: (r['name'].casefold(), r['version'], r['publisher'].casefold()))


def vulnerability_report(db: Session, asset_id: int, q='', level=None, limit=50, offset=0):
    levels = load_settings(db).weights.levels
    ids = asset_risk_host_ids([asset_id])
    # Same evidence/status selection and thresholds as Radar; one CVE per canonical asset.
    pairs = base_select([RiskHostCve.cve_id, func.max(RiskHostCve.risk).label('risk')], state=True).where(
        RiskHostCve.host_id.in_(ids), *status_conditions(StatusFilter(statuses=OPEN))).group_by(RiskHostCve.cve_id).cte('host_cves').prefix_with('MATERIALIZED')
    bounds = level_bounds(levels)
    where = []
    if q.strip():
        where.append(pairs.c.cve_id.icontains(q.strip(), autoescape=True))
    if level:
        where.append(pairs.c.risk.between(*bounds[level]))
    page = select(pairs.c.cve_id, pairs.c.risk, VmCve.cvss, VmCve.epss, VmCve.kev).join(
        VmCve, VmCve.cve_id == pairs.c.cve_id).where(*where).order_by(pairs.c.risk.desc(), pairs.c.cve_id).limit(limit).offset(offset).subquery()
    records = select(func.jsonb_agg(func.jsonb_build_object(
        'cve_id', page.c.cve_id, 'risk', page.c.risk, 'cvss', page.c.cvss, 'epss', page.c.epss, 'kev', page.c.kev))).select_from(page).scalar_subquery()
    matched = select(func.count()).select_from(pairs).where(*where).scalar_subquery()
    # Materialize the host's unique CVEs once for the summary, filters and page.
    summary = dict(db.execute(select(func.count().label('total'), func.max(pairs.c.risk).label('score'),
                   *(func.count().filter(pairs.c.risk.between(*bound)).label(key) for key, bound in bounds.items()),
                   matched.label('matched'), records.label('items')).select_from(pairs)).mappings().one())
    items, total = summary.pop('items') or [], summary.pop('matched')
    summary['level'] = level_of(summary['score'], levels) if summary['score'] is not None else None
    keys = select(AssetObservation.source_key).where(AssetObservation.asset_id == asset_id,
        AssetObservation.source == 'vm', AssetObservation.gone_at.is_(None))
    observed = db.scalar(select(func.max(VmHostCoverage.observed_at)).where(VmHostCoverage.source_key.in_(keys)))
    has_data = bool(summary['total'] or observed or db.scalar(select(RiskHost.id).where(RiskHost.id.in_(ids)).limit(1)))
    return {'state': 'available' if has_data else 'no_data', 'observed_at': observed, 'summary': summary,
            'total': total, 'items': [dict(r, level=level_of(r['risk'], levels)) for r in items]}
