"""Reconcile DNS assets from the latest nginx snapshots as one queue operation."""
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from itertools import batched

from sqlalchemy import delete, select, text

from api.jobs import JobCancelled
from api.modules.assets.core.external_dns import fqdn, lookup, system_resolver
from api.modules.assets.models import AssetExternalDomain, AssetExternalDomainIp
from api.platform.sync_queue.models import SyncStep
from api.timeutil import utcnow


def candidates(db):
    rows = db.execute(text("""
        SELECT DISTINCT s.hostname, s.latest_snapshot_id, n.value
        FROM radar_server s JOIN radar_snapshot sn ON sn.id=s.latest_snapshot_id
        CROSS JOIN LATERAL jsonb_array_elements(sn.document->'servers') v
        CROSS JOIN LATERAL jsonb_array_elements_text(v->'names') n(value)
        ORDER BY s.hostname, s.latest_snapshot_id, n.value
    """))
    names = defaultdict(dict)
    for host, snapshot_id, value in rows:
        if name := fqdn(value):
            names[name][snapshot_id] = {'hostname': host, 'snapshot_id': snapshot_id}
    return {name: list(sources.values()) for name, sources in names.items()}


def synchronize(db, handle):
    from api.modules.radar.scan_status import dns_state, remember_dns

    resolver = system_resolver()
    names = candidates(db)
    now = utcnow()
    previous_names = set(db.scalars(select(AssetExternalDomain.name)))
    processed = published = errors = 0
    handle.stage('dns', total=len(names), message='Проверка доменов из текущих конфигураций nginx')
    with ThreadPoolExecutor(max_workers=6) as pool:
        for batch in batched(sorted(names), 24):
            if handle.cancelled():
                raise JobCancelled()
            existing = {r.name: r for r in db.scalars(select(AssetExternalDomain).where(AssetExternalDomain.name.in_(batch)))}
            negative = {}
            futures = {name: pool.submit(lookup, name, existing[name].dns if name in existing else None, resolver, now)
                       for name in batch}
            for name, future in futures.items():
                ips, dns, fresh = future.result()
                partial = bool(dns['errors'])
                errors += int(partial)
                row = existing.get(name)
                if not ips:
                    negative[name] = dns_state(name, dns, False)
                    if row is not None:
                        db.delete(row)
                    continue
                if row is None:
                    row = AssetExternalDomain(name=name, verified_at=now)
                    db.add(row)
                row.dns, row.sources, row.checked_at, row.partial = dns, names[name], now, partial
                if fresh:
                    row.verified_at = now
                db.flush()
                db.execute(delete(AssetExternalDomainIp).where(AssetExternalDomainIp.domain == name))
                db.add_all(AssetExternalDomainIp(domain=name, address=ip) for ip in ips)
                published += 1
            remember_dns(db, batch, negative, now)
            processed += len(batch)
            handle.report_progress(processed, len(names), f'Внешних доменов: {published}')
    for stale in batched(previous_names - names.keys(), 500):
        db.execute(delete(AssetExternalDomain).where(AssetExternalDomain.name.in_(stale)))
    if handle.cancelled():
        raise JobCancelled()
    db.commit()
    return {'status': 'partial' if errors else 'done', 'candidates': len(names), 'public': published,
            'dns_errors': errors, 'message': f'Проверено имён: {len(names)}, внешних доменов: {published}, с ошибками DNS: {errors}'}


def domain_addresses(db, names):
    addresses = defaultdict(list)
    if names:
        stmt = select(AssetExternalDomainIp.domain, AssetExternalDomainIp.address).where(
            AssetExternalDomainIp.domain.in_(names)).order_by(AssetExternalDomainIp.address)
        for name, address in db.execute(stmt):
            addresses[name].append(address)
    return addresses


def inventory_details(db, names, *, include_sources=False):
    if not names:
        return {}
    rows = {row.name: row for row in db.scalars(select(AssetExternalDomain).where(AssetExternalDomain.name.in_(names)))}
    addresses = domain_addresses(db, names)
    details = {}
    for name in names:
        row = rows.get(name)
        item = {'name': name, 'addresses': addresses[name], 'dns_current': row is not None,
                'dns': row.dns if row else {'zone': None, 'records': {}, 'errors': []},
                'partial': row.partial if row else False, 'checked_at': row.checked_at if row else None,
                'verified_at': row.verified_at if row else None}
        if include_sources:
            item['sources'] = row.sources if row else []
        details[name] = item
    return details


def sync_status(db):
    latest = db.scalar(select(SyncStep).where(SyncStep.key == 'radar/external_domains/0')
        .order_by(SyncStep.id.desc()).limit(1))
    return {'run_id': latest.run_id, 'status': latest.status} if latest else None
