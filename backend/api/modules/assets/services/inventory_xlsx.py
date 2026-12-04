"""Partial XLSX enrichment, isolated from SQL InventoryFeed lifecycles."""
from __future__ import annotations

import re
from collections import Counter, defaultdict
from dataclasses import replace

from sqlalchemy import select
from sqlalchemy.orm import Session

from api.jobs import JobCancelled, JobHandle
from api.modules.assets.core.inventory_xlsx import (
    Row,
    Workbook,
    criticality,
    hostname,
    normalized,
    os_comparison,
)
from api.modules.assets.core.matching import Observed, match, normalize_ip, normalize_name
from api.modules.assets.findings_adapter import reconcile
from api.modules.assets.models import (
    Asset,
    AssetJob,
    AssetObservation,
    AssetUser,
    AssetUserObservation,
)
from api.modules.assets.services.assets import MatchIndex, apply_observation
from api.modules.assets.services.networks import load_networks
from api.modules.assets.services.sync import sync_lock
from api.platform.diagnostics.sync_guard import diagnostic_sync_guard
from api.timeutil import utcnow

SOURCE = 'inventoryfeed_xlsx'


class Owners:
    def __init__(self, db: Session):
        self.index = defaultdict(set)
        self.names = {}
        records = db.execute(select(AssetUser, AssetUserObservation.data).join(
            AssetUserObservation, AssetUserObservation.user_id == AssetUser.id).where(
            AssetUser.merged_into.is_(None), AssetUser.local.is_(False),
            AssetUserObservation.source == 'ad', AssetUserObservation.gone_at.is_(None)))
        for user, data in records:
            self.names[user.id] = user.display_name or user.upn or user.sam
            for value in (user.sid, user.sam, user.upn, user.display_name, user.name_key, (data or {}).get('mail', '')):
                for key in self.keys(value):
                    self.index[key].add(user.id)

    @staticmethod
    def keys(value):
        key = normalized(value or '')
        keys = {key} if key else set()
        if key.count(',') == 1:
            last, first = key.split(',')
            if last.strip() and first.strip():
                keys.add(normalized(first + ' ' + last))
        return keys

    def resolve(self, value):
        hits = set().union(*(self.index.get(key, set()) for key in self.keys(value)))
        user_id = next(iter(hits)) if len(hits) == 1 else None
        return {'raw': value, 'user_id': user_id, 'name': self.names.get(user_id, ''),
                'status': 'matched' if user_id else 'ambiguous' if hits else 'unmatched' if value else 'empty'}


def observation(row: Row, at) -> Observed:
    name, domain = normalize_name(row.host)
    ips = list(dict.fromkeys(ip for value in re.split(r'[;,\s]+', row.text('IPs')) if (ip := normalize_ip(value))))
    return Observed(source='inventoryfeed', source_key='xlsx:' + row.host, name=name,
                    fqdn=row.host if domain else '', domain=domain, ip=ips[0] if ips else '', ips=ips,
                    os=row.text('OS type'), seen_at=at)


def decide(row: Row, index: MatchIndex, at):
    obs = observation(row, at)
    if row.error:
        return 'error', None, obs
    if row.duplicate:
        return 'duplicate', None, obs
    def find(value):
        return match(index.identity_observation(value), index.candidates_for(value), index.domain_map, distinguish_ambiguous=True)
    asset_id, rule = find(obs)
    if rule == 1:
        return 'matched', asset_id, obs
    alias = hostname(row.text('Name'))
    if alias and alias != row.host:
        name, domain = normalize_name(alias)
        other = replace(obs, name=name, fqdn=alias if domain else '', domain=domain)
        other_id, other_rule = find(other)
        if other_rule == -1 or rule == -1 or (asset_id and other_id and asset_id != other_id):
            return 'ambiguous', None, obs
        if other_id and not asset_id:
            obs, asset_id = other, other_id
    if rule == -1:
        return 'ambiguous', None, obs
    if asset_id:
        return 'matched', asset_id, obs
    return ('new' if normalized(row.text('Status')) == 'on' else 'skipped'), None, obs


def preview(db: Session, book: Workbook, offset: int = 0, state: str = '') -> dict:
    index, owners, at = MatchIndex.load(db), Owners(db), utcnow()
    counts, owner_counts = Counter(), Counter()
    rows = []
    for row in book.rows:
        action, asset_id, _ = decide(row, index, at)
        counts[action] += 1
        links = {key: owners.resolve(row.text(key)) for key in ('Primary owner', 'Secondary owner')}
        owner_counts.update(link['status'] for link in links.values())
        if not state or state == action:
            rows.append({'row': row.number, 'host': row.text('Host name'), 'status': row.text('Status'),
                         'action': action, 'asset_id': asset_id, 'error': row.error, 'owners': links,
                         'criticality': row.text('Criticality')})
    return {'digest': book.digest, 'sheet': book.sheet, 'total': len(book.rows), 'counts': dict(counts),
            'owner_counts': dict(owner_counts), 'warnings': book.warnings, 'rows': rows[offset:offset + 100],
            'filtered': len(rows), 'offset': offset}


def view_extra(db: Session, row: AssetObservation, asset: Asset) -> dict:
    extra = dict(row.extra or {})
    if extra.get('format') != 'xlsx':
        return extra
    fields = extra.get('fields', {})
    extra['os_comparison'] = os_comparison(str(fields.get('OS type') or ''), asset.os)
    extra['criticality_current'] = asset.criticality
    extra['criticality_source'] = asset.criticality_source or ('manual' if asset.criticality else '')
    links = {}
    for role, value in extra.get('owners', {}).items():
        value = dict(value)
        user = db.get(AssetUser, value['user_id']) if value.get('user_id') else None
        if user and user.merged_into:
            user = db.get(AssetUser, user.merged_into)
        if value.get('user_id'):
            value.update(user_id=user.id if user else None, name=(user.display_name or user.upn or user.sam) if user else '',
                         status='matched' if user else 'unmatched')
        links[role] = value
    extra['owners'] = links
    return extra


def run_import(db: Session, handle: JobHandle, book: Workbook, filename: str) -> None:
    def checkpoint():
        if handle.cancelled():
            raise JobCancelled()
    handle.stage('write', total=len(book.rows), message='XLSX: сопоставление и обогащение хостов')
    with sync_lock(db, wait=True), diagnostic_sync_guard(db):
        checkpoint()
        index, owners, networks, at = MatchIndex.load(db), Owners(db), load_networks(db), utcnow()
        counts = Counter()
        old = {row.source_key: row for row in db.scalars(select(AssetObservation).where(
            AssetObservation.source == 'inventoryfeed', AssetObservation.source_key.startswith('xlsx:')))}
        for i, row in enumerate(book.rows, 1):
            checkpoint()
            action, asset_id, obs = decide(row, index, at)
            counts[action] += 1
            if action in ('new', 'matched'):
                previous = old.get(obs.source_key)
                fields = dict((previous.extra or {}).get('fields', {})) if previous else {}
                fields.update({key: value for key, value in row.values.items() if value is not None and value != ''})
                if previous:
                    obs.ip, obs.ips = (obs.ip or previous.ip), (obs.ips or list(previous.ips or []))
                    obs.os = obs.os or previous.os
                obs.extra = {'format': 'xlsx', 'title': 'Офлайн-инвентарь', 'filename': filename,
                             'sheet': book.sheet, 'row': row.number, 'digest': book.digest, 'fields': fields, 'raw_row': row.values,
                             'owners': {key: owners.resolve(str(fields.get(key) or '')) for key in ('Primary owner', 'Secondary owner')}}
                # Lock against concurrent manual criticality edits; matching/merges share sync_lock.
                if asset_id:
                    db.get(Asset, asset_id, populate_existing=True, with_for_update=True)
                asset, _ = apply_observation(db, obs, index=index, networks=networks)
                level = criticality(row.text('Criticality'))
                if level and not asset.criticality and asset.criticality_source != 'manual':
                    asset.criticality, asset.criticality_source = level, SOURCE
                db.flush()
            if i % 100 == 0:
                handle.report_progress(i, len(book.rows), f'XLSX: {i} из {len(book.rows)}')
        checkpoint()
        result = {'rows': len(book.rows), **dict(counts), 'filename': filename, 'digest': book.digest}
        db.get(AssetJob, handle.id).result = result
        db.commit()
        reconcile(db, f'XLSX-инвентарь, задача #{handle.id}')
    handle.stage('done', message=f"XLSX: обновлено {counts['matched']}, создано {counts['new']}, пропущено {len(book.rows) - counts['matched'] - counts['new']}")
