from pathlib import Path

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from api.modules.radar.models import NettraceDevice, NettraceSnapshot, RadarSnapshot
from api.modules.radar.parser import parse_dump
from api.platform.change_analysis.radar import (
    aliases_for_field,
    comparable_fields,
    coverage,
    observations,
)


def nginx(text):
    snapshot = RadarSnapshot(server_id=8, document=parse_dump('edge.example.org.conf', text))
    return list(observations(None, 'nginx', snapshot, Path('/unused')))


SITE = '''http { upstream app { server APP1.example.org:9001; server 10.1.2.3:9002 backup; }
server { listen 443 ssl; server_name www.example.org;
location /api/ { proxy_pass http://joe:my-password@app/path?secret=value;
proxy_set_header Authorization do-not-store; } } }'''


def test_nginx_tracks_names_listeners_routes_and_backend_members_without_secrets():
    key, label, aliases, before = nginx(SITE)[0]
    assert (key, label, aliases) == ('nginx:8', 'edge.example.org', ['host:edge.example.org'])
    assert before['vhost www.example.org'] == ['www.example.org · listen 443 ssl']
    key = 'Назначение www.example.org · /api/ → app1.example.org'
    assert aliases_for_field('nginx', key, before[key]) == ['host:app1.example.org']
    assert before[key]['варианты'] == ['http 9001 · listen 443 ssl']
    ip_key = 'Назначение www.example.org · /api/ → 10.1.2.3'
    assert aliases_for_field('nginx', ip_key, before[ip_key]) == ['ip:10.1.2.3']
    assert aliases_for_field('nginx', 'vhost www.example.org', before['vhost www.example.org']) == []
    assert all(secret not in str(before) for secret in ('my-password', 'secret=value', 'do-not-store'))
    assert nginx(SITE.replace('9002', '9003'))[0][3][ip_key] != before[ip_key]
    assert nginx(SITE.replace('server APP1.example.org:9001; server 10.1.2.3:9002 backup;',
                             'server 10.1.2.3:9002 backup; server app1.example.org:9001;'))[0][3] == before


def test_nginx_scope_requires_complete_section_and_distinguishes_empty():
    assert nginx('http { include /missing.conf; }') == []
    assert nginx('events { }') == []
    assert nginx('http { }')[0][3] == {}
    assert [r[0] for r in nginx('stream { }')] == ['nginx:8:stream']
    bad = parse_dump('edge.example.org.conf', SITE)
    del bad['servers'][0]['routes'][0]['targets']
    assert not list(observations(None, 'nginx', RadarSnapshot(server_id=8, document=bad), Path('/unused')))


def test_partial_includes_do_not_change_listener_membership_or_remove_upstream_alternatives():
    before = nginx(SITE.replace('listen 443 ssl;', 'listen 443 ssl; listen 8080;')
                   .replace('server 10.1.2.3:9002 backup;', 'server APP1.example.org:9100;'))[0][3]
    after = nginx(SITE.replace('server 10.1.2.3:9002 backup;', 'include /missing.conf;'))[0][3]
    assert before != after
    assert [(field, a, b) for field, a, b in comparable_fields('nginx', before, after) if a != b] == []


PUB = {'external': '203.0.113.2/32', 'internal': '10.1.2.3', 'ports': '443,80', 'protocol': 'tcp',
       'kind': 'static', 'nat_rule_id': 'ephemeral'}


def nettrace(db, pubs, *, status='ok', total=None, device='dev-a', missing=False, policy='policy', **extra):
    manifest = {'id': 'set-0123456789abcdef', 'devices': [
        {'device': {'id': device}, 'policy_snapshot': {'id': 'policy'}, 'topology_snapshot': None}]}
    snap = NettraceSnapshot(generation=7, snapshot_set_id=manifest['id'], snapshot_set=manifest,
                            device_count=1)
    db.add(snap)
    db.flush()
    if not missing:
        db.add(NettraceDevice(snapshot_id=snap.id, device_id=device, name='fw',
                              document={'device': {'id': device}, 'publications': pubs, 'publications_meta': {
                                  'total': len(pubs) if total is None else total, 'status': status,
                                  'snapshot': {'id': policy}, **extra}}))
        db.flush()
    return list(observations(db, 'nettrace', snap, Path('/unused')))


@pytest.fixture
def db():
    engine = create_engine('sqlite://')
    NettraceSnapshot.__table__.create(engine)
    NettraceDevice.__table__.create(engine)
    with Session(engine) as session:
        yield session
    engine.dispose()


def test_nettrace_compares_normalized_mappings_in_only_the_same_device_and_generation(db):
    key, label, aliases, before = nettrace(db, [PUB])[0]
    assert (key, label, aliases) == ('nettrace:7:dev-a', 'fw', [])
    field, value = next(iter(before.items()))
    assert field == 'NAT 203.0.113.2 → 10.1.2.3'
    assert aliases_for_field('nettrace', field, value) == ['ip:10.1.2.3']
    assert nettrace(db, [{**PUB, 'ports': '80,443', 'nat_rule_id': 'next'}])[0][3] == before
    assert nettrace(db, [{**PUB, 'ports': '443'}])[0][3] != before
    assert nettrace(db, [], device='dev-b')[0][0] != key
    assert nettrace(db, [])[0][3] == {}
    network = nettrace(db, [{**PUB, 'internal': '10.1.2.0/24'}])[0][3]
    assert aliases_for_field('nettrace', *next(iter(network.items()))) == []


@pytest.mark.parametrize('changes', [
    {'status': 'no_snapshot'}, {'status': 'unsupported_platform'}, {'total': 2},
    {'policy': 'another'}, {'missing': True}, {'truncated': True},
])
def test_nettrace_incomplete_device_does_not_claim_a_removal(db, changes):
    assert nettrace(db, [], **changes) == []


def test_nettrace_malformed_publication_stops_comparison_for_the_device(db):
    assert nettrace(db, [PUB, {'external': '?'}]) == []

def test_incomplete_nettrace_coverage_when_the_same_device_is_missing_twice():
    snap = NettraceSnapshot(device_count=2, snapshot_set={'devices': [{}, {}]})
    assert coverage('nettrace', snap, [('surviving-device',)]) != []
    assert coverage('nettrace', snap, [('a',), ('b',)]) == []
