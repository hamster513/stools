import io
import stat
import zipfile
from types import SimpleNamespace

import dns.name
import dns.resolver
import dns.rrset
from sqlalchemy import func, select

from api.modules.assets.core import external_dns
from api.modules.assets.services import external_domains as inventory
from api.modules.radar.models import RadarSnapshot
from api.platform.sync_queue.models import SyncStep


def archive(entries):
    out = io.BytesIO()
    with zipfile.ZipFile(out, 'w', zipfile.ZIP_DEFLATED) as z:
        for name, content in entries:
            z.writestr(name, content)
    return out.getvalue()


def post(client, action, entries):
    return client.post('/api/radar/nginx/' + action, files={'files': ('nginx.zip', archive(entries), 'application/zip')})


CONF = b'http {server {listen 443 ssl; server_name www.example.org mail.example.org internal.example.org *.example.org _ 10.0.0.1; location / {return 204;} }}'


def test_large_zip_uses_standard_atomic_import_and_one_queue_step(client_as, db_session):
    client = client_as({'radar': 'write'})
    entries = [(f'folder/node-{i}.conf', CONF) for i in range(225)] + [('__MACOSX/._copy.conf', b'ignored')]
    preview = post(client, 'preview', entries).json()
    assert len(preview['items']) == 225
    assert preview['items'][0]['summary']['vhosts'] == 1
    assert 'document' not in preview['items'][0]
    bad = post(client, 'import', entries + [('another/node-0.conf', CONF)])
    assert bad.status_code == 422
    assert db_session.scalar(select(func.count()).select_from(RadarSnapshot)) == 0
    result = post(client, 'import', entries)
    assert result.status_code == 200, result.text[:200]
    body = result.json()
    assert len(body['items']) == 225
    assert db_session.scalar(select(func.count()).select_from(SyncStep).where(SyncStep.run_id == body['dns_run_id'],
                               SyncStep.key == 'radar/external_domains/0')) == 1
    assert db_session.scalar(select(func.count()).select_from(RadarSnapshot)) == 225
    repeated = post(client, 'import', entries)
    assert repeated.json()['dns_run_id'] != body['dns_run_id']
    assert all(r['unchanged'] for r in repeated.json()['items'])
    assert db_session.scalar(select(func.count()).select_from(RadarSnapshot)) == 225


def test_archive_limits_paths_and_corruption(client_as):
    client = client_as({'radar': 'write'})
    link = zipfile.ZipInfo('link.conf')
    link.create_system = 3
    link.external_attr = (stat.S_IFLNK | 0o777) << 16
    for entries, code in [([('../edge.conf', CONF)], 422), ([(link, b'/tmp/somewhere')], 422),
                          ([('big.conf', bytes(2*1024*1024+1))], 413), ([('readme.txt', b'n/a')], 422)]:
        assert post(client, 'preview', entries).status_code == code
    assert client.post('/api/radar/nginx/preview', files={'files': ('broken.zip', b'PK-broken')}).status_code == 422


class Resolver:
    temporary = False
    private = False

    def resolve(self, owner, kind, **kwargs):
        assert owner.endswith('.') and kwargs['search'] is False
        if self.temporary and kind == 'A' and owner.startswith('www.'):
            raise dns.resolver.LifetimeTimeout()
        rr = {('www.example.org.', 'A'): ['10.0.0.7'] if self.private else ['8.8.8.8', '10.0.0.7'],
              ('mail.example.org.', 'AAAA'): ['2606:4700:4700::1111'],
              ('internal.example.org.', 'A'): ['192.168.0.7'],
              ('example.org.', 'SOA'): ['ns.example.org. hostmaster.example.org. 2 600 30 3600 300'],
              ('example.org.', 'NS'): ['ns.example.org.'], ('example.org.', 'MX'): ['10 relay.example.org.'],
              ('www.example.org.', 'MX'): ['0 .'], ('ns.example.org.', 'A'): ['9.9.9.9'],
              ('relay.example.org.', 'AAAA'): ['2606:4700:4700::1001']}.get((owner, kind), [])
        values = dns.rrset.from_text_list(owner, 900, 'IN', kind, rr) if rr else None
        class Answer(list):
            pass
        answer = Answer(values or [])
        answer.rrset = values
        answer.canonical_name = dns.name.from_text(owner)
        return answer


def test_dns_inventory_ownership_mail_ipv6_staleness_and_rights(client_as, db_session, monkeypatch):
    writer = client_as({'radar': 'write', 'assets': 'read'})
    assets = client_as({'assets': 'read'})
    assert post(writer, 'import', [('edge.conf', CONF)]).status_code == 200
    resolver = Resolver()
    monkeypatch.setattr(inventory, 'system_resolver', lambda: resolver)
    monkeypatch.setattr(dns.resolver, 'zone_for_name', lambda *args, **kwargs: dns.name.from_text('example.org.'))
    handle = SimpleNamespace(stage=lambda *a, **kw: None, report_progress=lambda *a, **kw: None, cancelled=lambda: False)
    result = inventory.synchronize(db_session, handle)
    assert (result['candidates'], result['public'], result['dns_errors']) == (3, 2, 0)
    url = '/api/assets/external-domains'
    page = writer.get(url, params={'ip': '8.8.8.8'}).json()
    assert page['total'] == 1
    row = page['items'][0]
    assert row['name'] == 'www.example.org' and row['addresses'] == ['8.8.8.8']
    radar_page = writer.get('/api/radar/external-domains', params={'ip': '8.8.8.8'}).json()
    assert radar_page['items'][0]['sources'][0]['hostname'] == 'edge'
    records = row['dns']['records']
    assert records['NS example.org']['values'] == ['ns.example.org']
    assert records['A ns.example.org']['ttl'] == 900
    assert records['MX www.example.org']['values'] == [{'priority': 0, 'host': '.'}]
    assert records['MX example.org']['values'] == [{'host': 'relay.example.org', 'priority': 10}]
    assert records['AAAA relay.example.org']['values'] == ['2606:4700:4700::1001']
    assert 'sources' not in assets.get(url).json()['items'][0]
    assert assets.get(url, params={'ip': '10.0.0.7'}).json()['total'] == 0
    resolver.temporary = True
    assert inventory.synchronize(db_session, handle)['status'] == 'partial'
    stale = assets.get(url, params={'ip': '8.8.8.8'}).json()['items'][0]
    assert stale['verified_at'] == row['verified_at'] and stale['partial']
    resolver.temporary, resolver.private = False, True
    assert inventory.synchronize(db_session, handle)['public'] == 1
    assert assets.get(url, params={'ip': '8.8.8.8'}).json()['total'] == 0
    assert post(writer, 'import', [('edge.conf', b'http {server {listen 80; server_name _;}}')]).status_code == 200
    assert inventory.synchronize(db_session, handle)['candidates'] == 0
    assert assets.get(url).json()['total'] == 0
    assert client_as({'radar': 'read'}).get(url).status_code == 403


def test_name_and_ip_classification():
    assert external_dns.fqdn('ТЕСТ.Example.').endswith('.example')
    assert all(external_dns.fqdn(x) is None for x in ['::1', '10.0.0.1', 'localhost', '~^www', '*.demo.org', '$host.org', '.demo.org'])
    assert not any(external_dns.public_ip(x) for x in ['100.64.0.1', '::1', '224.1.2.3', 'ff02::1', '::ffff:192.168.1.1'])
