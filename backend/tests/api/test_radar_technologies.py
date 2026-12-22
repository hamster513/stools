"""Contract checks for the local web component registry, using the normal offline import."""
import json

from api.modules.assets.models import AssetExternalDomain
from api.modules.vm.ghsa_models import VmRefGhsa, VmRefGhsaAlias, VmRefGhsaPackage
from api.modules.vm.models import VmRefNvd
from api.modules.vm.software_models import VmNvdProduct
from api.timeutil import utcnow
from tests.assets import test_external_collection as collection

scope = collection.scope
URL = '/api/radar/external-domains/technologies'
GHSA = 'GHSA-a234-b567-c89d'
CVE = 'CVE-2025-11111'


def upload(scope, technologies, *, final=None, pages=None, alternate=None):
    bundle, writer = scope
    report, second = [collection.site(t) for t in bundle['targets']]
    report['technologies'] = technologies
    report['pages'] = pages or []
    if final:
        report['final_url'] = final
    second['technologies'] = alternate or []
    assert collection.upload(writer, *collection.result(bundle, [report, second])).status_code == 200


def references(db, *, nvd_fixed='3.0.0', ghsa_fixed='3.0.0'):
    db.add(VmRefGhsa(ghsa_id=GHSA, reviewed=True))
    cpe = {'vulnerable': True, 'criteria': 'cpe:2.3:a:jquery:jquery:*:*:*:*:*:*:*:*', 'versionEndExcluding': nvd_fixed}
    db.add(VmRefNvd(cve_id=CVE, year=2025, applicability_loaded=True,
                    configurations_json=json.dumps([{'nodes': [{'cpeMatch': [cpe]}]}])))
    db.flush()
    db.add_all([VmNvdProduct(cve_id=CVE, vendor='jquery', product='jquery'),
                VmRefGhsaAlias(ghsa_id=GHSA, alias=CVE),
                VmRefGhsaPackage(ghsa_id=GHSA, position=0, ecosystem='npm', name='jquery',
                    ranges=[{'type': 'ECOSYSTEM', 'events': [{'introduced': '0'}, {'fixed': ghsa_fixed}]}])])
    db.commit()


def test_technology_range_boundaries_aliases_and_permissions(scope, db_session, client_as):
    upload(scope, [{'name': 'jquery', 'category': 'javascript_library', 'version': '2.1.1',
                    'versions': ['2.1.1', '3.0.0'], 'version_observations': [
                        {'kind': 'file', 'resource': f'https://web.example.org/{v}.js', 'version': v}
                        for v in ['2.1.1', '3.0.0']]}, {'name': 'HSTS'}, {'name': 'indeterminate'}])
    user = client_as({'radar': 'read', 'vm': 'read'})
    params = {'technology': 'JQUERY'}
    before = user.get(URL + '/detail', params=params).json()
    assert before['references'] == {'nvd': False, 'ghsa': False}
    assert before['items'][0]['status'] == 'unknown'
    references(db_session)
    page = user.get(URL, params={'q': '2.1', 'status': 'matched'}).json()
    assert page['total'] == 1 and page['items'][0]['matched'] == 1
    assert page['items'][0]['versions'] == ['2.1.1', '3.0.0']
    item, fixed = user.get(URL + '/detail', params=params).json()['items']
    assert item['status'] == 'matched' and fixed['status'] == 'no_match'
    finding, = item['findings']
    assert (finding['id'], finding['aliases'], finding['sources']) == (CVE, [GHSA], ['GHSA', 'NVD'])
    assert '2.1.1.js' in item['observations'][0]['evidence'][0] and not item['conflict']
    assert user.get(URL, params={'status': 'unknown'}).json()['items'][0]['unknown_domains'] == 1
    assert user.get(URL, params={'limit': 1, 'offset': 1}).json()['total'] == 2
    assert user.get(URL + '/detail', params={**params, 'version': '3.0.0'}).json()['total'] == 1
    assert user.get(URL + '/detail', params={**params, 'unknown_version': True}).json()['total'] == 0
    restricted = client_as({'radar': 'read'})
    assert restricted.get(URL).json()['references'] is None
    assert restricted.get(URL, params={'status': 'matched'}).status_code == 403
    entry = restricted.get(URL + '/detail', params=params).json()['items'][0]
    assert entry['status'] == 'restricted' and not entry['findings']
    assert client_as({'vm': 'read'}).get(URL).status_code == 403


def test_final_domain_and_latest_resource_proof(scope, db_session, client_as):
    from api.modules.radar.technology_catalog import technology_list

    now = utcnow()
    db_session.add(AssetExternalDomain(name='login.example.org', dns={}, sources=[], checked_at=now,
                                      verified_at=now, partial=False))
    db_session.commit()
    upload(scope, [{'name': 'Outdated'}])
    upload(scope, [{'name': 'jquery-ui', 'version': '1.2.3'}], final='https://login.example.org/start',
           alternate=[{'name': 'jQuery UI', 'version': '3.0.0'}])
    user = client_as({'radar': 'read', 'vm': 'read'})
    result = user.get(URL).json()
    assert result['total'] == 1 and result['items'][0]['domains'] == 2
    assert result['items'][0]['versions'] == ['1.2.3', '3.0.0']
    direct = user.get(URL, params={'domain': 'web.example.org'}).json()['items'][0]
    assert direct['versions'] == ['3.0.0']
    redirected, = user.get(URL + '/detail', params={'technology': 'jQuery UI', 'domain': 'login.example.org'}).json()['items']
    assert redirected['observations'][0]['source_domain'] == 'web.example.org'
    assert redirected['observations'][0]['report_id'] > 0
    upload(scope, [{'name': 'Outside registry'}], final='https://unknown.example.org/')
    assert technology_list(db_session, False)['total'] == 0


def test_conflicting_versions_and_withdrawn_advisories(scope, db_session, client_as):
    upload(scope, [{'name': 'jquery', 'version': '2.0.0', 'version_conflicts': ['2.1.0']}])
    references(db_session)
    user = client_as({'radar': 'read', 'vm': 'read'})
    items = user.get(URL + '/detail', params={'technology': 'jquery'}).json()['items']
    assert len(items) == 2 and all(r['conflict'] and r['status'] == 'review' for r in items)
    assert user.get(URL, params={'status': 'review'}).json()['total'] == 1
    db_session.get(VmRefGhsa, GHSA).withdrawn = utcnow()
    db_session.commit()
    updated = user.get(URL + '/detail', params={'technology': 'jquery'}).json()
    assert updated['items'][0]['findings'][0]['sources'] == ['NVD']
    assert updated['items'][0]['findings'][0]['aliases'] == []


def test_disagreement_and_incomplete_product_identity(scope, db_session, client_as):
    upload(scope, [{'name': 'jQuery', 'version': '2.1.1'}, {'name': 'JQueryLike', 'version': '2.1.1'}])
    references(db_session, ghsa_fixed='2.0.0')
    user = client_as({'radar': 'read', 'vm': 'read'})
    assert user.get(URL, params={'status': 'matched'}).json()['total'] == 0
    unknown = user.get(URL + '/detail', params={'technology': 'JQueryLike'}).json()['items'][0]
    assert unknown['status'] == 'unknown' and not unknown['findings']
    review = user.get(URL + '/detail', params={'technology': 'jQuery'}).json()['items'][0]
    assert review['status'] == 'review' and 'расходятся' in review['findings'][0]['reason']


def test_mixed_domains_keep_review_and_avoid_duplicate_unknown_count(scope, db_session, client_as):
    import datetime as dt

    now = utcnow()
    db_session.add(AssetExternalDomain(name='login.example.org', dns={}, sources=[], checked_at=now,
                                      verified_at=now, partial=False))
    db_session.commit()
    references(db_session)
    child = collection.site('https://web.example.org/about', at=now - dt.timedelta(minutes=5))
    child['final_url'] = 'https://login.example.org/about'
    child['technologies'] = [{'name': 'jquery', 'version': '2.1.1', 'version_conflicts': ['2.1.2']}]
    upload(scope, [{'name': 'jQuery', 'version': '2.1.1', 'category': 'javascript_library'}],
           pages=[child], alternate=[{'name': 'jQuery'}])
    user = client_as({'radar': 'read', 'vm': 'read'})
    for status in ('matched', 'review'):
        row, = user.get(URL, params={'status': status}).json()['items']
        assert row['matched'] == row['review'] == 1
        assert row['unknown_domains'] == 0 and row['domains'] == 2
    params = {'technology': 'jquery'}
    assert user.get(URL + '/detail', params={**params, 'unknown_version': True}).json()['total'] == 0
    assert user.get(URL + '/detail', params={**params, 'status': 'matched'}).json()['total'] == 1
    review = user.get(URL + '/detail', params={**params, 'status': 'review', 'limit': 1}).json()
    assert review['total'] == 2
    proof, = review['items'][0]['observations']
    assert proof['target'] == child['target']
    assert dt.datetime.fromisoformat(proof['scanned_at']) == now - dt.timedelta(minutes=5)


def test_diagnostic_catalogue_stays_isolated(scope, db_session, client_as, monkeypatch):
    from unittest.mock import Mock

    from api.modules.radar import technology_matching
    from api.modules.radar.external_domains_router import technologies

    upload(scope, [{'name': 'jQuery', 'version': '2.0.0'}])
    db_session.info['radar_package'] = 'sample'
    monkeypatch.setattr(technology_matching, '_advisories', Mock(side_effect=AssertionError))
    result = technologies(db_session, {'radar': 'read', 'vm': 'read'}, q='', domain='', status=None, limit=1, offset=0)
    assert result['total'] == 1 and not result['vm_access'] and result['references'] is None


def test_observation_urls_exclude_tokens(scope, client_as):
    from api.modules.radar.technology_catalog import _display_url

    secret = '?token=private-value#private-anchor'
    assert _display_url('https://web.example.org/start' + secret) == 'https://web.example.org/start'
    upload(scope, [{'name': 'jquery', 'version': '2.1.1', 'version_observations': [
        {'kind': 'file', 'version': '2.1.1', 'resource': 'https://web.example.org/lib.js' + secret,
         'map': 'https://web.example.org/lib.map' + secret, 'source': 'https://web.example.org/' + secret},
        {'kind': 'file', 'version': '2.1.1', 'resource': 'https://user:private-password@web.example.org/file'}]}],
        final='https://web.example.org/login' + secret)
    user = client_as({'radar': 'read'})
    answer = user.get(URL + '/detail', params={'technology': 'jquery'})
    proof, = answer.json()['items'][0]['observations']
    assert proof['final_url'] == 'https://web.example.org/login'
    assert 'private-' not in answer.text and 'lib.js' in answer.text and 'lib.map' in answer.text


def test_alternate_package_ranges_do_not_disagree(scope, db_session, client_as):
    upload(scope, [{'name': 'jquery', 'version': '2.1.1'}])
    references(db_session)
    db_session.add(VmRefGhsaPackage(ghsa_id=GHSA, position=1, ecosystem='npm', name='jquery',
        ranges=[{'type': 'ECOSYSTEM', 'events': [{'introduced': '4.0.0'}, {'fixed': '4.1.0'}]}]))
    db_session.commit()
    user = client_as({'radar': 'read', 'vm': 'read'})
    answer = user.get(URL + '/detail', params={'technology': 'jquery'})
    finding, = answer.json()['items'][0]['findings']
    assert finding['status'] == 'matched' and 'расходятся' not in finding['reason']
