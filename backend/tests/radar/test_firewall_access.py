from copy import deepcopy

import pytest

from api.modules.radar.firewall_access import FirewallPolicy


def cell(*values, negated=False):
    return {'any': not values, 'negated': negated,
            'items': [v if isinstance(v, dict) else {'kind': 'literal', 'value': v} for v in values]}


def ref(uid):
    return {'kind': 'ref', 'id': uid}


def rule(uid, pos, action, layer='main', **fields):
    return {'rule_id': uid, 'number': str(pos), 'position': pos, 'policy_id': layer, 'parent_rule_id': None,
            'enabled': True, 'name': uid, 'action': action, 'conditions': [], 'complete': True,
            'source': cell(), 'destination': cell(), 'service': cell(), **fields}


def layer(uid, pos=None):
    return {'id': uid, 'name': uid, 'kind': 'ordered' if pos else 'inline',
            'position': pos, 'default_action': 'deny', 'default_action_source': 'platform_default'}


def policy(rules, layers=None, objects=None):
    return {'status': 'ok', 'rules': rules, 'policies': layers or [layer('main', 1)], 'objects': objects or [],
            'rules_meta': {'policy_source': {'name': 'Demo'}, 'snapshot': {'id': 'p1'}}}


PUB = {'external': '203.0.113.3', 'internal': '10.10.0.1', 'protocol': 'tcp', 'ports': '443',
       'ingress_interface': 'wan', 'nat_rule_id': 'n1'}
ZONE = [{'name': 'wan', 'zone_class': 'internet'}]
SIDE = {'resolved': True, 'truncated': False, 'addresses': []}
NAT = {'id': 'n1', 'service': '443->8443',
       'source': {'original': dict(SIDE, value='Any'), 'translated': dict(SIDE, value='Original')},
       'destination': {'original': dict(SIDE, value='vip', addresses=['203.0.113.3']),
                       'translated': dict(SIDE, value='server', addresses=['10.10.0.1'])}}


def check(fw, pub=PUB, nat=NAT, interfaces=ZONE):
    return FirewallPolicy(fw, interfaces).publication_access(pub, nat)


def test_order_exceptions_and_dnat_packet_stage():
    group = {'id': 'subset', 'kind': 'network', 'type': 'group', 'members': [ref('range')], 'complete': True}
    network = {'id': 'range', 'kind': 'network', 'type': 'range', 'complete': True,
               'value': '8.8.8.0-8.8.8.255'}
    rules = [rule('deny', 1, 'deny', source=cell(ref('subset'))),
             rule('wrong-stage', 2, 'deny', destination=cell('10.10.0.1'), service=cell('8443')),
             rule('yes', 3, 'allow', service=cell('443'), destination=cell('203.0.113.3'))]
    result = check(policy(rules[::-1], objects=[network, group]))
    assert result['status'] == 'subset'
    s, = result['segments']
    assert s['sources'] == ['0.0.0.0/0'] and s['exclusions'] == ['8.8.8.0/24']
    assert s['rule_ids'] == ['deny', 'yes'] and s['rules'][0]['layer'] == 'main'


def test_negation_and_nat_source_both_limit_coverage():
    nat = deepcopy(NAT)
    nat['source']['original'].update(value='clients', addresses=['8.8.8.0/24'])
    r = rule('x', 1, 'allow', source=cell('8.8.8.0/25', negated=True))
    result = check(policy([r]), nat=nat)
    assert result['segments'][0]['sources'] == ['8.8.8.128/25']
    assert check(policy([rule('private', 1, 'allow', source=cell('10.0.0.0/8'))]))['status'] == 'blocked'


def test_shared_inline_instances_use_actual_parent_and_ordered_layers():
    layers = [layer('main', 1), layer('second', 2), layer('nested')]
    rules = [rule('jump1', 1, 'jump', source=cell('8.8.8.0/24'), target_policy_id='nested'),
             rule('jump2', 2, 'jump', target_policy_id='nested'),
             rule('allow-child', 1, 'allow', 'nested', parent_rule_id='jump1', platform_uid='shared'),
             rule('deny-child', 1, 'deny', 'nested', parent_rule_id='jump2', platform_uid='shared'),
             rule('last-deny', 1, 'deny', 'second')]
    result = check(policy(rules, layers))
    assert result['status'] == 'blocked'
    assert set(result['segments'][0]['rule_ids']) == {r['rule_id'] for r in rules}
    rules[-1]['action'] = 'allow'
    assert check(policy(rules, layers))['segments'][0]['sources'] == ['8.8.8.0/24']
    assert check(policy(rules[:-1], layers))['status'] == 'unknown'


@pytest.mark.parametrize('unknown', [
    {'enabled': None}, {'conditions': [{'type': 'identity'}], 'complete': False},
    {'source': {'any': False, 'negated': None, 'items': []}},
    {'source': cell({'kind': 'unresolved', 'raw': 'client'}, negated=True)},
    {'action': 'jump', 'target_policy_id': 'missing'},
])
def test_unknown_only_when_reachable(unknown):
    first = rule('maybe', 1, 'allow')
    first.update(unknown)
    result = check(policy([first, rule('deny', 2, 'deny')]))
    assert result['status'] == 'unknown' and result['segments'][0]['reasons']
    first['position'] = 3
    assert check(policy([first, rule('deny', 2, 'deny')]))['status'] == 'blocked'
    first['position'] = 1
    first['enabled'] = False
    assert check(policy([first, rule('deny', 2, 'deny')]))['status'] == 'blocked'


def test_group_cycle_unknown_and_disabled_rule_safe():
    group = {'id': 'loop', 'kind': 'network', 'type': 'group', 'complete': True,
             'members': [ref('loop')]}
    fw = policy([rule('group', 1, 'allow', source=cell(ref('loop')))], objects=[group])
    assert check(fw)['status'] == 'unknown'
    fw['rules'][0]['enabled'] = False
    assert check(fw)['status'] == 'blocked'


def test_mixed_ports_condition_scoped_to_relevant_destination():
    obj = {'id': 'source-port', 'kind': 'service', 'type': 'service', 'protocol': 'tcp', 'complete': True,
           'source_ports': {'any': False, 'ranges': [[555, 555]]},
           'destination_ports': {'any': False, 'ranges': [[444, 444]]}}
    rules = [rule('conditional', 1, 'allow', service=cell(ref('source-port'))),
             rule('allowed', 2, 'allow', service=cell('442-443')),
             rule('denied', 3, 'deny')]
    result = check(policy(rules, objects=[obj]), pub=dict(PUB, ports='441-444'))
    assert result['status'] == 'unknown'
    assert [(s['ports'], s['status']) for s in result['segments']] == [
        ('441', 'blocked'), ('442-443', 'all'), ('444', 'unknown')]


def test_full_any_includes_other_protocols_and_respects_negation():
    result = check(policy([rule('yes', 1, 'allow')]), dict(PUB, ports='any', protocol='any'))
    assert result['status'] == 'all'
    assert [s['protocol'] for s in result['segments']] == ['tcp', 'udp', 'other']
    assert check(policy([rule('yes', 1, 'allow', service=cell('443', negated=True))]))['status'] == 'blocked'


@pytest.mark.parametrize(('action', 'sources', 'expected'), [
    ('allow', cell(), 'all'), ('deny', cell(), 'blocked'), ('allow', cell('8.8.8.0/24'), 'subset'),
])
def test_policy_is_independent_of_missing_ingress(action, sources, expected):
    fw = policy([rule('r1', 1, action, source=sources)])
    explicit = check(fw)
    assert explicit['ingress_status'] == 'explicit'
    for ingress, interfaces in [
        (None, []),
        (None, [dict(ZONE[0], name=f'wan{i}') for i in range(7)]),
        ('wan', [{'name': 'wan', 'zone_class': 'unknown'}]),
        ('wan', [{'name': 'wan', 'zone_class': 'internal'}, dict(ZONE[0], name='wan2')]),
    ]:
        result = check(fw, dict(PUB, ingress_interface=ingress), interfaces=interfaces)
        assert result['status'] == expected and not result['reason']
        assert result['interfaces'] == [] and result['ingress_status'] == 'unknown'
        assert result['segments'] == explicit['segments']
        assert result['segments'][0]['rule_ids'] == ['r1']


def test_unresolved_interface_condition_preserves_rule_and_other_service_decision():
    fw = policy([rule('conditional', 1, 'allow', service=cell('443'), conditions=[{'type': 'ingress_interface'}]),
                 rule('other', 2, 'deny')])
    result = check(fw, dict(PUB, ingress_interface=None, ports='80,443'))
    assert result['status'] == result['ingress_status'] == 'unknown'
    denied, uncertain = result['segments']
    assert denied['status'] == 'blocked' and denied['rule_ids'] == ['other']
    assert uncertain['status'] == 'unknown' and uncertain['rule_ids'] == ['conditional']
    assert uncertain['reasons'] and not uncertain['sources']


def test_no_conclusive_verdict_with_incomplete_nat_or_missing_rules():
    fw = policy([rule('yes', 1, 'allow')])
    assert check(fw, nat=None)['status'] == 'unknown'
    nat = deepcopy(NAT)
    nat['destination']['original']['truncated'] = True
    assert check(fw, nat=nat)['status'] == 'unknown'
    for status in ('no_snapshot', 'no_scope', 'unsupported_platform', 'unavailable'):
        why = check(dict(fw, status=status))
        assert why['status'] == 'unknown' and why['reason'] and why['ingress_status'] == 'explicit'
    missing = policy([])
    missing['rules_meta']['incomplete_reasons'] = ['rule_details_not_collected']
    assert check(missing, dict(PUB, ingress_interface=None))['status'] == 'unknown'


def test_unspecified_ingress_uses_published_ip_observation_or_reports_unknown():
    fw = policy([rule('allowed', 1, 'allow')])
    pub = dict(PUB, ingress_interface=None)
    internet = {'name': 'wan', 'zone_class': 'internet', 'network': '203.0.113.0/24'}
    lan = {'name': 'lan', 'zone_class': 'internal', 'ip': '10.0.0.1', 'subnet': '255.255.0.0'}
    single = check(fw, pub, interfaces=[lan, internet])
    assert single['interfaces'] == ['wan'] and single['ingress_status'] == 'inferred'
    multiple = check(fw, pub, interfaces=[internet, dict(internet, name='wan2')])
    assert multiple['interfaces'] == ['wan', 'wan2'] and multiple['ingress_status'] == 'ambiguous'
    assert check(fw, dict(pub, external='10.0.0.2'), interfaces=[lan, internet])['ingress_status'] == 'unknown'
    assert check(fw, dict(pub, external='8.8.4.4'), interfaces=[lan, internet])['ingress_status'] == 'unknown'
    assert check(fw, pub, interfaces=[dict(lan, network='203.0.113.2/24'), internet])['ingress_status'] == 'unknown'
