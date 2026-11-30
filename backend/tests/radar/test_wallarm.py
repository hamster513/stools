import json

from api.modules.radar.parser import parse_dump


def waf(items):
    return {s['name']: (s['value'], s['scope'], s.get('location'), s['file'], s['line'])
            for s in items if s['name'].startswith('wallarm_mode')}


def test_wallarm_includes_and_independent_inheritance_across_all_vhosts():
    doc = parse_dump('node.conf', '''# configuration file /etc/nginx/nginx.conf:
include modules/*.conf;
http {
    wallarm_mode monitoring;
    wallarm_mode_allow_override strict;
    server { server_name one.test; include site.conf; }
    server { server_name two.test; location / { } }
}
# configuration file /etc/nginx/modules/waf.conf:
load_module /opt/wallarm/modules/ngx_http_wnode_module.so;
# configuration file /etc/nginx/site.conf:
wallarm_mode block;
location /app {
    include location.conf;
    location /app/images { wallarm_mode_allow_override off; }
}
# configuration file /etc/nginx/location.conf:
wallarm_mode safe_blocking;
''')
    assert doc['wallarm']['includes_complete']
    module, = doc['wallarm']['modules']
    assert (module['file'], module['line']) == ('/etc/nginx/modules/waf.conf', 1)
    one, two = doc['servers']
    assert one['names'] == ['one.test'] and two['names'] == ['two.test']
    assert waf(doc['http_contexts'][0]['settings'])['wallarm_mode'][0:2] == ('monitoring', 'http')
    assert waf(one['settings'])['wallarm_mode'] == ('block', 'server', None, '/etc/nginx/site.conf', 1)
    assert waf(two['routes'][1]['settings'])['wallarm_mode'][0:2] == ('monitoring', 'http')
    parent, child = (waf(r['settings']) for r in one['routes'][1:])
    assert child['wallarm_mode'] == parent['wallarm_mode'] == ('safe_blocking', 'location', '/app', '/etc/nginx/location.conf', 1)
    assert child['wallarm_mode_allow_override'][0:3] == ('off', 'location', '/app/images')
    assert parent['wallarm_mode_allow_override'][0:2] == ('strict', 'http')


def test_only_literal_main_module_and_safe_values_leave_parser():
    doc = parse_dump('node.conf', '''# load_module modules/ngx_http_wnode_module.so;
load_module modules/ngx_http_wnode_module.so.bak;
load_module $dir/ngx_http_wnode_module.so;
http {
  map $key $value { load_module /tmp/ngx_http_wnode_module.so; }
  include missing.conf;
  wallarm_api_token PRIVATE_TEST_TOKEN;
  server { wallarm_mode $PRIVATE_MODE; wallarm_mode_allow_override PRIVATE_OVERRIDE; }
  server { wallarm_mode off; }
}''')
    assert doc['wallarm'] == {'modules': [], 'includes_complete': False}
    one, two = doc['servers']
    assert all(entry[0] == '[значение не распознано]' for entry in waf(one['settings']).values())
    assert waf(two['settings'])['wallarm_mode'][0] == 'off'
    assert 'PRIVATE_' not in json.dumps(doc)


def test_module_without_mode_does_not_imply_filtering():
    doc = parse_dump('node.conf', 'load_module ngx_http_wnode_module.so; http { server { } }')
    assert doc['wallarm']['modules'] and doc['wallarm']['includes_complete']
    assert not waf(doc['servers'][0]['settings'])
