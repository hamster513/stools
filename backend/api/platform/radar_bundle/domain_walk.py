"""The domain-route traversal shared by the Radar API and offline diagnostic export."""
from urllib.parse import urlsplit

from api.modules.assets.core.external_dns import fqdn
from api.modules.radar.destinations import DestinationIndex

MAX_HOPS = 16


def _literal_location(route):
    value = route.get('match', '').removeprefix('^~ ')
    exact = value.startswith('= ')
    path = value.removeprefix('= ')
    return (path, exact) if path.startswith('/') else None


def _routes_for(site, stream, incoming):
    routes = [site] if stream else site.get('routes', [])
    routes = [r for r in routes if len(routes) == 1 or r.get('match') != '(server)' or r.get('action') != 'unknown']
    if not incoming or stream:
        return routes
    path, exact = incoming
    # A covering literal location wins over shorter prefixes for this entire URI range.
    locations = [(r, _literal_location(r)) for r in routes]
    if exact:
        exact_routes = [route for route, location in locations if location == (path, True)]
        if exact_routes:
            return exact_routes
    longest = max((len(location[0]) for _, location in locations
                   if location and not location[1] and path.startswith(location[0])), default=0)
    selected = []
    for route, location in locations:
        if location is None:
            if route.get('match') != '(server)' or not longest:
                selected.append(route)
            continue
        prefix, is_exact = location
        if len(prefix) >= longest and ((not is_exact and path.startswith(prefix)) or
                                       (not exact and prefix.startswith(path)) or path == prefix):
            selected.append(route)
    return selected


def _forward_uri(route, incoming):
    # Only plain proxy_pass forwarding has a known URI transformation.
    raw = route.get('destination', '')
    if not raw.startswith(('http://', 'https://')) or '$' in raw or 'unix:' in raw:
        return None
    try:
        uri = urlsplit(raw).path
    except ValueError:
        return None
    removed = route.get('removed_prefix')
    if not removed and any(s.get('name') in ('rewrite', 'try_files', 'error_page') for s in route.get('settings', [])):
        return None
    location = _literal_location(route)
    if not location:
        return incoming if not uri and route.get('match') == '(server)' else None
    path, exact = location
    if incoming and incoming[0].startswith(path):
        selected, exact = incoming
    else:
        selected = path
    if removed and selected.startswith(removed + '/'):
        return selected[len(removed):], exact
    return ((uri + selected[len(path):]) if uri else selected, exact)


def domain_paths(domain, sources, catalog, index=None):
    if index is None:
        index = DestinationIndex(catalog, trace=True)
    current = {(s['snapshot_id'], s['hostname']): s for s in catalog}
    roots, missing = {}, []
    for source in sources:
        server = current.get((source['snapshot_id'], source['hostname']))
        matches = [(i, site) for i, site in enumerate(server['sites'])
                   if any(fqdn(name) == domain for name in site.get('names', []))] if server else []
        if not matches:
            missing.append(source)
        for i, site in matches:
            roots[server['snapshot_id'], i] = (server, site)

    def walk(server, site, site_id, stream, proto, steps, visited, ambiguous, incoming=None):
        owner = server['hostname'].lower().rstrip('.')
        key = (server['snapshot_id'], site_id, proto)
        entry = {'snapshot_id': key[0], 'hostname': server['hostname'], 'site': site_id,
                 'names': site.get('names', []), 'listen': site.get('listen', [])}
        routes = _routes_for(site, stream, incoming)
        ambiguous = ambiguous or bool(steps and len(routes) > 1)
        for route in routes or [{}]:
            step = {**entry, 'location': 'stream' if stream else route.get('match', '(server)'),
                    'parents': route.get('parents', []), 'file': route.get('file', ''), 'line': route.get('line'),
                    'destination': route.get('destination', '')}
            path = [*steps, step]
            row = {'steps': path, 'ambiguous': ambiguous, 'address': None, 'owner': '', 'port': None}
            if key in visited or len(path) > MAX_HOPS:
                yield {**row, 'status': 'cycle' if key in visited else 'depth'}
                return
            if step['location'].startswith('@') or any(s.get('name') == 'internal' for s in route.get('settings', [])):
                yield {**row, 'status': 'internal'}
                continue
            action = 'proxy' if stream else route.get('action')
            if action in ('return', 'static', 'status'):
                yield {**row, 'status': 'local', 'address': owner, 'owner': owner}
                continue
            targets = [t for t in route.get('targets', []) if 'down' not in t.get('parameters', '').split()]
            if action != 'proxy' or not targets:
                yield {**row, 'status': 'unknown'}
                continue
            scheme = step['destination'].partition('://')[0].lower()
            for target in targets:
                address, matches, unresolved = index.target_hop(target, owner, proto, scheme, stream)
                end = {**row, 'address': address, 'port': target.get('port')}
                if not address or unresolved:
                    yield {**end, 'status': 'unknown'}
                if not address:
                    continue
                if not matches:
                    if not unresolved:
                        local = target.get('local') or address.startswith('unix:')
                        yield {**end, 'status': 'backend', 'owner': owner if local else ''}
                    continue
                # Several sockets may represent the same virtual server.
                candidates = {}
                for node in sorted(matches):
                    next_server, next_id, _, _, next_proto, _ = index.site_details[node]
                    next_site, _, next_stream, _ = index.sites[node]
                    candidates[next_server['snapshot_id'], next_id, next_proto] = (next_server, next_site, next_id, next_stream, next_proto)
                # Without a custom Host header nginx sends the proxy_pass authority.
                # Keep separate candidate machines when an address is shared.
                if scheme in ('http', 'https') and not any(s.get('name') == 'proxy_set_header' for s in route.get('settings', [])):
                    try:
                        proxy_host = urlsplit(step['destination']).hostname
                    except ValueError:
                        proxy_host = None
                    exact_servers = {sid for (sid, _, _), (_, candidate, _, is_stream, _) in candidates.items()
                                     if not is_stream and proxy_host and proxy_host.lower().rstrip('.') in
                                     {n.lower().rstrip('.') for n in candidate.get('names', [])}}
                    if exact_servers:
                        candidates = {key: value for key, value in candidates.items() if key[0] not in exact_servers
                                      or value[3] or proxy_host.lower().rstrip('.') in
                                      {n.lower().rstrip('.') for n in value[1].get('names', [])}}
                for next_site_args in candidates.values():
                    yield from walk(*next_site_args, path, visited | {key}, ambiguous or len(candidates) > 1 or bool(unresolved),
                                    _forward_uri(route, incoming))

    def all_paths():
        for (_, site_id), (server, site) in roots.items():
            yield from walk(server, site, site_id, False, 'tcp', [], set(), len(roots) > 1)

    return all_paths(), missing
