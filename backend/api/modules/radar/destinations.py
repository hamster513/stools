"""Terminal destinations in the imported nginx configurations. All lookups are local."""
import re
from collections import defaultdict
from dataclasses import dataclass
from ipaddress import ip_address, ip_interface
from urllib.parse import urlsplit

from api.modules.radar.paths import nat_preserves_port, port_ranges


@dataclass(frozen=True, order=True)
class DestinationReason:
    code: str
    server: str = ''
    site: str = ''
    location: str = ''
    file: str = ''
    line: int = 0
    detail: str = ''


def _ip(value):
    try:
        return ip_address(value)
    except ValueError:
        return None


def _socket(raw):
    parts = raw.split()
    if not parts or 'quic' in parts or '$' in raw:
        return None
    if parts[0].startswith('unix:'):
        return parts[0], None, 'tcp', 'ssl' in parts
    address, _, port = parts[0].rpartition(':')
    if not port.isascii() or not port.isdecimal() or not 1 <= int(port) <= 65535:
        return None
    bind = _ip(address.strip('[]') if address not in ('', '*') else '0.0.0.0')
    return (bind, int(port), 'udp' if 'udp' in parts else 'tcp', 'ssl' in parts) if bind else None


def _address(target):
    raw = target.get('address', '')
    # nginx uses unix:/file.sock:/uri in proxy_pass and unix:/file.sock in upstream.
    authority = raw.split('://', 1)[-1]
    if authority.startswith('unix:'):
        return 'unix:' + authority[5:].split(':', 1)[0]
    try:
        name = urlsplit('tcp://' + authority).hostname
    except ValueError:
        return None
    if not name:
        return None
    return str(_ip(name) or name.lower().rstrip('.'))


class DestinationIndex:
    def __init__(self, catalog, *, trace=False):
        self.trace = trace
        self.site_details = {}
        self.hops = {}
        self.sites = []
        self.listeners = defaultdict(lambda: defaultdict(set))
        self.hints = defaultdict(lambda: defaultdict(set))
        self.wild_loopback = defaultdict(set)
        self.branches = {}
        self.results = {}
        for server in catalog:
            owner = server['hostname'].lower().rstrip('.')
            sites = [(site, False) for site in server['sites']] + [(site, True) for site in server.get('streams', [])]
            addresses = {_ip(item['ip']) for item in server['addresses'] if item['source'] != 'server_addr_map'}
            hints = {item['ip'] for item in server['addresses'] if item['source'] == 'server_addr_map'}
            parsed = [(site, stream, [s for raw in site.get('listen', []) if (s := _socket(raw))])
                      for site, stream in sites]
            addresses.update(bind for _, _, sockets in parsed for bind, *_ in sockets if not isinstance(bind, str) and not bind.is_loopback and not bind.is_unspecified)
            for site_index, (site, stream, sockets) in enumerate(parsed):
                for bind, port, proto, ssl in sockets:
                    # Each stream transport has independent outgoing sockets.
                    node = len(self.sites)
                    self.sites.append((site, owner, stream, proto))
                    if trace:
                        self.site_details[node] = (server, site_index, bind, port, proto, ssl)
                    entry = (node, None if stream else ssl)
                    if isinstance(bind, str):
                        self.listeners[(owner, bind), proto][None].add(entry)
                        continue
                    if bind.is_unspecified:
                        for hint in hints:
                            self.hints[hint, proto][port].add(node)
                        self.wild_loopback[owner, bind.version, proto, port].add(entry)
                        hosts = {str(ip) for ip in addresses if ip and ip.version == bind.version}
                    elif bind.is_loopback:
                        self.listeners[(owner, str(bind)), proto][port].add(entry)
                        hosts = set()
                    else:
                        hosts = {str(bind)}
                    if not bind.is_loopback:
                        hosts.add(owner)
                        hosts.update(n.lower().rstrip('.') for n in site.get('names', [])
                                     if n and n != '_' and _ip(n) is None and not any(c in n for c in '*$~'))
                    for host in hosts:
                        self.listeners[host, proto][port].add(entry)

    def _next(self, address, port, owner, proto, tls, allow_http):
        ip = _ip(address)
        if address.startswith('unix:'):
            entries = self.listeners.get(((owner, address), proto), {}).get(None, ())
        elif address == 'localhost' or (ip and ip.is_loopback):
            ips = [ip] if ip else [_ip('127.0.0.1'), _ip('::1')]
            entries = set()
            for local in ips:
                entries.update(self.listeners.get(((owner, str(local)), proto), {}).get(port, ()))
                entries.update(self.wild_loopback.get((owner, local.version, proto, port), ()))
        else:
            entries = self.listeners.get((address, proto), {}).get(port, ())
        matches = {node for node, ssl in entries if ssl is None or (allow_http and tls in (None, ssl))}
        reasons = []
        if entries and not matches:
            reasons.append('listener_protocol')
        if port in self.hints.get((address, proto), ()):
            reasons.append('address_hint')
        return matches, reasons

    def target_hop(self, target, owner, proto, scheme, stream):
        address = _address(target) if not target.get('dynamic') else None
        matches, unresolved = set(), []
        if address and (target.get('port') or address.startswith('unix:')):
            http = scheme in ('http', 'https', 'grpc', 'grpcs')
            tls = scheme in ('https', 'grpcs') if http else None
            matches, unresolved = self._next(address, target.get('port'), owner, proto, tls, http or stream)
        return address, matches, unresolved

    def _reason(self, code, node, route=None, detail=''):
        site, owner, stream, _ = self.sites[node]
        source = route or site
        label = ', '.join(site.get('names', [])) or ', '.join(site.get('listen', []))
        return DestinationReason(code, owner, ('stream · ' if stream else '') + label,
                                 source.get('match', ''), source.get('file', ''), source.get('line', 0), detail)

    def branches_for(self, node):
        if node in self.branches:
            return self.branches[node]
        site, owner, stream, proto = self.sites[node]
        leaves, edges, reasons = set(), defaultdict(list), set()
        local_content = False
        hops = []
        routes = [site] if stream else site.get('routes', [])
        for route in routes:
            if self.trace and (str(route.get('match', '')).startswith('@') or
                               any(d.get('name') == 'internal' for d in route.get('settings', []))):
                reasons.add(self._reason('internal_route', node, route))
                continue
            if not stream and route['action'] != 'proxy':
                if route['action'] in ('return', 'static', 'status'):
                    local_content = True
                elif len(routes) == 1 or route.get('match') != '(server)':
                    reasons.add(self._reason('unknown_handler', node, route))
                continue
            destination = route.get('destination', '')
            scheme = destination.partition('://')[0].lower()
            transport = scheme if '://' in destination else proto
            targets = route.get('targets', [])
            if not targets:
                reasons.add(self._reason('no_targets', node, route))
            for target in targets:
                if 'down' in target.get('parameters', '').split():
                    continue
                address, matches, unresolved = self.target_hop(target, owner, proto, scheme, stream)
                if not address:
                    variables = re.findall(r'\$(?:\{\w+\}|\w+)', target.get('address', ''))
                    code = 'variable' if variables else 'invalid_target'
                    reasons.add(self._reason(code, node, route, ', '.join(dict.fromkeys(variables))))
                    continue
                for code in unresolved:
                    reasons.add(self._reason(code, node, route, address))
                if matches:
                    for n in matches:
                        edges[n, address].append(route)
                    if self.trace:
                        hops.extend((n, address, '', target.get('port'), route.get('match', ''), transport) for n in sorted(matches))
                elif not unresolved:
                    # Loopback and UNIX sockets identify a service on this particular nginx.
                    owner_hint = owner if target.get('local') or address.startswith('unix:') else ''
                    leaves.add((address, owner_hint))
                    if self.trace:
                        hops.append((None, address, owner_hint, target.get('port'), route.get('match', ''), transport))
        if self.trace:
            self.hops[node] = hops
        self.branches[node] = (leaves, edges, local_content, reasons)
        return self.branches[node]

    @staticmethod
    def publication_key(pub, rule):
        raw = str(pub.get('internal', ''))
        try:
            ip = ip_interface(raw)
        except ValueError:
            return None
        if ip.network.prefixlen != ip.max_prefixlen or ip.ip.is_loopback or ip.ip.is_unspecified:
            return None
        address = str(ip.ip)
        protocol = str(pub.get('protocol', '')).lower()
        ports = port_ranges(pub.get('ports'))
        known = nat_preserves_port(pub, rule) and ports is not None
        return address, protocol, tuple(ports or []), known

    def roots_for(self, key):
        address, protocol, ports, known = key
        roots = set()
        reasons = set()
        for proto in (('tcp', 'udp') if protocol == 'any' else (protocol,)):
            for port, nodes in self.hints.get((address, proto), {}).items():
                if not known or any(lo <= port <= hi for lo, hi in ports):
                    reasons.update(self._reason('address_hint', node, detail=address) for node in nodes)
            for port, entries in self.listeners.get((address, proto), {}).items():
                if not known:
                    reasons.add(DestinationReason('nat_port'))
                    return set(), reasons
                if any(lo <= port <= hi for lo, hi in ports):
                    roots.update((node, address) for node, _ in entries)
        return roots, reasons

    def resolve(self, pub, rule):
        key = self.publication_key(pub, rule)
        if key is None:
            return [], []
        if key in self.results:
            return self.results[key]
        roots, reasons = self.roots_for(key)
        # Iterative DFS handles long chains and distinguishes cycles from shared backends.
        stack = [(root, False, None) for root in sorted(roots)]
        active, done, leaves = set(), set(), set()
        while stack:
            step, finished, parent = stack.pop()
            if finished:
                active.remove(step)
                done.add(step)
            elif step in active:
                parent_edges = self.branches[parent][1]
                for route in parent_edges[step]:
                    reasons.add(self._reason('cycle', parent, route, step[1]))
            elif step not in done:
                node, ingress = step
                ends, edges, local_content, incomplete = self.branches_for(node)
                leaves.update(ends)
                if local_content:
                    leaves.add((ingress, self.sites[node][1]))
                reasons.update(incomplete)
                active.add(step)
                stack.append((step, True, None))
                stack.extend((edge, False, node) for edge in sorted(edges))
        self.results[key] = sorted(leaves), sorted(reasons)
        return self.results[key]
