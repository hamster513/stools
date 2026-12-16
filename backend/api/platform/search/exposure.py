"""Reverse lookup of an asset in the current, locally collected Radar publication paths."""
from collections import defaultdict
from collections.abc import Iterable
from datetime import datetime
from hashlib import sha256
from ipaddress import ip_address, ip_interface
from urllib.parse import quote

from fastapi import HTTPException
from sqlalchemy import func, or_, select, text
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Session

from api.modules.assets.external_scan_models import ExternalScanResult
from api.modules.assets.models import (
    Asset,
    AssetExternalDomain,
    AssetExternalDomainIp,
    AssetObservation,
)
from api.modules.assets.topology_models import HostEndpoint, HostLinkMember
from api.modules.radar import clusters
from api.modules.radar.catalog import nginx_catalog
from api.modules.radar.destinations import DestinationIndex
from api.modules.radar.models import NettraceConfig, RadarServer, RadarSnapshot
from api.modules.radar.nettrace_service import saved_snapshot
from api.modules.radar.paths import nat_preserves_port, port_ranges
from api.modules.radar.publication_checks import latest_checks
from api.modules.radar.publication_hosts import destination_hosts
from api.modules.radar.scanfactory import host_snapshot
from api.modules.toolbox.services.lookup_types import facts
from api.platform.services.access import Access, allows

from .models import Dossier, Entity, ExposureGraph, RadarEdge, RadarNode, RadarService, Row, Section
from .relations import entity

SECTION = "external_access"
SOURCE = "Радар"
NOTE = "По текущим снимкам NetTrace и nginx. Публикация в конфигурации сама по себе не подтверждает доступность из интернета."


def network_services(protocol, ports):
    transport = str(protocol or "").upper()
    if transport in {"HTTP", "HTTPS", "GRPC", "GRPCS", "FASTCGI", "UWSGI", "SCGI", "MEMCACHED"}:
        transport = "TCP"
    if transport not in {"TCP", "UDP", "SCTP", "ANY"}:
        return ()
    return [(transport, lo, hi) for lo, hi in port_ranges(str(ports)) or ()]


def normal(value: object) -> str:
    token = str(value or "").strip().rstrip(".").lower()
    try:
        interface = ip_interface(token)
    except ValueError:
        return token
    return str(interface.ip if interface.network.prefixlen == interface.max_prefixlen else interface.network)


def node_id(kind: str, *parts: object) -> str:
    return "radar:" + ":".join([kind, *(quote(str(v), safe="") for v in parts)])


def aliases(db, asset):
    values = {asset.ip, asset.name, asset.fqdn, *(asset.preserved_ips or [])}
    for ip, ips in db.execute(select(AssetObservation.ip, AssetObservation.ips).where(
        AssetObservation.asset_id == asset.id, AssetObservation.gone_at.is_(None)
    )):
        values.update([ip, *(ips or [])])
    values.update(db.scalars(select(HostEndpoint.address).join(
        HostLinkMember, HostLinkMember.group_id == HostEndpoint.group_id
    ).where(HostEndpoint.kind == "vip", HostLinkMember.asset_id == asset.id)))
    values.update(db.scalars(select(HostEndpoint.target_ip).where(
        HostEndpoint.kind == "nat", HostEndpoint.target_host_id == asset.id
    )))
    return {normal(value) for value in values if value}


def closure(starts, neighbours):
    seen = set(starts)
    stack = list(seen)
    while stack:
        for other in neighbours.get(stack.pop(), ()):
            if other not in seen:
                seen.add(other)
                stack.append(other)
    return seen


# Project publications, service semantics and only rules mentioning the requested addresses.
DEVICES = text("""
    SELECT d.id, d.device_id, d.name, d.document->'publications_meta'->>'status' AS status,
           d.document->'publications' AS publications, rules.services, matched.rules AS mentions
    FROM radar_nettrace_device d
    LEFT JOIN LATERAL (
        SELECT jsonb_object_agg(rule_id, service) AS services FROM (
            SELECT r->>'id' AS rule_id, CASE WHEN count(*)=1 THEN min(r->>'service') END AS service
            FROM jsonb_array_elements(d.document->'rules') r WHERE r->>'id' IS NOT NULL GROUP BY r->>'id'
        ) s
    ) rules ON true
    LEFT JOIN LATERAL (
        SELECT jsonb_agg(r ORDER BY pos) AS rules
        FROM jsonb_array_elements(d.document->'rules') WITH ORDINALITY AS raw(r, pos)
        WHERE cardinality(CAST(:terms AS text[])) > 0 AND EXISTS (
            SELECT FROM (VALUES (r#>'{source,original}'), (r#>'{source,translated}'),
                                (r#>'{destination,original}'), (r#>'{destination,translated}')) AS phases(term)
            WHERE term->>'value' = ANY(CAST(:terms AS text[]))
               OR (term->>'resolved' = 'true' AND (term->'addresses') ?| CAST(:terms AS text[]))
               OR (:ipv6 AND EXISTS (
                   SELECT FROM jsonb_array_elements_text(
                       CASE WHEN term->>'resolved' = 'true' THEN term->'addresses' END) a(v)
                   WHERE v LIKE '%:%' AND CASE WHEN pg_input_is_valid(v, 'inet')
                       THEN v::inet = ANY(CAST(:v6_ips AS inet[])) END
               ))
               OR (:ipv6 AND term->>'value' LIKE '%:%' AND CASE WHEN pg_input_is_valid(term->>'value', 'inet')
                       THEN (term->>'value')::inet = ANY(CAST(:v6_ips AS inet[])) END)
        )
    ) matched ON true
    WHERE d.snapshot_id=:sid AND d.id > :after ORDER BY d.id LIMIT :size
""")


def publication_devices(db, snapshot_id, ips):
    after = 0
    size = 128
    terms = [v for ip in ips for v in (str(ip), f"{ip}/{ip.max_prefixlen}")]
    v6 = [str(ip) for ip in ips if ip.version == 6]
    params = {"sid": snapshot_id, "size": size, "terms": terms, "ipv6": bool(v6), "v6_ips": v6}
    while True:
        rows = db.execute(DEVICES, {**params, "after": after}).mappings().all()
        yield from rows
        if len(rows) < size:
            return
        after = rows[-1]["id"]


def exact_rule_ips(term):
    term = term or {}
    values = (term.get("addresses") or []) if term.get("resolved") is True else []
    ips = set()
    for value in [term.get("value"), *values]:
        if not isinstance(value, str):
            continue
        try:
            ips.add(str(ip_address(normal(value))))
        except ValueError:
            pass
    return ips


def asset_exposure(db: Session, access: Access, *, asset: Asset | None = None, query: str = "",
                   dns_addresses: Iterable[str] = ()) -> tuple[Section, ExposureGraph | None]:
    """Build the complete upstream/downstream slice without traversing unrelated siblings."""
    wanted = aliases(db, asset) if asset is not None else {normal(query)}
    wanted.update(dns_addresses)
    section, graph = publication_exposure(db, access, asset, wanted.copy())
    scans = host_snapshot(db)
    by_address = defaultdict(list)
    for node in graph.nodes if graph else ():
        if node.kind == "entry":
            by_address[node.title].append(node.id)
    observed = sorted((wanted | by_address.keys()).intersection(scans.get("ips", [])))
    if observed:
        graph = graph or ExposureGraph(nodes=[], edges=[], anchors=[])
        section.note += " ScanFactory фиксирует наблюдение IP без привязки к порту."
        for address in observed:
            key = node_id("observation", address)
            row = Row(id=key, title=address, href="/radar/scanfactory", source="ScanFactory",
                      observed_at=scans.get("imported_at"), date_label="Снимок ScanFactory",
                      reason="Адрес присутствует в списке активных хостов внешнего наблюдения.")
            section.items.append(row)
            graph.nodes.append(RadarNode(**row.model_dump(), kind="sensor"))
            if by_address[address]:
                graph.edges.extend(RadarEdge(source=key, target=entry, label="Наблюдался IP")
                                   for entry in by_address[address])
            else:
                graph.anchors.append(key)
    return section, graph


def publication_exposure(db, access, asset, wanted):
    section = Section(id=SECTION, title="Участие во внешнем доступе", note=NOTE)
    cfg = db.get(NettraceConfig, 1)
    snapshot = saved_snapshot(db, cfg)
    if not snapshot:
        section.note = "В Радаре ещё нет актуального снимка публикаций NetTrace."
        return section, None
    try:
        catalog, _, warnings = nginx_catalog(db, access)
    except HTTPException as exc:
        if exc.status_code != 413:
            raise
        catalog, warnings = [], ["Каталог nginx превышает лимит Радара. Показаны доступные сведения NAT."]
    if not catalog and not warnings:
        warnings.append("В Радаре нет снимков nginx для продолжения маршрута.")
    for server in catalog:
        if normal(server["hostname"]) in wanted or (asset and (server.get("asset") or {}).get("id") == asset.id):
            wanted.update(normal(a["ip"]) for a in server["addresses"] if a["source"] != "server_addr_map")
    wanted_ips = []
    for value in wanted:
        try:
            wanted_ips.append(ip_address(value))
        except ValueError:
            pass

    index = DestinationIndex(catalog, trace=True)
    nodes, owners, publications, flow_keys = {}, {}, {}, {}
    labels = defaultdict(set)
    anchors, incomplete = set(), set()
    forward, backward = defaultdict(set), defaultdict(set)
    clusters_by_device = clusters.membership(clusters.directory(db, cfg)["groups"])
    copies, pending, visited = set(), set(), set()

    def add(kind, key, title, href, date, reason, names=(), owner=None, **details):
        if key not in nodes:
            nodes[key] = RadarNode(id=key, kind=kind, title=title, href=href, source=SOURCE,
                                   observed_at=date, date_label="Снимок", reason=reason, facts=facts(**details))
        if owner and owner[0]:
            owners[key] = owner
        for name in names:
            token = normal(name)
            if token and token in wanted:
                anchors.add(key)
            elif "/" in token:
                try:
                    network = ip_interface(token).network
                except ValueError:
                    continue
                if any(ip in network for ip in wanted_ips):
                    anchors.add(key)
        return key

    def link(start, end, label, services=()):
        labels[start, end, label].update(services)
        forward[start].add(end)
        backward[end].add(start)

    def listener(number):
        srv, site_index, bind, port, proto, ssl = index.site_details[number]
        site, owner, stream, _ = index.sites[number]
        key = node_id("proxy", srv["snapshot_id"], site_index, bind, port, proto, ssl)
        domains = site.get("names", [])
        names = [owner, *(v for v in domains if v and v != "_" and not any(c in v for c in "*$~"))]
        if hasattr(bind, "is_global") and not bind.is_unspecified and not bind.is_loopback:
            names.append(str(bind))
        return add("proxy", key, owner, f"/radar/nginx/{srv['snapshot_id']}", srv["imported_at"],
                   "Слушатель в сохранённой конфигурации nginx.", names, (owner, ""),
                   Служба="stream" if stream else "HTTPS" if ssl else "HTTP", Сокет=f"{bind}:{port}" if port else str(bind),
                   Протокол=proto, Домены=", ".join(domains))

    mentions = []
    for device in publication_devices(db, snapshot.id, wanted_ips):
        cluster = clusters_by_device.get(device["device_id"])
        for rule in device["mentions"] or []:
            fingerprint = sha256(clusters.fingerprint(rule, "rules").encode()).hexdigest()
            if cluster:
                duplicate = ("raw-rule", cluster, fingerprint)
                if duplicate in copies:
                    continue
                copies.add(duplicate)
            mentions.append((device["id"], cluster or device["name"], rule, fingerprint))
        if device["status"] != "ok":
            warnings.append("В снимке есть устройства без полного списка публикаций.")
            continue
        for pos, pub in enumerate(device["publications"] or []):
            if cluster:
                fingerprint = cluster, clusters.fingerprint(pub, "publications")
                if fingerprint in copies:
                    continue
                copies.add(fingerprint)
            external, internal = normal(pub.get("external")), normal(pub.get("internal"))
            rule = pub.get("nat_rule_id") or ""
            service = (device["services"] or {}).get(rule)
            proto, ports = str(pub.get("protocol") or ""), str(pub.get("ports") or "")
            spec = " ".join(x for x in (proto.upper(), ports) if x)
            href = f"/radar/paths/{device['id']}/{pos}"
            date = snapshot.collected_at
            entry = add("entry", node_id("entry", external, proto, ports) if external else node_id("entry", device["id"], pos),
                        external or "Внешний адрес не указан", "/radar/paths?q=" + quote(external, safe=""), date, "Внешняя сторона публикации NetTrace.",
                        [external], Сервис=spec)
            nat = add("nat", node_id("nat", device["id"], pos), cluster or device["name"], href, date,
                      "Правило публикации на межсетевом экране.", Правило=rule, Тип=pub.get("kind"), Сервис=spec)
            inside = add("endpoint", node_id("inside", device["id"], pos), internal or "Назначение не указано",
                         href, date, "Внутренняя сторона NAT.", [internal], (internal, ""), **{"Внешний сервис": spec})
            original_rule = {"service": service} if service else None
            published_services = network_services(proto, ports)
            link(entry, nat, spec or "Публикация", published_services)
            link(nat, inside, "Трансляция NAT", published_services if nat_preserves_port(pub, original_rule) else ())
            flow_keys[nat] = {"publication": pub, "device_id": device["device_id"], "device_row_id": device["id"]}
            publications[nat] = Row(id=nat, title=f"{external or '—'} → {internal or '—'}", href=href,
                                    observed_at=date, source=SOURCE, date_label="Снимок NetTrace",
                                    reason=cluster or device["name"], facts=facts(Сервис=spec, Правило=rule))
            match_key = index.publication_key(pub, original_rule)
            if match_key:
                roots, partial = index.roots_for(match_key)
                if partial:
                    incomplete.add(inside)
                for number, _ in roots:
                    _, _, _, port, transport, _ = index.site_details[number]
                    link(inside, listener(number), "Слушатель nginx", network_services(transport, port))
                    pending.add(number)

    while pending:
        number = pending.pop()
        if number in visited:
            continue
        visited.add(number)
        source = listener(number)
        _, _, _, partial = index.branches_for(number)
        if partial:
            incomplete.add(source)
        srv = index.site_details[number][0]
        for target, address, owner, port, route, scheme in index.hops[number]:
            if target is not None:
                end = listener(target)
                if target not in visited:
                    pending.add(target)
            else:
                key = node_id("endpoint", owner, address, port or "", scheme)
                end = add("endpoint", key, address, f"/radar/nginx/{srv['snapshot_id']}", srv["imported_at"],
                          "Назначение из конфигурации nginx.", [owner or address], (address, owner),
                          Порт=port, Транспорт=scheme, Хост=owner)
            label = " · ".join(v for v in (route, f"{scheme}:{port}" if scheme and port else scheme) if v)
            services = () if address.startswith("unix:") else network_services(scheme, port)
            link(source, end, label or "Проксирование", services)

    # A rule can mention an address without producing an inbound publication (for example SNAT).
    # Never infer a one-to-one translation across a pool or across the source/destination sides.
    published = {(flow["device_row_id"], str(flow["publication"].get("nat_rule_id") or ""), phase, normal(flow["publication"].get(field)))
                 for flow in flow_keys.values() for phase, field in (("original", "external"), ("translated", "internal"))} if mentions else set()
    raw_rows = {}
    for device_id, firewall, rule, fingerprint in mentions:
        rule_id = str(rule.get("id") or "")
        href = f"/radar/nettrace?device={device_id}" + ("&rule=" + quote(rule_id, safe="") if rule_id else "")
        for side, role in (("source", "Источник"), ("destination", "Назначение")):
            phases = rule.get(side) or {}
            addresses = {phase: exact_rule_ips(phases.get(phase)) for phase in ("original", "translated")}
            hits = {(phase, ip) for phase, ips in addresses.items() for ip in ips & wanted
                    if side != "destination" or (device_id, rule_id, phase, ip) not in published}
            if not hits:
                continue
            key = node_id("rule", device_id, rule_id or fingerprint, side)
            title = f"{firewall} · правило NAT" + (f" {rule_id}" if rule_id else "")
            add("nat", key, title, href, snapshot.collected_at, "Адрес указан в правиле NAT. Внешний доступ этим не подтверждён.",
                Роль=role, Правило=rule_id, Сервис=rule.get("service"))
            raw_rows[key] = Row(**nodes[key].model_dump(exclude={"kind", "target"}))
            for phase, ips in addresses.items():
                term = phases.get(phase) or {}
                values = term.get("addresses") or []
                # A sole concrete opposite address is meaningful only if the entire term is known.
                complete = not term.get("truncated") and len(ips) == 1 and (
                    (term.get("resolved") is True and len(values) == 1 and normal(values[0]) in ips) or (not values and normal(term.get("value")) in ips))
                for ip in sorted(ips if complete else ips & wanted):
                    label = role + (" до NAT" if phase == "original" else " после NAT")
                    endpoint = add("endpoint", node_id("rule-ip", key, phase, ip), ip, href,
                                   snapshot.collected_at, label, [ip], (ip, ""))
                    if phase == "original":
                        link(endpoint, key, label)
                    else:
                        link(key, endpoint, label)

    upstream, downstream = closure(anchors, backward), closure(anchors, forward)
    selected = upstream | downstream
    if incomplete & selected:
        warnings.append("Часть переходов не определена по протоколу, порту или конфигурации nginx.")
    section.note = " ".join([NOTE, *dict.fromkeys(warnings)])
    section.items = [row for key, row in publications.items() if key in selected]
    if not section.items and not raw_rows:
        return section, None

    latest_checks(db, snapshot, [flow_keys[row.id] for row in section.items])
    for row in section.items:
        check = flow_keys[row.id].get("latest_check")
        if check:
            flow = check["request"]
            verdict = {"allowed": "Прямой путь разрешён по модели", "blocked": "Путь заблокирован",
                       "conditional": "Условно разрешён", "unknown": "Недостаточно данных"}.get(check["verdict"], check["verdict"])
            evidence = facts(**{"Расчёт NetTrace": verdict, "Источник расчёта": flow["source"]["address"],
                                "Сервис расчёта": f"{flow['protocol']}:{flow['destination']['port']}",
                                "Время расчёта": check["finished_at"].isoformat()})
            nodes[row.id].facts.extend(evidence)
            row.facts.extend(evidence)

    section.items.extend(row for key, row in raw_rows.items() if key in selected)
    endpoints = {owners[key] for key in selected if key in owners}
    if endpoints and allows(access, "assets", "read"):
        matches = destination_hosts(db, endpoints, catalog, True)
        bindings = {}
        for key in selected & owners.keys():
            candidates, ambiguous = matches[owners[key]]
            if len(candidates) == 1 and not ambiguous and candidates[0]["source"] == "asset":
                bindings[key] = candidates[0]["id"]
            elif ambiguous:
                nodes[key].reason += " В Assets несколько совпадений."
        if bindings:
            inventory = {a.id: entity(a) for a in db.scalars(select(Asset).where(
                Asset.id.in_(set(bindings.values())), Asset.merged_into.is_(None)))}
            for key, asset_id in bindings.items():
                nodes[key].target = inventory.get(asset_id)

    return section, ExposureGraph(nodes=[nodes[k] for k in sorted(selected)], anchors=sorted(anchors),
        edges=[RadarEdge(source=a, target=b, label=label, services=[
                   RadarService(protocol=proto, port=str(lo) if lo == hi else f"{lo}-{hi}")
                   for proto, lo, hi in sorted(services)])
               for (a, b, label), services in sorted(labels.items())
               if (a in upstream and b in upstream) or (a in downstream and b in downstream)])


def radar_dossier(db: Session, access: Access, query: str) -> Dossier | None:
    # A saved DNS answer can identify the public side even when nginx never saw the
    # name. Keep the DNS record and each published service separately evidenced.
    packaged = bool(db.info.get("radar_package"))
    dns = db.execute(select(AssetExternalDomainIp.address, AssetExternalDomain.checked_at)
        .join(AssetExternalDomain, AssetExternalDomain.name == AssetExternalDomainIp.domain)
        .where(AssetExternalDomainIp.domain == normal(query)).order_by(AssetExternalDomainIp.address)).all() if packaged else []
    section, graph = asset_exposure(db, access, query=query, dns_addresses=[row.address for row in dns])
    if graph is None:
        return standalone_radar_dossier(db, query) if packaged else None
    if dns:
        _add_dns(section, graph, normal(query), dns[0].checked_at, [row.address for row in dns])
    subject = Entity(id=node_id("query", query), kind="host", title=query,
                     href=("/radar/domains?domain=" + quote(normal(query), safe="") if dns else None)
                     or next((row.href for row in section.items if row.href.startswith("/radar/nettrace?")), None)
                     or ("/radar/paths?q=" + quote(query, safe="") if any(n.kind == "nat" for n in graph.nodes) else "/radar/scanfactory"),
                     facts=facts(Источник=SOURCE))
    return Dossier(entity=subject, sections=[section], external_access=graph)


def _add_dns(section: Section, graph: ExposureGraph, name: str, checked: datetime, addresses: Iterable[str]) -> None:
    href = "/radar/domains?domain=" + quote(name, safe="")
    key = node_id("domain", name)
    row = Row(id=key, title=name, href=href, source="DNS", reason="Домен присутствует в реестре DNS.",
              observed_at=checked, date_label="Проверка DNS")
    section.items.append(row)
    graph.nodes.append(RadarNode(**row.model_dump(), kind="endpoint"))
    graph.anchors.append(key)
    by_ip: defaultdict[str, list[RadarNode]] = defaultdict(list)
    for node in graph.nodes:
        if node.kind in ("entry", "sensor"):
            by_ip[node.title].append(node)
    for address in addresses:
        entries = [node.id for node in by_ip[address] if node.kind == "entry"]
        if not entries:
            target = node_id("dns-ip", address)
            graph.nodes.append(RadarNode(id=target, title=address, kind="entry", href=href, source="DNS",
                reason="Адрес из сохранённого ответа DNS.", observed_at=checked, date_label="Проверка DNS"))
            entries = [target]
            graph.edges.extend(RadarEdge(source=node.id, target=target, label="Наблюдался IP") for node in by_ip[address])
        graph.edges.extend(RadarEdge(source=key, target=entry, label="Адрес DNS") for entry in entries)


def standalone_radar_dossier(db: Session, query: str) -> Dossier | None:
    """Show saved DNS, reports or listeners even when no NAT path or asset proves a link."""
    query = normal(query)
    names = select(AssetExternalDomainIp.domain).where(AssetExternalDomainIp.address == query)
    domains = db.execute(select(AssetExternalDomain.name, AssetExternalDomain.checked_at).where(or_(
        AssetExternalDomain.name == query, AssetExternalDomain.name.in_(names)
    )).order_by(AssetExternalDomain.name).limit(21)).all()
    observed = db.scalar(select(func.max(ExternalScanResult.scanned_at)).where(ExternalScanResult.domain == query))
    hosts = db.execute(select(RadarSnapshot.id, RadarServer.hostname, RadarSnapshot.imported_at)
        .join(RadarServer, RadarServer.latest_snapshot_id == RadarSnapshot.id)
        .where(or_(func.lower(RadarServer.hostname) == query,
                   RadarSnapshot.document.cast(JSONB).contains({"servers": [{"names": [query]}]})))
        .order_by(RadarServer.id).limit(21)).all()
    if not domains and observed is None and not hosts:
        return None
    section = Section(id="radar_observations", title="Наблюдения Радара", note="По сохранённым DNS, отчётам и конфигурациям nginx.",
                      has_more=len(domains) > 20 or len(hosts) > 20)
    graph = ExposureGraph(nodes=[], edges=[], anchors=[])
    for name, checked in domains[:20]:
        addresses = select(AssetExternalDomainIp.address).where(AssetExternalDomainIp.domain == name)
        if name != query:
            addresses = addresses.where(AssetExternalDomainIp.address == query)
        _add_dns(section, graph, name, checked, db.scalars(addresses.order_by(AssetExternalDomainIp.address)))
    if observed:
        key = node_id("external-report", query)
        row = Row(id=key, title=query, href="/radar/domains?domain=" + quote(query, safe=""), source="External domains",
                  reason="Для домена сохранён отчёт External domains.", observed_at=observed, date_label="Сканирование")
        section.items.append(row)
        graph.nodes.append(RadarNode(**row.model_dump(), kind="sensor"))
        if (domain_key := node_id("domain", query)) in graph.anchors:
            graph.edges.append(RadarEdge(source=key, target=domain_key, label="Наблюдение домена"))
        else:
            graph.anchors.append(key)
    for snapshot_id, hostname, imported_at in hosts[:20]:
        key = node_id("nginx-host", snapshot_id)
        row = Row(id=key, title=hostname, href=f"/radar/nginx/{snapshot_id}", source=SOURCE,
                  reason="Имя найдено в конфигурации nginx.", observed_at=imported_at, date_label="Импорт")
        section.items.append(row)
        graph.nodes.append(RadarNode(**row.model_dump(), kind="proxy"))
        graph.anchors.append(key)
    subject = Entity(id=node_id("query", query), kind="host", title=query, href=section.items[0].href,
                     facts=facts(Источник=SOURCE))
    return Dossier(entity=subject, sections=[section], external_access=graph)
