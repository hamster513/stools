import assert from 'node:assert/strict'
import { test } from 'node:test'
import type { Dossier, Entity, RadarKind } from '../api.ts'
import { buildGraph, collapseRoutes, filterGraph, collapseNode, initialState, revealHit, searchGraph } from './model.ts'
import { exposureView, exposureHits, riskOf, routeOffsets } from './exposureView.ts'
import { serviceSummary } from './networkServices.ts'
import { roleAddress } from './roleAddress.ts'

const asset = (n: number): Entity => ({ id: 'host:' + n, kind: 'host', title: 'proxy.example',
  domain: '', href: '/assets', facts: [], risk: { source: 'VM', state: 'open', level: n === 1 ? 'critical' : 'medium', reason: 'CVE' } })
const host = asset(1), other = asset(2)
function role(id: string, kind: RadarKind, target: Entity | null, snapshot = 7) {
  return { id, kind, target, title: 'proxy.example', href: '/radar/nginx/' + snapshot, source: 'Радар',
    reason: 'Снимок', date_label: 'Дата', observed_at: null, facts: [{ label: 'Домены', value: id + '.example' }] }
}
const roles = [role('siteA','proxy',host), role('siteB','proxy',host), role('app','endpoint',other),
  role('unboundA','proxy',null,20), role('unboundB','proxy',null,20), role('unboundC','proxy',null,21),
  role('ip','endpoint',null,20),role('public','entry',null),role('fw','nat',null)]
const routes = [['public','fw','TCP 443'],['fw','siteA','NAT'],['fw','siteB','NAT'],
  ['siteA','siteB','/redirect'], ['siteA','app','/one'],['siteB','app','/two'],['app','siteA','/reply'],
  ['app','unboundA','/a'],['app','unboundB','/b'],['app','unboundC','/c'],['unboundA','ip','/literal']]
const dossier: Dossier = { entity: host, sections: [], notes: [], external_access: { nodes: roles, anchors: ['siteA'],
  edges: routes.map(([source, target, label]) => ({ source, target, label })) } }
const cache = { [host.id]: dossier }, initial = initialState(host.id)
const raw = buildGraph(host.id, cache, initial)

test('compact view preserves directed evidence and internal hops and groups only confirmed identities', () => {
  const view = exposureView(raw), root = view.nodes.find(n => n.id === host.id)!
  assert.deepEqual(root.roles?.map(r => r.id), ['siteA', 'siteB'])
  assert.deepEqual(root.internalSteps?.map(s => s.label), ['/redirect'])
  const forward = view.edges.find(e => e.from === host.id && e.to === other.id)!
  assert.deepEqual(forward.steps?.map(s => s.label), ['/one', '/two'])
  assert(forward.steps?.every(s => s.from.includes('.example')))
  assert(view.edges.some(e => e.from === other.id && e.to === host.id && e.label === '/reply'))
  assert(!view.edges.some(e => e.from === e.to))
  assert.equal(view.nodes.find(n => n.id === 'radar:nginx-host:20')?.roles?.length, 2)
  assert(view.nodes.some(n => n.id === 'radar:nginx-host:21'))
  for (const id of ['ip','public','fw',host.id,other.id]) assert(view.nodes.some(n => n.id === id))
  assert.equal(raw.nodes.find(n => n.id === host.id)?.roles, undefined)
  assert.equal(raw.nodes.length, roles.length + 2)
  assert.deepEqual(exposureView(raw), view)
})

test('ports are deduplicated per directed host pair and retain each contributing route', () => {
  const tcp = (port: string) => ({ protocol: 'TCP', port })
  const udp = (port: string) => ({ protocol: 'UDP', port })
  const links = dossier.external_access!
  const source: Dossier = { ...dossier, external_access: { ...links, edges: [
    { source: 'siteA', target: 'app', label: '/one', services: [tcp('443'), tcp('53'), tcp('443')] },
    { source: 'siteB', target: 'app', label: '/two', services: [udp('53'), tcp('8000-8100'), tcp('443')] },
    { source: 'app', target: 'siteA', label: '/return', services: [udp('123')] },
    { source: 'siteA', target: 'siteB', label: '/inside', services: [tcp('8080')] },
  ] } }
  const byRoute = buildGraph(host.id, { [host.id]: source }, initial)
  assert.deepEqual(byRoute.edges.find(e => e.label === '/one')?.services, [tcp('53'), tcp('443')])
  assert(!byRoute.edges.some(e => e.label === 'Хост в Assets' && e.services?.length))
  const view = exposureView(byRoute)
  const edge = view.edges.find(e => e.from === host.id && e.to === other.id)!
  assert.deepEqual(edge.services, [tcp('53'), tcp('443'), tcp('8000-8100'), udp('53')])
  assert.deepEqual(edge.steps?.find(s => s.label === '/two')?.services, [tcp('443'), tcp('8000-8100'), udp('53')])
  assert.deepEqual(view.edges.find(e => e.from === other.id && e.to === host.id)?.services, [udp('123')])
  assert.deepEqual(view.nodes.find(n => n.id === host.id)?.internalSteps?.[0].services, [tcp('8080')])
})

test('host and IP views fold one address across ports and keep directed routes and search hits', () => {
  const address = '192.0.2.14'
  const dest = (id: string, title = address) => ({ ...role(id, 'endpoint', null), title })
  const svc = (port: string, protocol = 'TCP') => ({ protocol, port })
  const edges = [
    { source: 'siteA', target: 'd1', label: '/app', services: [svc('443'), svc('80')] },
    { source: 'siteB', target: 'd2', label: '/api', services: [svc('443'), svc('8443')] },
    { source: 'siteA', target: 'd3', label: '/dns', services: [svc('53', 'UDP')] },
    { source: 'd1', target: 'siteB', label: '/reverse', services: [svc('123', 'UDP')] },
  ]
  const data: Dossier = { ...dossier, external_access: { nodes: [roles[0], roles[1], dest('d1'), dest('d2'), dest('d3', address + '/32')], anchors: ['siteA'], edges } }
  const docs = { [host.id]: data }
  const original = buildGraph(host.id, docs, initial)
  for (const mode of ['hosts', 'ip'] as const) {
    const view = exposureView(original, mode)
    const ip = view.nodes.find(n => n.title === address)!
    assert.deepEqual(ip.roles?.map(r => r.id).sort(), ['d1', 'd2', 'd3'])
    assert.equal(view.nodes.length, 2)
    assert.equal(view.edges.length, 2)
    const forward = view.edges.find(e => e.to === ip.id)!
    assert.deepEqual(forward.steps?.map(s => s.label), ['/app', '/api', '/dns'])
    assert.equal(serviceSummary(forward.services!.slice(0, 3)), '80, 443, 8443 TCP')
    assert.equal(serviceSummary(forward.services!), '80, 443, 8443 TCP · 53 UDP')
    assert.equal(serviceSummary(view.edges.find(e => e.from === ip.id)!.services!), '123 UDP')
    assert.deepEqual(new Set(forward.evidence.map(e => e.id)), new Set(['d1', 'd2', 'd3']))
    const folded = collapseRoutes(view, new Set([ip.id]))
    assert(folded.nodes.some(n => n.id === ip.id))
    assert(!folded.edges.some(e => e.from === ip.id))
    const hidden = collapseNode(initial, ip, host.id)
    const hits = exposureHits(searchGraph(host.id, docs, address), mode, host)
    assert.equal(hits.length, 1)
    assert.equal(hits[0].node.id, ip.id)
    const restored = exposureView(buildGraph(host.id, docs, revealHit(hidden, hits[0])), mode)
    assert.equal(restored.nodes.find(n => n.id === ip.id)?.roles?.length, 3)
  }
  assert.equal(exposureView(original, 'routes'), original)
  assert.equal(original.nodes.filter(n => n.kind === 'endpoint').length, 3)
})

test('host view keeps the observation and NAT rule when grouping external addresses across ports', () => {
  const title = '203.0.113.10'
  const nodes = [role('fw', 'nat', null), { ...role('scan', 'sensor', null), title },
    ...['https', 'http'].map(id => ({ ...role(id, 'entry', null), title }))]
  const edges = ['https', 'http'].flatMap((id, i) => [
    { source: 'scan', target: id, label: 'Наблюдался IP' },
    { source: id, target: 'fw', label: id, services: [{ protocol: 'TCP', port: i ? '80' : '443' }] },
  ])
  const d = { ...dossier, external_access: { nodes, anchors: [], edges } }
  const view = exposureView(buildGraph(host.id, { [host.id]: d }, initial))
  const entry = view.nodes.find(n => n.kind === 'entry')!
  assert.deepEqual(entry.roles?.map(n => n.id), ['https', 'http'])
  assert(view.edges.some(e => e.from === 'scan' && e.to === entry.id))
  assert.equal(serviceSummary(view.edges.find(e => e.from === entry.id && e.to === 'fw')!.services!), '80, 443 TCP')
})

test('host and IP views retain separate owners of a shared address and the original lookup root', () => {
  const title = '198.51.100.20'
  const root = { ...host, id: 'radar:query:example', title }
  const address = (id: string, target: Entity) => ({ ...role(id, 'endpoint', target), title })
  const d: Dossier = { ...dossier, entity: root, external_access: { nodes: [address('a', host), address('b', other)], anchors: ['a', 'b'], edges: [] } }
  const rawShared = buildGraph(root.id, { [root.id]: d }, initialState(root.id))
  const hosts = exposureView(rawShared)
  assert.deepEqual(hosts.nodes.find(n => n.id === host.id)?.roles?.map(n => n.id), ['a'])
  assert.deepEqual(hosts.nodes.find(n => n.id === other.id)?.roles?.map(n => n.id), ['b'])
  const view = exposureView(rawShared, 'ip')
  assert.deepEqual(new Set(view.nodes.map(n => n.id)), new Set([root.id, host.id, other.id]))
  assert.equal(view.nodes.find(n => n.id === root.id)?.roles?.length, 2)
  const namedRoot = { ...d, entity: host }
  const shared = exposureView(buildGraph(host.id, { [host.id]: namedRoot }, initial), 'ip')
  const ip = shared.nodes.find(n => n.title === title)!
  assert.equal(ip.row?.target, null)
  assert.equal(riskOf(ip), undefined)
  assert(shared.edges.some(e => e.from === ip.id && e.to === other.id))
})

test('IP grouping accepts literal IPv6 and scopes local sockets to their own nginx snapshot', () => {
  const addr = (title: string, snapshot = 7, socket = '') => {
    const row = { ...role('role', socket ? 'proxy' : 'endpoint', null, snapshot), title, facts: [{ label: 'Сокет', value: socket }] }
    return roleAddress({ id: row.id, title, kind: row.kind, row })
  }
  assert.equal(addr('2001:0db8:0:0:0:0:0:4/128')?.id, addr('proxy.example', 7, '[2001:db8::4]:443')?.id)
  assert.equal(addr('proxy.example', 7, '2001:db8::4:8443')?.ip, '2001:db8::4')
  assert.notEqual(addr('127.0.0.1', 7)?.id, addr('127.0.0.1', 8)?.id)
  for (const value of ['example.org', '192.0.2.0/24', '::', '0.0.0.0', '999.2.3.4', 'unix:/example.sock']) assert.equal(addr(value), undefined)
  assert.equal(addr('proxy.example', 7, '0.0.0.0:443'), undefined)
})

test('in route view all listeners retain their own facts and inherit only their linked asset risk', () => {
  for (const id of ['siteA','siteB',host.id]) assert.equal(riskOf(raw.nodes.find(n => n.id === id)!)?.level,'critical')
  assert.equal(riskOf(raw.nodes.find(n => n.id === 'app')!)?.level,'medium')
  for (const id of ['unboundA','fw','public','ip']) assert.equal(riskOf(raw.nodes.find(n => n.id === id)!),undefined)
  const base = raw.edges[0]
  const offsets = routeOffsets([{...base,id:'a',from:'x',to:'y'}, {...base,id:'b',from:'x',to:'y'}, {...base,id:'c',from:'y',to:'x'}])
  assert.equal(new Set([offsets.get('a'),offsets.get('b'),-offsets.get('c')!]).size,3)
})

test('role search reveals a collapsed host in context and filters and hides keep their meaning', () => {
  const view = exposureView(raw), target = view.nodes.find(n => n.id === other.id)!
  const hidden = collapseNode(initial,target,host.id)
  assert(exposureView(buildGraph(host.id, cache, hidden)).nodes.some(n => n.id === other.id))
  const hits = exposureHits(searchGraph(host.id, cache, 'app.example'))
  const hit = hits.find(h => h.node.id === other.id)!
  assert(hit.network?.includes('app'))
  assert(exposureView(buildGraph(host.id, cache, revealHit(hidden, hit))).nodes.some(n => n.id === other.id))
  const repeated = exposureHits(searchGraph(host.id, cache, 'proxy.example'))
  assert.equal(repeated.filter(h => h.node.id === host.id).length, 1)
  const allowed = new Set(['entry','nat','proxy','endpoint','host'])
  const filtered = exposureView(filterGraph(raw, allowed, new Set(['AD'])))
  assert.deepEqual(filtered.nodes.map(n => n.id), [host.id])
  assert.equal(filtered.nodes[0].roles,undefined)
})
