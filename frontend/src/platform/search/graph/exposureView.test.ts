import assert from 'node:assert/strict'
import { test } from 'node:test'
import type { Dossier, Entity, RadarKind } from '../api.ts'
import { buildGraph, filterGraph, hideNode, initialState, revealHit, searchGraph } from './model.ts'
import { hostView, hostViewHits, riskOf, routeOffsets } from './exposureView.ts'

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
  const view = hostView(raw), root = view.nodes.find(n => n.id === host.id)!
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
  assert.deepEqual(hostView(raw), view)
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
  const view = hostView(byRoute)
  const edge = view.edges.find(e => e.from === host.id && e.to === other.id)!
  assert.deepEqual(edge.services, [tcp('53'), tcp('443'), tcp('8000-8100'), udp('53')])
  assert.deepEqual(edge.steps?.find(s => s.label === '/two')?.services, [tcp('443'), tcp('8000-8100'), udp('53')])
  assert.deepEqual(view.edges.find(e => e.from === other.id && e.to === host.id)?.services, [udp('123')])
  assert.deepEqual(view.nodes.find(n => n.id === host.id)?.internalSteps?.[0].services, [tcp('8080')])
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
  const view = hostView(raw), target = view.nodes.find(n => n.id === other.id)!
  const hidden = hideNode(initial,target,host.id)
  assert(hidden.hidden.includes('app') && hidden.hidden.includes(other.id))
  const hits = hostViewHits(searchGraph(host.id, cache, 'app.example'))
  const hit = hits.find(h => h.node.id === other.id)!
  assert(hit.network?.includes('app'))
  assert(hostView(buildGraph(host.id, cache, revealHit(hidden, hit))).nodes.some(n => n.id === other.id))
  const repeated = hostViewHits(searchGraph(host.id, cache, 'proxy.example'))
  assert.equal(repeated.filter(h => h.node.id === host.id).length, 1)
  const allowed = new Set(['entry','nat','proxy','endpoint','host'])
  const filtered = hostView(filterGraph(raw, allowed, new Set(['AD'])))
  assert.deepEqual(filtered.nodes.map(n => n.id), [host.id])
  assert.equal(filtered.nodes[0].roles,undefined)
})
