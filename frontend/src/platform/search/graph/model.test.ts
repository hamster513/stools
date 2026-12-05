import assert from 'node:assert/strict'
import { test } from 'node:test'
import type { Dossier, Entity, Row, Section } from '../api.ts'
import { buildGraph, categoryId, connections, expandNode, filterGraph, collapseNode, collapseRoutes, initialState, layoutGraph, MAX_NODES, revealHit, searchGraph, type GraphNode, type Graph } from './model.ts'
const entity = (id: string, title = id): Entity => ({ id, title, kind: id.split(':')[0] as Entity['kind'], domain: 'corp.test', href: '/assets', facts: [] })
const row = (e: Entity, reason = 'Прямое членство', source = 'AD'): Row => ({ id: e.id, title: e.title, target: e, reason, source, href: '/assets', observed_at: null, date_label: 'Снимок', facts: [] })
const section = (id: string, items: Row[], has_more = false): Section => ({ id, title: id, items, has_more, note: 'Сохранённые сведения' })
const dossier = (e: Entity, sections: Section[]): Dossier => ({ entity: e, sections, notes: [] })
const user = entity('user:1', 'Alice'), group = entity('group:1', 'Operators'), host = entity('host:1', 'PC1')
const fifty = dossier(user, [section('groups', Array.from({ length: 50 }, (_, i) => row(entity(`group:${i}`, `Group ${i}`)))), section('hosts', [row(host, 'Владелец', 'KSC')])])
const cache = { [user.id]: fifty }
test('initial graph is root and categories, not first twelve objects', () => {
  const graph = buildGraph(user.id, cache, initialState(user.id))
  assert.equal(graph.nodes.length, 3); assert.equal(graph.edges.length, 2)
  assert.equal(graph.nodes.find(n => n.category?.sectionId === 'groups')?.category?.count, 50)
  assert(!graph.nodes.some(n => n.id === host.id))
})
test('expanding a category shows all 50 groups and keeps other categories compact', () => {
  const state = initialState(user.id); state.expanded[categoryId(user.id, 'groups')] = true
  const graph = buildGraph(user.id, cache, state)
  assert.equal(graph.nodes.filter(n => n.kind === 'group').length, 50)
  assert(!graph.nodes.some(n => n.id === host.id)); assert(!graph.limited)
})
test('search finds collapsed rows and reveals only the selected path', () => {
  const hits = searchGraph(user.id, cache, 'gRoUp 49')
  assert.equal(hits.length, 1)
  const graph = buildGraph(user.id, cache, revealHit(initialState(user.id), hits[0]))
  assert.deepEqual(graph.nodes.filter(n => n.kind === 'group').map(n => n.id), ['group:49'])
})
test('search includes nested cached dossiers, identifiers and evidence', () => {
  const a = dossier(user, [section('groups', [row(group)])])
  const b = dossier(group, [section('members', [row(host, 'Вложенная связь')])])
  const all = { [user.id]: a, [group.id]: b }
  const hit = searchGraph(user.id, all, 'вложенная')[0]
  assert.equal(hit.node.id, host.id); assert.equal(hit.path.length, 2)
  const graph = buildGraph(user.id, all, revealHit(initialState(user.id), hit))
  assert(graph.nodes.some(n => n.id === host.id)); assert(graph.nodes.some(n => n.id === group.id))
})
test('category collapse preserves the category and nodes connected through another branch', () => {
  const a = dossier(user, [section('groups', [row(group)]), section('hosts', [row(host)])])
  const b = dossier(group, [section('members', [row(host), row(entity('host:2'))])])
  const all = { [user.id]: a, [group.id]: b }, state = initialState(user.id)
  for (const id of [categoryId(user.id,'groups'),categoryId(user.id,'hosts'),group.id,categoryId(group.id,'members')]) state.expanded[id] = true
  const graph = buildGraph(user.id, all, state), cat = graph.nodes.find(n => n.id === categoryId(group.id,'members'))!
  const collapsed = buildGraph(user.id, all, collapseNode(state, cat, user.id))
  assert(collapsed.nodes.some(n => n.id === host.id)); assert(!collapsed.nodes.some(n => n.id === 'host:2')); assert(collapsed.nodes.some(n => n.id === cat.id))
})
test('collapsing a leaf preserves its inbound relationship', () => {
  let state = initialState(user.id); state.expanded[categoryId(user.id,'groups')] = true
  let graph = buildGraph(user.id, cache, state)
  state = collapseNode(state, graph.nodes.find(n => n.id === 'group:49')!, user.id)
  graph = buildGraph(user.id, cache, state); assert(graph.nodes.some(n => n.id === 'group:49'))
  state = expandNode(state, graph.nodes.find(n => n.id === categoryId(user.id,'groups'))!)
  assert(buildGraph(user.id, cache, state).nodes.some(n => n.id === 'group:49'))
})
test('canonical identities stay separate even for equal display names', () => {
  const a = dossier(user, [section('groups', [row(group), row(entity('group:2',group.title))])])
  const state = initialState(user.id); state.expanded[categoryId(user.id,'groups')] = true
  assert.equal(buildGraph(user.id,{[user.id]:a},state).nodes.filter(n=>n.kind==='group').length,2)
})
test('relationship evidence retains direction and indirect user CVE context', () => {
  const a = dossier(user,[section('hosts',[row(host,'Владелец','KSC')]),{...section('vulnerabilities',[{...row(host,'PC1','VM'),target:null,title:'CVE-2026-1'}]),high_risk_count:1}])
  const b = dossier(host,[section('users',[row(user,'Владелец','KSC')])])
  assert.equal(connections(a)[0].edge.id,connections(b)[0].edge.id)
  assert.equal(connections(a)[0].edge.label,'Связь с хостом')
  assert.equal(connections(a)[1].edge.label,'CVE связанного хоста')
})
test('only high and critical findings expand and appear in graph searches and counts', () => {
  const findings = ['critical', 'high', 'medium'].map(id => ({ ...row(host), id, title: 'CVE-' + id, target: null }))
  const vm = { ...section('vulnerabilities', findings, true), high_risk_count: 2 }
  const data = dossier(host, [vm]), docs = { [host.id]: data }
  const state = initialState(host.id)
  state.expanded[categoryId(host.id, vm.id)] = true
  const graph = () => buildGraph(host.id, docs, state)
  assert.deepEqual(graph().nodes.filter(n => n.kind === 'cve').map(n => n.title), ['CVE-critical', 'CVE-high'])
  assert.equal(graph().nodes.find(n => n.category)?.category?.count, 2)
  assert.deepEqual(graph().sourceTruncated, [])
  assert.equal(searchGraph(host.id, docs, 'CVE-medium').length, 0)
  assert.equal(vm.items.length, 3)
  vm.high_risk_count = 7
  assert.equal(graph().nodes.find(n => n.category)?.category?.hasMore, true)
  vm.high_risk_count = 0
  assert.equal(graph().nodes.length, 1)
})

test('KSC membership matches reverse direction; user group remains indirect', () => {
  const management = {...group,id:'kscgroup:1:12'}
  const a=dossier(host,[section('antivirus',[row(management,'Хост PC1','KSC')])])
  const b=dossier(management,[section('members',[row(host,'В группе KSC','KSC')])])
  assert.equal(connections(a)[0].edge.id,connections(b)[0].edge.id)
  assert.equal(connections(dossier(user,a.sections))[0].edge.label,'KSC связанного хоста')
})

test('one product per host retains its CVEs, unknown products and limits, in both graph and search', () => {
  const ids = ['10:A', '10:B', '10:C', '20:A', '20:D']
  const items = ids.map(id => ({ ...row(host), id, title: 'CVE-' + id.split(':')[1], target: null, source: 'VM' }))
  const vm: Section = { ...section('vulnerabilities', items), high_risk_count: 4, software_by_finding: {
    '10:A': { host_key: 'host:1', products: { App: ['KSC'], Lib: ['SBOM'] } },
    '10:B': { host_key: 'host:1', products: { app: ['SBOM'] } },
    '10:C': { host_key: 'host:1', products: {} },
    '20:A': { host_key: 'host:2', products: { App: ['KSC'] } },
  } }
  const docs = { [user.id]: dossier(user, [vm]) }, start = initialState(user.id)
  const cat = buildGraph(user.id, docs, start).nodes.find(n => n.category)!
  const mode = expandNode(start, cat, 'software')
  const raw = buildGraph(user.id, docs, mode)
  const graph = filterGraph(raw, new Set(['software']), new Set(['KSC', 'VM', 'SBOM']))
  const products = graph.nodes.filter(n => n.kind === 'software')
  assert.deepEqual(products.map(n => n.title), ['App', 'Lib', 'ПО не определено', 'App'])
  assert.deepEqual(graph.edges.find(e => e.to === products[0].id)!.evidence.map(e => e.title), ['CVE-A', 'CVE-B'])
  assert.equal(graph.nodes.find(n => n.category)?.category?.findingCount, 4)
  assert.equal(filterGraph(raw, new Set(['software']), new Set(['KSC'])).nodes.find(n => n.category)?.category?.findingCount, 2)
  assert.equal(searchGraph(user.id, docs, 'CVE-D').length, 0)
  const hit = searchGraph(user.id, docs, 'Lib').find(h => h.node.kind === 'software')!
  assert(buildGraph(user.id, docs, revealHit(start, hit)).nodes.some(n => n.id === hit.node.id))
  const byCve = buildGraph(user.id, docs, expandNode(mode, cat, 'cve'))
  assert.equal(byCve.nodes.filter(n => n.kind === 'cve').length, 4)
  assert(!byCve.nodes.some(n => n.kind === 'software'))
})

test('addresses and external names form adjacent runs, including IPv6 and a new peer, without moving existing nodes', () => {
  const head: GraphNode = { id: 'rule', title: 'NAT', kind: 'nat' }
  const child = (id: string, title: string, kind: GraphNode['kind']): GraphNode => ({ id, title, kind })
  const nodes = [head, child('a','192.0.2.1','entry'), child('one','one.example.test','entry'),
    child('b','2001:db8::1','endpoint'), child('two','two.example.test','entry'), child('local','local.example.test','host')]
  const link = (from: string, to: string) => ({ id: from + to, from, to, kind: 'radar', label: '', evidence: [] })
  const graph: Graph = { rootId: head.id, nodes, edges: nodes.slice(1).map(n => link(head.id, n.id)), limited: false, blockedCategories: [], sourceTruncated: [] }
  const positions = layoutGraph(graph)
  assert.equal(Math.abs(positions.a.y - positions.b.y), 112)
  assert.equal(Math.abs(positions.one.y - positions.two.y), 112)
  assert(Math.max(positions.a.y,positions.b.y) < Math.min(positions.one.y,positions.two.y))
  const dragged = { ...positions, local: { x: positions.local.x + 37, y: positions.local.y - 11 } }
  const cycle = { ...graph, edges: [...graph.edges, link('a',head.id), link('local','two')] }
  assert.deepEqual(layoutGraph(cycle, undefined, dragged), dragged)
  const next = { ...cycle, nodes: [...nodes, child('c','192.0.2.9','entry')], edges: [...cycle.edges, link(head.id,'c')] }
  const placed = layoutGraph(next, undefined, dragged)
  for (const n of nodes) assert.deepEqual(placed[n.id], dragged[n.id])
  assert.equal(placed.c.x, placed.a.x)
  assert.equal(Math.min(Math.abs(placed.c.y-placed.a.y), Math.abs(placed.c.y-placed.b.y)),112)
  assert.deepEqual(layoutGraph(next, undefined, layoutGraph(graph, undefined, placed)), placed)
  const shared = { ...graph, edges: [link('rule','a'), link('rule','b'), link('a','one'), link('b','one'), link('a','two')] }
  const folded = collapseRoutes(shared, new Set(['a']))
  assert(folded.nodes.some(n => n.id === 'a') && folded.nodes.some(n => n.id === 'one'))
  assert(!folded.nodes.some(n => n.id === 'two'))
})
test('leaf evidence is scoped by owner and observations are not relationships', () => {
  const leaf={...row(group),target:null}
  const a=dossier(user,[section('ad_policies',[leaf]),section('observations',[row(host)])])
  const b=dossier(host,[section('ad_policies',[leaf])])
  assert.equal(connections(a).length,1);assert.notEqual(connections(a)[0].node.id,connections(b)[0].node.id)
})
test('source and type filters apply to collapsed categories and preserve root', () => {
  const graph=buildGraph(user.id,cache,initialState(user.id))
  const filtered=filterGraph(graph,new Set(['host','user','group']),new Set(['KSC']))
  assert.deepEqual(filtered.nodes.map(n=>n.id),[user.id,categoryId(user.id,'hosts')])
  assert.equal(filterGraph(graph,new Set(),new Set()).nodes.length,1)
})
test('large category is blocked explicitly, never silently cut to a partial list', () => {
  const a=dossier(user,[section('groups',Array.from({length:MAX_NODES},(_,i)=>row(entity(`group:${i}`))),true)])
  const state=initialState(user.id);state.expanded[categoryId(user.id,'groups')]=true
  const graph=buildGraph(user.id,{[user.id]:a},state)
  assert(graph.limited);assert.equal(graph.nodes.filter(n=>n.kind==='group').length,0)
  assert(graph.blockedCategories.includes(categoryId(user.id,'groups')));assert(graph.sourceTruncated.includes(user.id))
  assert.equal(graph.nodes[1].category?.count,MAX_NODES)
})
test('cycles terminate and every visible node gets a distinct finite position', () => {
  const a=dossier(user,[section('groups',[row(group)])]),b=dossier(group,[section('members',[row(user)])])
  const state=initialState(user.id)
  for(const id of [categoryId(user.id,'groups'),group.id,categoryId(group.id,'members')])state.expanded[id]=true
  const graph=buildGraph(user.id,{[user.id]:a,[group.id]:b},state),positions=layoutGraph(graph)
  assert.equal(graph.nodes.length,4);assert.equal(new Set(Object.values(positions).map(p=>`${p.x}:${p.y}`)).size,4)
  assert(Object.values(positions).every(p=>Number.isFinite(p.x)&&Number.isFinite(p.y)))
})

test('a single search result can be revealed after an oversized category was blocked', () => {
  const a=dossier(user,[section('groups',Array.from({length:MAX_NODES},(_,i)=>row(entity(`group:${i}`,`Department ${i}`))))])
  const cache={ [user.id]:a },state=initialState(user.id);state.expanded[categoryId(user.id,'groups')]=true
  const hit=searchGraph(user.id,cache,'Department 499')[0]
  const graph=buildGraph(user.id,cache,revealHit(state,hit,buildGraph(user.id,cache,state).blockedCategories))
  assert(graph.nodes.some(n=>n.id==='group:499'));assert(!graph.limited)
  assert.equal(graph.nodes.filter(n=>n.kind==='group').length,1)
})
test('layout of all fifty groups has no overlapping coordinates', () => {
  const state=initialState(user.id);state.expanded[categoryId(user.id,'groups')]=true
  const graph=buildGraph(user.id,cache,state),positions=layoutGraph(graph)
  assert.equal(Object.keys(positions).length,graph.nodes.length)
  assert.equal(new Set(Object.values(positions).map(p=>`${p.x}:${p.y}`)).size,graph.nodes.length)
})


test('a wider canvas spreads graph columns without stretching rows or changing their order', () => {
  const state = initialState(user.id)
  state.expanded[categoryId(user.id, 'groups')] = true
  const graph = buildGraph(user.id, cache, state)
  const wide = layoutGraph(graph, { width: 1800, height: 800 })
  const narrow = layoutGraph(graph, { width: 700, height: 800 })
  const category = categoryId(user.id, 'groups')
  assert(wide[category].x > narrow[category].x)
  assert(graph.nodes.every(n => wide[n.id].y === narrow[n.id].y))
})

test('layout grows left to right in aligned levels without wrapping fifty groups left', () => {
  const state=initialState(user.id)
  state.expanded[categoryId(user.id,'groups')]=true
  const graph=buildGraph(user.id,cache,state), positions=layoutGraph(graph)
  assert.deepEqual(positions[user.id],{x:0,y:0})
  const categories=graph.nodes.filter(n=>n.kind==='category')
  assert(categories.every(n=>positions[n.id].x>0))
  assert.equal(new Set(categories.map(n=>positions[n.id].x)).size,1)
  const groups=graph.nodes.filter(n=>n.kind==='group')
  assert.equal(new Set(groups.map(n=>positions[n.id].x)).size,1)
  assert(groups.every(n=>positions[n.id].x>positions[categoryId(user.id,'groups')].x))
})


test('full Radar slice appears immediately, with direction, connected hosts and source filters', () => {
  const edgeHost = entity('host:2', 'edge.example')
  const rows = [
    { ...row(host), id: 'public', title: '198.51.100.1', kind: 'entry' as const, target: null, source: 'Радар' },
    { ...row(host), id: 'nat', title: 'FW-01', kind: 'nat' as const, target: null, source: 'Радар' },
    { ...row(edgeHost), id: 'proxy', title: 'reverse proxy', kind: 'proxy' as const, source: 'Радар' },
    { ...row(host), id: 'end', title: 'application', kind: 'endpoint' as const, source: 'Радар' },
  ]
  const base: Dossier = { ...dossier(host, [section('external_access', [rows[1]])]),
    external_access: { nodes: rows, anchors: ['end'], edges: [
      {source:'public', target:'nat', label:'TCP 443'}, {source:'nat', target:'proxy', label:'NAT'},
      {source:'proxy', target:'end', label:'/app'}] } }
  const all = { [host.id]: base, [edgeHost.id]: dossier(edgeHost, [section('users', [row(user)])]) }
  const state = initialState(host.id), graph = buildGraph(host.id, all, state)
  assert.equal(graph.nodes.length, 6)
  assert(!graph.nodes.some(n => n.kind === 'category'))
  const positions = layoutGraph(graph)
  for (const edge of graph.edges) assert(positions[edge.from].x < positions[edge.to].x)
  const hidden = collapseNode(state, graph.nodes.find(n => n.id === 'proxy')!, host.id)
  const result = searchGraph(host.id, all, 'reverse proxy')[0]
  assert(buildGraph(host.id, all, revealHit(hidden, result)).nodes.some(n => n.id === 'proxy'))
  const match = searchGraph(host.id, all, 'Alice')[0]
  assert(buildGraph(host.id, all, revealHit(hidden, match)).nodes.some(n => n.id === user.id))
  assert.equal(filterGraph(graph, new Set(['entry','nat','proxy','endpoint','host']), new Set(['AD'])).nodes.length, 1)
})

test('the interactive expansion budget never cuts already collected external routes', () => {
  const nodes = Array.from({length:MAX_NODES+11}, (_, i) => ({
    ...row(host), id:`entry-${i}`, title:`entry-${i}`, kind:'entry' as const, source:'Радар'
  }))
  const base: Dossier = {...dossier(host,[]), external_access:{nodes, edges:[], anchors:nodes.map(n=>n.id)}}
  const graph = buildGraph(host.id, {[host.id]:base}, initialState(host.id))
  assert.equal(graph.nodes.length, nodes.length+1)
  assert.equal(graph.limited,false)
})
