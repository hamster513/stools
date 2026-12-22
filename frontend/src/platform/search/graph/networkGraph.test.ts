import assert from 'node:assert/strict'
import { test } from 'node:test'
import { layoutGraph, type Edge, type Graph, type GraphNode } from './model.ts'
import { highlightedPath, networkView, routeCurve } from './networkGraph.ts'

const node = (id: string, kind: GraphNode['kind']): GraphNode => ({ id, kind, title: id })
const link = (from: string, to: string, reference = false): Edge =>
  ({ id: from + '/' + to, from, to, reference, kind: 'radar', label: '', evidence: [] })
function rule(id: string, device = 1, number = id): GraphNode {
  return { ...node(id, 'nat'), title: 'edge', row: { id, title: 'edge', href: '/radar/paths/' + device + '/1',
    observed_at: null, reason: '', date_label: '', source: 'Радар', facts: [{ label: 'Правило', value: number }] } }
}
function graph(nodes: GraphNode[], edges: Edge[]): Graph {
  return { rootId: 'host', nodes: [node('host', 'host'), ...nodes], edges, blockedCategories: [], limited: false, sourceTruncated: [] }
}

test('циклы не сбрасывают путь до сервера и категории досье в одну колонку', () => {
  const nodes = [node('VM', 'category'), node('KSC', 'category')]
  const edges = ['VM', 'KSC'].map(id => ({ ...link('host', id), kind: 'category' }))
  for (const id of ['1', '2', '3']) {
    nodes.push(node('ip' + id, 'entry'), rule('nat' + id), node('lan' + id, 'endpoint'),
      node('nginx' + id, 'proxy'), node('app' + id, 'endpoint'), node('back' + id, 'nat'))
    edges.push(link('ip' + id, 'nat' + id), link('nat' + id, 'lan' + id), link('lan' + id, 'nginx' + id),
      link('nginx' + id, 'app' + id), link('app' + id, 'host'), link('lan' + id, 'back' + id, true), link('back' + id, 'ip' + id, true))
  }
  const visible = networkView(graph(nodes, edges), new Set(), null)
  const points = layoutGraph(visible, { width: 2080, height: 1000 })
  const sequence = ['ip1', 'firewall:1', 'nat1', 'lan1', 'nginx1', 'app1', 'host', 'VM']
  for (const [i, id] of sequence.slice(1).entries()) {
    const gap = points[id].x - points[sequence[i]].x
    assert(gap >= 210 && gap <= 280, id)
  }
  assert.equal(points.VM.x, points.KSC.x)
  assert.equal(new Set(Object.values(points).map(p => [p.x, p.y].join())).size, nodes.length + 2)
  const back = routeCurve(points.back1, points.ip1, 0, false, 500)
  assert.match(back.path, /Q/)
  assert(back.labelY > 500)
})

test('подсветка проходит по исходным связям, общий firewall не смешивает две публикации', () => {
  const raw = graph([node('a', 'entry'), node('b', 'entry'), rule('1'), rule('2'), node('other', 'host'),
    node('ref', 'nat'), node('KSC', 'category')], [link('a','1'), link('b','2'), link('1','host'), link('2','other'),
    link('host','ref',true), link('ref','a',true), { ...link('host','KSC'), kind: 'category' }])
  const view = networkView(raw, new Set(), null)
  const walls = view.nodes.filter(n => n.kind === 'firewall')
  assert.equal(walls.length, 1)
  const path = highlightedPath(raw, rule('1'))
  assert.deepEqual([...path.nodes].sort(), ['1','a','host'])
  assert.deepEqual([...path.edges].sort(), ['1/host','a/1'])
  assert.equal(view.edges.filter(e => (e.originals ?? [e.id]).some(id => path.edges.has(id))).length, 3)
  assert(highlightedPath(raw, walls[0]).nodes.has('other'))
  assert(!highlightedPath(raw, walls[0]).nodes.has('KSC'))
})

test('повторы правила объединяются только внутри устройства, все основания доступны', () => {
  const raw = graph([node('a', 'entry'), rule('1'), rule('copy', 1, '1'), rule('separate', 2, '1')],
    ['1','copy','separate'].flatMap(id => [link('a', id), link(id, 'host')]))
  const compact = networkView(raw, new Set(), null)
  assert.equal(compact.nodes.filter(n => n.kind === 'firewall').length, 2)
  const group = compact.nodes.find(n => n.bundle)!
  assert.deepEqual(group.bundle?.map(n => n.id), ['1','copy'])
  assert.equal(compact.edges.find(e => e.from === group.id)?.originals?.length, 2)
  assert(compact.nodes.some(n => n.id === 'separate'))
  assert(networkView(raw, new Set([group.id]), null).nodes.some(n => n.id === 'copy'))
  assert(networkView(raw, new Set(), 'copy').nodes.some(n => n.id === 'copy'))
})

test('длинный список сворачивается со счётчиком, раскрытие и поиск сохраняют все связи', () => {
  const ips = Array.from({length: 50}, (_, i) => node('ip' + i, 'entry'))
  const raw = graph(ips, ips.map(n => link(n.id, 'host')))
  const compact = networkView(raw, new Set(), null)
  const group = compact.nodes.find(n => n.bundle)!
  assert.equal(group.bundle?.length, 50)
  assert.equal(compact.edges.length, 1)
  for (const view of [networkView(raw, new Set([group.id]), null), networkView(raw, new Set(), 'ip42')]) {
    assert.equal(view.nodes.length, 51)
    assert.equal(view.edges.length, 50)
  }
})

test('цепочка nginx с возвратом и изолированный цикл получают конечные координаты', () => {
  const raw = graph(['a','b','c','d'].map(id => node(id, 'proxy')),
    [link('a','b'), link('b','a'), link('b','host'), link('c','d'), link('d','c')])
  const points = layoutGraph(raw)
  assert(points.a.x < points.b.x && points.b.x < points.host.x)
  assert(points.c.x < points.d.x)
  assert.equal(new Set(Object.values(points).map(p => [p.x,p.y].join())).size, 5)
})
