import type { Edge, Graph, GraphNode, Point } from './model.ts'
import { uniqueServices } from './networkServices.ts'

const stages = ['sensor', 'entry', 'firewall', 'nat', 'inside', 'proxy', 'endpoint', 'host'] as const
type Stage = typeof stages[number]
const groups: Record<Stage, string> = {
  sensor: 'Наблюдения', entry: 'Внешние адреса', firewall: 'Firewall', nat: 'Правила NAT',
  inside: 'Внутренние адреса', proxy: 'Прокси nginx', endpoint: 'Назначения', host: 'Серверы',
}
const fact = (node: GraphNode, label: string) => node.row?.facts.find(f => f.label === label)?.value
const device = (node: GraphNode) => node.row?.href.match(/^\/radar\/(?:paths\/|nettrace\?device=)(\d+)(?:[/?&]|$)/)?.[1]

export function ruleLabel(node: GraphNode) {
  const role = fact(node, 'Роль')
  return role ? 'NAT · ' + role.toLowerCase() : 'Правило NAT'
}

// Use the role in the publication, even if the same IP also occurs in a reverse rule.
function networkStages(graph: Graph) {
  const nodes = new Map(graph.nodes.map(n => [n.id, n]))
  const network = new Set<string>(), inside = new Set<string>(), publishing = new Set<string>()
  for (const edge of graph.edges) {
    if (edge.kind !== 'radar') continue
    network.add(edge.from); network.add(edge.to)
    const source = nodes.get(edge.from)
    const target = nodes.get(edge.to)
    if (target?.kind === 'firewall' || target?.kind === 'nat' && !fact(target, 'Роль')) publishing.add(edge.from)
    if (source?.kind === 'nat' && !edge.reference && !fact(source, 'Роль')) inside.add(edge.to)
  }
  const result = new Map<string, Stage>()
  for (const node of graph.nodes) {
    if (!network.has(node.id)) continue
    const role = node.bundle?.[0] ?? node
    const has = (kind: string) => role.kind === kind || role.roles?.some(r => r.kind === kind)
    const stage = node.kind === 'firewall' ? 'firewall' : has('sensor') ? 'sensor' : has('entry') && (!inside.has(node.id) || publishing.has(node.id)) ? 'entry'
      : has('nat') ? 'nat' : has('proxy') ? 'proxy' : inside.has(node.id) ? 'inside'
      : node.kind === 'host' ? 'host' : 'endpoint'
    result.set(node.id, stage)
  }
  return result
}

export function networkHeadings(graph: Graph, points: Record<string, Point>) {
  const stages = networkStages(graph)
  const columns = new Map<number, Set<string>>()
  const counts = new Map<number, number>()
  let y = Infinity
  if (stages.size) for (const node of graph.nodes) {
    const point = points[node.id]
    const role = stages.get(node.id)
    counts.set(point.x, (counts.get(point.x) ?? 0) + 1)
    if (!columns.has(point.x)) columns.set(point.x, new Set())
    columns.get(point.x)!.add(role ? groups[role] : 'Досье')
    y = Math.min(y, point.y)
  }
  const headers: { x: number; y: number; label: string }[] = []
  // Prefer the original column when a single node has been dragged a few pixels.
  for (const [x, labels] of [...columns].sort(([a], [b]) => counts.get(b)! - counts.get(a)!)) {
    if (headers.some(header => Math.abs(header.x - x) < 198)) continue
    headers.push({ x, y: y - 78, label: [...labels].join(' · ') })
  }
  return headers
}

// Within a stage, follow chains of proxies from their entrances. A cycle without
// an entrance gets a local starting point, never a shared column of lost nodes.
export function networkLevels(graph: Graph, outgoing: Map<string, string[]>) {
  const roles = networkStages(graph)
  const depth = new Map<string, number>()
  if (!roles.size) return depth
  const inbound = new Set<string>(), entrances = new Set<string>()
  for (const edge of graph.edges) {
    if (edge.kind !== 'radar') continue
    if (roles.get(edge.from) === roles.get(edge.to)) inbound.add(edge.to)
    else if (stages.indexOf(roles.get(edge.from)!) < stages.indexOf(roles.get(edge.to)!)) entrances.add(edge.to)
  }
  let column = 0
  for (const stage of stages) {
    const ids = [...roles].filter(([, role]) => role === stage).map(([id]) => id)
    if (!ids.length) continue
    let last = column
    function visit(queue: string[]) {
      for (const id of queue) depth.set(id, column)
      for (let i = 0; i < queue.length; i++) {
        const id = queue[i], nextLevel = depth.get(id)! + 1
        for (const next of outgoing.get(id) ?? []) {
          if (roles.get(next) !== stage || depth.has(next)) continue
          depth.set(next, nextLevel); last = Math.max(last, nextLevel); queue.push(next)
        }
      }
    }
    visit(ids.filter(id => !inbound.has(id) || entrances.has(id)))
    for (const id of ids) if (!depth.has(id)) visit([id])
    column = last + 1
  }
  return depth
}

// Walk each direction separately on original edges. A shared firewall or a
// visual group must never turn two independent NAT rules into a new route.
export function highlightedPath(graph: Graph, selected: GraphNode) {
  const seeds = selected.kind === 'firewall' ? selected.roles!.map(n => n.id) : [selected.id]
  const nodes = new Set(seeds), edges = new Set<string>()
  const traffic = selected.kind === 'firewall' || graph.edges.some(e => e.kind === 'radar' &&
    (e.from === selected.id || e.to === selected.id))
  const reference = selected.kind === 'nat' && !!fact(selected, 'Роль')
  for (const forward of [true, false]) {
    const byId = new Map<string, Edge[]>()
    for (const edge of graph.edges) {
      if (traffic && edge.kind !== 'radar') continue
      if (edge.kind === 'radar' && !!edge.reference !== reference && !(edge.reference && (edge.from === selected.id || edge.to === selected.id))) continue
      const key = forward ? edge.from : edge.to
      const list = byId.get(key) ?? []
      list.push(edge); byId.set(key, list)
    }
    const seen = new Set(seeds)
    for (const id of seen) for (const edge of byId.get(id) ?? []) {
      const next = forward ? edge.to : edge.from
      nodes.add(next); edges.add(edge.id)
      if (!edge.reference || reference) seen.add(next)
    }
  }
  return { nodes, edges }
}

export function networkView(graph: Graph, opened: ReadonlySet<string>, selected: string | null) {
  const stages = networkStages(graph)
  if (!stages.size) return graph
  const original = new Map(graph.nodes.map(node => [node.id, node]))
  const nodes = new Map(original)
  const firewalls = new Map<string, GraphNode>(), buckets = new Map<string, GraphNode[]>()
  const byRule = new Map<string, GraphNode[]>()
  const expanded = new Set(graph.edges.filter(e => e.kind === 'category').map(e => e.from))
  const mentioned = new Set(graph.edges.filter(e => e.reference).flatMap(e => [e.from, e.to]))
  for (const e of graph.edges) if (!e.reference && e.kind === 'radar' && !original.get(e.to)?.entity) {
    mentioned.delete(e.from); mentioned.delete(e.to)
  }
  function collect(map: Map<string, GraphNode[]>, key: string, node: GraphNode) {
    const members = map.get(key) ?? []
    members.push(node); map.set(key, members)
  }
  for (const node of graph.nodes) {
    const stage = stages.get(node.id)
    if (!stage || node.id === graph.rootId || expanded.has(node.id)) continue
    const fw = stage === 'nat' ? device(node) : undefined
    const role = fact(node, 'Роль')
    if (fw && !role) {
      const id = 'firewall:' + fw
      const firewall: GraphNode = firewalls.get(id) ?? { id, kind: 'firewall', title: node.title, roles: [] }
      firewall.roles!.push(node)
      firewalls.set(id, firewall)
    }
    const key = JSON.stringify([stage, fw, role, mentioned.has(node.id)])
    collect(buckets, key, node)
    const rule = fact(node, 'Правило')
    if (fw && rule) collect(byRule, JSON.stringify([key, rule]), node)
  }
  const aliases = new Map<string, string>()
  function bundle(key: string, members: GraphNode[], title: string) {
    const id = 'bundle:' + key
    if (opened.has(id) || members.some(n => n.id === selected || aliases.has(n.id))) return
    const first = members[0]
    nodes.set(id, { id, kind: first.kind, title, bundle: members })
    for (const member of members) {
      aliases.set(member.id, id)
      nodes.delete(member.id)
    }
  }
  for (const [key, list] of buckets) if (list.length > 5) {
    const first = list[0], role = fact(first, 'Роль')
    bundle(key, list, role ? 'NAT · ' + role.toLowerCase() : mentioned.has(first.id) ? 'Адреса в правилах' : groups[stages.get(first.id)!])
  }
  for (const [key, list] of byRule) if (list.length > 1) bundle(key, list, ruleLabel(list[0]))
  const edges = new Map<string, Edge[]>()
  const append = (edge: Edge, from: string, to: string) => {
    from = aliases.get(from) ?? from
    to = aliases.get(to) ?? to
    if (from === to && edge.from !== edge.to) return
    const key = from === edge.from && to === edge.to ? edge.id : JSON.stringify(['display', from, to, edge.reference])
    const list = edges.get(key) ?? []
    list.push({ ...edge, from, to, relation: { from, to } })
    edges.set(key, list)
  }
  for (const edge of graph.edges) {
    if (edge.kind !== 'radar') { edges.set(edge.id, [edge]); continue }
    const end = original.get(edge.to)
    const fw = end?.kind === 'nat' && !fact(end, 'Роль') && firewalls.get('firewall:' + device(end))
    if (fw && stages.get(edge.from) === 'entry') {
      nodes.set(fw.id, fw)
      append(edge, edge.from, fw.id)
      append({ ...edge, label: 'Правило NAT', services: [], steps: [] }, fw.id, edge.to)
    } else append(edge, edge.from, edge.to)
  }
  const displayed = [...edges].map(([id, list]) => {
    const first = list[0]
    if (first.id === id) return first
    return { ...first, id, originals: list.map(e => e.id), label: list.length === 1 ? first.label : 'Связей: ' + list.length,
      services: uniqueServices(list.flatMap(e => e.services ?? [])), steps: list.flatMap(e => e.steps ?? []),
      evidence: list.flatMap(e => e.evidence) }
  })
  return { ...graph, nodes: [...nodes.values()], edges: displayed }
}

export function routeCurve(a: Point, b: Point, offset: number, loop: boolean, bottom: number) {
  const dx = b.x - a.x, dy = b.y - a.y
  const mx = (a.x + b.x) / 2, my = (a.y + b.y) / 2
  if (loop) return { path: `M${a.x - 19} ${a.y - 20} c-50 ${-54 - offset}, 88 ${-54 - offset}, 40 0`, labelX: a.x, labelY: a.y - 70 - offset }
  if (dx < -1) {
    const start = `M${a.x - 31} ${a.y}`, end = `${b.x + 31} ${b.y}`
    if (dx > -320) {
      const arc = Math.abs(dy) < 70 ? 72 + offset : offset
      return { path: `${start} C${a.x - 154} ${a.y - arc}, ${b.x + 154} ${b.y - arc}, ${end}`,
        labelX: mx, labelY: my - arc * .75 - 6 }
    }
    const y = bottom + 112 + offset, left = b.x + 106, right = a.x - 106
    return { path: `${start} Q${right} ${a.y} ${right} ${a.y + 44} V${y - 24} q0 24 -24 24 H${left + 24} q-24 0 -24 -24 V${b.y + 44} Q${left} ${b.y} ${end}`,
      labelX: mx, labelY: y - 6 }
  }
  if (dx < 1) {
    const side = dy > 0 ? 1 : -1, x = a.x + side * 31, bend = side * (106 + offset)
    return { path: `M${x} ${a.y} c${bend} 0 ${bend} ${dy} 0 ${dy}`, labelX: x + bend * .75, labelY: my - 5 }
  }
  const distance = Math.hypot(dx, dy), trim = Math.min(31 / distance, .43)
  const x1 = a.x + dx * trim, y1 = a.y + dy * trim, x2 = b.x - dx * trim, y2 = b.y - dy * trim
  const bend = (x2 - x1) * .44, cx = -dy / distance * offset, cy = dx / distance * offset
  return { path: `M${x1} ${y1} C${x1 + bend + cx} ${y1 + cy}, ${x2 - bend + cx} ${y2 + cy}, ${x2} ${y2}`,
    labelX: mx + cx * .75, labelY: my + cy * .75 - 6 }
}
