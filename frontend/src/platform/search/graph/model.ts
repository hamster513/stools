import type { Dossier, Entity, NetworkService, Row } from '../api.ts'
import { matchesRow, matchesEntity } from '../searchText.ts'
import { SECTION_KINDS } from '../sectionKinds.ts'
import { uniqueServices } from './networkServices.ts'
import { singleIp } from './dossierLink.ts'

export const MAX_NODES = 500
export const MAX_EDGES = 1500
export const KIND_LABELS = { host: 'Хосты', user: 'Пользователи', group: 'Группы', policy: 'Политики', cve: 'Уязвимости', software: 'Уязвимое ПО', evidence: 'Другие сведения', entry: 'Внешние адреса', nat: 'Правила NAT', proxy: 'Прокси', endpoint: 'Назначения', sensor: 'Наблюдения ScanFactory' }
export type ObjectKind = keyof typeof KIND_LABELS
export type NodeKind = ObjectKind | 'category'
export interface Category { ownerId: string; sectionId: string; count: number; total: number; visible: number; hasMore: boolean; objectKind: ObjectKind; findingCount?: number }
export interface GraphNode { id: string; title: string; kind: NodeKind; entity?: Entity; row?: Row; category?: Category; roles?: GraphNode[]; internalSteps?: RouteStep[] }
export interface Evidence extends Row { note: string; context: string; nodeId?: string; objectKind?: ObjectKind }
export interface RouteStep { from: string; to: string; label: string; services?: NetworkService[] }
export interface Edge { id: string; from: string; to: string; kind: string; label: string; evidence: Evidence[]; services?: NetworkService[]; steps?: RouteStep[]; relation?: { from: string; to: string } }
export interface Graph { rootId: string; nodes: GraphNode[]; edges: Edge[]; limited: boolean; blockedCategories: string[]; sourceTruncated: string[] }
export interface Point { x: number; y: number }
export type FindingMode = 'cve' | 'software'
export interface GraphState { expanded: Record<string, boolean>; revealed: Record<string, string[]>; findingModes: Record<string, FindingMode> }
export interface SearchHit { node: GraphNode; path: { ownerId: string; categoryId: string; targetId: string; mode?: FindingMode }[]; network?: string[]; context: string }
export const sources = (source: string) => source.split(',').map(s => s.trim()).filter(Boolean)
export const categoryId = (ownerId: string, sectionId: string) => JSON.stringify(['category', ownerId, sectionId])
export const initialState = (rootId: string): GraphState => ({ expanded: { [rootId]: true }, revealed: {}, findingModes: {} })
const entityNode = (entity: Entity): GraphNode => ({ ...entity, entity })

function graphSections(dossier: Dossier) {
  return dossier.sections.map(section => {
    if (section.id !== 'vulnerabilities') return section
    // VM returns host–CVE pairs by descending risk and counts both top levels before pagination.
    const count = section.high_risk_count ?? 0
    return { ...section, title: 'Критические и высокие уязвимости',
      items: section.items.slice(0, count), has_more: count > section.items.length }
  })
}

export function connections(dossier: Dossier, sections = graphSections(dossier)) {
  const root = dossier.entity
  const queues = sections.filter(s => s.id !== 'observations' && s.id !== 'external_access').map(section => section.items.map(row => {
    const node: GraphNode = row.target ? entityNode(row.target) : {
      id: JSON.stringify(['evidence', root.id, section.id, row.id]), title: row.title, row,
      kind: section.id === 'vulnerabilities' ? 'cve' : ['ad_policies', 'antivirus'].includes(section.id) ? 'policy' : 'evidence',
    }
    let kind = section.id, label = section.title, from = root.id, to = node.id
    if (['groups', 'members'].includes(section.id)) {
      kind = 'membership'; label = (section.id === 'members' ? root.id : node.id).startsWith('kscgroup:') ? 'Группа KSC' : 'Членство в группе'
      if (section.id === 'members') { from = node.id; to = root.id }
    } else if (['users', 'hosts'].includes(section.id)) {
      kind = 'user_host'; label = 'Связь с хостом'
      if (section.id === 'users') { from = node.id; to = root.id }
    } else if (section.id === 'ad_policies') label = 'Область GPO'
    else if (section.id === 'antivirus') {
      if (node.entity?.id.startsWith('kscgroup:')) {
        label = root.kind === 'host' ? 'Группа KSC' : 'KSC связанного хоста'
        kind = root.kind === 'host' ? 'membership' : 'related_host_ksc'
      } else label = root.kind === 'user' ? 'KSC связанного хоста' : 'Политика / группа KSC'
    }
    else if (section.id === 'vulnerabilities') label = root.kind === 'host' ? 'Находка VM' : 'CVE связанного хоста'
    const edge: Edge = { id: JSON.stringify([kind, from, to]), from, to, kind, label, evidence: [{ ...row, note: section.note, context: root.title }] }
    return { node, edge, sectionId: section.id }
  }))
  // Interleave sections so large membership lists cannot hide all other relationships.
  return Array.from({ length: Math.max(0, ...queues.map(q => q.length)) }, (_, i) => queues.flatMap(q => q[i] ? [q[i]] : [])).flat()
}

type Connection = ReturnType<typeof connections>[number]

function bySoftware(item: Connection, section: Dossier['sections'][number], owner: Entity): Connection[] {
  const finding = item.edge.evidence[0]
  const match = section.software_by_finding?.[finding.id]
  const host = match?.host_key ?? (owner.kind === 'host' ? owner.id : 'vm:' + finding.id.split(':')[0])
  const products = Object.entries(match?.products ?? {})
  const names: [string | null, string[]][] = products.length ? products : [[null, []]]
  return names.map(([name, origins]) => {
    const id = JSON.stringify(['software', host, name?.toLowerCase() ?? null])
    const title = name ?? 'ПО не определено'
    const row: Row = { ...finding, id, title, href: '', target: null, facts: [] }
    const evidence = { ...finding, source: origins.length ? origins.join(', ') : finding.source }
    return { sectionId: section.id, node: { id, title, kind: 'software', row },
      edge: { ...item.edge, id, to: id, label: 'Уязвимое ПО на хосте', evidence: [evidence] } }
  })
}

export function categories(dossier: Dossier, sections = graphSections(dossier), mode: FindingMode = 'cve') {
  const all = connections(dossier, sections)
  return sections.filter(s => s.id !== 'observations' && s.id !== 'external_access' && s.items.length).map(section => {
    const unique = new Map<string, typeof all[number]>()
    const software = section.id === 'vulnerabilities' && mode === 'software'
    const members = all.filter(c => c.sectionId === section.id)
    for (const item of software ? members.flatMap(c => bySoftware(c, section, dossier.entity)) : members) {
      const previous = unique.get(item.node.id)
      if (previous) previous.edge.evidence.push(...item.edge.evidence)
      else unique.set(item.node.id, item)
    }
    const items = [...unique.values()]
    const node: GraphNode = {
      id: categoryId(dossier.entity.id, section.id), title: section.title, kind: 'category',
      category: { ownerId: dossier.entity.id, sectionId: section.id, count: items.length, total: items.length, visible: 0, hasMore: section.has_more, objectKind: software ? 'software' : SECTION_KINDS[section.id] ?? 'evidence' },
    }
    return { node, items }
  })
}

// Router, listener and endpoint objects retain their individual identities and evidence.
function exposureRelations(dossier: Dossier) {
  const nodes = new Map<string, GraphNode>()
  const edges = new Map<string, Edge>()
  const links = dossier.external_access
  if (!links) return { nodes, edges }
  const rows = new Map(links.nodes.map(n => [n.id, n]))
  const anchors = new Set(links.anchors)
  const note = dossier.sections.find(s => s.id === 'external_access')?.note ?? ''
  function link(from: string, to: string, label: string, row: Row, services?: NetworkService[]) {
    const id = JSON.stringify(['radar', from, to, label])
    edges.set(id, { id, from, to, label, services, kind: 'radar', relation: { from, to },
      evidence: [{ ...row, note, context: dossier.entity.title }] })
  }
  for (const row of links.nodes) {
    nodes.set(row.id, { id: row.id, kind: row.kind, title: row.title, row })
    if (row.target) {
      nodes.set(row.target.id, entityNode(row.target))
      link(row.id, row.target.id, 'Хост в Assets', row)
    }
    if (anchors.has(row.id) && row.target?.id !== dossier.entity.id)
      link(row.id, dossier.entity.id, 'Совпадение имени или адреса', row)
  }
  for (const edge of links.edges) {
    const start = rows.get(edge.source), row = start?.kind === 'sensor' ? start : rows.get(edge.target)
    if (row && start) link(edge.source, edge.target, edge.label, row,
      edge.services && edge.services.length > 1 ? uniqueServices(edge.services) : edge.services)
  }
  return { nodes, edges }
}

export function buildGraph(rootId: string, dossiers: Record<string, Dossier>, state: GraphState): Graph {
  const root = dossiers[rootId]
  const graph: Graph = { rootId, nodes: [], edges: [], limited: false, blockedCategories: [], sourceTruncated: [] }
  if (!root) return graph
  const nodes = new Map<string, GraphNode>([[rootId, entityNode(root.entity)]])
  const edges = new Map<string, Edge>(), visited = new Set<string>(), queue = [rootId]
  if (state.expanded[rootId] && root.external_access) {
    const exposure = exposureRelations(root)
    for (const [id, node] of exposure.nodes) {
      nodes.set(id, node)
      if (node.entity && id !== rootId) queue.push(id)
    }
    for (const [id, edge] of exposure.edges) {
      if (nodes.has(edge.from) && nodes.has(edge.to)) edges.set(id, edge)
    }
  }
  // The exploration budget applies to additions. The collected Radar slice is atomic.
  const nodeBudget = MAX_NODES + nodes.size - 1, edgeBudget = MAX_EDGES + edges.size
  for (let cursor = 0; cursor < queue.length; cursor++) {
    const id = queue[cursor]
    if (visited.has(id)) continue
    visited.add(id)
    const dossier = dossiers[id]
    if (!dossier) continue
    const sections = graphSections(dossier)
    if (sections.some(s => s.id !== 'observations' && s.has_more)) graph.sourceTruncated.push(id)
    if (!state.expanded[id]) continue
    for (const { node: category, items } of categories(dossier, sections, state.findingModes[id])) {
      if (nodes.size >= nodeBudget || edges.size >= edgeBudget) { graph.limited = true; continue }
      nodes.set(category.id, category)
      edges.set(category.id, { id: category.id, from: id, to: category.id, kind: 'category', label: '', evidence: items.flatMap(item => item.edge.evidence.map(e => ({ ...e, nodeId: item.node.id, objectKind: item.node.kind as ObjectKind }))) })
      const selected = new Set(state.revealed[category.id] ?? [])
      const requested = items.filter(item => state.expanded[category.id] || selected.has(item.node.id))
      // A category is atomic: a displayed count must never disguise a silently truncated list.
      const needed = requested.filter(item => !nodes.has(item.node.id)).length
      if (nodes.size + needed > nodeBudget || edges.size + requested.length > edgeBudget) {
        graph.limited = true; graph.blockedCategories.push(category.id); continue
      }
      category.category!.visible = requested.length
      for (const { node, edge } of requested) {
        if (!nodes.has(node.id)) nodes.set(node.id, node)
        const edgeId = JSON.stringify([category.id, edge.id])
        edges.set(edgeId, { ...edge, id: edgeId, from: category.id, to: node.id, relation: { from: edge.from, to: edge.to }, evidence: edge.evidence.map(e => ({ ...e, nodeId: node.id, objectKind: node.kind as ObjectKind })) })
        if (node.entity && !visited.has(node.id)) queue.push(node.id)
      }
    }
  }
  return { ...graph, nodes: [...nodes.values()], edges: [...edges.values()] }
}

export function expandNode(state: GraphState, node: GraphNode, mode?: FindingMode): GraphState {
  const next = { ...state, expanded: { ...state.expanded, [node.id]: true } }
  if (!mode || node.category?.sectionId !== 'vulnerabilities') return next
  return { ...next, findingModes: { ...state.findingModes, [node.category.ownerId]: mode }, revealed: { ...state.revealed, [node.id]: [] } }
}
export function collapseNode(state: GraphState, node: GraphNode, rootId: string): GraphState {
  if (node.id === rootId) return { ...state, expanded: {}, revealed: {} }
  return { ...state, expanded: { ...state.expanded, [node.id]: false }, revealed: { ...state.revealed, [node.id]: [] } }
}
export function revealHit(state: GraphState, hit: SearchHit, blockedCategories: string[] = []): GraphState {
  const expanded = { ...state.expanded }, revealed = { ...state.revealed }, findingModes = { ...state.findingModes }
  if (hit.network?.length) expanded[hit.network[0]] = true
  for (const step of hit.path) {
    expanded[step.ownerId] = true
    if (blockedCategories.includes(step.categoryId)) expanded[step.categoryId] = false
    if (step.mode && (findingModes[step.ownerId] ?? 'cve') !== step.mode) {
      findingModes[step.ownerId] = step.mode
      revealed[step.categoryId] = []
    }
    revealed[step.categoryId] = [...new Set([...(revealed[step.categoryId] ?? []), step.targetId])]
  }
  if (hit.node.category) expanded[hit.node.category.ownerId] = true
  return { expanded, revealed, findingModes }
}

function adjacency(edges: Iterable<Edge>, both = false) {
  const links = new Map<string, string[]>()
  function add(from: string, to: string) {
    const list = links.get(from)
    if (list) list.push(to)
    else links.set(from, [to])
  }
  for (const edge of edges) {
    add(edge.from, edge.to)
    if (both) add(edge.to, edge.from)
  }
  return links
}

export function searchGraph(rootId: string, dossiers: Record<string, Dossier>, query: string): SearchHit[] {
  if (!query.trim() || !dossiers[rootId]) return []
  const result = new Map<string, SearchHit>(), visited = new Set<string>()
  const queue: { id: string; path: SearchHit['path']; network?: string[] }[] = [{ id: rootId, path: [] }]
  const root = dossiers[rootId].entity
  if (matchesEntity(root, query)) result.set(rootId, { node: entityNode(root), path: [], context: 'Начальный объект' })
  if (dossiers[rootId].external_access) {
    const exposure = exposureRelations(dossiers[rootId]), links = adjacency(exposure.edges.values(), true)
    const previous = new Map<string, string | null>([[rootId, null]]), order = [rootId]
    for (let i = 0; i < order.length; i++) {
      const current = order[i]
      for (const next of links.get(current) ?? []) if (!previous.has(next)) {
        previous.set(next, current); order.push(next)
      }
      const node = exposure.nodes.get(current)
      if (!node || current === rootId) continue
      const matches = node.row ? matchesRow(node.row, query) : !!node.entity && matchesEntity(node.entity, query)
      if (!matches && !dossiers[current]) continue
      const network: string[] = []
      for (let n: string | null = current; n !== null; n = previous.get(n) ?? null) network.push(n)
      network.reverse()
      if (matches) result.set(current, { node, path: [], network, context: 'Внешний доступ · Радар' })
      if (dossiers[current]) queue.push({ id: current, path: [], network })
    }
  }
  for (let i = 0; i < queue.length; i++) {
    const { id, path, network } = queue[i]
    if (visited.has(id)) continue
    visited.add(id)
    const dossier = dossiers[id]
    if (!dossier) continue
    const sections = graphSections(dossier)
    const branches = [...categories(dossier, sections), ...categories(dossier, sections.filter(s => s.id === 'vulnerabilities'), 'software')]
    for (const { node: category, items } of branches) {
      if (category.title.toLocaleLowerCase().includes(query.trim().toLocaleLowerCase())) result.set(category.id, { node: category, path, network, context: dossier.entity.title })
      for (const item of items) {
        const mode = item.node.kind === 'software' || item.node.kind === 'cve' ? item.node.kind : undefined
        const next = [...path, { ownerId: id, categoryId: category.id, targetId: item.node.id, mode }]
        const matches = item.node.kind === 'software' && item.node.row ? matchesRow(item.node.row, query) : item.edge.evidence.some(row => matchesRow(row, query))
        if (!result.has(item.node.id) && matches) result.set(item.node.id, { node: item.node, path: next, network, context: `${dossier.entity.title} · ${category.title}` })
        if (item.node.entity && !visited.has(item.node.id)) queue.push({ id: item.node.id, path: next, network })
      }
    }
  }
  return [...result.values()]
}

export function filterGraph(graph: Graph, kinds: Set<string>, enabledSources: Set<string>): Graph {
  const allowed = new Set(graph.nodes.filter(n => n.id === graph.rootId || n.category || kinds.has(n.kind)).map(n => n.id))
  const edges = graph.edges.filter(e => allowed.has(e.from) && allowed.has(e.to)).map(e => ({ ...e, evidence: e.evidence.filter(item => (!item.objectKind || kinds.has(item.objectKind)) && sources(item.source).some(s => enabledSources.has(s))) })).filter(e => e.evidence.length)
  const reachable = new Set([graph.rootId]), queue = [graph.rootId]
  const links = adjacency(edges, true)
  for (let i = 0; i < queue.length; i++) {
    for (const next of links.get(queue[i]) ?? []) {
      if (!reachable.has(next)) { reachable.add(next); queue.push(next) }
    }
  }
  const nodes = graph.nodes.filter(n => reachable.has(n.id)).map(n => {
    if (!n.category) return n
    const items = edges.find(e => e.id === n.id)?.evidence ?? []
    const findingCount = n.category.sectionId === 'vulnerabilities' ? new Set(items.map(e => e.id)).size : undefined
    return { ...n, category: { ...n.category, findingCount, count: new Set(items.map(e => e.nodeId)).size, visible: edges.filter(e => e.from === n.id).length } }
  })
  return { ...graph, nodes, edges: edges.filter(e => reachable.has(e.from) && reachable.has(e.to)) }
}

// Apply this to the chosen Radar projection, where a node can represent several listeners.
export function collapseRoutes(graph: Graph, folded: ReadonlySet<string>): Graph {
  if (!folded.size) return graph
  const edges = graph.edges.filter(e => e.kind !== 'radar' || !folded.has(e.from))
  if (edges.length === graph.edges.length) return graph
  const destinations = new Set(graph.edges.map(e => e.to))
  const starts = [graph.rootId, ...graph.nodes.filter(n => !destinations.has(n.id)).map(n => n.id)]
  function visit(id: string, links: Map<string, string[]>, seen: Set<string>) {
    if (seen.has(id)) return
    const queue = [id]
    seen.add(id)
    for (let i = 0; i < queue.length; i++) for (const next of links.get(queue[i]) ?? []) {
      if (!seen.has(next)) { seen.add(next); queue.push(next) }
    }
  }
  const original = adjacency(graph.edges), reached = new Set<string>()
  for (const id of starts) visit(id, original, reached)
  for (const node of graph.nodes) if (!reached.has(node.id)) {
    starts.push(node.id)
    visit(node.id, original, reached)
  }
  const visible = new Set<string>(), links = adjacency(edges)
  for (const id of starts) visit(id, links, visible)
  return { ...graph, nodes: graph.nodes.filter(n => visible.has(n.id)), edges: edges.filter(e => visible.has(e.from) && visible.has(e.to)) }
}

function layoutGroup(node: GraphNode) {
  if (node.category) return 'category:' + node.category.objectKind
  if (singleIp(node.title)) return 'address'
  const external = node.kind === 'entry' || node.roles?.some(role => role.kind === 'entry')
  if (external && /^[\p{L}\d_-]+(?:\.[\p{L}\d_-]+)+\.?$/u.test(node.title)) return 'external-name'
  return node.kind
}

export function layoutGraph(graph: Graph, viewport?: { width: number; height: number }, previous: Record<string, Point> = {}): Record<string, Point> {
  if (graph.nodes.every(n => previous[n.id])) return previous
  // Follow the exploration direction; cycles cannot move discovered nodes back a level.
  const outgoing = adjacency(graph.edges)
  const exposure = graph.edges.some(e => e.kind === 'radar')
  const indegree = new Map(graph.nodes.map(n => [n.id, 0]))
  for (const edge of graph.edges) indegree.set(edge.to, (indegree.get(edge.to) ?? 0) + 1)
  const starts = exposure ? graph.nodes.filter(n => !indegree.get(n.id)).map(n => n.id) : [graph.rootId]
  if (!starts.length) starts.push(graph.rootId)
  const depth = new Map(starts.map(id => [id, 0])), queue = [...starts]
  for (let index = 0; index < queue.length; index++) {
    const id = queue[index], level = depth.get(id)! + 1
    for (const next of outgoing.get(id) ?? []) {
      if (depth.has(next)) continue
      depth.set(next, level); queue.push(next)
    }
  }
  if (exposure) {
    // Longest upstream path in the acyclic portion; BFS levels also place cyclic proxy chains.
    const ready = [...starts]
    for (let i = 0; i < ready.length; i++) {
      const id = ready[i]
      for (const next of outgoing.get(id) ?? []) {
        depth.set(next, Math.max(depth.get(next) ?? 0, (depth.get(id) ?? 0) + 1))
        const remaining = (indegree.get(next) ?? 0) - 1
        indegree.set(next, remaining)
        if (!remaining) ready.push(next)
      }
    }
  }
  const levels: string[][] = []
  for (const [id, level] of depth) (levels[level] ??= []).push(id)
  const detached = graph.nodes.filter(node => !depth.has(node.id)).map(node => node.id)
  if (detached.length) levels.push(detached)
  // Use the available width even when the fit is limited by a tall column of nodes.
  let columnWidth = 232
  if (viewport && viewport.height > 0 && levels.length > 1 && graph.nodes.length > 2) {
    const rows = levels.reduce((max, level) => Math.max(max, level.length), 1)
    const fitHeight = Math.min(1.15, viewport.height / ((rows - 1) * 112 + 132))
    columnWidth = Math.max(columnWidth, (viewport.width * 0.92 / fitHeight - 204) / (levels.length - 1))
  }
  const positions = { ...previous }
  const groups = new Map(graph.nodes.map(node => [node.id, layoutGroup(node)]))
  const occupied = new Map<number, number[]>()
  for (const point of Object.values(previous)) {
    const ys = occupied.get(point.x)
    if (ys) ys.push(point.y)
    else occupied.set(point.x, [point.y])
  }
  const incremental = occupied.size > 0
  const parents = new Map<string, string>()
  for (const edge of graph.edges) if (!parents.has(edge.to)) parents.set(edge.to, edge.from)
  levels.forEach((ids, level) => {
    ids.sort((a, b) => groups.get(a)!.localeCompare(groups.get(b)!))
    const anchor = ids.find(id => previous[id])
    const levelX = anchor ? previous[anchor].x : undefined
    const lastPeer = new Map<string, Point>()
    for (const id of ids) if (previous[id]) lastPeer.set(groups.get(id)!, previous[id])
    ids.forEach((id, index) => {
      if (positions[id]) return
      const group = groups.get(id)!, peer = lastPeer.get(group)
      const parent = positions[parents.get(id) ?? '']
      const x = incremental ? peer?.x ?? levelX ?? (parent ? parent.x + 232 : level * columnWidth) : level * columnWidth
      let y = (index - (ids.length - 1) / 2) * 112
      if (incremental) {
        const desired = peer?.y ?? parent?.y ?? y
        const obstacles = [...occupied].filter(([px]) => Math.abs(px - x) < 204).flatMap(([, ys]) => ys).sort((a, b) => a - b)
        let below = desired, above = desired
        for (const oy of obstacles) if (Math.abs(oy - below) < 112) below = oy + 112
        for (let n = obstacles.length - 1; n >= 0; n--) if (Math.abs(obstacles[n] - above) < 112) above = obstacles[n] - 112
        y = below - desired <= desired - above ? below : above
      }
      positions[id] = { x, y }
      lastPeer.set(group, positions[id])
      const ys = occupied.get(x)
      if (ys) ys.push(y)
      else occupied.set(x, [y])
    })
  })
  return positions
}
