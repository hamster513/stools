import { uniqueServices } from './networkServices.ts'
import type { Edge, Graph, GraphNode, RouteStep, SearchHit } from './model.ts'

export type ExposureMode = 'hosts' | 'routes'

export function roleHost(node: GraphNode) {
  const target = node.row?.target
  return (node.kind === 'proxy' || node.kind === 'endpoint') && target?.kind === 'host' && /^host:[1-9]\d*$/.test(target.id) ? target : undefined
}

export function riskOf(node: GraphNode) {
  return (node.entity ?? roleHost(node))?.risk
}

export function hostViewId(node: GraphNode) {
  const asset = roleHost(node)
  if (asset) return asset.id
  // Only a listener belongs to the nginx snapshot. An upstream can cite the very same configuration.
  const snapshot = node.kind === 'proxy' && node.row?.href.match(/^\/radar\/nginx\/([1-9]\d*)$/)
  return snapshot ? 'radar:nginx-host:' + snapshot[1] : node.id
}

export function routeCaption(node: GraphNode) {
  const facts = node.row?.facts
  const get = (label: string) => facts?.find(f => f.label === label)?.value
  if (node.kind === 'proxy') return [get('Служба') || 'nginx', get('Сокет'), get('Домены')].filter(Boolean).join(' · ')
  if (node.kind === 'endpoint') return [get('Транспорт'), get('Порт'), get('Внешний сервис')].filter(Boolean).join(' · ')
  if (node.kind === 'nat') return [get('Правило'), get('Сервис')].filter(Boolean).join(' · ')
  return ''
}

function routeName(node: GraphNode) {
  const detail = routeCaption(node)
  return detail ? `${node.title} · ${detail}` : node.title
}

export function hostView(graph: Graph): Graph {
  const nodes = new Map(graph.nodes.map(n => [n.id, n]))
  const ids = new Map<string, string>()
  for (const role of graph.nodes) {
    const id = hostViewId(role)
    if (id === role.id || role.id === graph.rootId) continue
    // A type filter or an explicit hide can remove the canonical host from the visible graph.
    if (roleHost(role) && !nodes.has(id)) continue
    const host = nodes.get(id)
    if (!host?.roles) nodes.set(id, { ...(host ?? role), id, roles: [] })
    nodes.get(id)!.roles!.push(role)
    ids.set(role.id, id)
    nodes.delete(role.id)
  }
  if (!ids.size) return graph

  const raw = new Map(graph.nodes.map(n => [n.id, n]))
  const edges = new Map<string, Edge>()
  for (const edge of graph.edges) {
    if (edge.kind !== 'radar') { edges.set(edge.id, edge); continue }
    const from = ids.get(edge.from) ?? edge.from, to = ids.get(edge.to) ?? edge.to
    const start = raw.get(edge.from)!, end = raw.get(edge.to)!
    const step: RouteStep = { from: routeName(start), to: routeName(end), label: edge.label, services: edge.services }
    if (from === to && (ids.has(edge.from) || ids.has(edge.to))) {
      // The role → asset link disappears. Real hops between roles on the same host remain inspectable.
      if (start.row && end.row) {
        const node = nodes.get(from)!
        node.internalSteps ??= []
        node.internalSteps.push(step)
      }
      continue
    }
    const id = JSON.stringify(['host-edge', from, to]), existing = edges.get(id)
    if (existing) {
      existing.steps!.push(step)
      existing.evidence.push(...edge.evidence)
      existing.label = `Связей: ${existing.steps!.length}`
    } else {
      edges.set(id, { ...edge, id, from, to, relation: { from, to }, evidence: [...edge.evidence], steps: [step] })
    }
  }
  for (const edge of edges.values()) {
    if (!edge.steps || edge.steps.length < 2) continue
    edge.services = uniqueServices(edge.steps.flatMap(step => step.services ?? []))
    edge.evidence = [...new Map(edge.evidence.map(item => [JSON.stringify([item.id, item.source, item.href]), item])).values()]
  }
  return { ...graph, nodes: [...nodes.values()], edges: [...edges.values()] }
}

// Separate parallel routes in both directions so every visible label has its own path.
export function routeOffsets(edges: Edge[]) {
  const groups = new Map<string, Edge[]>()
  for (const edge of edges) {
    if (edge.kind !== 'radar') continue
    const key = JSON.stringify([edge.from, edge.to].sort())
    const group = groups.get(key)
    if (group) group.push(edge)
    else groups.set(key, [edge])
  }
  const offsets = new Map<string, number>()
  for (const group of groups.values()) {
    if (group.length > 1) group.forEach((edge, index) => {
      offsets.set(edge.id, (index - (group.length - 1) / 2) * 26 * (edge.from > edge.to ? -1 : 1))
    })
  }
  return offsets
}

export function hostViewHits(hits: SearchHit[]): SearchHit[] {
  const visible = new Map<string, SearchHit>()
  for (const hit of hits) {
    const id = hostViewId(hit.node)
    if (visible.has(id)) continue
    if (id === hit.node.id) { visible.set(id, hit); continue }
    const entity = roleHost(hit.node)
    const node: GraphNode = entity ? { ...entity, entity } : { ...hit.node, id }
    visible.set(id, { ...hit, node })
  }
  return [...visible.values()]
}
