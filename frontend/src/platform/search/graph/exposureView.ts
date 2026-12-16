import { uniqueServices } from './networkServices.ts'
import { roleAddress } from './roleAddress.ts'
import type { Edge, Graph, GraphNode, RouteStep, SearchHit } from './model.ts'

export type ExposureMode = 'hosts' | 'ip' | 'routes'

export function roleHost(node: GraphNode) {
  const target = node.row?.target
  return (node.kind === 'proxy' || node.kind === 'endpoint') && target?.kind === 'host' && /^host:[1-9]\d*$/.test(target.id) ? target : undefined
}

export function riskOf(node: GraphNode) {
  return (node.entity ?? (node.roles ? node.row?.target : roleHost(node)))?.risk
}

function hostViewId(node: GraphNode) {
  const asset = roleHost(node)
  if (asset) return asset.id
  // Only a listener belongs to the nginx snapshot. An upstream can cite the very same configuration.
  const snapshot = node.kind === 'proxy' && node.row?.href.split('?')[0].match(/^\/radar\/nginx\/([1-9]\d*)$/)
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

type Root = Pick<GraphNode, 'id' | 'title'>

function groupFor(node: GraphNode, mode: ExposureMode, root?: Root) {
  const hostId = hostViewId(node)
  const unboundAddress = hostId === node.id && (node.kind === 'endpoint' || node.kind === 'entry')
  return ((mode === 'ip' || unboundAddress) && roleAddress(node, root)) || { id: hostId, ip: undefined }
}

export function exposureView(graph: Graph, mode: ExposureMode = 'hosts'): Graph {
  if (mode === 'routes') return graph
  const nodes = new Map(graph.nodes.map(n => [n.id, n]))
  const root = nodes.get(graph.rootId)
  const ids = new Map<string, string>()
  const addresses = new Set<string>()
  for (const role of graph.nodes) {
    if (!role.row || role.id === graph.rootId) continue
    const { id, ip } = groupFor(role, mode, root)
    if (id === role.id) continue
    // Keep a role visible when its canonical asset has been filtered out.
    if (!ip && roleHost(role) && !nodes.has(id)) continue
    let group = nodes.get(id)
    if (!group?.roles) {
      group = { ...(group ?? role), id, roles: [] }
      if (ip && !group.entity) {
        group.title = ip
        group.row = { ...role.row, id, title: ip, target: null }
        addresses.add(id)
      }
      nodes.set(id, group)
    }
    group.roles!.push(role)
    ids.set(role.id, id)
    nodes.delete(role.id)
  }
  for (const id of addresses) {
    const group = nodes.get(id)!
    const roles = group.roles!
    // Shared addresses can represent multiple assets. Keep each asset and its own risk in the graph.
    const owners = new Map(roles.flatMap(role => {
      const host = roleHost(role)
      return host ? [[host.id, host] as const] : []
    }))
    if (owners.size === 1) group.row!.target = owners.values().next().value
    group.kind = roles.some(r => r.kind === 'entry') ? 'entry' : roles.every(r => r.kind === 'sensor') ? 'sensor' : 'endpoint'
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
    const id = JSON.stringify([mode === 'ip' ? 'ip-edge' : 'host-edge', from, to]), existing = edges.get(id)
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

export function exposureHits(hits: SearchHit[], mode: ExposureMode = 'hosts', root?: Root): SearchHit[] {
  if (mode === 'routes') return hits
  const visible = new Map<string, SearchHit>()
  const networks = new Map<string, Set<string>>()
  for (const hit of hits) {
    const { id, ip } = groupFor(hit.node, mode, root)
    if (ip && hit.network) {
      const paths = networks.get(id) ?? new Set<string>()
      for (const step of hit.network) paths.add(step)
      networks.set(id, paths)
    }
    if (visible.has(id)) continue
    if (id === hit.node.id) { visible.set(id, hit); continue }
    const entity = !ip && roleHost(hit.node)
    const node: GraphNode = entity ? { ...entity, entity } : { ...hit.node, id, title: ip ?? hit.node.title }
    visible.set(id, { ...hit, node })
  }
  for (const [id, paths] of networks) {
    const hit = visible.get(id)!
    visible.set(id, { ...hit, network: [...paths] })
  }
  return [...visible.values()]
}
