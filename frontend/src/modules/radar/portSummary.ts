import type { FirewallAccess } from './firewall'
import type { ExternalObservation } from './pathApi'

type Service = { protocol: string; ports: string }

export function serviceList(services: Service[]) {
  const result: string[] = []
  for (const protocol of ['tcp', 'udp']) {
    const ranges: [number, number][] = []
    for (const service of services) {
      if (service.protocol !== protocol) continue
      for (const part of service.ports.split(',')) {
        const match = /^(\d+)(?:-(\d+))?$/.exec(part.trim())
        if (!match) continue
        const first = Number(match[1]), last = Number(match[2] ?? match[1])
        if (first >= 1 && first <= last && last <= 65535) ranges.push([first, last])
      }
    }
    const merged: [number, number][] = []
    for (const [first, last] of ranges.sort((a, b) => a[0] - b[0])) {
      const current = merged.at(-1)
      if (current && first <= current[1] + 1) current[1] = Math.max(last, current[1])
      else merged.push([first, last])
    }
    const ports = merged.map(([first, last]) => first === last ? String(first) : first + '–' + last)
    if (ports.length) result.push(protocol.toUpperCase() + ' ' + ports.join(', '))
  }
  return result.join(' · ')
}

export function allowedPorts(access?: FirewallAccess) {
  const segments = (access?.segments ?? []).filter(s => s.protocol === 'tcp' || s.protocol === 'udp')
  const all = serviceList(segments.filter(s => s.status === 'all'))
  const limited = serviceList(segments.filter(s => s.status === 'subset' || (s.status === 'unknown' && s.sources.length)))
  const unknown = segments.some(s => s.status === 'unknown') || (!segments.length && access?.status !== 'blocked')
  return { all, limited, unknown }
}

export function observedPorts(data: ExternalObservation) {
  return serviceList(data.ports.map(({ protocol, port }) => ({ protocol, ports: String(port) })))
}
