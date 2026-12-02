import type { NetworkService } from '../api.ts'

export const serviceLabel = ({ protocol, port }: NetworkService) => `${port} ${protocol}`

export function serviceSummary(services: NetworkService[]) {
  const ports = new Map<string, string[]>()
  for (const { protocol, port } of services) {
    const group = ports.get(protocol)
    if (group) group.push(port)
    else ports.set(protocol, [port])
  }
  return [...ports].map(([protocol, values]) => `${values.join(', ')} ${protocol}`).join(' · ')
}

const byService = new Intl.Collator('en', { numeric: true })

export function uniqueServices(services: NetworkService[]) {
  const unique = new Map(services.map(service => [serviceLabel(service), service]))
  return [...unique.values()].sort((a, b) => byService.compare(a.protocol, b.protocol) || byService.compare(a.port, b.port))
}
