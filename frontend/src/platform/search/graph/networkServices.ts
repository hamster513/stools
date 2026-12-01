import type { NetworkService } from '../api.ts'

export const serviceLabel = ({ protocol, port }: NetworkService) => `${protocol}/${port}`

const byService = new Intl.Collator('en', { numeric: true })

export function uniqueServices(services: NetworkService[]) {
  const unique = new Map(services.map(service => [serviceLabel(service), service]))
  return [...unique.values()].sort((a, b) => byService.compare(a.protocol, b.protocol) || byService.compare(a.port, b.port))
}
