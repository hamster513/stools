import type { SearchInput } from '../api'

/** One concrete IP (including a host prefix), never a subnet or a pool. */
export function singleIp(value: unknown): string | null {
  if (typeof value !== 'string') return null
  const text = value.trim()
  const ipv4 = /^(\d{1,3}(?:\.\d{1,3}){3})(?:\/32)?$/.exec(text)
  if (ipv4) return ipv4[1].split('.').every(n => String(Number(n)) === n && Number(n) <= 255) ? ipv4[1] : null
  const ipv6 = text.replace(/\/128$/, '').replace(/^\[([a-f\d:.]+)\]$/i, '$1')
  if (!ipv6.includes(':') || !/^[a-f\d:.]+$/i.test(ipv6)) return null
  try { return new URL('http://[' + ipv6 + ']/').hostname.slice(1, -1) } catch { return null }
}

function lookup(value: unknown, assetId?: number): SearchInput | null {
  if (typeof value !== 'string') return null
  const host = value.trim().replace(/\.$/, '')
  const ip = singleIp(value)
  // A verified inventory ID can also identify an asset with a human-readable display name.
  if (assetId !== undefined && Number.isSafeInteger(assetId) && assetId > 0) {
    const title = value.trim()
    return title && title.length <= 253 && [...title].every(c => c.charCodeAt(0) >= 32)
      ? { query: title, kind: 'host', entity_id: 'host:' + assetId } : null
  }
  if (!ip && (!host || host.length > 253 || /^[\d.-]+$/.test(host)
    || !host.split('.').every(label => /^[\w-]{1,63}$/.test(label)))) return null
  return ip ? { query: ip, kind: 'ip', radar_address: true } : { query: host, kind: 'host' }
}

export function dossierGraphUrl(value: unknown, assetId?: number, domain = false): string | null {
  const request = lookup(value, assetId)
  if (!request) return null
  const params = new URLSearchParams({ view: 'graph', q: request.query })
  if (domain && request.kind === 'host' && !request.entity_id) params.set('kind', 'domain')
  if (request.entity_id) params.set('asset', String(assetId))
  return '/search?' + params
}

export function readGraphLookup(params: URLSearchParams): SearchInput | null {
  if (params.get('view') !== 'graph') return null
  const packageId = params.get('radar_package')
  if (packageId !== null && packageId !== 'live' && !/^[0-9a-f]{32}$/.test(packageId)) return null
  const entity = params.get('entity')
  if (entity !== null) {
    const query = params.get('q')
    if (!packageId || !query || query.length > 255 || !/^(?:(host|user|group):[1-9]\d{0,18}|kscgroup:[1-9]\d{0,18}:\d{1,19})$/.test(entity)) return null
    const kind = entity.startsWith('host:') ? 'host' : entity.startsWith('user:') ? 'user' : 'group'
    return { query, kind, entity_id: entity, radar_package: packageId }
  }
  const rawId = params.get('asset')
  if (rawId !== null && (!/^[1-9]\d*$/.test(rawId) || !Number.isSafeInteger(Number(rawId)))) return null
  const input = lookup(params.get('q'), rawId === null ? undefined : Number(rawId))
  if (input?.kind === 'host' && !input.entity_id && params.get('kind') === 'domain') input.kind = 'domain'
  return input && packageId ? { ...input, radar_package: packageId } : input
}
