export type Endpoint = {
  scheme: 'http' | 'https'
  server: string
  port: string
}

/** Keep the stored HTTP(S) origin compatible with the API and existing installations. */
export function splitProxyAddress(address: string): Endpoint {
  if (!address) return { scheme: 'http', server: '', port: '' }
  const url = new URL(address)
  const scheme = url.protocol === 'https:' ? 'https' : 'http'
  return {
    scheme,
    server: url.hostname.replace(/^\[|\]$/g, ''),
    port: url.port || (scheme === 'https' ? '443' : '80'),
  }
}

export function validPort(port: string) {
  return /^[0-9]{1,5}$/.test(port) && Number(port) >= 1 && Number(port) <= 65535
}

export function proxyHost(value: string): string | null {
  const server = value.trim()
  if (!server || /[\s\\/@%?#]/.test(server) || /[\p{Cc}]/u.test(server)) return null
  const ipv6 = server.includes(':')
  const host = ipv6 && !server.startsWith('[') ? '[' + server + ']' : server
  try {
    const name = new URL('http://' + host).hostname
    if (ipv6) return name.startsWith('[') && host.endsWith(']') ? name : null
    // A URL parser may silently expand abbreviated or octal IPv4 addresses.
    if (/^\d+\.\d+\.\d+\.\d+$/.test(name)) return name === server ? name : null
    const labels = name.replace(/\.$/, '').split('.')
    if (name.length > 254 || labels.some(part => !/^[a-z0-9_][a-z0-9_-]{0,62}$/i.test(part) || part.endsWith('-'))) return null
    return name
  } catch {
    return null
  }
}

export function proxyAddress(endpoint: Endpoint): string | null {
  const { scheme, server, port } = endpoint
  if (!server.trim() && !port) return ''
  const host = proxyHost(server)
  if (!host || !validPort(port)) return null
  return new URL(scheme + '://' + host + ':' + port).origin
}
