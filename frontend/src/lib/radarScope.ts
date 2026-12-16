const PARAM = 'radar_package'
export const isRadarPath = (path: string) => path === '/radar' || path.startsWith('/radar/') || path === '/settings/radar'
export const isDiagnosticRadar = (search: string) => /^[0-9a-f]{32}$/.test(new URLSearchParams(search).get(PARAM) ?? '')

function withPackage(to: string, packageId: string): string {
  const url = new URL(to, 'https://stools.invalid')
  if (!url.searchParams.has(PARAM)) url.searchParams.set(PARAM, packageId)
  return url.pathname + url.search + url.hash
}

export function radarRequestUrl(to: string, location: Pick<Location, 'pathname' | 'search'>): string {
  if (!to.startsWith('/api/radar/') || to === '/api/radar/context' || !isRadarPath(location.pathname)) return to
  return withPackage(to, new URLSearchParams(location.search).get(PARAM) ?? 'live')
}

export function radarNavigationUrl(to: string, path: string, search: string): string {
  const fromRadar = isRadarPath(path)
  if ((!fromRadar && !to.startsWith('/radar/')) || !to.startsWith('/') || to.startsWith('//')) return to
  const dest = new URL(to, 'https://stools.invalid')
  if (!fromRadar) {
    // Asset cards, live search hits and change history refer to the stand's objects.
    const specific = /\/\d+(?:\/|$)/.test(dest.pathname) || [...dest.searchParams.keys()].some(k => k !== PARAM)
    return specific && !dest.searchParams.has(PARAM) ? withPackage(to, 'live') : to
  }
  const packageId = new URLSearchParams(search).get(PARAM)
  if (!packageId) {
    return dest.pathname === '/search' && dest.searchParams.get('view') === 'graph' ? withPackage(to, 'live') : to
  }
  if (isRadarPath(dest.pathname) || (dest.pathname === '/search' && dest.searchParams.get('view') === 'graph')) {
    return withPackage(to, packageId)
  }
  const asset = dest.pathname === '/assets/list' ? dest.searchParams.get('asset')
    : dest.pathname === '/vm/vulns' ? dest.searchParams.get('asset_id') : null
  if (packageId !== 'live' && asset && /^[1-9]\d*$/.test(asset)) {
    return '/search?' + new URLSearchParams({ view: 'graph', q: 'host:' + asset, asset, [PARAM]: packageId })
  }
  return to
}
