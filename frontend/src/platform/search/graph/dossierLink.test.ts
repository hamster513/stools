import assert from 'node:assert/strict'
import { test } from 'node:test'
import { radarNavigationUrl, radarRequestUrl } from '../../../lib/radarScope.ts'
import { dossierGraphUrl, readGraphLookup, singleIp } from './dossierLink.ts'

function follow(value: string, assetId?: number) {
  const path = dossierGraphUrl(value, assetId)
  assert.ok(path)
  return readGraphLookup(new URL(path, 'https://stools.example').searchParams)
}

test('external and translated NAT addresses open an IP graph without an inventory ID', () => {
  for (const [raw, query] of [['203.0.113.17', '203.0.113.17'], ['10.0.0.8/32', '10.0.0.8'],
    ['[2001:DB8::7]/128', '2001:db8::7']]) {
    assert.equal(singleIp(raw), query)
    assert.deepEqual(follow(raw), { query, kind: 'ip', radar_address: true })
  }
})

test('verified inventory IDs select the exact host, names use normal host matching', () => {
  assert.deepEqual(follow('two hosts & VIP', 14), { query: 'two hosts & VIP', kind: 'host', entity_id: 'host:14' })
  assert.deepEqual(follow('edge.example.'), { query: 'edge.example', kind: 'host' })
})

test('pools, networks and object names do not identify a single NAT IP', () => {
  for (const raw of ['10.0.0.0/24', '10.0.0.1-10.0.0.7', '300.0.0.1', '2001:db8::/64', 'https://a', '$backend', '10.0.0.7:80'])
    assert.equal(dossierGraphUrl(raw), null)
  for (const raw of ['Any', 'Original', 'NAT_POOL']) assert.equal(singleIp(raw), null)
  assert.equal(readGraphLookup(new URLSearchParams({ q: 'a' })), null)
  assert.equal(readGraphLookup(new URLSearchParams({ view: 'graph', q: 'a', asset: '-8' })), null)
})

test('Radar links, source IDs, exports and graph expansion keep the original package', () => {
  const id = '0123456789abcdef'.repeat(2)
  const scope = '?radar_package=' + id
  const path = '/radar/paths'
  const read = (href: string) => readGraphLookup(new URL(href, 'https://stools.example').searchParams)
  for (const value of ['dns.slice.test', '203.0.113.8']) {
    const link = radarNavigationUrl(dossierGraphUrl(value)!, path, scope)
    assert.equal(read(link)?.query, value)
    assert.equal(read(link)?.radar_package, id)
  }
  const asset = radarNavigationUrl('/assets/list?asset=7', path, scope)
  assert.deepEqual(read(asset), { query: 'host:7', kind: 'host', entity_id: 'host:7', radar_package: id })
  assert.equal(radarNavigationUrl('/vm/vulns?asset_id=7', path, scope), asset)
  assert.equal(radarNavigationUrl('/radar/nginx/1', path, scope), '/radar/nginx/1' + scope)
  assert.equal(radarNavigationUrl('/assets', path, scope), '/assets')
  assert.equal(read(radarNavigationUrl(dossierGraphUrl('dns.slice.test', undefined, true)!, path, scope))?.kind, 'domain')
  assert.equal(radarNavigationUrl('/radar/nettrace?device=7', '/assets/list', ''), '/radar/nettrace?device=7&radar_package=live')
  assert.equal(read(radarNavigationUrl(dossierGraphUrl('edge.test')!, '/radar', ''))?.radar_package, 'live')
  assert.equal(read('/search?view=graph&q=Operator&entity=user:1&radar_package=' + id)?.entity_id, 'user:1')
  assert.equal(read('/search?view=graph&q=Operator&entity=user:1'), null)
  assert.equal(read('/search?view=graph&q=Operator&radar_package=public'), null)
  assert.equal(radarRequestUrl('/api/radar/external-domains/export?format=csv', { pathname: path, search: scope }),
    '/api/radar/external-domains/export?format=csv&radar_package=' + id)
  assert.equal(radarRequestUrl('/api/radar/context', { pathname: path, search: scope }), '/api/radar/context')
  assert.equal(radarRequestUrl('/api/radar/nettrace/test', { pathname: path, search: '' }),
    '/api/radar/nettrace/test?radar_package=live')
})
