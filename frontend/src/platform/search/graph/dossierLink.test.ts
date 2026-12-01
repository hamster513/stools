import assert from 'node:assert/strict'
import { test } from 'node:test'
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
