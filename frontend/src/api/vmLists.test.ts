import assert from 'node:assert/strict'
import { test } from 'node:test'
import { InfiniteQueryObserver } from '@tanstack/react-query'
import { createAppQueryClient, readViewState, viewOwner, writeViewState } from './listCache.ts'
import { vmListQueries } from '../modules/vm/api/list.ts'
import { listLocation, pageOffset } from '../modules/vm/listLocation.ts'

const DAY = 24 * 60 * 60 * 1000
const identity = { login: 'test', auth_source: 'local', access: { vm: 'read' } }
const list = (sort = 'risk_desc') => vmListQueries<number, { high: number }>(
  '/api/vm/vulns', ['vm-vulns'], { level: ['high'], sort },
)

test('changing a filter preserves the KSC source and the selected trend period; opening a card preserves its page', () => {
  const ksc = new URLSearchParams('source=ksc&state=affected&q=old&offset=100')
  assert.equal(listLocation('/vm/vulns', ksc, { q: 'a+b', offset: undefined }), '/vm/vulns?source=ksc&state=affected&q=a%2Bb')
  assert.equal(pageOffset(ksc), 100)
  const trend = new URLSearchParams('view=matched&period=custom&date_from=2026-10-01&date_to=2026-10-30&offset=50')
  const card = new URL(listLocation('/vm/trends', trend, { id: 'CVE-2026-1234' }), 'http://localhost')
  assert.equal(pageOffset(card.searchParams), 50)
  assert.equal(card.searchParams.get('date_from'), '2026-10-01')
  assert.equal(pageOffset(new URLSearchParams('offset=-2')), 0)
})

test('VM rows paginate while facets are pending and sorting reuses the same counts', async (t) => {
  const client = createAppQueryClient()
  const pending = Promise.withResolvers<Response>()
  const calls: string[] = []
  t.mock.method(globalThis, 'fetch', (input: string, init: RequestInit) => {
    const url = new URL(input, 'http://localhost')
    calls.push(url.pathname)
    assert.ok(init.signal)
    assert.equal(init.cache, 'no-store')
    assert.equal(url.searchParams.get('level'), 'high')
    if (url.pathname.endsWith('/facets')) {
      assert.equal(url.searchParams.has('sort'), false)
      return pending.promise
    }
    const offset = Number(url.searchParams.get('offset'))
    return Promise.resolve(Response.json({ items: [offset], has_more: offset === 0 }))
  })
  try {
    const options = list()
    const counts = client.fetchQuery(options.counts)
    const observer = new InfiniteQueryObserver(client, options.rows)
    assert.deepEqual((await observer.refetch()).data?.pages[0].items, [0])
    assert.equal(client.getQueryState(options.counts.queryKey)?.status, 'pending')
    assert.equal(observer.getCurrentResult().hasNextPage, true)
    assert.deepEqual((await observer.fetchNextPage()).data?.pages[1].items, [1])
    assert.equal(observer.getCurrentResult().hasNextPage, false)
    pending.resolve(Response.json({ total: 2, facets: { high: 2 } }))
    await counts
    assert.deepEqual(await client.fetchQuery(list('risk_asc').counts), { total: 2, facets: { high: 2 } })
    assert.deepEqual(calls, ['/api/vm/vulns/facets', '/api/vm/vulns/rows', '/api/vm/vulns/rows'])
  } finally { client.clear() }
})

test('24-hour VM cache survives navigation, reload starts a fresh client, Assets state expires earlier', async (t) => {
  const client = createAppQueryClient()
  const reload = createAppQueryClient()
  let now = Date.now()
  t.mock.method(Date, 'now', () => now)
  let calls = 0
  t.mock.method(globalThis, 'fetch', () => Promise.resolve(Response.json({ items: [++calls], has_more: false })))
  try {
    const { rows } = list()
    assert.equal(rows.staleTime, DAY)
    assert.equal(rows.gcTime, DAY)
    client.setQueryData(['me'], identity)
    const owner = viewOwner(client)
    for (const key of ['vm-vulns:filters', 'scroll:vm-images:{}', 'assets:filters']) {
      writeViewState(client, key, owner, 'saved')
    }
    await client.fetchInfiniteQuery(rows)
    now += DAY - 1
    await client.fetchInfiniteQuery(rows)
    assert.equal(calls, 1)
    assert.equal(readViewState(client, 'vm-vulns:filters'), 'saved')
    assert.equal(readViewState(client, 'scroll:vm-images:{}'), 'saved')
    assert.equal(readViewState(client, 'assets:filters'), undefined)
    assert.equal(readViewState(reload, 'vm-vulns:filters'), undefined)
    await reload.fetchInfiniteQuery(rows)
    assert.equal(calls, 2)
    now += 2
    assert.equal(readViewState(client, 'vm-vulns:filters'), undefined)
    await client.fetchInfiniteQuery(rows)
    assert.equal(calls, 3)
  } finally { client.clear(); reload.clear() }
})

test('a failed facets request can be retried without losing rows or reusing a different filter', async (t) => {
  const client = createAppQueryClient()
  let rowsFetched = 0, countsFetched = 0
  t.mock.method(globalThis, 'fetch', (input: string) => {
    if (input.includes('/rows?')) {
      rowsFetched++
      return Promise.resolve(Response.json({ items: [7], has_more: false }))
    }
    countsFetched++
    return Promise.resolve(countsFetched === 1
      ? Response.json({ detail: 'timeout' }, { status: 503 })
      : Response.json({ total: 1, facets: { high: 1 } }))
  })
  try {
    const { rows, counts } = list()
    await client.fetchInfiniteQuery(rows)
    await assert.rejects(client.fetchQuery({ ...counts, retry: false }), /timeout/)
    assert.equal(client.getQueryState(rows.queryKey)?.status, 'success')
    assert.equal(client.getQueryData(counts.queryKey), undefined)
    const other = vmListQueries('/api/vm/vulns', ['vm-vulns'], { level: ['low'] })
    assert.equal(client.getQueryData(other.rows.queryKey), undefined)
    await client.fetchQuery(counts)
    await client.invalidateQueries({ queryKey: ['vm-vulns'] })
    assert.equal(client.getQueryState(rows.queryKey)?.isInvalidated, true)
    assert.equal(client.getQueryState(counts.queryKey)?.isInvalidated, true)
    assert.deepEqual([rowsFetched, countsFetched], [1, 2])
  } finally { client.clear() }
})
