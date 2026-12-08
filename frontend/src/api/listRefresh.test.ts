import assert from 'node:assert/strict'
import test from 'node:test'
import { QueryObserver } from '@tanstack/react-query'
import { createAppQueryClient, refreshAfterWrite, VM_LIST_QUERY_OPTIONS } from './listCache.ts'

const me = { login: 'analyst-a', auth_source: 'local', access: { vm: 'write' } }

test('a confirmed write restarts both unfinished reads and ignores their late results', async () => {
  const client = createAppQueryClient()
  client.setQueryData(['me'], me)
  const pending = ['rows', 'facets'].map(part => {
    const first = Promise.withResolvers<number>()
    const signals: AbortSignal[] = []
    const key = ['vm-vulns', part, { level: ['high'] }]
    const observer = new QueryObserver(client, {
      ...VM_LIST_QUERY_OPTIONS, queryKey: key,
      queryFn: ({ signal }) => {
        signals.push(signal)
        return signals.length === 1 ? first.promise : Promise.resolve(10)
      },
    })
    return { key, first, signals, unsubscribe: observer.subscribe(() => {}) }
  })
  try {
    const unrelated = ['assets', 'list']
    client.setQueryData(unrelated, 42)
    await refreshAfterWrite(client, ['vm-vulns', 'vm-overview'])
    for (const { first } of pending) first.resolve(11)
    await Promise.resolve()
    for (const { key, signals } of pending) {
      assert.equal(signals.length, 2)
      assert.ok(signals[0].aborted)
      assert.equal(client.getQueryData(key), 10)
      assert.equal(client.getQueryState(key)?.isInvalidated, false)
    }
    assert.equal(client.getQueryState(unrelated)?.isInvalidated, false)
  } finally {
    for (const read of pending) { read.first.resolve(11); read.unsubscribe() }
    client.clear()
  }
})

test('completion from a previous session never invalidates the new session', async () => {
  const client = createAppQueryClient()
  const key = ['vm-vulns', 'facets']
  try {
    client.setQueryData(['me'], me)
    client.setQueryData(key, 1)
    const oldRefresh = refreshAfterWrite(client, ['vm-vulns'])
    client.setQueryData(['me'], { ...me, login: 'analyst-b' })
    client.setQueryData(key, 2)
    await oldRefresh
    assert.equal(client.getQueryData(key), 2)
    assert.equal(client.getQueryState(key)?.isInvalidated, false)
  } finally { client.clear() }
})
