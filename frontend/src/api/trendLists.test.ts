import assert from 'node:assert/strict'
import { test } from 'node:test'
import { createElement } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import { QueryClientProvider } from '@tanstack/react-query'
import { useTrends } from '../modules/vm/api/trends.ts'
import { createAppQueryClient } from './listCache.ts'

test('trend totals are requested only for pages with unknown totals and shared across pages', () => {
  const client = createAppQueryClient()
  const filters = { view: 'mentions', period: '7d' }
  const page = (offset: number, sort: string) => ({ ...filters, offset, sort, limit: 50 })
  const common = page(0, 'priority')
  const fast = page(50, 'date')
  const last = page(100, 'identifier')
  const base = { items: [], received_at: null }
  client.setQueryData(['vm-trends', 'list', common], { ...base, has_more: true, total: 102 })
  client.setQueryData(['vm-trends', 'list', fast], { ...base, has_more: true, total: null })
  client.setQueryData(['vm-trends', 'list', last], { ...base, has_more: false, total: 102 })
  client.setQueryData(['vm-trends', 'count', filters], { total: 102 })
  function check(params: typeof common, enabled: boolean, cachedTotal: number | undefined) {
    function Inspection() {
      const { counts } = useTrends(params)
      assert.equal(counts.isEnabled, enabled)
      assert.equal(counts.data?.total, cachedTotal)
      return null
    }
    renderToStaticMarkup(createElement(QueryClientProvider, { client }, createElement(Inspection)))
  }
  try {
    check(common, false, 102)
    check(fast, true, 102)
    check(last, false, 102)
    check({ ...fast, period: '30d' }, false, undefined)
  } finally { client.clear() }
})
