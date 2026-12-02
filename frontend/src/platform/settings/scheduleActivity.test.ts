import assert from 'node:assert/strict'
import { test } from 'node:test'
import { dayGroups, duration, offsetDate, type ActivityDay } from './scheduleActivity.ts'

const day: ActivityDay = { date: '2026-12-04', start: '2026-12-04T00:00Z', end: '2026-12-05T00:00Z', ticks: [] }
const event = (start: string, end: string | null) => ({ key: 'vm/ref_epss/0', title: 'EPSS', start, end })
test('overnight runs are clipped, adjacent runs remain separate, coincident starts are selectable', () => {
  const groups = dayGroups([event('2026-12-03T23:50Z', '2026-12-04T01:00Z'), event('2026-12-04T00:10Z', null),
    event('2026-12-04T01:00Z', '2026-12-04T01:30Z'), event('2026-12-04T01:00Z', null),
    event('2026-12-04T02:00Z', null), event('2026-12-05T00:00Z', null)], day)
  assert.deepEqual(groups.map(g => g.events.length), [2, 2, 1])
  assert.equal(groups[0].from, Date.parse(day.start))
  assert.equal(groups[2].from, groups[2].to)
})
test('date navigation and durations do not depend on the browser time zone', () => {
  assert.equal(offsetDate('2026-01-01', -1), '2025-12-31')
  assert.equal(duration(null), '—')
  assert.equal(duration(0), '0 с')
  assert.equal(duration(3660), '1 ч 1 мин')
})
