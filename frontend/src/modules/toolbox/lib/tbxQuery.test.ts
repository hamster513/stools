import assert from 'node:assert/strict'
import { test } from 'node:test'
import { buildQuery, initial, preset, type Group } from './pdql.ts'
import { lineDiff } from './lineDiff.ts'
import { parseLogs, filterEntries } from './logs.ts'
import { compareDocuments, parseDocument } from './structured.ts'

test('PDQL · четыре шаблона, включая служебные поля и группировку', () => {
  const exact = [
    'select(@Host, Host.OsName, Host.OsVersion) | sort(Host.OsName ASC) | limit(1000)',
    "select(WindowsHost.Fqdn, WindowsHost.OsName, WindowsHost.@AuditTime, WindowsHost.HostType) | filter(WindowsHost.HostType = 'Desktop' and WindowsHost.@AuditTime = null) | select(WindowsHost.Fqdn, WindowsHost.OsName, WindowsHost.@AuditTime) | sort(WindowsHost.Fqdn ASC) | limit(1000)",
    "select(@Host, Host.Softs.Name, Host.Softs.Version, Host.Softs.Vendor, Host.Softs.@Type) | filter(Host.Softs.@Type = 'Software' and (Host.Softs.Name like '%Office%')) | select(@Host, Host.Softs.Name, Host.Softs.Version, Host.Softs.Vendor) | limit(1000)",
    'select(Host.OsName) | group(Host.OsName, count(*) as Total) | sort(Total DESC) | limit(1000)',
  ]
  exact.forEach((v, i) => assert.equal(buildQuery(preset(i + 1)).text, v))
})
test('PDQL · скобки И/ИЛИ, даты, уникальность и экранирование', () => {
  const q = initial('UnixHost')
  q.columns = ['name']
  q.mode = 'unique'
  const g: Group = {
    join: 'or',
    items: [
      { field: 'os', op: 'eq', value: "a\\'b" },
      { field: 'os', op: 'present', value: 'unused' },
    ],
  }
  q.where.items = [g, { field: 'audit', op: 'after', value: '2024-02-29' }]
  assert.equal(
    buildQuery(q).text,
    String.raw`select(UnixHost.Fqdn, UnixHost.OsName, UnixHost.@AuditTime) | filter((UnixHost.OsName = 'a\\\'b' or UnixHost.OsName != null) and UnixHost.@AuditTime >= 2024-02-29) | select(UnixHost.Fqdn) | unique() | limit(1000)`,
  )
})
test('PDQL · несовместимые поля, незаполненные условия, инъекция в лимит и ошибочные даты', () => {
  const q = initial()
  for (const limit of ['-2', '0', '1) | limit(0', '100001']) assert.throws(() => buildQuery({ ...q, limit }))
  assert.throws(() => buildQuery({ ...q, sort: 'Total' }))
  assert.throws(() => buildQuery({ ...q, columns: ['device'] }))
  assert.throws(() => buildQuery({ ...q, columns: [] }))
  for (const value of ['', '2025-02-29', '2026-04-31', '2026-01-01) | unique(']) {
    q.where.items = [{ field: 'audit', op: 'before', value }]
    assert.throws(() => buildQuery(q))
  }
  q.where.items = [{ field: 'name', op: 'eq', value: 'multi\nline' }]
  assert.throws(() => buildQuery(q))
  q.where.items = [{ join: 'or', items: [] }]
  assert.throws(() => buildQuery(q))
  q.where.items = [{ field: 'audit', op: 'like', value: '%' }]
  assert.throws(() => buildQuery(q))
  assert.throws(() => buildQuery({ ...preset(2), source: 'UnixHost' }))
})
test('Сравнение · раздельные вставки и удаления не сдвигают соседние строки', () => {
  const diff = lineDiff('а\r\nб\r\nв\r\nг\r\nд', 'а\nx\nб\nв\nд\nе')
  assert.deepEqual(
    diff.rows.filter((r) => r.kind !== 'same').map((r) => [r.kind, r.a, r.b]),
    [
      ['added', undefined, 2],
      ['removed', 4, undefined],
      ['added', undefined, 6],
    ],
  )
  assert.equal(lineDiff('a\n\nб', 'a\nб').rows[1].before, '')
  assert.equal(lineDiff('', 'одна').rows[0].kind, 'added')
  const docs = compareDocuments(parseDocument('k\n1\n2\n3', 'csv'), parseDocument('k\n0\n1\n2\n4\n3', 'csv'))
  assert.equal(docs.total, 2)
})
test('Сравнение · повторы, восстановление обеих сторон и предел нагрузки', () => {
  const cases = ['', 'a', 'a\n', 'a\nb', 'a\na\nb', 'b\nb\na', 'a\nb\nc\na', 'x\na\nb\nx\nc']
  for (const a of cases)
    for (const b of cases) {
      const { rows } = lineDiff(a, b)
      assert.equal(
        rows
          .filter((r) => r.a)
          .map((r) => r.before)
          .join('\n'),
        a,
      )
      assert.equal(
        rows
          .filter((r) => r.b)
          .map((r) => r.after)
          .join('\n'),
        b,
      )
      for (const row of rows) if (row.kind === 'same') assert.equal(row.before, row.after)
    }
  assert.ok(lineDiff('a\n'.repeat(500), 'b\n'.repeat(500)).coarse)
  assert.throws(() => lineDiff('a\n'.repeat(100000), 'x'))
})
const sys = 'Oct  7 11:22:33 host agent[51]: loaded'
const modern = '<34>1 2026-01-11T12:00:00Z host agent 123 ID1 [meta key="value"] message'
const web = '192.0.2.1 - - [10/Oct/2026:13:55:36 +0300] "GET /abc HTTP/1.1" 200 512'
test('Логи · Syslog без догадок о зоне, RFC 5424, Common и Combined', () => {
  const s = parseLogs([sys, modern, web, web + ' "-" "test agent"'].join('\n'))
  assert.equal(s.unknown, 0)
  assert.equal(s.entries[0].values.time, 'Oct  7 11:22:33')
  assert.equal(s.entries[0].values.pid, '51')
  assert.equal(s.entries[1].values.level, 'crit')
  assert.equal(s.entries[1].values.message, 'message')
  assert.equal(s.entries[2].values.status, '200')
  assert.equal(s.entries[3].values.agent, 'test agent')
  assert.equal(parseLogs(web, 'syslog').unknown, 1)
})
test('Логи · смешанный ввод, исходные номера и явные пропуски', () => {
  const s = parseLogs(
    [sys, 'level=warn message="две части"', '{"a":1}', '', '  продолжение', 'bad="abc', '{bad}'].join('\r\n'),
  )
  assert.equal(s.entries.length, 7)
  assert.equal(s.entries[1].values.message, 'две части')
  assert.equal(s.entries[2].kind, 'jsonl')
  assert.deepEqual(
    filterEntries(s.entries, '', true).map((r) => r.line),
    [4, 5, 6, 7],
  )
  assert.equal(filterEntries(s.entries, 'ПРОД', true)[0].raw, '  продолжение')
  assert.equal(parseLogs('a=1 a=2', 'kv').unknown, 1)
  assert.equal(parseLogs('__proto__=x x=val', 'kv').entries[0].values.x, 'val')
  assert.equal(parseLogs('a\n\nb', 'text').unknown, 0)
})
test('Логи · структурированные данные и ограничения', () => {
  assert.equal(parseLogs('a;b\n1;2').structured?.rows.length, 1)
  assert.equal(parseLogs('{"ok":1}').extension, 'json')
  assert.equal(parseLogs('{"a":1}\n{"a":2}').extension, 'jsonl')
  assert.equal(parseLogs('{"a":1}\n{bad}', 'jsonl').unknown, 1)
  assert.throws(() => parseLogs('<!DOCTYPE a><a/>'), /DTD/)
  assert.throws(() => parseLogs('x'.repeat(1048577)))
  assert.throws(() => parseLogs('a\n'.repeat(50001)))
})
