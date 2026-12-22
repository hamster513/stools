import assert from 'node:assert/strict'
import { test } from 'node:test'
import { buildQuery, initial, preset, templates, type Rule } from './pdql.ts'
import { buildFilter, importPdql, newRow, queryForCves, type FilterBlock } from './queryTools.ts'

test('MP VM · экспорт и повторный импорт всех шаблонов', () => {
  templates.forEach((_, i) => {
    const query = preset(i)
    for (const item of query.where.items) {
      if ('items' in item || item.value || item.op === 'empty' || item.op === 'present') continue
      item.value =
        item.field === 'cve'
          ? 'CVE-2026-1234'
          : item.op === 'before' || item.op === 'after'
            ? '2026-04-04'
            : 'пример'
    }
    const raw = buildQuery(query).text
    assert.equal(buildQuery(importPdql(raw)).text, raw)
  })
})

test('MP VM · список CVE, нестандартные пробелы, проекции и вложенные группы', () => {
  const cves = queryForCves(['CVE-2025-1111', 'CVE-2026-22222'])
  cves.columns.push('address', 'group')
  const query = buildQuery(cves).text
  assert.match(query, /Host\.@IpAddresses, Host\.@Groups/)
  const parsed = importPdql(query.replaceAll(' | ', '\n| '))
  assert.equal((parsed.where.items[0] as Rule).op, 'any')
  assert.equal(buildQuery(parsed).text, query)
  for (const source of ['UnixHost', 'WindowsHost'] as const) {
    const q = initial(source)
    q.mode = 'unique'
    q.columns = ['name', 'address', 'group']
    q.where.items = [
      { field: 'address', op: 'eq', value: '192.0.2.15' },
      {
        join: 'or',
        items: [
          { field: 'group', op: 'ne', value: "A 'b' | x\\y ()" },
          { field: 'audit', op: 'present', value: '' },
        ],
      },
    ]
    const raw = buildQuery(q).text
    assert.equal(buildQuery(importPdql(raw)).text, raw)
  }
})

test('MP VM · неизвестные условия и этапы не исчезают при импорте', () => {
  for (const suffix of [
    'filter(Host.Fqdn matches 42) | limit(5)',
    "filter(Host.Unknown = 'data') | limit(5)",
    "filter(Host.Fqdn = 'x') | limit(5)",
    'limit(1) | extra()',
    'offset(12) | limit(1)',
    "filter(Host.Fqdn = 'bad) | limit(3)",
  ])
    assert.throws(() => importPdql('select(@Host) |\n' + suffix), /Строка \d+, столбец \d+/)
})

test('LDAP · связывает блоки, экранирует специальные символы, сохраняет кириллицу', () => {
  const blocks: FilterBlock[] = [
    { join: 'or', rows: [newRow('ldap', 'Тест*)(\\\0'), { field: 'cn', op: 'contains', value: 'Имя' }] },
    { join: 'and', rows: [{ field: 'mail', op: 'present', value: '' }] },
  ]
  assert.equal(
    buildFilter('ldap', blocks, 'and').query,
    '(&(|(sAMAccountName=Тест\\2a\\29\\28\\5c\\00)(cn=*Имя*))(mail=*))',
  )
  assert.throws(() => buildFilter('ldap', [{ join: 'and', rows: [newRow('siem', 'abc')] }], 'or'))
})

test('SIEM · отдельный синтаксис фильтра и согласованные колонки', () => {
  const blocks: FilterBlock[] = [
    {
      join: 'or',
      rows: [newRow('siem', '192.0.2.1'), newRow('siem', 'host.example'), newRow('siem', 'a "b" \\x')],
    },
  ]
  const result = buildFilter('siem', blocks, 'and')
  assert.equal(
    result.query,
    '(src.ip = "192.0.2.1" or src.host = "host.example" or object.name = "a \\"b\\" \\\\x")',
  )
  assert.equal(result.fields, 'time, src.ip, src.host, object.name')
  assert.equal(result.fields.split(',').length, result.fields_label.split(',').length)
  assert.equal(result.is_full_pdql, false)
  assert.throws(() => buildFilter('siem', [{ join: 'and', rows: [newRow('siem', 'a\nb')] }], 'and'))
  assert.throws(() => buildFilter('siem', [{ join: 'or', rows: Array(101).fill(newRow('siem', 'a')) }], 'or'))
})
