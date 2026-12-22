import { caseReport, safeRows } from './summary.ts'
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { timeline, bulletin, inventoryDiff, parseFeed, normalizeLogs } from './evidence.ts'
test('Разные зоны, записи без зоны и совпадения времени', () => {
  const rows = timeline([
    { Время: '2025-03-01 11:00' },
    { Время: '2025-03-01T10:00:00+03:00' },
    { Время: '2025-03-01T06:00:00Z' },
  ])
  assert.equal(rows[0].UTC, '2025-03-01T06:00:00.000Z')
  assert.equal(rows[2].UTC, 'Не определено')
})
test('Бюллетень сохраняет источник и номер строки', () => {
  const rows = bulletin('a\nCVE-2025-1234 T1059.001\nобновить продукт', 'note')
  assert(rows.some((r) => r.Значение === 'CVE-2025-1234' && r.Строка === '2' && r.Источник === 'note'))
  assert(rows.some((r) => r.Значение === 'T1059.001'))
})
test('SBOM · версия и удаление', () => {
  const a = parseFeed('{"components":[{"name":"foo","version":"1"},{"name":"bar"}]}', 'a')
  const b = parseFeed('{"packages":[{"name":"foo","versionInfo":"2"}]}', 'b')
  const diff = inventoryDiff(a, b)
  assert.equal(diff.length, 2)
  assert(diff.some((r) => r.Изменение === 'Версия'))
})
test('CEF, LEEF, неизвестная строка', () => {
  const r = normalizeLogs(
    'CEF:0|Vendor|Device|1|10|Alarm|3|src=192.0.2.1\nLEEF:1.0|Vendor|Device|1|Event|src=192.0.2.1\n?',
  )
  assert.deepEqual(
    r.map((e) => e.Формат),
    ['CEF', 'LEEF', 'Не распознано'],
  )
})

test('Отчёт, передача модели и выгрузка сессии не содержат исходный журнал', () => {
  const rows = [
    {
      Тип: 'Журнал',
      Строка: '4',
      Сообщение: '{"password":"TEST_VALUE"}',
      Фрагмент: 'TEST_VALUE',
      Значение: 'TEST_VALUE',
    },
  ]
  assert(!caseReport(rows).includes('TEST_VALUE'))
  assert.deepEqual(safeRows(rows), [{ Тип: 'Журнал', Строка: '4' }])
})

test('Разные метки одного события требуют сверки', () => {
  const rows = timeline([
    { Время: '2026-03-01T10:00:00+03:00', UTC: '2026-03-01T01:00:00Z' },
    { Время: '2026-03-01T10:00:00+03:00', UTC: '2026-03-01T07:00:00Z' },
  ])
  assert.equal(rows[0].UTC, '2026-03-01T07:00:00.000Z')
  assert.equal(rows[1].UTC, 'Не определено')
  assert.match(rows[1]['Конфликт времени'] ?? '', /01:00:00Z/)
})
