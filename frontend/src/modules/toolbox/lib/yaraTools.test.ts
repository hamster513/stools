import { test } from 'node:test'
import assert from 'node:assert/strict'
import { yaraTools } from './yaraTools.ts'

const tool = yaraTools[0]
async function check(...sources: string[]) {
  return tool.run(sources.map((text, i) => ({ name: 'test' + i, text, bytes: new Uint8Array() })))
}
test('Демонстрационное правило, комментарии, метки, экранирование и несколько правил', async () => {
  const result = await check(
    tool.example!,
    String.raw`
    // rule Ignore {
    private rule Entry : sample {
      meta: version = 1 enabled = true
      strings:
        $a = "demo \" } // condition:" ascii
        $b = { 41 /* } */ 42 ?? }
      condition: any of ($a, $b) and (filesize > 2)
    }
    /* } */ rule Second { condition: Entry and true }
  `,
  )
  assert.equal(result.rows.length, 3)
  assert.ok(result.rows.every((row) => row.Статус === 'Структура разобрана'))
  assert.match(result.rows[1].Сообщение, /строк 2/)
})
test('Ошибки синтаксиса, номера строк и изоляция файлов', async () => {
  const result = await check(
    'rule A {\n condition: $missing }',
    'rule A { strings: $a = "x" }',
    'rule A { condition: true and }',
    'rule A { condition: (true }',
    'rule A { condition: false true }',
    'rule A { condition: true',
    'rule A { strings: $a = "x" $a = "y" condition: $a }',
    'rule A { strings: $a = { 0Z } condition: $a }',
    'rule A { strings: $a = "x }',
    'rule A { condition: }',
    'rule A { /* x',
    'rule A { condition: true }',
  )
  assert.equal(result.rows.filter((row) => row.Статус === 'Ошибка').length, 11)
  assert.equal(result.rows[0].Строка, '2')
  assert.match(result.rows[0].Сообщение, /необъявленную/)
  assert.equal(result.rows.at(-1)?.Статус, 'Структура разобрана')
})
test('include и import не загружаются, регулярные выражения не исполняются', async () => {
  const original = globalThis.fetch
  let calls = 0
  globalThis.fetch = async () => {
    calls++
    throw Error('Запрещено')
  }
  try {
    const result = await check(
      'include "https://example.test/test"\nimport "example"\nrule A { strings: $a = /demo/i condition: $a }',
    )
    assert.equal(calls, 0)
    assert.ok(result.rows.every((r) => r.Статус === 'Частично'))
    assert.doesNotMatch(JSON.stringify(result), /example\.test/)
  } finally {
    globalThis.fetch = original
  }
})
test('Контроль глубины вложенности условия', async () => {
  const result = await check('rule Deep { condition: ' + '('.repeat(200) + 'true' + ')'.repeat(200) + ' }')
  assert.match(result.rows[0].Сообщение, /вложенность/)
})
