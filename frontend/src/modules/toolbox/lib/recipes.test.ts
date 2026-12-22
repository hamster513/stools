import { test } from 'node:test'
import assert from 'node:assert/strict'
import { runRegex } from './regex.ts'
import {
  decoderKey,
  encodingHints,
  executeRecipe,
  explain,
  loadRecipes,
  logPattern,
  patterns,
  suggestPattern,
} from './recipes.ts'

function check(pattern: string, positive: string, negative: string) {
  const result = runRegex({ pattern, flags: 'gm', input: positive, replacement: '', positive, negative })
  assert.ok(result.samples.length > 0 && result.samples.every((item) => item.pass))
  return result
}
test('Проверка каталога и объяснения групп, классов и повторений', () => {
  for (const { pattern, flags } of patterns) {
    assert.ok(explain(pattern, flags).length)
    runRegex({ pattern, flags, input: '', replacement: '', positive: '', negative: '' })
  }
  assert.ok(explain('(?<x>[a-z]+)', 'g').some((v) => v.meaning === 'Именованная группа x'))
  assert.throws(() => explain('(', 'g'))
})
test('Предложение по числовым полям, буквальный вариант и противоречие', () => {
  const yes = 'event[12]+$\nevent[15]+$'
  const pattern = suggestPattern(yes, 'event[1]+$')
  check(pattern, yes, 'event[1]+$')
  assert.match(pattern, /\\d/)
  check(suggestPattern(yes, 'event[13]+$'), yes, 'event[13]+$')
  assert.throws(() => suggestPattern('test', 'test'))
})
test('Данные журнала распознаны по именованным полям', () => {
  const result = check(
    logPattern('[{level:word}] {host:word} {id:int} {message:rest}'),
    '[OK] app 7 service ready',
    '[OK] app unknown message',
  )
  assert.equal(result.matches[0].named?.message, 'service ready')
  assert.throws(() => logPattern('{host:word} {host:word}'))
  assert.throws(() => logPattern('{message:rest} {id:int}'))
})
test('Сохраняются только проверенные операции, повторный запуск с другими данными', async () => {
  assert.notEqual(decoderKey('anna'), decoderKey('ivan'))
  assert.equal(decoderKey(undefined), '')
  const recipes = loadRecipes('[["base64","url"],["input"],["constructor"],{"text":"x"}]')
  assert.deepEqual(recipes, [['base64', 'url']])
  for (const word of ['alpha', 'beta']) {
    const source = new TextEncoder().encode(btoa(word + '%20ok'))
    const result = await executeRecipe(source, recipes[0])
    assert.equal(new TextDecoder().decode(result[1].bytes), word + ' ok')
  }
  await assert.rejects(executeRecipe(new Uint8Array([0xff]), ['base64']), /Шаг 1/)
})
test('Распознавание BOM, Hex, gzip и URL', () => {
  assert.deepEqual(encodingHints(new Uint8Array([0xff, 0xfe])), ['utf16le'])
  assert.deepEqual(encodingHints(new Uint8Array([0x1f, 0x8b])), ['gzip'])
  assert.ok(encodingHints(new TextEncoder().encode('fe 01 02')).includes('hex'))
  assert.ok(encodingHints(new TextEncoder().encode('a%20b')).includes('url'))
})
