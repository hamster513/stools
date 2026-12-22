import { test } from 'node:test'
import assert from 'node:assert/strict'
import { dataTools } from './dataTools.ts'

async function run(id: string, ...texts: string[]) {
  return dataTools
    .find((t) => t.id === 'data-' + id)!
    .run(texts.map((text, i) => ({ text, name: 'file' + i, bytes: new Uint8Array() })))
}

test('Валидаторы сообщают точную строку ошибки', async () => {
  assert.equal((await run('yaml', 'key: 1\nkey: 2')).rows[0].Строка, '2')
  assert.equal((await run('toml', '[settings]\na = [')).rows[0].Строка, '2')
  const rows = (
    await run(
      'schema',
      '{"properties":{"items":{"items":{"properties":{"id":{"type":"number"}}}}}}',
      '{\n"items":[{"id":1},\n{"id":"wrong"}]}',
    )
  ).rows
  assert.equal(rows.find((r) => r.Путь === '#/items/1/id')?.Строка, '3')
  assert.equal((await run('schema', '{"$ref":"https://example.test/a"}', '{}')).rows[0].Результат, 'Ошибка')
})
test('JSON и YAML сохраняют типы, CSV экранирует формулы, XML отвергает DTD', async () => {
  const data = { label: 'текст', enabled: false, ids: [1, 2], extra: null }
  const yaml = await run('convert', '# json -> yaml\n' + JSON.stringify(data))
  const json = await run('convert', '# yaml -> json\n' + yaml.text)
  assert.deepEqual(JSON.parse(json.text!), data)
  const csv = await run('convert', '# json -> csv\n[{"a":"=test","b":123}]')
  assert.ok(csv.notes?.length)
  assert.match(csv.text!, /'=test/)
  const xml = await run('convert', '# xml -> json\n<doc><name>Test</name></doc>')
  assert.equal(JSON.parse(xml.text!).doc.name, 'Test')
  await assert.rejects(run('convert', '# xml -> json\n<!DOCTYPE root><root/>'), /DTD/)
})
test('Конфликт, исключения и порядок повторных директив', async () => {
  const diff = await run(
    'compare',
    '# ignore=id,/meta/day\n{"id":1,"meta":{"day":1},"port":10}',
    '{"id":2,"meta":{},"port":20}',
    '{"id":3,"meta":{},"port":30}',
  )
  assert.equal(diff.rows.length, 1)
  assert.equal(diff.rows[0].Результат, 'Конфликт')
  assert.equal((await run('config', '[x]\na=1\na=2', '[x]\na=2\na=1')).rows.length, 2)
})
test('FILETIME и разность при переходе летнего времени', async () => {
  const rows = (
    await run(
      'time',
      'FILETIME: 116444736000000001\n2026-03-08T06:59:59Z | America/New_York\n2026-03-08T07:00:00Z | America/New_York\n2026-02-29T00:00:00Z',
    )
  ).rows
  assert.equal(rows[0].Время, '1970-01-01T00:00:00.0000001Z')
  assert.match(rows[1].Местное, /01:59:59/)
  assert.match(rows[2].Местное, /03:00:00/)
  assert.equal(rows[2]['Разность, с'], '1.0000000')
  assert.ok(rows[3].Ошибка)
})
test('Unicode и ограниченный генератор', async () => {
  const result = await run('unicode', 'аa\u200b😀')
  assert.equal(result.rows.length, 4)
  assert.equal(result.rows[2].Невидимый, 'да')
  assert.equal(result.rows[0].Похож, 'a')
  assert.equal(JSON.parse((await run('generate', 'json 3')).text!).length, 3)
  await assert.rejects(run('generate', 'ip 9999'))
})
