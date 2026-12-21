import { test } from 'node:test'
import assert from 'node:assert/strict'
import { decodeValidationFile, hasXmlDeclarations, validateDocument, validationLocation } from './validator.ts'

test('JSON: objects, arrays, primitives, Unicode and arbitrary legal numbers', () => {
  for (const input of ['{}', '[]', 'null', 'true', 'false', '"Привет 😀"', '123', '-0', '9007199254740993', '1e9999', '1e-9999', '{"x":[1,null,true]}', '\uFEFF{}']) {
    assert.equal(validateDocument(input, 'json').status, 'valid', input)
  }
})

test('JSON: invalid syntax, trailing content and empty input', () => {
  for (const input of ['', ' \n ', '[1,]', '{"x":1,}', '{x:1}', 'True', 'NaN', 'Infinity', '01', '"unterminated', '{}{}', '/* comment */{}']) {
    assert.equal(validateDocument(input, 'json').status, 'invalid', input)
  }
})

test('JSON: location points at the broken line, snippets are bounded', () => {
  const result = validateDocument('{\n "x": 1,\n}', 'json')
  assert.equal(result.status, 'invalid')
  assert.equal(result.line, 3)
  assert.equal(result.column, 1)
  assert.equal(result.excerpt, '}')
  const long = validateDocument('[' + ' '.repeat(10000) + '?]', 'json')
  assert.ok((long.excerpt?.length ?? 0) <= 202)
})

test('DTD protection distinguishes declarations from literal comment/CDATA/PI content', () => {
  for (const input of ['<!DOCTYPE x SYSTEM "https://example.invalid/a.dtd"><x/>', '<!DOCTYPE x [<!ENTITY a "x">]><x/>', '<!ENTITY a SYSTEM "file:///etc/passwd">']) {
    assert.equal(validateDocument(input, 'xml').status, 'unsupported')
    assert.equal(hasXmlDeclarations(input), true)
  }
  for (const input of ['<!-- <!DOCTYPE x> --><x/>', '<x><![CDATA[<!ENTITY x>]]></x>', '<?example <!DOCTYPE x> ?><x/>']) assert.equal(hasXmlDeclarations(input), false)
})

test('UTF-8 file decoding is strict, removes BOM and enforces the byte limit', () => {
  assert.equal(decodeValidationFile(new TextEncoder().encode('\uFEFF{"я":1}')), '{"я":1}')
  assert.throws(() => decodeValidationFile(new Uint8Array([0xff, 0xfe, 0])), /UTF-8/)
  assert.throws(() => decodeValidationFile(new Uint8Array(1024 * 1024 + 1)), /1 МиБ/)
  assert.equal(validateDocument('я'.repeat(524289), 'json').status, 'unsupported')
})

test('Координаты для поля ввода учитывают BOM, окончания строк, табуляцию и UTF-16', () => {
  for (const newline of ['\n', '\r', '\r\n']) {
    const input = '\uFEFF{' + newline + '\t"ключ😀": 1,' + newline + '}'
    const result = validateDocument(input, 'json')
    assert.equal(result.line, 3)
    assert.equal(result.column, 1)
    assert.equal(result.offset, input.replace(/\r\n?/g, '\n').indexOf('}'))
    const xml = '<doc>' + newline + '\t</bad>'
    assert.equal(validationLocation(xml, 'error on line 2 at column 4: mismatch', 'xml')?.offset, 9)
  }
  const value = '\uFEFF{"😀":1,}'
  assert.equal(validateDocument(value, 'json').offset, value.indexOf('}'))
})

test('Конец документа, пустая строка и длинная строка', () => {
  const end = validateDocument('[1,\n', 'json')
  assert.deepEqual([end.line, end.column, end.offset], [2, 1, 4])
  const text = '[' + ' '.repeat(10000) + '?]'
  assert.equal(validateDocument(text, 'json').offset, 10001)
  assert.equal(validationLocation('[1,]', "Unexpected token ']', \"[1,]\" is not valid JSON", 'json')?.offset, 3)
})

test('Не угадываем позицию при неоднозначной диагностике', () => {
  const loc = (message: string) => validationLocation('a\nb', message, 'xml')
  assert.equal(loc('line 2')?.offset, 2)
  assert.equal(loc('Line Number 2, Column 8')?.column, undefined)
  assert.equal(loc('line 3 column 1'), undefined)
  assert.equal(loc('error'), undefined)
  assert.equal(validationLocation('[]]', "Unexpected token ']', \"[]]\" is not valid JSON", 'json'), undefined)
  assert.equal(validationLocation('x', 'position 12', 'json'), undefined)
  assert.equal(validateDocument('  ', 'json').offset, undefined)
})

test('XML: имя несовпадающего тега и координаты после эмодзи', () => {
  const xml = '<a>😀</bad>'
  const location = validationLocation(xml, 'error on line 1 at column 11: Opening and ending tag mismatch: a line 1 and bad', 'xml')
  assert.equal(location?.offset, xml.indexOf('bad'))
  assert.equal(location?.column, 7)
  assert.equal(location?.tokenLength, 3)
  assert.equal(validationLocation('<a>😀?', 'line 1 at column 5', 'xml')?.offset, 5)
})
