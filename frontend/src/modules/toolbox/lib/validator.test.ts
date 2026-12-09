import { test } from 'node:test'
import assert from 'node:assert/strict'
import { decodeValidationFile, hasXmlDeclarations, validateDocument } from './validator.ts'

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
