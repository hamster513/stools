import test from 'node:test'
import assert from 'node:assert/strict'
import { extract, defang, inspectUrl, exportRows } from './indicators.ts'
import { parseMail } from './mail.ts'

test('IOC: восстановление, повторы, приватные сети, границы идентификаторов', () => {
  const values = extract(
    'hxxps[:]//EXAMPLE[.]org/a. example.org 10.1.1.1 10.1.1.1 999.4.3.2 2001:db8::1 x@host.org CVE-2026-1234 T1059.001 S-1-5-21-555 ' +
      'a'.repeat(64),
  )
  assert.equal(values.find((x) => x.type === 'URL')?.value, 'https://example.org/a')
  assert.equal(values.find((x) => x.value === 'example.org')?.count, 2)
  assert.equal(values.find((x) => x.value === '10.1.1.1')?.scope, 'Частный')
  assert.equal(values.filter((x) => x.type === 'IPv4').length, 1)
  for (const kind of ['IPv6', 'Email', 'CVE', 'ATT&CK', 'SID', 'SHA-256'])
    assert.ok(
      values.some((x) => x.type === kind),
      kind,
    )
  assert.equal(defang('https://host.org/a'), 'hxxps://host[.]org/a')
  assert.match(exportRows(extract('+test@example.org'), 'CSV', false), /'\+test/)
})

test('URL: Unicode, повторные параметры, вложенные ссылки, Base64 и запрет активных схем', () => {
  const url = inspectUrl(
    'https://login.test@еxample.org:8443/path?q=1&q=2&next=https%3A%2F%2Fexample.org&data=eyJhIjoxfQ==',
  )
  assert.ok(url.host.startsWith('xn--'))
  assert.equal(url.unicode, 'еxample.org')
  assert.ok(url.warnings.length >= 2)
  assert.equal(url.params.length, 4)
  assert.equal(url.params[2].nested?.host, 'example.org')
  assert.match(url.params[3].decoded ?? '', /"a"/)
  assert.throws(() => inspectUrl('javascript:alert(1)'))
})

test('EML: порядок доставки, заявленные проверки, безопасный текст, адреса и контрольные суммы', async () => {
  const source = [
    'Received: by last.test; Tue, 2 Jan 2024 10:11:12 +0000',
    'Received: by first.test; Tue, 2 Jan 2024 10:10:12 +0000',
    'From: A <a@example.org>',
    'Reply-To: b@other.test',
    'Authentication-Results: mx.test; spf=fail; dkim=pass; dmarc=fail',
    'Subject: Demo',
    'Content-Type: multipart/mixed; boundary=test',
    '',
    '--test',
    'Content-Type: text/html; charset=utf-8',
    '',
    '<a href="https://example.org/a?x=1&amp;y=2">https://display.test/</a><script>hidden()</script>',
    '--test',
    'Content-Disposition: attachment; filename=test.txt',
    'Content-Type: text/plain',
    'Content-Transfer-Encoding: base64',
    '',
    'YWJj',
    '--test--',
  ].join('\r\n')
  const mail = await parseMail(source)
  assert.match(mail.route[0], /first.test/)
  assert.match(mail.auth.join(' '), /spf=fail/)
  assert.ok(mail.warnings.some((w) => w.includes('display.test')))
  assert.equal(mail.files[0].sha256, 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad')
  assert.ok(mail.indicators.some((x) => x.value === 'https://example.org/a?x=1&y=2'))
  assert.ok(!mail.body.includes('<script>'))
  await assert.rejects(parseMail('just bad data'))
})

test('Outlook MSG: чтение Unicode и транспортных заголовков из бинарного контейнера', async () => {
  const { burn } = await import('@kenjiuno/msgreader/lib/Burner.js')
  const entries = Object.entries({
    '0037': 'Тест Outlook',
    '1000': 'Письмо https://notice.example.org/',
    '007D': 'From: a@example.org\r\nReceived: by relay.test\r\n',
  }).map(([id, value]) => {
    const bytes = new Uint8Array(Buffer.from(value, 'utf16le'))
    return {
      name: '__substg1.0_' + id + '001F',
      type: 2 as const,
      length: bytes.length,
      binaryProvider: () => bytes,
    }
  })
  const msg = burn([
    { name: 'Root Entry', type: 5, length: 0, children: entries.map((_, i) => i + 1) },
    ...entries,
  ])
  const result = await parseMail(msg.slice().buffer, true)
  assert.equal(result.fields['Тема'], 'Тест Outlook')
  assert.match(result.route[0], /relay.test/)
  assert.match(result.body, /Письмо/)
  assert.ok(result.indicators.some((x) => x.value === 'notice.example.org'))
  await assert.rejects(parseMail(new ArrayBuffer(16), true))
})

test('Ограничения и ошибочные данные не становятся валидными результатами', () => {
  assert.throws(
    () => extract(Array.from({ length: 5001 }, (_, i) => 'host' + i + '.test').join(' ')),
    /5 000/,
  )
  assert.throws(() => inspectUrl('https://example.org/?' + 'n=1&'.repeat(101)), /100/)
  assert.deepEqual(extract('999.9.9.9 12:45:56 ' + 'a'.repeat(65)), [])
})
