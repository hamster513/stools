import { test } from 'node:test'
import assert from 'node:assert/strict'
import { fileTools, inspectMetadata } from './fileTools.ts'
import type { Artifact } from './workbench.ts'

const file = (name: string, text: string, bytes = new TextEncoder().encode(text)): Artifact => ({
  name,
  text,
  bytes,
})
async function run(id: string, ...files: Artifact[]) {
  return fileTools.find((t) => t.id === 'file-' + id)!.run(files)
}
test('Дайджесты файлов, UTF-8 и массовая сверка', async () => {
  const abc = file('a', 'abc')
  const result = await run('hash', abc, file('b', 'abc', new Uint8Array([0])))
  assert.equal(result.rows[0]['SHA-256'], 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad')
  assert.equal(result.rows[0].MD5, '900150983cd24fb0d6963f7d28e17f72')
  assert.notEqual(result.rows[0].MD5, result.rows[1].MD5)
  const manifest = file(
    'SUMS',
    [result.rows[0]['SHA-256'] + '  a', 'MD5 (b) = ' + result.rows[0].MD5, result.rows[0].MD5 + ' *c'].join(
      '\n',
    ),
  )
  const check = await run('checksums', manifest, abc, file('b', 'x'))
  assert.deepEqual(
    check.rows.map((row) => row.Сообщение),
    ['Совпадает', 'Расхождение', 'Нет файла'],
  )
})
test('JWT — проверка подписи отдельно от срока, без запросов по URL', async () => {
  const { SignJWT, generateKeyPair, exportSPKI } = await import('jose')
  const pair = await generateKeyPair('ES256')
  const { publicKey } = await generateKeyPair('ES256')
  const token = await new SignJWT({ token: 'hiddenValue' })
    .setExpirationTime(1)
    .setProtectedHeader({ alg: 'ES256', jku: 'https://example.test/keys' })
    .sign(pair.privateKey)
  const input = file('token', token)
  const original = globalThis.fetch
  let calls = 0
  globalThis.fetch = async () => {
    calls++
    throw Error('Запрещено')
  }
  try {
    const result = await run('jwt', input, file('key', await exportSPKI(pair.publicKey)))
    assert.match(result.summary || '', /Подпись подтверждена/)
    assert.equal(result.rows.find((row) => row.Раздел === 'Сроки' && row.Поле === 'exp')?.Сообщение, 'Истёк')
    assert.doesNotMatch(JSON.stringify(result), /hiddenValue/)
    const wrong = await run('jwt', input, file('key', await exportSPKI(publicKey)))
    assert.match(wrong.summary || '', /не подтверждена/)
    const missing = await run('jwt', input)
    assert.match(missing.summary || '', /Не проверялась/)
    assert.equal(calls, 0)
  } finally {
    globalThis.fetch = original
  }
})
test('Цепочка, явный корень доверия, сравнение, запрос PKCS#10', async () => {
  await import('reflect-metadata')
  const lib = await import('@peculiar/x509')
  const signingAlgorithm = { name: 'ECDSA', hash: 'SHA-256' }
  const makeKey = () =>
    crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify'])
  const keys = await makeKey(),
    leafKeys = await makeKey()
  const root = await lib.X509CertificateGenerator.createSelfSigned({
    keys,
    name: 'CN=Test CA',
    extensions: [new lib.BasicConstraintsExtension(true, 0, true)],
    signingAlgorithm,
  })
  const leaf = await lib.X509CertificateGenerator.create({
    subject: 'CN=example.test',
    issuer: root.subject,
    publicKey: leafKeys.publicKey,
    signingKey: keys.privateKey,
    signingAlgorithm,
  })
  const child = file('leaf.pem', leaf.toString('pem')),
    parent = file('ca.pem', root.toString('pem'))
  const result = await run('chain', child, parent)
  assert.equal(result.rows[0].Подпись, 'Подтверждена')
  assert.match(result.summary || '', /пройдены/)
  assert.match((await run('chain', child)).summary || '', /не подтверждён/)
  const compared = await run('cert-compare', child, parent)
  assert.equal(compared.rows.find((r) => r.Поле === 'Ключ SHA-256')?.Сообщение, 'Различается')
  const request = await lib.Pkcs10CertificateRequestGenerator.create({
    name: 'CN=Test',
    keys,
    signingAlgorithm,
  })
  const csr = await run('csr', file('test.csr', request.toString('pem')))
  assert.match(csr.rows[0].Сообщение, /подтверждена/)
})
test('Office, PDF и ELF, наличие подписи отдельно от проверки', async () => {
  const { zipSync, strToU8 } = await import('fflate')
  const empty = new Uint8Array()
  const office = zipSync({
    '[Content_Types].xml': empty,
    'word/document.xml': empty,
    '_xmlsignatures/sig1.xml': empty,
    'docProps/core.xml': strToU8('<dc:title>Demo</dc:title>'),
  })
  const elf = new Uint8Array(64)
  elf.set([127, 69, 76, 70, 2, 1])
  elf[18] = 62
  const report = await inspectMetadata([
    file('a.docx', '', office),
    file('b.pdf', '%PDF-1.6\n/Author (Demo) /Type /Sig /ByteRange [0 1 4 2]'),
    file('c', '', elf),
  ])
  assert.equal(report.rows[0].title, 'Demo')
  assert.match(report.rows[0].Подпись, /XML Signature/)
  assert.equal(report.rows[1].Author, 'Demo')
  assert.equal(report.rows[1].Проверка, 'Не выполнялась')
  assert.equal(report.rows[2].Архитектура, 'x64')
})
test('PE с ограниченной таблицей сертификатов и обрезанной копией', async () => {
  const bytes = new Uint8Array(528)
  const view = new DataView(bytes.buffer)
  bytes.set([77, 90])
  view.setUint32(60, 128, true)
  view.setUint32(128, 0x4550, true)
  view.setUint16(132, 34404, true)
  view.setUint16(148, 240, true)
  view.setUint16(152, 0x20b, true)
  view.setUint32(260, 16, true)
  view.setUint32(296, 512, true)
  view.setUint32(300, 16, true)
  view.setUint32(512, 16, true)
  view.setUint16(518, 2, true)
  const report = await inspectMetadata([file('a.exe', '', bytes), file('b.exe', '', bytes.slice(0, 512))])
  assert.match(report.rows[0].Подпись, /Authenticode/)
  assert.equal(report.rows[1].Подпись, 'Не определено')
  assert.ok(report.notes?.length)
})
