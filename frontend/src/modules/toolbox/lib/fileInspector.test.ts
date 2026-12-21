import test from 'node:test'
import assert from 'node:assert/strict'
import { inspectFile } from './fileInspector.ts'
import { parseMail, inspectAttachment } from './mail.ts'
import { burn, type Entry } from '@kenjiuno/msgreader/lib/Burner.js'

function zip(names: string[], encrypted = -1) {
  const local: Buffer[] = [],
    central: Buffer[] = []
  let offset = 0
  names.forEach((value, i) => {
    const name = Buffer.from(value)
    const header = Buffer.alloc(30),
      entry = Buffer.alloc(46)
    header.writeUInt32LE(0x04034b50)
    header.writeUInt16LE(name.length, 26)
    entry.writeUInt32LE(0x02014b50)
    entry.writeUInt16LE(name.length, 28)
    entry.writeUInt32LE(offset, 42)
    if (i === encrypted) {
      header.writeUInt16LE(1, 6)
      entry.writeUInt16LE(1, 8)
    }
    local.push(header, name)
    central.push(entry, name)
    offset += 30 + name.length
  })
  const end = Buffer.alloc(22)
  end.writeUInt32LE(0x06054b50)
  end.writeUInt16LE(names.length, 8)
  end.writeUInt16LE(names.length, 10)
  end.writeUInt32LE(Buffer.concat(central).length, 12)
  end.writeUInt32LE(offset, 16)
  return Buffer.concat([...local, ...central, end])
}
test('Проверка сигнатуры, подмены, хеша, длины HEX и ограничений', () => {
  const report = inspectFile('picture.pdf', 'application/pdf', Buffer.from('abc'))
  assert.equal(report.sha256, 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad')
  assert.equal(report.format, 'Неизвестный формат')
  assert.equal(inspectFile('a.pdf', '', Buffer.from('%PDF-1.7')).mismatch, false)
  assert.equal(inspectFile('a.pdf', '', zip(['a'])).mismatch, true)
  assert.equal(inspectFile('a.jpg', '', Buffer.from('89504e470d0a1a0a', 'hex')).mismatch, true)
  assert.equal(inspectFile('a', '', new Uint8Array(300)).hex.split('\n').length, 17)
  assert.equal(inspectFile('a', '', new Uint8Array()).size, 0)
  assert.throws(() => inspectFile('a', '', new Uint8Array(16 * 1024 * 1024 + 1)), /16 МиБ/)
  const pe = Buffer.alloc(128)
  pe.write('MZ')
  pe.writeUInt32LE(72, 60)
  pe.write('PE\0\0', 72)
  assert.equal(inspectFile('a.pdf', '', pe).format, 'Windows PE')
  assert.notEqual(inspectFile('a.pdf', '', Buffer.from('MZ')).format, 'Windows PE')
})
test('Каталог ZIP: признаки Office, макросы и шифрование за пределами предпросмотра', () => {
  const doc = ['[Content_Types].xml', 'word/document.xml']
  const result = inspectFile('a.docx', '', zip(doc))
  assert.match(result.format, /Word/)
  assert.equal(result.mismatch, false)
  const data = zip([...doc, ...Array(501).fill('empty'), 'word/vbaProject.bin'], 503)
  const archive = inspectFile('a.docx', '', data).archive!
  assert.equal(archive.entries.length, 500)
  assert.equal(archive.total, 504)
  assert.equal(archive.encrypted, 1)
  assert.equal(archive.macros, true)
  assert.ok(inspectFile('a.zip', '', data.subarray(0, -1)).warning)
  const corrupt = zip(['a'])
  corrupt.writeUInt32LE(0xfffffffe, corrupt.length - 6)
  assert.ok(inspectFile('a.zip', '', corrupt).warning)
})
function outlook() {
  const entries: Entry[] = [{ name: 'Root Entry', type: 5, length: 0, children: [1, 2, 5] }]
  function stream(name: string, b: Buffer) {
    const data = new Uint8Array(b)
    entries.push({ name: '__substg1.0_' + name, type: 2, length: data.length, binaryProvider: () => data })
  }
  stream('0037001F', Buffer.from('Тест', 'utf16le'))
  for (const i of [0, 1]) {
    entries.push({
      name: '__attach_version1.0_#0000000' + i,
      type: 1,
      length: 0,
      children: [entries.length + 1, entries.length + 2],
    })
    stream('3707001F', Buffer.from('same.pdf', 'utf16le'))
    stream('37010102', Buffer.from(i ? '%PDF-1.7' : 'abc'))
  }
  return burn(entries).slice().buffer
}
for (const msg of [false, true])
  test((msg ? 'MSG' : 'EML') + ' — одноимённые вложения и проверка контрольной суммы', async () => {
    const raw = msg
      ? outlook()
      : [
          'Subject: Demo',
          'Content-Type: multipart/mixed; boundary=X',
          '',
          ...['abc', '%PDF-1.7'].flatMap((body) => [
            '--X',
            'Content-Type: application/octet-stream',
            'Content-Disposition: attachment; filename=same.pdf',
            '',
            body,
          ]),
          '--X--',
        ].join('\r\n')
    const { files } = await parseMail(raw, msg)
    assert.equal(files.length, 2)
    assert.equal(files[0].name, files[1].name)
    assert.notEqual(files[0].sha256, files[1].sha256)
    const second = await inspectAttachment(raw, msg, files[1])
    assert.equal(second.format, 'PDF')
    assert.equal(second.sha256, files[1].sha256)
    await assert.rejects(inspectAttachment(raw, msg, { ...files[1], index: 0 }), /совпад/)
  })
