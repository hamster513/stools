import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readEvtx, readRecord } from './evtx.ts'
import { eventSummary, isEvtx, parseEvents } from './windowsEvents.ts'

const provider = 'Microsoft-Windows-Security-Auditing'
const time = '2026-03-01T10:00:00.1234567Z'
const xml =
  '<Event><System><Provider Name="' +
  provider +
  '"/><EventID>4625</EventID>' +
  '<TimeCreated SystemTime="' +
  time +
  '"/><Computer>dc01.test</Computer></System><EventData>' +
  '<Data Name="SubjectUserName">svc</Data><Data Name="TargetUserName">Иван &amp; Пётр</Data>' +
  '<Data Name="IpAddress">192.0.2.1</Data><Data Name="LogonType">3</Data><Data Name="LogonType">10</Data>' +
  '<Data Name="SubStatus">3221225578</Data><Data Name="CommandLine">private</Data></EventData></Event>'

test('EVTX: сопоставление со сводкой JSON, повторы полей и точность UTC', () => {
  const row = readRecord(xml, 512)
  const [json] = parseEvents(
    JSON.stringify({
      System: { Provider: provider, EventID: 4625, TimeCreated: time, Computer: 'dc01.test' },
      EventData: {
        SubjectUserName: 'svc',
        TargetUserName: 'Иван & Пётр',
        IpAddress: '192.0.2.1',
        LogonType: [3, 10],
        SubStatus: 3221225578,
      },
    }),
  )
  assert.equal(eventSummary(row), eventSummary(json))
  assert.equal(row.index, 512)
  assert.equal(row.utc, time)
  assert.equal(row.info.filter(([label]) => label === 'Тип входа').length, 2)
  assert.match(eventSummary(row), /Неверный пароль/)
  assert.deepEqual(row.queries, json.queries)
  assert.ok(row.raw.includes('private') && !row.queries.includes('private'))
  assert.ok(!readRecord(xml.replace(provider, 'Other'), 1).known)
  assert.throws(() => readRecord('<!DOCTYPE Event>' + xml, 0), /DTD/)
  assert.throws(() => readRecord(xml.slice(0, -4), 0))
})

function log(blocks: number) {
  const data = Buffer.alloc(4096 + blocks * 65536)
  data.write('ElfFile\0')
  data.writeUInt32LE(128, 32)
  data.writeUInt16LE(3, 38)
  data.writeUInt16LE(4096, 40)
  data.writeUInt16LE(blocks, 42)
  return data
}
const read = (data: Uint8Array) => readEvtx({ file: new Blob([data]) }, () => {})
test('EVTX: проверка размера до чтения, сигнатуры и границ заголовка', async () => {
  assert.ok(isEvtx(log(0)))
  assert.ok(!isEvtx(Buffer.from('not EVTX')))
  await assert.rejects(read(Buffer.alloc(4096)), /сигнатура/)
  await assert.rejects(read(log(0).subarray(0, 8)), /обрезан/)
  const bad = log(0)
  bad.writeUInt16LE(8, 38)
  await assert.rejects(read(bad), /версия/)
  const large = { size: 256 * 1024 * 1024 + 1 } as Blob
  await assert.rejects(
    readEvtx({ file: large }, () => {}),
    /256 МиБ/,
  )
  const empty = await read(log(0))
  assert.equal(empty.rows.length, 0)
  assert.equal(empty.summary.broken, 0)
  assert.ok(empty.summary.badHeader)
})

test('EVTX: повреждённый блок, повтор размера записи и обрезанный хвост не маскируются', async () => {
  const data = log(3)
  const offset = 4096 + 65536
  data.write('ElfChnk\0', offset)
  data.writeUInt32LE(128, offset + 40)
  data.writeUInt32LE(544, offset + 48)
  data.writeUInt32LE(32, offset + 516)
  data.writeUInt32LE(32, offset + 540)
  const result = await read(data.subarray(0, -100))
  assert.ok(result.summary.truncated)
  assert.equal(result.summary.broken, 2)
  assert.equal(result.summary.skipped, 1)
  data.writeUInt32LE(0, offset + 540)
  const mismatch = await read(data)
  assert.equal(mismatch.summary.skipped, 0)
  assert.equal(mismatch.summary.broken, 3)
})

test('EVTX: место, зарезервированное после журнала, не считается повреждением', async () => {
  const data = log(2)
  data.writeUInt16LE(0, 42)
  const result = await read(data)
  assert.equal(result.summary.broken, 0)
  assert.equal(result.summary.read, data.length)
  assert.equal(result.summary.next, undefined)
})
