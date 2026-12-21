import { test } from 'node:test'
import assert from 'node:assert/strict'
import { parseEvents, decodeEvents, eventSummary, filterEvents } from './windowsEvents.ts'
const provider = 'Microsoft-Windows-Security-Auditing'
const event = (id: number, fields: Record<string, unknown> = {}, time = '2026-01-03T10:00:00Z') => ({
  System: {
    Provider: { Name: provider },
    EventID: id,
    TimeCreated: { SystemTime: time },
    Computer: 'dc01.example.org',
  },
  EventData: fields,
})
const read = (value: unknown) => parseEvents(JSON.stringify(value))[0]

test('4625: адрес источника, субъект, цель, тип входа и оба кода не смешиваются', () => {
  const e = read(
    event(4625, {
      SubjectUserName: 'service',
      TargetUserName: 'Иван',
      TargetDomainName: 'LAB',
      WorkstationName: 'pc2',
      IpAddress: '192.0.2.5',
      LogonType: 10,
      Status: '0xc000006d',
      SubStatus: 3221225578,
    }),
  )
  assert.equal(e.target, 'LAB\\Иван')
  assert.equal(e.actor, 'service')
  assert.equal(e.source, 'pc2')
  assert.equal(e.computer, 'dc01.example.org')
  assert.match(eventSummary(e), /удалённый интерактивный/i)
  assert.match(eventSummary(e), /неверный пароль/i)
  assert.match(eventSummary(e), /0xc000006d/)
  assert.equal(filterEvents([e], { id: '4625', user: 'иван', ip: '192.', host: 'PC2' }).length, 1)
  assert.equal(filterEvents([e], { id: '', user: 'service', ip: '203.', host: '' }).length, 0)
})
test('особые роли 4740, 4672, 4648 и 4688, неизвестные события и поставщики', () => {
  const lock = read(
    event(4740, { TargetUserName: 'user', TargetDomainName: 'WS-01', TargetSid: 'S-1-5-21-99' }),
  )
  assert.equal(lock.source, 'WS-01')
  assert.equal(lock.target, 'user')
  assert.ok(lock.queries.includes('S-1-5-21-99'))
  assert.match(eventSummary(read(event(4672, { PrivilegeList: 'SeBackupPrivilege' }))), /SeBackupPrivilege/)
  assert.match(eventSummary(read(event(4648, { TargetServerName: 'srv2' }))), /srv2/)
  const proc = read(
    event(4688, {
      NewProcessName: 'tool.exe',
      CommandLine: 'tool.exe --private',
      ParentProcessName: 'app.exe',
    }),
  )
  assert.match(eventSummary(proc), /tool.exe/)
  assert.doesNotMatch(eventSummary(proc), /private/)
  assert.ok(!proc.queries.includes('tool.exe --private'))
  for (const id of [4624, 4625, 4634, 4648, 4672, 4688, 4740]) assert.ok(read(event(id)).known)
  const other = event(4625, { Status: '0xC000006A' })
  other.System.Provider.Name = 'Another'
  assert.equal(read(other).known, false)
  assert.equal(read(event(5555)).known, false)
  assert.doesNotMatch(eventSummary(read(other)), /пароль/i)
  assert.match(eventSummary(read(event(4625, { SubStatus: '0xabcdef10' }))), /0xabcdef10/)
})
test('JSONL, массивы, повторяющиеся поля, порядок UTC и неизвестная зона', () => {
  const a = event(
    4624,
    {
      Data: [
        { Name: 'TargetUserName', Value: 'user1' },
        { Name: 'TargetUserName', Value: 'user2' },
      ],
    },
    '2026-01-03T14:00:00+03:00',
  )
  const b = event(4634, {}, '2026-01-03T10:00:00.0001234Z')
  const c = event(4672, {}, '2026-01-03T08:00:00')
  for (const input of [
    JSON.stringify([a, c, b]),
    [a, c, b].map((x) => JSON.stringify({ Event: x })).join('\r\n'),
  ]) {
    const events = parseEvents(input)
    assert.deepEqual(
      events.map((e) => e.id),
      ['4634', '4624', '4672'],
    )
    assert.match(events[0].utc, /0001234Z/)
    assert.equal(events[2].utc, '')
    assert.match(events[1].target, /user1/)
    assert.match(events[1].target, /user2/)
  }
  assert.throws(() => parseEvents(JSON.stringify(a) + '\n\n{bad}'), /строка 3/i)
})
test('Кодировки, EVTX, ограничения и неверные схемы', () => {
  const sample = '<Event>тест</Event>'
  for (const data of [
    Buffer.from('\uFEFF' + sample, 'utf16le'),
    Buffer.from('\uFEFF' + sample, 'utf16le').swap16(),
    Buffer.from(sample),
  ])
    assert.equal(decodeEvents(data), sample)
  assert.throws(() => decodeEvents(Buffer.from('ElfFile\0')), /EVTX/)
  assert.throws(() => decodeEvents(Uint8Array.of(0xff, 0xff)), /UTF/)
  assert.throws(() => parseEvents('{}'), /System/)
  assert.throws(() => parseEvents('x'.repeat(1048577)), /1 МиБ/)
  assert.throws(() => parseEvents('<!DOCTYPE x><Event/>'), /DTD/)
})
