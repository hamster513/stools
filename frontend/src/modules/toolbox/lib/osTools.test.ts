import { parseEvents } from './windowsEvents.ts'
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { linuxTools } from './linuxTools.ts'
import { windowsTools } from './windowsTools.ts'
const all = [...linuxTools, ...windowsTools]
const run = (id: string, ...inputs: string[]) =>
  all
    .find((t) => t.id === id)!
    .run(inputs.map((text, i) => ({ name: 'input' + i, text, bytes: new Uint8Array() })))

test('Все демонстрационные выгрузки дают результаты с источником', async () => {
  for (const tool of all) {
    const { rows } = await run(tool.id, tool.example!)
    assert.ok(rows.length, tool.id)
    assert.ok(
      rows.every((r) => r.Источник === 'input0'),
      tool.id,
    )
  }
})
test('Special bits и независимые маски ACL', async () => {
  const { rows } = await run(
    'linux-permissions',
    '7754\nrwsr-sr-T\nuser:anna:rwx\nmask::r--\ndefault:user:anna:rwx\ndefault:mask::r-x',
  )
  assert.equal(rows[0].Права, 'rwsr-sr-T')
  assert.equal(rows[1].Режим, '7754')
  assert.equal(rows[2]['С учётом маски'], 'r--')
  assert.equal(rows[4]['С учётом маски'], 'r-x')
})
test('Разделение audit по узлам и реакции на повреждение строк', async () => {
  const lines = [
    'node=a type=SYSCALL msg=audit(1712345678.123:1):',
    'node=b type=SYSCALL msg=audit(1712345678.123:1):',
    'node=a type=EOE msg=audit(1712345678.123:1):',
    'broken',
  ].join('\n')
  const result = await run('linux-audit', lines)
  assert.equal(result.rows.length, 2)
  assert.equal(result.rows[0].Строка, '1, 3')
  assert.ok(result.notes?.length)
  assert.equal((await run('linux-host', lines)).rows.length, 0)
})
test('Сокет связывается только при однозначном PID, одном хосте и снимке', async () => {
  const header = '# host=web snapshot=01\n'
  const ps = 'UID PID PPID C STIME TTY TIME CMD\nwww 25 1 0 08:30 ? 00:00 nginx'
  const ss = 'tcp LISTEN 0 128 [::]:443 [::]:* users:(("nginx",pid=25,fd=8))'
  assert.equal((await run('linux-processes', ps, ss)).rows[1].Команда, undefined)
  const result = await run('linux-processes', header + ps, header + ss)
  assert.equal(result.rows[1].Команда, 'nginx')
  assert.equal(result.rows[1].Локальный, '[::]:443')
  assert.equal(
    (await run('linux-processes', header + ps, header + ps, header + ss)).rows[2].Связь,
    'PID повторяется',
  )
})
test('Нет зоны, IPv6 и неполный journal', async () => {
  const auth = await run(
    'linux-ssh',
    'Apr 10 12:00:00 web sshd[1]: Accepted publickey for test from 2001:db8::3 port 25',
  )
  assert.equal(auth.rows[0].IP, '2001:db8::3')
  assert.equal(auth.rows[0].Время, '')
  assert.ok((await run('linux-journal', '{"broken"')).notes?.length)
})
test('Windows неизвестные субъекты, канал и наследуемый запрет', async () => {
  const { rows } = await run(
    'win-access',
    'S-1-5-21-9-8-7-1234\nD:(D;CIID;GW;;;BU)\nC:\\Files TEST\\anna:(I)(DENY)(W)',
  )
  assert.equal(rows[0].Имя, 'Неизвестный SID')
  for (const row of rows.slice(1)) {
    assert.equal(row.Наследование, 'унаследовано')
    assert.equal(row.Тип, 'Запрет')
  }
  assert.match((await run('win-events', '4624|Unknown|Security')).rows[0].Описание, /Нет записи/)
})
test('Локализация, пространства имён и запрет DTD', async () => {
  const csv = await run('win-autoruns', 'Запись;Строка запуска;Пользователь\n"Отчёт; май";report.exe;Анна')
  assert.equal(csv.rows[0].Команда, 'report.exe')
  const task = await run(
    'win-tasks',
    '<t:Task xmlns:t="urn:x"><t:Actions><t:Exec><t:Command>a &amp; b</t:Command></t:Exec></t:Actions></t:Task>',
  )
  assert.equal(task.rows[0].Команда, 'a & b')
  assert.equal((await run('win-gpo', '<!DOCTYPE GPO><GPO/>')).rows.length, 0)
})
test('ps aux принимает отдельные связи PID PPID только в одном снимке', async () => {
  const header = '# host=web snapshot=01\n'
  const aux =
    header +
    'USER PID %CPU %MEM VSZ RSS TTY STAT START TIME COMMAND\nroot 1 0 0 10 5 ? S 10:00 0:10 init\nwww 25 0 0 10 5 ? S 10:00 0:00 nginx'
  const relations = header + ' PID PPID\n 1 0\n 25 1'
  assert.equal((await run('linux-host', aux, relations)).rows[1].Дерево, '1 → 25')
  assert.equal((await run('linux-host', aux, relations, relations)).rows[1].Дерево, 'нет PPID')
})

test('XML Windows без DOM в Worker, несколько событий и пространства имён', () => {
  const first =
    '<w:Event><w:System><w:EventID>4625</w:EventID><w:Computer>lab</w:Computer></w:System><w:EventData><w:Data Name="IpAddress">192.0.2.1</w:Data></w:EventData></w:Event>'
  const items = parseEvents(
    '<w:Events xmlns:w="http://schemas.microsoft.com/win/2004/08/events/event">' +
      first +
      first +
      '</w:Events>',
  )
  assert.equal(items.length, 2)
  assert.equal(items[0].computer, 'lab')
  assert.equal(items[0].raw, first)
  assert.throws(() => parseEvents('<Event><System></Event>'), /XML/)
  assert.throws(() => parseEvents('<!DOCTYPE Event><Event/>'), /DTD/)
})
