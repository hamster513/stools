import { test } from 'node:test'
import assert from 'node:assert/strict'
import { networkTools } from './networkTools.ts'
import { readPackets } from './packetReader.ts'

function run(id: string, text: string) {
  return networkTools
    .find((t) => t.id === 'net-' + id)!
    .run([{ name: 'sample', text, bytes: new Uint8Array() }])
}
function capture(ng: boolean, loop = false) {
  const name = loop ? [192, 12] : [1, 97, 0]
  const dns = [0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, ...name, 0, 1, 0, 1]
  const n = 28 + dns.length
  const buffer = new Uint8Array(ng ? 80 + Math.ceil(n / 4) * 4 : 40 + n)
  const v = new DataView(buffer.buffer)
  function write(offset: number, value: number) {
    v.setUint32(offset, value, true)
  }
  if (ng) {
    write(0, 0x0a0d0d0a)
    write(4, 28)
    write(8, 0x1a2b3c4d)
    write(12, 1)
    write(24, 28)
    write(28, 1)
    write(32, 20)
    write(36, 101)
    write(40, 65535)
    write(44, 20)
    write(48, 6)
    write(52, buffer.length - 48)
    write(64, 1000000)
    write(68, n)
    write(72, n)
    write(buffer.length - 4, buffer.length - 48)
  } else {
    write(0, 0xa1b2c3d4)
    write(4, 0x00040002)
    write(16, 65535)
    write(20, 101)
    write(24, 1)
    write(32, n)
    write(36, n)
  }
  buffer.set(
    [69, 0, 0, n, 0, 0, 0, 0, 64, 17, 0, 0, 192, 0, 2, 1, 192, 0, 2, 2, 4, 0, 0, 53, 0, n - 20, 0, 0, ...dns],
    ng ? 76 : 40,
  )
  return buffer
}
test('PCAP и PCAPNG, DNS и повреждённые границы', () => {
  const read = (bytes: Uint8Array) => readPackets([{ name: 'test', text: '', bytes }])
  for (const ng of [false, true]) {
    const data = capture(ng)
    const result = read(data)
    assert.equal(result.rows[0].Сообщение, 'a A')
    assert.equal(result.rows[0].Время, '1970-01-01T00:00:01.000Z')
    assert.ok(read(data.slice(0, -1)).notes?.length)
    assert.match(read(capture(ng, true)).notes!.join(''), /Цикл/)
  }
  assert.match(read(new Uint8Array(8)).notes!.join(''), /Неизвестный/)
})
test('CNAME с циклом, TXT скрыт', async () => {
  const result = await run('dns', 'a. IN CNAME b.\nb. IN CNAME a.\nb. IN TXT secret')
  assert.match(result.rows[0].Сообщение, /Цикл/)
  assert.doesNotMatch(JSON.stringify(result), /secret/)
})
test('HAR и HTTP не возвращают секреты', async () => {
  const url = 'https://user:secret@example.test/secret?token=secret'
  const headers = [
    { name: 'X-Api-Key', value: 'secret' },
    { name: 'Cookie', value: 'sid=secret' },
  ]
  const har = await run(
    'har',
    JSON.stringify({
      log: {
        entries: [{ request: { url, method: 'GET', headers }, response: { status: 500, bodySize: 21 } }],
      },
    }),
  )
  const http = await run(
    'http',
    'GET ' + url + ' HTTP/1.1\nAuthorization: secret\nCookie: sid=secret\n\nsecret',
  )
  for (const result of [har, http]) {
    assert.equal(result.rows[0].Хост, 'example.test')
    assert.match(result.rows[0].Cookies, /sid=/)
    assert.doesNotMatch(JSON.stringify(result), /secret/)
  }
})
test('Одинаковые маршруты, лучший префикс', async () => {
  const line = '192.0.2.0/24 via 10.1.1.1 dev eth0 metric 10'
  const result = await run('routes', ['default via 10.1.1.1', line, line, '? 192.0.2.1'].join('\n'))
  assert.equal(result.rows.filter((x) => x.Сообщение.includes('Равнозначный')).length, 2)
})
test('IPv4 и IPv6, несортированные границы', async () => {
  const result = await run(
    'ip',
    '::/0 0.0.0.0/0\n---\nffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff :: 255.255.255.255 0.0.0.0',
  )
  const free = result.rows.filter((r) => r.Операция.startsWith('Свободно'))
  assert.equal(
    free.reduce((n, r) => n + BigInt(r.Адресов), 0n),
    2n ** 128n + 2n ** 32n - 4n,
  )
})
test('Firewall учитывает порядок, действие, профили, направление и неизвестные условия', async () => {
  const data = [
    '#map verdict=action',
    'position;profile;direction;verdict;protocol;localport;program',
    '2;Domain;In;Allow;tcp;80;',
    '1;Domain;In;Allow;tcp;80-90;',
    '3;Public;In;Allow;tcp;80;',
    '4;Domain;Out;Block;tcp;80;',
    '5;Domain;In;Block;tcp;80;',
    '6;Domain;In;Allow;tcp;80;app',
  ]
  const result = await run('firewall', data.join('\n'))
  const messages = result.rows.map((x) => x.Сообщение)
  assert.match(messages[1], /Избыточное/)
  assert.equal(messages[2], 'Нет совпадений')
  assert.equal(messages[3], 'Нет совпадений')
  assert.match(messages[4], /В тени/)
  assert.match(messages[5], /Неполный/)
})
test('Linux и KSC', async () => {
  const linux = '-A INPUT -s 192.0.2.0/24 -p tcp --dport 443 -j ACCEPT'
  const result = await run('firewall', linux + '\n' + linux)
  assert.match(result.rows[1].Сообщение, /Дубль/)
  const ksc = {
    direction: 'входящие',
    action: 'разрешить',
    protocol: 'TCP',
    scope: { local: [], remote: [], networks: null, unread: [], local_ports: [[80, 80]], remote_ports: [] },
  }
  const report = await run('firewall', JSON.stringify({ items: [ksc, ksc] }))
  assert.match(report.rows[1].Сообщение, /Дубль/)
})
