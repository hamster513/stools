import ipaddr from 'ipaddr.js'
import type { Artifact, Report, Row } from './workbench.ts'

const decoder = new TextDecoder()
const message = 'Пакет обрезан или содержит неверную длину'
const protocols: Record<number, string> = {
  1: 'ICMP',
  6: 'TCP',
  17: 'UDP',
  47: 'GRE',
  50: 'ESP',
  58: 'ICMPv6',
}
const recordTypes: Record<number, string> = {
  1: 'A',
  2: 'NS',
  5: 'CNAME',
  6: 'SOA',
  12: 'PTR',
  15: 'MX',
  16: 'TXT',
  28: 'AAAA',
  33: 'SRV',
  65: 'HTTPS',
}
const versions: Record<number, string> = {
  768: 'SSL 3.0',
  769: 'TLS 1.0',
  770: 'TLS 1.1',
  771: 'TLS 1.2',
  772: 'TLS 1.3',
}

// Each parser receives a view bounded by its enclosing block, packet or record.
function part(data: DataView, start: number, length = data.byteLength - start) {
  if (start < 0 || length < 0 || length > data.byteLength - start) throw Error(message)
  return new DataView(data.buffer, data.byteOffset + start, length)
}
function bytes(data: DataView, start: number, length: number) {
  const view = part(data, start, length)
  return new Uint8Array(view.buffer, view.byteOffset, view.byteLength)
}
function ip(data: DataView, start: number, length: number) {
  return ipaddr.fromByteArray(Array.from(bytes(data, start, length))).toString()
}
function hostname(value: string) {
  return /^[\w.-]{1,253}$/.test(value) ? value : '[скрыто]'
}

function dns(data: DataView) {
  const fields: string[] = []
  function name(at: number) {
    const labels: string[] = []
    let end = 0,
      size = 0
    const seen = new Set<number>()
    for (;;) {
      if (seen.has(at) || seen.size > 128) throw Error('Цикл или слишком длинное имя DNS')
      seen.add(at)
      const length = data.getUint8(at++)
      if (length === 0) return { value: labels.join('.') || '.', next: end || at }
      if ((length & 192) === 192) {
        end ||= at + 1
        at = ((length & 63) << 8) | data.getUint8(at)
        continue
      }
      size += length + 1
      if (length > 63 || size > 254) throw Error('Некорректное имя DNS')
      labels.push(hostname(decoder.decode(bytes(data, at, length))))
      at += length
    }
  }
  const questions = data.getUint16(4)
  const total = questions + data.getUint16(6)
  let p = 12
  for (let i = 0; i < Math.min(total, 16); i++) {
    const label = name(p)
    const type = data.getUint16(label.next)
    p = label.next + 4
    part(data, p, 0)
    let value = ''
    if (i >= questions) {
      const length = data.getUint16(p + 8)
      p += 10
      part(data, p, length)
      if ((type === 1 && length === 4) || (type === 28 && length === 16)) value = ip(data, p, length)
      if ([2, 5, 12].includes(type)) {
        const target = name(p)
        if (target.next !== p + length) throw Error(message)
        value = target.value
      }
      p += length
    }
    fields.push([label.value, recordTypes[type] || type, value].join(' ').trim())
  }
  if (total > 16) fields.push('…')
  return fields.join(', ')
}

function tls(data: DataView) {
  const record = part(data, 5, data.getUint16(3))
  const kind = record.getUint8(0)
  if (kind !== 1 && kind !== 2) return 'TLS'
  const hello = part(record, 4, record.getUint32(0) & 0xffffff)
  const result = [kind === 1 ? 'ClientHello' : 'ServerHello']
  let version = versions[hello.getUint16(0)] || 'TLS'
  let p = 35 + hello.getUint8(34)
  if (kind === 1) {
    p += hello.getUint16(p) + 2
    p += hello.getUint8(p) + 1
  } else {
    result.push('cipher=0x' + hello.getUint16(p).toString(16).padStart(4, '0'))
    p += 3
  }
  if (p === hello.byteLength) return [...result, version].join(' ')
  const extensions = part(hello, p + 2, hello.getUint16(p))
  for (let i = 0; i < extensions.byteLength; ) {
    const id = extensions.getUint16(i)
    const value = part(extensions, i + 4, extensions.getUint16(i + 2))
    if (id === 0 && kind === 1 && value.getUint8(2) === 0) {
      result.push('SNI=' + hostname(decoder.decode(bytes(value, 5, value.getUint16(3)))))
    }
    if (id === 16) {
      const alpn = decoder.decode(bytes(value, 3, value.getUint8(2)))
      result.push('ALPN=' + (/^(?:http\/1\.[01]|h2|h3|dot|mqtt)$/.test(alpn) ? alpn : 'другой'))
    }
    if (id === 43) {
      const offered = []
      for (let j = kind === 1 ? 1 : 0; j < value.byteLength; j += 2) {
        const v = versions[value.getUint16(j)]
        if (v) offered.push(v)
      }
      if (offered.length) version = offered.join('/')
    }
    i += 4 + value.byteLength
  }
  return [...result, version].join(' ')
}

type Packet = { protocol: string; source: string; target: string; detail: string; warning?: string }
function packet(frame: DataView, link: number): Packet {
  let offset = 0,
    type: number
  if (link === 1 || link === 113 || link === 276) {
    offset = link === 1 ? 14 : link === 113 ? 16 : 20
    type = frame.getUint16(link === 276 ? 0 : offset - 2)
    while (type === 0x8100 || type === 0x88a8) {
      type = frame.getUint16(offset + 2)
      offset += 4
    }
  } else if ([0, 101, 108, 228, 229].includes(link)) {
    if (link === 0 || link === 108) offset = 4
    type = frame.getUint8(offset) >> 4 === 6 ? 0x86dd : 0x800
  } else throw Error('Не поддерживается тип канала ' + link)
  const out: Packet = { protocol: '', source: '', target: '', detail: '' }
  const data = part(frame, offset)
  let p: number,
    end: number,
    proto: number,
    fragment = false
  if (type === 0x800) {
    p = (data.getUint8(0) & 15) * 4
    end = data.getUint16(2)
    if (data.getUint8(0) >> 4 !== 4 || p < 20 || end < p) throw Error(message)
    out.source = ip(data, 12, 4)
    out.target = ip(data, 16, 4)
    proto = data.getUint8(9)
    fragment = !!(data.getUint16(6) & 0x3fff)
  } else if (type === 0x86dd) {
    if (data.getUint8(0) >> 4 !== 6) throw Error(message)
    out.source = '[' + ip(data, 8, 16) + ']'
    out.target = '[' + ip(data, 24, 16) + ']'
    p = 40
    end = p + data.getUint16(4)
    proto = data.getUint8(6)
    while ([0, 43, 60].includes(proto)) {
      const length = (data.getUint8(p + 1) + 1) * 8
      proto = data.getUint8(p)
      p += length
    }
    fragment = proto === 44
  } else {
    out.protocol = type === 0x806 ? 'ARP' : 'EtherType 0x' + type.toString(16)
    return out
  }
  out.protocol = protocols[proto] || 'IP ' + proto
  if (end > data.byteLength) out.warning = message
  if (fragment) {
    out.warning = 'Фрагмент IP без сборки'
    return out
  }
  if (proto !== 6 && proto !== 17) return out
  const stream = part(data, p, Math.min(end, data.byteLength) - p)
  const from = stream.getUint16(0),
    to = stream.getUint16(2)
  out.source += ':' + from
  out.target += ':' + to
  const header = proto === 6 ? (stream.getUint8(12) >> 4) * 4 : 8
  if (proto === 6 && header < 20) throw Error(message)
  const payload = proto === 6 ? part(stream, header) : part(stream, 8, stream.getUint16(4) - 8)
  try {
    if (payload.byteLength && [from, to].some((port) => port === 53 || port === 5353)) {
      out.protocol += '/DNS'
      out.detail = dns(proto === 6 ? part(payload, 2, payload.getUint16(0)) : payload)
    } else if (
      proto === 6 &&
      payload.byteLength >= 3 &&
      payload.getUint8(0) === 22 &&
      payload.getUint8(1) === 3
    ) {
      out.protocol += '/TLS'
      out.detail = tls(payload)
    }
  } catch (e) {
    out.warning = e instanceof RangeError ? message : (e as Error).message
  }
  return out
}

type CaptureInterface = { link: number; scale: number; offset: number }
function capture(
  file: Artifact,
  add: (value: Packet, time: number, length: number, index: number) => void,
  warn: (value: string) => void,
) {
  const view = new DataView(file.bytes.buffer, file.bytes.byteOffset, file.bytes.byteLength)
  if (view.byteLength < 4) throw Error('Обрезан заголовок захвата')
  const magic = view.getUint32(0)
  let little = magic === 0xd4c3b2a1 || magic === 0x4d3cb2a1
  let index = 0
  function read(block: DataView, offset: number, length: number, wire: number, link: number, time = NaN) {
    if (length < wire) warn('Есть пакеты, обрезанные при захвате')
    if (++index > 100000) throw Error('Достигнут предел 100 000 пакетов')
    try {
      const value = packet(part(block, offset, length), link)
      if (value.warning) warn(value.warning)
      add(value, time, wire, index)
    } catch (e) {
      if ((e as Error).message === 'Лимит 10 000 соединений') throw e
      warn(e instanceof RangeError ? message : (e as Error).message)
    }
  }
  if ([0xa1b2c3d4, 0xd4c3b2a1, 0xa1b23c4d, 0x4d3cb2a1].includes(magic)) {
    const scale = magic === 0xa1b23c4d || magic === 0x4d3cb2a1 ? 1e6 : 1e3
    if (view.getUint16(4, little) !== 2) throw Error('Не поддерживается версия PCAP')
    const link = view.getUint32(20, little) & 0xffff
    for (let p = 24; p < view.byteLength; ) {
      const length = view.getUint32(p + 8, little)
      const time = view.getUint32(p, little) * 1000 + view.getUint32(p + 4, little) / scale
      read(part(view, p + 16, length), 0, length, view.getUint32(p + 12, little), link, time)
      p += 16 + length
    }
    return
  }
  if (magic !== 0x0a0d0d0a) throw Error('Неизвестный формат, ожидается PCAP или PCAPNG')
  const interfaces: CaptureInterface[] = []
  for (let p = 0; p < view.byteLength; ) {
    const type = view.getUint32(p, little)
    if (type === magic) {
      const order = view.getUint32(p + 8)
      if (order !== 0x1a2b3c4d && order !== 0x4d3c2b1a) throw Error('Неверный порядок байтов PCAPNG')
      little = order === 0x4d3c2b1a
      interfaces.length = 0
    }
    const size = view.getUint32(p + 4, little)
    if (size < (type === magic ? 28 : 12) || size % 4 || view.getUint32(p + size - 4, little) !== size) {
      throw Error('Неверная длина блока PCAPNG')
    }
    const block = part(view, p + 8, size - 12)
    if (type === 1) {
      const iface = { link: block.getUint16(0, little), scale: 1e-3, offset: 0 }
      part(block, 0, 8)
      for (let i = 8; i < block.byteLength; ) {
        const code = block.getUint16(i, little)
        const length = block.getUint16(i + 2, little)
        if (!code) break
        const value = part(block, i + 4, length)
        if (code === 9) {
          const resolution = value.getUint8(0)
          iface.scale = 1000 / (resolution & 128 ? 2 : 10) ** (resolution & 127)
        }
        if (code === 14) iface.offset = Number(value.getBigInt64(0, little)) * 1000
        i += 4 + Math.ceil(length / 4) * 4
      }
      interfaces.push(iface)
    } else if (type === 6 || type === 2 || type === 3) {
      const id = type === 6 ? block.getUint32(0, little) : type === 2 ? block.getUint16(0, little) : 0
      const iface = interfaces[id]
      if (!iface) warn('Неизвестный интерфейс PCAPNG')
      else if (type === 3) {
        const wire = block.getUint32(0, little)
        read(block, 4, Math.min(wire, block.byteLength - 4), wire, iface.link)
      } else {
        const time =
          (block.getUint32(4, little) * 2 ** 32 + block.getUint32(8, little)) * iface.scale + iface.offset
        read(block, 20, block.getUint32(12, little), block.getUint32(16, little), iface.link, time)
      }
    }
    p += size
  }
}

export function readPackets(files: Artifact[]): Report {
  const rows: Row[] = []
  const notes = new Set<string>()
  const totals = new Map<string, number>()
  for (const file of files) {
    const warn = (value: string) => {
      if (notes.size < 50) notes.add(file.name + ' — ' + value)
    }
    const flows = new Map<string, Row>()
    try {
      capture(
        file,
        (packet, time, size, index) => {
          const { protocol, source, target, detail } = packet
          totals.set(protocol, (totals.get(protocol) || 0) + 1)
          const key = [protocol, ...[source, target].sort(), detail].join('|')
          let flow = flows.get(key)
          if (!flow) {
            if (rows.length >= 10000) throw Error('Лимит 10 000 соединений')
            flow = {
              Время: Math.abs(time) < 8.64e15 ? new Date(time).toISOString() : '',
              Источник: file.name,
              Строка: String(index),
              Протокол: protocol,
              Откуда: source,
              Куда: target,
              Пакетов: '0',
              Байт: '0',
              Сообщение: detail,
            }
            flows.set(key, flow)
            rows.push(flow)
          }
          flow.Пакетов = String(Number(flow.Пакетов) + 1)
          flow.Байт = String(Number(flow.Байт) + size)
        },
        warn,
      )
    } catch (e) {
      warn(e instanceof RangeError ? 'Обрезан блок захвата' : (e as Error).message)
    }
  }
  return {
    rows,
    notes: [...notes],
    summary:
      [...totals]
        .slice(0, 40)
        .map(([k, v]) => k + ' × ' + v)
        .join(', ') || 'Нет разобранных пакетов',
  }
}
