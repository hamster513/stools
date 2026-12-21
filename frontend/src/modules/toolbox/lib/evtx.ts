// Only the binary reader and chunk decoder run in a browser. The package entry point also imports node:fs.
import { BinaryReader, crc32Checksum } from '@ts-evtx/core/dist/src/binary/BinaryReader.js'
import { ChunkHeader } from '@ts-evtx/core/dist/src/evtx/ChunkHeader.js'
import { Record as EvtxRecord } from '@ts-evtx/core/dist/src/evtx/Record.js'
import { SaxesParser } from 'saxes'
import { describe, isEvtx, sortEvents, type RawEvent, type WindowsEvent } from './windowsEvents.ts'

const header = 4096
const block = 65536
const first = 512
const mib = 1024 * 1024
const limits = { rows: 50000, bytes: 64 * mib }
const encoder = new TextEncoder()
export type Cursor = { chunk: number; offset: number }
export type Progress = { read: number; count: number }
export type EvtxRequest = { file: Blob; start?: Cursor }
export type EvtxSummary = {
  next?: Cursor
  read: number
  skipped: number
  broken: number
  dirty: boolean
  truncated: boolean
  badHeader: boolean
}
export type EvtxMessage =
  | { kind: 'progress'; progress: Progress }
  | { kind: 'error'; error: string }
  | { kind: 'done'; summary: EvtxSummary; rows: WindowsEvent[] }

// The record header may hold the write time. Read the original 100 ns SystemTime
// from the typed BinXML substitutions, before the decoder rounds it to a JS Date.
function preciseTime(record: EvtxRecord, data: DataView, offset: number, xml: string) {
  const end = offset + record.size() - 4
  const table = record.root().children.reduce((pos, node) => pos + node.length, offset + 24)
  if (table + 4 > end) return xml
  const count = data.getUint32(table, true)
  let value = table + 4 + 4 * count
  if (value > end) return xml
  for (let i = 0; i < count; i++) {
    const decl = table + 4 + i * 4
    const size = data.getUint16(decl, true)
    if (value + size > end) break
    if (size === 8 && data.getUint8(decl + 2) === 17) {
      const ticks = data.getBigUint64(value, true)
      const ms = Number(ticks / 10000n - 11644473600000n)
      const time = new Date(ms).toISOString()
      const exact = time.slice(0, -1) + String(ticks % 10000n).padStart(4, '0') + 'Z'
      const result = xml.replace(/(<TimeCreated\b[^>]*\bSystemTime=")([^"]+)"/, (full, prefix, v) =>
        v === time ? prefix + exact + '"' : full,
      )
      if (result !== xml) return result
    }
    value += size
  }
  return xml
}

// Workers have no DOMParser. Retain the rendered XML and every named Data element in order.
export function readRecord(raw: string, index: number) {
  const event: RawEvent = { id: '', provider: '', computer: '', time: '', fields: [], raw }
  const path: string[] = []
  const parser = new SaxesParser()
  parser.on('doctype', () => {
    throw new Error('DTD')
  })
  parser.on('opentag', ({ name, attributes }) => {
    path.push(name)
    if (path.length > 64 || path[0] !== 'Event') throw new Error('Event')
    if (path.length !== 3) return
    if (path[1] === 'System') {
      if (name === 'Provider') event.provider = attributes.Name ?? ''
      if (name === 'TimeCreated') event.time = attributes.SystemTime ?? ''
    } else if (path[1] === 'EventData') {
      event.fields.push([attributes.Name ?? name, ''])
    }
  })
  function append(text: string) {
    if (path.length < 3) return
    if (path[1] === 'EventData') event.fields[event.fields.length - 1][1] += text
    if (path[1] !== 'System') return
    if (path[2] === 'EventID') event.id += text
    if (path[2] === 'Computer') event.computer += text
  }
  parser.on('text', append)
  parser.on('cdata', append)
  parser.on('closetag', () => {
    path.pop()
  })
  parser.write(raw).close()
  return describe(event, index)
}

export async function readEvtx(
  { file, start = { chunk: 0, offset: first } }: EvtxRequest,
  report: (progress: Progress) => void,
  cap = limits,
) {
  if (file.size > 256 * mib) throw new Error('Файл EVTX превышает 256 МиБ.')
  const head = new Uint8Array(await file.slice(0, header).arrayBuffer())
  if (!isEvtx(head)) throw new Error('Неверная сигнатура EVTX. Выберите журнал Windows в формате .evtx.')
  if (head.length < header) throw new Error('Заголовок EVTX обрезан.')
  const view = new DataView(head.buffer)
  if (
    view.getUint32(32, true) !== 128 ||
    view.getUint16(40, true) !== header ||
    view.getUint16(38, true) !== 3
  )
    throw new Error('Повреждён заголовок или не поддерживается версия EVTX.')
  const declared = view.getUint16(42, true)
  const available = Math.floor((file.size - header) / block)
  const summary: EvtxSummary = {
    read: header,
    skipped: 0,
    broken: 0,
    dirty: !!(view.getUint32(120, true) & 1),
    truncated: available < declared || (file.size - header) % block !== 0,
    badHeader: crc32Checksum(head.subarray(0, 120)) >>> 0 !== view.getUint32(124, true),
  }
  const rows: WindowsEvent[] = []
  let bytes = 0
  let last = 0
  const finish = () => ({ summary, rows: sortEvents(rows) })
  for (let i = start.chunk; i < available; i++) {
    const base = header + i * block
    const data = new Uint8Array(await file.slice(base, base + block).arrayBuffer())
    const reader = new BinaryReader(data)
    const chunk = new ChunkHeader(reader, 0)
    const end = chunk.nextRecordOffset()
    if (!chunk.checkMagic() || chunk.headerSize() !== 128 || end < first || end > block) {
      // Windows can reserve zero-filled blocks after the active log.
      if (i < declared || data.some(Boolean)) summary.broken++
    } else {
      const cursor = i === start.chunk ? start.offset : first
      const broken = !chunk.verify()
      if (broken) summary.broken++
      const sizes = new DataView(data.buffer)
      for (let offset = cursor; offset < end; ) {
        if (offset + 28 > end) {
          if (!broken) summary.broken++
          break
        }
        const size = sizes.getUint32(offset + 4, true)
        if (size < 28 || offset + size > end || sizes.getUint32(offset + size - 4, true) !== size) {
          if (!broken) summary.broken++
          break
        }
        try {
          const record = new EvtxRecord(reader, offset, chunk)
          const xml = preciseTime(record, sizes, offset, record.renderXml())
          const length = xml.length > cap.bytes ? xml.length : encoder.encode(xml).length
          if (length > cap.bytes) throw new Error('EVTX')
          if (rows.length >= cap.rows || bytes + length > cap.bytes) {
            summary.read = base + offset
            summary.next = { chunk: i, offset }
            return finish()
          }
          rows.push(readRecord(xml, base + offset))
          bytes += length
        } catch {
          summary.skipped++
        }
        offset += size
      }
    }
    summary.read = base + block
    if (performance.now() - last >= 100) {
      report({ read: summary.read, count: rows.length })
      last = performance.now()
    }
  }
  return finish()
}
