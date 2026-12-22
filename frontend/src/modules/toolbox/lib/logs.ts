import { MAX_INPUT_BYTES, parseDocument, type DataFormat, type DataRow } from './structured.ts'

export const formats = {
  auto: 'Автоопределение',
  syslog: 'Syslog',
  web: 'Nginx / Apache',
  kv: 'key=value',
  jsonl: 'JSONL',
  json: 'JSON',
  csv: 'CSV',
  xml: 'XML',
  text: 'Обычный текст',
}
export type LogFormat = keyof typeof formats
type LineFormat = Exclude<LogFormat, 'auto' | 'json' | 'xml' | 'csv'>
export type Entry = { line: number; raw: string; kind: LineFormat | 'unknown'; values: DataRow }
export type ParsedLogs = {
  label: string
  entries: Entry[]
  fields: string[]
  formatted: string
  extension: DataFormat | 'txt'
  structured?: ReturnType<typeof parseDocument>
  unknown: number
}

const levels = ['emerg', 'alert', 'crit', 'error', 'warning', 'notice', 'info', 'debug']
function syslog(line: string): DataRow | undefined {
  const prefix = /^(?:<(\d{1,3})>)?(.*)$/.exec(line)
  if (!prefix || Number(prefix[1]) > 191) return
  const level = prefix[1] ? levels[Number(prefix[1]) % 8] : ''
  const modern = /^1 (\S+) (\S+) (\S+) (\S+) (\S+) (.+)$/.exec(prefix[2])
  if (modern && prefix[1]) {
    const [, time, source, app, pid, id, tail] = modern
    const data = /^(?:-|(?:\[(?:\\.|[^\]\\])*\])+)(?: |$)/.exec(tail)
    if (!data) return
    return {
      time,
      source,
      level,
      message: tail.slice(data[0].length),
      app,
      pid,
      id,
      structuredData: data[0].trim(),
    }
  }
  const legacy =
    /^((?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) +\d{1,2} \d\d:\d\d:\d\d|\d{4}-\d\d-\d\dT\S+) (\S+) (.+)$/.exec(
      prefix[2],
    )
  if (!legacy) return
  const tag = /^([^:[\s]+)(?:\[(\d+)\])?:\s?(.*)$/.exec(legacy[3])
  return {
    time: legacy[1],
    source: legacy[2],
    level,
    message: tag?.[3] ?? legacy[3],
    app: tag?.[1] ?? '',
    pid: tag?.[2] ?? '',
  }
}
function access(line: string): DataRow | undefined {
  const m =
    /^(\S+) (\S+) (\S+) \[([^\]]+)\] "((?:\\.|[^"\\])*)" (\d{3}) (\d+|-)(?: "((?:\\.|[^"\\])*)" "((?:\\.|[^"\\])*)")?$/.exec(
      line,
    )
  if (!m) return
  const [, source, ident, user, time, message, status, bytes, referer, agent] = m
  const [method, url, protocol] = message.split(' ', 3)
  return {
    time,
    source,
    message,
    status,
    method,
    url: url ?? '',
    protocol: protocol ?? '',
    bytes,
    user,
    ident,
    referer: referer ?? '',
    agent: agent ?? '',
  }
}
function pairs(line: string): DataRow | undefined {
  const pattern = /([^\s="'<>]+)=(?:"((?:\\.|[^"\\])*)"|'((?:\\.|[^'\\])*)'|([^\s"']*))(?:\s+|$)/gy
  const result: [string, string][] = []
  while (pattern.lastIndex < line.length) {
    const m = pattern.exec(line)
    if (!m) return
    result.push([m[1], (m[2] ?? m[3] ?? m[4]).replace(/\\(["'\\])/g, '$1')])
  }
  if (!result.length || new Set(result.map(([k]) => k)).size !== result.length) return
  return Object.fromEntries(result)
}
function record(raw: string, line: number, mode: LogFormat): Entry {
  const s = raw.trim()
  const unknown: Entry = { raw, line, kind: 'unknown', values: {} }
  if (mode === 'text') return { raw, line, kind: 'text', values: { message: raw } }
  if (!s) return unknown
  if (mode === 'jsonl' || (mode === 'auto' && /^[{[]/.test(s))) {
    try {
      const value = parseDocument(s, 'json').value
      const values: DataRow =
        value !== null && typeof value === 'object' && !Array.isArray(value) ? (value as DataRow) : { value }
      return { raw, line, kind: 'jsonl', values }
    } catch {
      return unknown
    }
  }
  for (const [kind, parse] of [
    ['web', access],
    ['kv', pairs],
    ['syslog', syslog],
  ] as const) {
    if (mode !== kind && mode !== 'auto') continue
    const values = parse(s)
    if (values) return { raw, line, kind, values }
  }
  return unknown
}
export function parseLogs(input: string, mode: LogFormat = 'auto', delimiter = ','): ParsedLogs {
  if (new TextEncoder().encode(input).length > MAX_INPUT_BYTES) throw new Error('Ввод превышает 1 МиБ.')
  const source = input.replace(/^\uFEFF/, '')
  if (!source.trim()) throw new Error('Вставьте журнал или откройте файл.')
  const doc = (format: DataFormat, separator = delimiter): ParsedLogs => {
    const structured = parseDocument(source, format, separator)
    return {
      label: formats[format],
      entries: [],
      fields: structured.fields,
      formatted: structured.text,
      extension: format,
      structured,
      unknown: 0,
    }
  }
  if (mode === 'xml' || mode === 'csv' || mode === 'json') return doc(mode)
  const trimmed = source.trimStart()
  if (mode === 'auto') {
    if (/^<(?:[a-zA-Z_?!])/.test(trimmed)) return doc('xml')
    if (/^[{[]/.test(trimmed)) {
      try {
        return doc('json')
      } catch {
        /* Multiple entries or an incomplete line. */
      }
    }
  }
  const lines = source.split(/\r\n?|\n/, 50002)
  if (lines.at(-1) === '') lines.pop()
  if (lines.length > 50000) throw new Error('Слишком много строк. Разделите журнал на части до 50 000 строк.')
  if (mode === 'auto' && lines.length > 1 && /^[\p{L}_]/u.test(lines[0]) && !lines[0].includes('=')) {
    for (const d of [',', ';', '\t', '|']) {
      if (!lines[0].includes(d)) continue
      try {
        const parsed = doc('csv', d)
        if (parsed.fields.length > 1) return parsed
      } catch {
        /* Preserve unrecognised lines. */
      }
    }
  }
  const entries = lines.map((raw, i) => record(raw, i + 1, mode))
  const kinds = new Set(entries.map((e) => e.kind))
  kinds.delete('unknown')
  const unknown = entries.filter((e) => e.kind === 'unknown').length
  const only = kinds.size === 1 ? [...kinds][0] : undefined
  const label =
    mode !== 'auto'
      ? formats[mode]
      : only && only !== 'unknown'
        ? formats[only]
        : kinds.size
          ? 'Смешанный журнал'
          : 'Формат не распознан'
  const fields = [...new Set(entries.flatMap((e) => Object.keys(e.values)))]
  const jsonl = only === 'jsonl' && !unknown
  return {
    label,
    entries,
    fields,
    unknown,
    formatted: jsonl ? entries.map((e) => JSON.stringify(JSON.parse(e.raw))).join('\n') : source,
    extension: jsonl ? 'jsonl' : 'txt',
  }
}

export function filterEntries(entries: Entry[], query: string, onlyUnknown: boolean) {
  const needle = query.trim().toLowerCase()
  return entries.filter(
    (e) => (!onlyUnknown || e.kind === 'unknown') && (!needle || e.raw.toLowerCase().includes(needle)),
  )
}
