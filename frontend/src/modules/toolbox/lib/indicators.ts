import ipaddr from 'ipaddr.js'
import { toUnicode } from 'punycode'

export interface Indicator {
  type: string
  value: string
  count: number
  scope: string
}
export function restore(value: string) {
  return value
    .replace(/\[\.]|\(\.\)|\[dot]/gi, '.')
    .replace(/\[:]/g, ':')
    .replace(/\[@]/g, '@')
    .replace(/\bhxxp(s?):\/\//gi, 'http$1://')
}
export function defang(value: string) {
  return value
    .replace(/\bhttp(s?):\/\//gi, 'hxxp$1://')
    .replaceAll('.', '[.]')
    .replaceAll('@', '[@]')
}
export function extract(raw: string): Indicator[] {
  const text = restore(raw)
  const rows = new Map<string, Indicator>()
  function add(type: string, value: string, scope = '') {
    const key = type + ':' + value
    const prev = rows.get(key)
    if (prev) {
      prev.count++
      return
    }
    if (rows.size >= 5000) throw new Error('Более 5 000 уникальных индикаторов. Разделите документ.')
    rows.set(key, { type, value, count: 1, scope })
  }
  for (const m of text.matchAll(/\bhttps?:\/\/[^\s<>"'`]+/gi)) {
    const value = m[0].replace(/[.,;:!?]+$/, '').replace(/\)$/, (x) => (m[0].includes('(') ? x : ''))
    if (value.length > 8192) continue
    if (URL.canParse(value)) add('URL', new URL(value).href)
  }
  for (const m of text.matchAll(
    /(?<![\w.+%-])[\w.+%-]{1,64}@(?:[\p{L}\d-]{1,63}\.)+[\p{L}]{2,63}(?![\w-])/gu,
  )) {
    const [user, host] = m[0].split('@')
    add('Email', user + '@' + host.toLowerCase())
  }
  for (const m of text.matchAll(
    /(?<![\p{L}\p{N}_.-])(?:[\p{L}\p{N}](?:[\p{L}\p{N}-]{0,61}[\p{L}\p{N}])?\.)+(?:xn--[a-z0-9-]{2,59}|[\p{L}]{2,63})(?![\p{L}\p{N}_-])/giu,
  )) {
    if (m[0].length > 253) continue
    if (URL.canParse('http://' + m[0])) add('Домен', new URL('http://' + m[0]).hostname)
  }
  for (const m of text.matchAll(
    /(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?!\w|\.\d)|(?<![\w:])(?:[a-f\d]{0,4}:){2,7}[a-f\d]{0,4}(?![\w:])/gi,
  )) {
    if (!ipaddr.isValid(m[0])) continue
    const ip = ipaddr.process(m[0])
    const range = ip.range()
    const scope =
      range === 'unicast'
        ? 'Публичный'
        : range === 'private' || range === 'uniqueLocal'
          ? 'Частный'
          : 'Специальный'
    add(ip.kind() === 'ipv4' ? 'IPv4' : 'IPv6', ip.toString(), scope)
  }
  for (const m of text.matchAll(/\b(?:[a-f0-9]{64}|[a-f0-9]{40}|[a-f0-9]{32})\b/gi))
    add(m[0].length === 64 ? 'SHA-256' : m[0].length === 40 ? 'SHA-1' : 'MD5', m[0].toLowerCase())
  for (const m of text.matchAll(/\b(?:CVE-\d{4}-\d{4,}|T\d{4}(?:\.\d{3})?|S-1-\d+(?:-\d+){1,15})\b/gi))
    add(/^c/i.test(m[0]) ? 'CVE' : /^t/i.test(m[0]) ? 'ATT&CK' : 'SID', m[0].toUpperCase())
  return [...rows.values()]
}

export function exportRows(rows: Indicator[], format: string, safe: boolean) {
  const data = rows.map((row) => ({
    ...row,
    value: safe && ['URL', 'Email', 'Домен', 'IPv4'].includes(row.type) ? defang(row.value) : row.value,
  }))
  if (format === 'JSON') return JSON.stringify(data, null, 2)
  if (format === 'TXT') return data.map((r) => r.value).join('\n')
  const quote = (s: string) => '"' + (/^[=+@-]/.test(s) ? "'" : '') + s.replaceAll('"', '""') + '"'
  return (
    '\uFEFFТип,Индикатор,Вхождения,Адрес\r\n' +
    data.map((r) => [r.type, r.value, String(r.count), r.scope].map(quote).join(',')).join('\r\n')
  )
}

export interface UrlReport {
  host: string
  unicode: string
  protocol: string
  port: string
  path: string
  fragment: string
  safe: string
  warnings: string[]
  params: { key: string; value: string; decoded?: string; nested?: UrlReport }[]
}
function decodeParam(value: string) {
  if (value.length > 4096) return
  try {
    let v = value
    if (/^[A-Za-z0-9+/_-]{4,}={0,2}$/.test(v)) {
      const bytes = atob(v.replaceAll('-', '+').replaceAll('_', '/'))
      v = new TextDecoder('utf-8', { fatal: true }).decode(Uint8Array.from(bytes, (c) => c.charCodeAt(0)))
      if (/\p{Cc}/u.test(v)) return
    } else if (/%[a-f0-9]{2}/i.test(v)) v = decodeURIComponent(v)
    if (/^[{[]/.test(v)) {
      JSON.parse(v)
      return v
    }
    if (v !== value) return v
  } catch {
    return
  }
}
export function inspectUrl(raw: string, depth = 0): UrlReport {
  const input = restore(raw.trim())
  if (!input || input.length > 8192 || /[\p{Cc}\\]/u.test(input))
    throw new Error('Укажите HTTP(S)-адрес до 8 192 символов без управляющих символов.')
  let url: URL
  try {
    url = new URL(input)
  } catch {
    throw new Error('Не удалось разобрать адрес. Укажите схему http:// или https://.')
  }
  if (!['http:', 'https:'].includes(url.protocol)) throw new Error('Поддерживаются только HTTP и HTTPS.')
  const host = url.hostname,
    unicode = toUnicode(host),
    warnings: string[] = []
  if (url.username || url.password)
    warnings.push('Перед @ указаны данные пользователя. Фактический хост — ' + host)
  if (unicode !== host) warnings.push('Домен в Punycode. Сверьте написание имени.')
  if (
    unicode
      .split('.')
      .some((s) => /\p{Script=Latin}/u.test(s) && /[\p{Script=Cyrillic}\p{Script=Greek}]/u.test(s))
  )
    warnings.push('В одной части домена смешаны похожие алфавиты.')
  if (url.protocol === 'http:') warnings.push('Соединение без TLS.')
  if (url.searchParams.size > 100) throw new Error('Более 100 параметров в одном адресе.')
  const params = Array.from(url.searchParams, ([key, value]) => {
    const decoded = decodeParam(value)
    const next = decoded && /^https?:\/\//i.test(decoded) ? decoded : value
    let nested: UrlReport | undefined
    if (depth < 3 && /^https?:\/\//i.test(next)) {
      try {
        nested = inspectUrl(next, depth + 1)
      } catch {
        /* show raw value */
      }
    }
    return { key, value, decoded, nested }
  })
  return {
    host,
    unicode,
    protocol: url.protocol.slice(0, -1),
    port: url.port || (url.protocol === 'https:' ? '443' : '80'),
    path: url.pathname,
    fragment: url.hash,
    safe: defang(url.href),
    warnings,
    params,
  }
}
