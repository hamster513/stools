import { api } from '@/api/client'
import type { IndexItem, IndexSource } from '@/platform/search/api'
import type { Row } from './workbench'

type Match = {
  id: string
  title: string
  reason: string
  href: string
  observed_at: string | null
  facts: { label: string; value: string }[]
}
type Group = { id: string; title: string; status: string; note: string; items: Match[]; has_more: boolean }
export function lookupTerms(rows: Row[]) {
  return [
    ...new Set(
      rows
        .flatMap((r) => [
          r.Тип === 'Рекомендация' || r.Тип === 'Продукт и версия' || r.Тип === 'Версия'
            ? ''
            : r.CVE || r.Значение || r.SID || r.IP || r.Хост || r.Пакет || r.Компонент || r.Продукт || '',
        ])
        .flatMap((s) => s.split(/[,;\n]\s*/))
        .map((s) => s.trim())
        .filter((s) => s && s !== '-' && s.length <= 253 && !s.includes('://')),
    ),
  ]
}
export function cves(rows: Row[]) {
  return [
    ...new Set(
      rows.flatMap((r) => (r.CVE || r.Значение || '').toUpperCase().match(/\bCVE-\d{4}-\d{4,19}\b/g) ?? []),
    ),
  ]
}
function freshness(date: string | null) {
  if (!date || !Number.isFinite(Date.parse(date))) return 'Дата неизвестна'
  return Date.now() - Date.parse(date) > 30 * 86400000 ? 'Старше 30 дней' : 'До 30 дней'
}
export async function searchOne(query: string): Promise<Row[]> {
  if (!/^CVE-\d{4}-\d{4,19}$/i.test(query)) {
    const result = await api.post<{ items: IndexItem[]; sources: IndexSource[] }>('/api/search/index', {
      query,
      summary: false,
      limit: 20,
    })
    return [
      ...result.items.map(
        (v): Row => ({
          Запрос: query,
          Источник: v.label,
          Совпадение: v.title,
          Статус: v.historical ? 'История' : 'Проверить совпадение',
          Дата: v.observed_at || '',
          Ссылка: v.href || '',
        }),
      ),
      ...result.sources
        .filter((s) => s.status !== 'ready')
        .map((s): Row => ({ Запрос: query, Источник: s.label, Статус: s.status })),
      ...(!result.items.length ? [{ Запрос: query, Статус: 'В доступном индексе нет совпадений' }] : []),
    ]
  }
  const result = await api.post<{ groups: Group[] }>('/api/toolbox/lookup', { query, kind: 'cve' })
  const out: Row[] = []
  for (const g of result.groups) {
    if (g.status === 'not_applicable') continue
    const base = { CVE: query, Источник: g.title }
    if (!g.items.length)
      out.push({ ...base, Статус: g.status === 'denied' ? 'Нет доступа' : g.note || 'Совпадений нет' })
    for (const v of g.items) {
      const linked = g.id === 'vm_hosts' || g.id === 'images'
      out.push({
        ...base,
        Статус: linked ? 'Есть в выгрузке' : 'Сведения',
        Совпадение: v.title,
        Основание: v.reason,
        Дата: v.observed_at || '',
        Давность: freshness(v.observed_at),
        Детали: v.facts.map((f) => f.label + ' — ' + f.value).join(', '),
        Ссылка: v.href,
        Объект: g.id + '/' + v.id,
      })
    }
    if (g.has_more) out.push({ ...base, Статус: 'Показана часть результатов. Откройте источник.' })
  }
  return out
}
export function navigator(ids: string[]) {
  return {
    name: 'TBX',
    domain: 'enterprise-attack',
    versions: { layer: '4.5', navigator: '4.9.0' },
    techniques: ids.map((techniqueID) => ({ techniqueID, enabled: true, color: '#4586e6', score: 1 })),
  }
}
function uuid() {
  if (crypto.randomUUID) return crypto.randomUUID()
  const bytes = crypto.getRandomValues(new Uint8Array(16))
  bytes[6] = (bytes[6] & 15) | 64
  bytes[8] = (bytes[8] & 63) | 128
  return Array.from(
    bytes,
    (v, i) => ([4, 6, 8, 10].includes(i) ? '-' : '') + v.toString(16).padStart(2, '0'),
  ).join('')
}
export function stix(rows: Row[]) {
  const types: Record<string, string> = {
    IPv4: 'ipv4-addr',
    IPv6: 'ipv6-addr',
    Домен: 'domain-name',
    URL: 'url',
    Email: 'email-addr',
    'Email-адрес': 'email-addr',
  }
  const now = new Date().toISOString()
  const objects = rows.flatMap((r) => {
    const hash = ['SHA-256', 'SHA-1', 'MD5'].includes(r.Тип)
    const type = hash ? 'file' : Object.hasOwn(types, r.Тип) ? types[r.Тип] : undefined
    const value = r.Значение
    if (!value || !type) return []
    const prop = hash ? "file:hashes.'" + r.Тип + "'" : type + ':value'
    const escaped = value.replaceAll('\\', '\\\\').replaceAll("'", "\\'")
    return [
      {
        type: 'indicator',
        spec_version: '2.1',
        id: 'indicator--' + uuid(),
        created: now,
        modified: now,
        valid_from: now,
        pattern_type: 'stix',
        pattern: '[' + prop + " = '" + escaped + "']",
        name: r.Тип + ' · ' + value,
      },
    ]
  })
  return { type: 'bundle', id: 'bundle--' + uuid(), objects }
}
