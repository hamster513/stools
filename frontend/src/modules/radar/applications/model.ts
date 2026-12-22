import type { ScanEvidence } from '../external-domains/types'
import type { FindingStatus } from '@/platform/findings/types'

export const ROOT = '/radar/applications'
export const API = '/api' + ROOT
export const KEY = 'radar-applications'
export const LIMIT = 50
export const VIEWS = { apps: 'Приложения', domains: 'Домены', issues: 'Замечания', threats: 'Влияние угроз' }
export const CRITICALITY = { unknown: 'Не задана', low: 'Низкая', medium: 'Средняя', high: 'Высокая', critical: 'Критическая' }
export const MATCH = {
  matched: 'Совпадение по версии', review: 'Требует проверки', unknown: 'Недостаточно данных',
  outside: 'Вне диапазона', no_match: 'Совпадений нет', restricted: 'Сопоставление недоступно',
}
export const CHANGE = { new: 'Новый', changed: 'Изменён', baseline: 'Исходный снимок' }
export const FILTERS = {
  apps: { unowned: 'Без владельца', critical: 'Критический риск', eol: 'Приложения с ОС EoL', outdated: 'Приложения с компонентами EoL' },
  domains: { unbound: 'Без приложения', stale: 'Без полного анализа за 30 дней', week: 'Изменения за 7 дней' },
  issues: { critical: 'Критические', resolved: 'Устранено за 30 дней' },
  threats: { new: 'Новые бюллетени', changed: 'Изменённые бюллетени', matched: MATCH.matched, review: MATCH.review, unknown: MATCH.unknown, outside: MATCH.outside },
}
export type View = keyof typeof VIEWS
type Metric = { label: string; count: number; view: View | 'technologies'; filter: string }
export type Summary = { at: string | null; can_vm: boolean; metrics: Metric[]; trend: { date: string; count: number }[] }

export type Binding = { domain: string; port: number | null; path: string }
export type Draft = {
  name: string; owner: string; infrastructure_owner: string; department: string
  criticality: keyof typeof CRITICALITY; bindings: Binding[]
}
export type App = Draft & { id: number; revision: number; updated_at: string; updated_by: string }
export type AppRef = Pick<App, 'id' | 'name' | 'owner' | 'department'>
export type Score = { risk: string | null; completeness: number; missing: string[]; factors: string[]; issues_count: number }
export type Domain = Score & ScanEvidence & { domain: string; apps: AppRef[]; scanned_at: string | null; scan_state: string }
export type Issue = {
  key: string; scope: number; module: 'radar'; domain: string; apps: AppRef[]; source: string; code: string
  title: string; detail: string; severity: string; status: FindingStatus; assignee: string | null
  due: string | null; department: string; frozen: boolean
}
export type Origin = { source_domain: string; scanned_at: string; report_id: number }
export type Threat = Origin & {
  domain: string; apps: AppRef[]; name: string; version: string | null; port: number; path: string
  id: string; aliases: string[]; sources: string[]; status: keyof typeof MATCH; reason: string; severity: string
  kev: boolean | null; epss: number | null; change: keyof typeof CHANGE | null; changed_at: string | null
}
export type Fact = { source: string; label: string; value: string; at?: string | null; confirmed?: boolean }
export type Evidence = ScanEvidence & {
  domain: string
  facts: Fact[]
  routes: { port: number | null; path: string; address: string | null; status: string; facts: Fact[] }[]
  technologies: (Origin & { name: string; version: string | null; port: number; path: string; eol: boolean | null; status: keyof typeof MATCH })[]
}
export type Detail = Score & {
  app?: App; domain?: string; apps: AppRef[]; issues: Issue[]; domains: Evidence[]; at: string | null
  sample?: { id: number; kind: string; at: string; values: string[] }
}
export type ListRow = (App & Score) | Domain | Issue | Threat
export type List = { total: number; items: ListRow[]; at: string | null }

export function url(values: Record<string, string | number | null | undefined>, search = '') {
  const params = new URLSearchParams(search)
  for (const [key, value] of Object.entries(values)) {
    if (value == null || value === '') params.delete(key)
    else params.set(key, String(value))
  }
  return ROOT + (params.size ? '?' + params : '')
}

export function metricUrl({ view, filter }: Metric) {
  return view === 'technologies' ? '/radar/technologies' : url({ view, filter })
}

export function queryOf(search: string, view: View) {
  const params = new URLSearchParams(search)
  const offset = Number(params.get('offset'))
  const start = Number.isSafeInteger(offset) && offset > 0 ? Math.floor(offset / LIMIT) * LIMIT : 0
  const query = new URLSearchParams({ view, offset: String(start), limit: String(LIMIT) })
  // app/domain select a drawer, for_app/for_domain constrain the list behind it.
  for (const field of ['q', 'filter', 'technology', 'for_domain', 'for_app',
    ...(view === 'issues' ? ['finding', 'scope'] : []), ...(view === 'threats' ? ['bulletin'] : [])]) {
    const value = params.get(field)?.trim()
    if (value) query.set(field.replace(/^for_/, ''), value)
  }
  return query
}

export function bindingLabel(binding: Binding) {
  return binding.domain + (binding.port ? ':' + binding.port : '') + (binding.path !== '/' ? binding.path : '')
}

export function bindingError(rows: Binding[]) {
  const seen = new Set<string>()
  for (const [index, row] of rows.entries()) {
    const domain = row.domain.trim().toLowerCase().replace(/\.$/, '')
    const path = row.path.trim() || '/'
    const prefix = 'Привязка ' + (index + 1) + '. '
    if (!domain.includes('.') || /[\s\\/:@?#]/.test(domain)) return prefix + 'Укажите полное имя домена без протокола и порта.'
    if (row.port !== null && (!Number.isInteger(row.port) || row.port < 1 || row.port > 65535))
      return prefix + 'Укажите порт от 1 до 65535 или оставьте поле пустым.'
    if (!path.startsWith('/') || path.includes('//') || /[?#\\\s]/.test(path) || path.split('/').some(s => s === '.' || s === '..'))
      return prefix + 'Путь должен начинаться с / и не содержать параметры запроса или фрагмент.'
    const key = JSON.stringify([domain, row.port, path.replace(/\/$/, '')])
    if (seen.has(key)) return prefix + 'Повторяется домен с тем же портом и путём.'
    seen.add(key)
  }
  return null
}
