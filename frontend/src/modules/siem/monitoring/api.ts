import { useQuery } from '@tanstack/react-query'
import { api, buildQuery } from '@/api/client'

export const base = '/api/siem/monitoring'
export const route = '/siem/monitoring'
export const pageSize = 50

export interface Asset {
  id: number
  name: string
  fqdn: string
  ip: string
  uuid: string
  os: string
  dc: boolean
}

export interface Config {
  asset_ids: number[]
  all_sources: boolean
  hours: number
  delay_minutes: number
  window_minutes: number
}

export interface Settings {
  connected: boolean
  configured?: boolean
  config: Config
  targets: Asset[]
}

export interface Preview {
  targets: Asset[]
  from_ts: number
  to_ts: number
  windows: number
  requests_min: number
  pdql: string
  control: string
  note: string
}

export interface Run extends Omit<Preview, 'requests_min'> {
  id: number
  status: 'running' | 'failed' | 'cancelled' | 'done'
  demo: boolean
  completed: number
  requests: number
  progress: number
  started_at: string
  finished_at: string | null
  error: string | null
  problem: string
  message: string
  all_sources: boolean
}

export interface Row {
  key: string
  kind: 'source' | 'internal' | 'unknown'
  host: string
  ip: string
  uuid: string
  vendor: string
  product: string
  subsystem: string
  asset_id: number | null
  match: string
  count: number
  first_ms: number | null
  last_ms: number | null
  eps: number | null
  peak: number | null
  share: number | null
}

export interface Report {
  run: Run | null
  total: number
  items: Row[]
  summary: {
    events: number
    eps: number | null
    peak: number | null
    devices: number
    sources: number
    internal: number
    unknown: number
    unmatched: number
    expected: number
    observed: number
  }
  missing: Asset[]
  series: { ts: number; eps: number | null; count: number | null }[]
}

export type Filters = {
  run_id?: number
  q?: string
  offset?: number
  limit?: number
  kind?: string
  asset_id?: number
  source_key?: string
  group_by?: string
}

export function useReport(filters: Filters, enabled = true) {
  return useQuery({
    queryKey: ['monitoring', 'report', filters],
    queryFn: ({ signal }) => api.get<Report>(base + '/report' + buildQuery(filters), { signal }),
    enabled,
    refetchInterval: query => query.state.data?.run?.status === 'running' ? 2500 : false,
  })
}

export const nameOf = (asset: Asset) => asset.fqdn || asset.name || asset.ip || ('#' + asset.id)
export const number = (v: number | null) => v == null ? '—' : v.toLocaleString('ru-RU', { maximumFractionDigits: 4 })
export const time = (ms: number) => new Date(ms).toLocaleTimeString('ru-RU', { hour: '2-digit', minute: '2-digit' })
export const date = (ms: number | null) => ms == null ? '—' : new Date(ms).toLocaleString('ru-RU')
export function period(run: Pick<Preview, 'from_ts' | 'to_ts'>) {
  const from = run.from_ts * 1000
  const to = run.to_ts * 1000
  const day = (ms: number) => new Date(ms).toLocaleDateString('ru-RU')
  return day(from) + ' ' + time(from) + ' – ' + (day(from) === day(to) ? '' : day(to) + ' ') + time(to)
}
