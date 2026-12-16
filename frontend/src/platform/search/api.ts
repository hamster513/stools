import { useQuery } from '@tanstack/react-query'
import { api, type ApiRequestError } from '@/api/client'
interface LookupEvidence {
  id: string; title: string; reason: string; source: string; href: string
  observed_at: string | null; date_label: string; facts: { label: string; value: string }[]
}
interface LookupGroup {
  id: string; title: string; status: 'searched' | 'denied' | 'not_applicable'
  note: string; items: LookupEvidence[]; has_more: boolean
}
export type Kind = 'auto' | 'ip' | 'host' | 'domain' | 'cve' | 'user' | 'group'
export interface GraphRisk {
  source: 'VM' | 'AD' | 'Assets' | 'Assets + VM'
  state: 'open' | 'clear' | 'unknown'
  level: 'critical' | 'high' | 'medium' | 'low' | 'info' | null
  reason: string
}
export interface Entity {
  risk?: GraphRisk | null
  id: string; kind: 'host' | 'user' | 'group'; title: string; domain: string; href: string
  facts: { label: string; value: string }[]
}
export interface Row extends LookupEvidence { target?: Entity | null }
export interface Section {
  id: string; title: string; note: string; items: Row[]; has_more: boolean; high_risk_count?: number | null
  software_by_finding?: Record<string, { host_key: string; products: Record<string, string[]> }>
}
export type RadarKind = 'entry' | 'nat' | 'proxy' | 'endpoint' | 'sensor'
export interface NetworkService { protocol: string; port: string }
export interface ExposureGraph {
  nodes: (Row & { kind: RadarKind })[]
  edges: { source: string; target: string; label: string; services?: NetworkService[] }[]
  anchors: string[]
}
export interface Dossier { entity: Entity; sections: Section[]; notes: string[]; external_access?: ExposureGraph | null }
export interface SearchInput { query: string; kind: Kind; entity_id?: string; radar_address?: boolean; radar_package?: string }
export interface SearchResult { query: string; matches: Entity[]; dossier: Dossier | null; groups: LookupGroup[]; has_more: boolean; notes: string[]; radar_package?: string | null; matching_radar_package?: string | null }
const searchOptions = { gcTime: 0, retry: false, refetchOnWindowFocus: false } as const

export function useSearch(input: SearchInput | null) {
  return useQuery<SearchResult, ApiRequestError>({
    ...searchOptions,
    queryKey: ['search-dossier', input],
    queryFn: () => api.post('/api/search', input),
    enabled: input !== null,
  })
}

export interface IndexFilters {
  source?: string
  history?: 'all' | 'current' | 'archive'
  since?: string
  until?: string
}
export interface IndexItem {
  source: string
  area: string
  label: string
  key: string
  title: string
  reason: 'exact' | 'name' | 'text' | 'related'
  snippet: string
  href: string | null
  entity_id: string | null
  observed_at: string | null
  historical: boolean
}
export interface IndexSource {
  source: string
  area: string
  label: string
  status: 'ready' | 'pending' | 'indexing' | 'error' | 'partial'
  indexed_at: string | null
  count: number | null
  missing?: number
}
interface IndexResults {
  items: IndexItem[]
  has_more: boolean
  sources: IndexSource[]
  total: number | null
}
export function useIndexSearch(input: IndexFilters & { query: string; offset?: number; limit?: number; summary: boolean }) {
  return useQuery<IndexResults, ApiRequestError>({
    ...searchOptions,
    queryKey: ['search-index', input],
    queryFn: () => api.post('/api/search/index', input),
  })
}
