import { useMutation } from '@tanstack/react-query'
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
  source: 'VM' | 'AD'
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
export interface Section { id: string; title: string; note: string; items: Row[]; has_more: boolean; high_risk_count?: number | null }
export type RadarKind = 'entry' | 'nat' | 'proxy' | 'endpoint' | 'sensor'
export interface NetworkService { protocol: string; port: string }
export interface ExposureGraph {
  nodes: (Row & { kind: RadarKind })[]
  edges: { source: string; target: string; label: string; services?: NetworkService[] }[]
  anchors: string[]
}
export interface Dossier { entity: Entity; sections: Section[]; notes: string[]; external_access?: ExposureGraph | null }
export interface SearchInput { query: string; kind: Kind; entity_id?: string; radar_address?: boolean }
export interface SearchResult { query: string; matches: Entity[]; dossier: Dossier | null; groups: LookupGroup[]; has_more: boolean; notes: string[] }
export function useSearch() {
  return useMutation<SearchResult, ApiRequestError, SearchInput>({ mutationFn: body => api.post('/api/search', body), gcTime: 0 })
}
