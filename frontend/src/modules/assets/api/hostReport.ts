import { keepPreviousData, useQuery } from '@tanstack/react-query'
import { api, buildQuery } from '@/api/client'
import { useCan } from '@/lib/can'
import type { RiskLevel } from '@/modules/vm/api/types'

export interface InventorySource { id: string; source: 'ksc' | 'vm'; label: string; collected_at: string | null; status: string; error: string | null }
export interface HostSoftwareReport {
  summary: { total: number; ksc: number; vm: number; packages: number }
  sources: InventorySource[]; total: number
  items: { name: string; version: string; publisher: string; architectures: string[]; kinds: string[]; sources: string[] }[]
}
export interface HostVulnerabilityReport {
  state: 'available' | 'no_data'; observed_at: string | null
  summary: { total: number; score: number | null; level: RiskLevel | null } & Record<RiskLevel, number>
  total: number; items: { cve_id: string; risk: number; level: RiskLevel; cvss: number | null; epss: number | null; kev: boolean }[]
}
export function useHostVulnerabilities(assetId: number, q = '', level = '', offset = 0) {
  const assets = useCan('assets'), vm = useCan('vm')
  return useQuery({ queryKey: ['assets-vulnerabilities', assetId, q, level, offset], enabled: assets.read && vm.read, placeholderData: keepPreviousData,
    queryFn: () => api.get<HostVulnerabilityReport>(`/api/assets/assets/${assetId}/vulnerabilities${buildQuery({ q, level: level || undefined, offset, limit: 50 })}`), staleTime: 15000 })
}
