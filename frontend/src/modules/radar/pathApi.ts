import type { FirewallAccess } from './firewall'
import type { RiskLevel } from '@/modules/vm/api/types'
import type { PathRequest } from './nettraceApi'
import type { Directive, Target } from './api'

export const PATHS = '/api/radar/paths'
export interface HostRiskFields { os_eol?: boolean; host_score?: number | null; host_level?: RiskLevel }
export interface AssetLink extends HostRiskFields { id: number; name: string; ip: string; updated_at: string }
export interface Candidate { snapshot_id: number; server_id: number; hostname: string; site: number; port: number; listen: string; domains: string[]; evidence: string; asset: AssetLink | null; imported_at: string; public_port?: number | null }
export interface PathTarget extends Target { asset: AssetLink | null; asset_ambiguous: boolean; candidates: Candidate[]; candidate_total: number; disabled: boolean }
export interface NginxPath { snapshot_id: number; server_id: number; hostname: string; imported_at: string; site: { names: string[]; listen: string[] }; routes: { match: string; destination: string; action: string; file: string; line: number }[]; route_index: number; route: { match: string; destination: string; action: string; file: string; line: number; settings: Directive[]; parents: string[] }; targets: PathTarget[]; target_total: number; warnings: string[] }
export interface PublicationServer extends HostRiskFields { id: number; name: string; source: 'asset' | 'nginx'; vip: boolean; vm_score?: number | null; vm_level?: RiskLevel; vm_high?: number; vm_critical?: number }
export interface DestinationHost { server: PublicationServer | null; addresses: string[]; ambiguous: boolean }
export interface DestinationReason {
  code: 'variable' | 'invalid_target' | 'no_targets' | 'unknown_handler' | 'internal_route' | 'listener_protocol' | 'address_hint' | 'nat_port' | 'cycle' | 'catalog_limit'
  server: string; site: string; location: string; file: string; line: number; detail: string
}
export interface ExternalObservation {
  imported_at: string
  complete: boolean | null
  status: 'observed' | 'ip_only' | 'absent' | 'no_match' | 'unmatched'
  ports: { protocol: 'tcp' | 'udp'; port: number; observed_at?: string }[]
}
export interface PublicationRow { scanfactory?: ExternalObservation; firewall_access?: FirewallAccess; nginx_destination_reasons?: DestinationReason[]; nginx_destination_hosts?: DestinationHost[]; nginx_destinations?: string[]; nginx_incomplete?: boolean; servers?: PublicationServer[]; latest_check?: { id: number; request: PathRequest; verdict: string; finished_at: string; zone: string }; device_row_id: number; device_name: string; publication_index: number; publication: Record<string, unknown> }
export interface PublicationMapping {
  scanfactory?: ExternalObservation
  publication: { external: string; internal: string; protocol: string; ports: string }
  sources: { device_row_id: number; publication_index: number; device_name: string; source_name: string; firewall_access?: FirewallAccess; reason_indices?: number[] }[]
}
export interface PublicationGroup { nginx_destination_reasons: DestinationReason[]; key: string; mappings: PublicationMapping[]; servers: PublicationServer[]; nginx_destination_hosts: DestinationHost[]; nginx_incomplete: boolean }
export interface PublicationList { groups?: PublicationGroup[]; configured: boolean; total: number; incomplete_devices: number; items: PublicationRow[]; snapshot: { id: number; snapshot_set_id: string; collected_at: string; warnings: string[] } | null }
export interface PublicationPath { configured: boolean; device: { id: string; name: string; source_name?: string }; publication: Record<string, unknown>; rule: Record<string, unknown> | null; snapshot: { id: number; snapshot_set_id: string; collected_at: string; policy: unknown }; candidates: Candidate[]; candidate_total: number; warnings: string[] }
export const evidence: Record<string, string> = { loopback: 'Loopback этого же сервера', listen: 'Явный IP в listen', config_listen: 'IP в другом listen этого же сервера', server_addr_map: 'Возможное совпадение по условию map $server_addr', manual: 'Ранее сохранённая привязка IP', assets: 'Точное совпадение в Assets', name: 'Совпадение имени; DNS не проверен' }

export const candidateKey = (items: Candidate[], total: number) => JSON.stringify([total, items.map(c => [c.snapshot_id, c.site, c.port, c.evidence])])

export const overviewFields = [
  ['external_ip', 'Внешний адрес'], ['internal_ip', 'Внутренний адрес'], ['protocol_filter', 'Протокол'],
  ['port_filter', 'Порт'], ['firewall', 'Firewall или кластер'], ['severity_filter', 'Критичность сервера'], ['firewall_access', 'Разрешено firewall'],
] as const
