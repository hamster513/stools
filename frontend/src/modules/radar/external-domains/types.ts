export type Data = Record<string, unknown>
export type DnsRecord = { owner: string; type: string; status: string; ttl?: number; at?: string; canonical?: string; values: unknown[] }
export type Observation = { report_id?: number; source_target?: string; is_page?: boolean; target: string; status: string; http_status: number | null; skip_reason?: string | null; errors?: string[]; final_url: string | null; scanned_at: string }
export type Probe = {
  protocol: string; status: string; code: number | null; access: string; first_code: number | null
  destination: string | null; at: string; reasons: string[]
}
export type ScanEvidence = {
  dns_state?: string; dns_at?: string | null; availability?: string; checks?: Probe[] | null; inbound?: boolean
  scan_state?: string; last_success?: { protocol: string; report_id: number; at: string; technologies: string[] }[] | null
}
export type Domain = ScanEvidence & {
  name: string; addresses: string[]; dns_current: boolean; partial: boolean; checked_at: string | null; verified_at: string | null
  dns: { zone: string | null; records: Record<string, DnsRecord>; errors: string[] }
  sources: { hostname: string; snapshot_id: number }[]
  last_scanned_at: string | null; scan_state: string
  technologies: { name: string; versions: string[]; category: string | null; conflict: boolean; targets: string[]; destinations?: string[] }[]
  redirects: { from: string; to: string; status_code: number | null; in_registry: boolean; domain: string; targets: string[] }[]
  tls: { state: string; not_after: string | null; san_count: number | null; target?: string | null; url?: string | null }
  issues: string[]
  http: Observation[]
  related_observations?: Observation[]
}
export type Registry = { total: number; items: Domain[]; facets: { issues: Record<string, number>; technologies: string[] }; sync: { run_id: number; status: string } | null }
export type Report = { id: number | string; source_target?: string; imported_at: string; imported_by: string; filename: string; bundle_id: string; run_id: string; scanned_at?: string; data: Data; report_metadata: unknown[] }
export type Reports = { items: Report[]; offset?: number; related_items?: Report[]; total?: number; redirect_links?: Record<string, string> }
