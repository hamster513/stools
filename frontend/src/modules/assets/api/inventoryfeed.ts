import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { api, type ApiRequestError } from '@/api/client'
import type { ScheduleView } from '@/platform/collector/types'

export interface FeedIn {
  title: string; host: string; port: number; database: string; realm: string; username: string; password: string
  kdc: string; verify_tls: boolean; enabled: boolean; host_prefixes: string[]
}
export interface Feed extends Omit<FeedIn, 'password'> {
  id: number; password_set: boolean; last_run_at: string | null; schedule: ScheduleView | null
}
export const FEED_COLUMNS = ['HostName', 'Name', 'CIEbuild', 'OStype', 'Itemtype', 'PrimaryRole'] as const
export type FeedRow = Record<typeof FEED_COLUMNS[number], string>
const base = '/api/assets/inventoryfeed'
export function useInventoryFeeds() {
  return useQuery<Feed[], ApiRequestError>({ queryKey: ['assets-inventoryfeed'], queryFn: () => api.get(base) })
}
export function useSaveInventoryFeed() {
  const qc = useQueryClient()
  return useMutation<Feed, ApiRequestError, { id?: number; body: FeedIn }>({
    mutationFn: ({ id, body }) => id === undefined ? api.post(base, body) : api.put(`${base}/${id}`, body),
    onSuccess: () => { qc.invalidateQueries({ queryKey: ['assets-inventoryfeed'] }); qc.invalidateQueries({ queryKey: ['sync-schedules'] }) },
  })
}
export function useDeleteInventoryFeed() {
  const qc = useQueryClient()
  return useMutation<void, ApiRequestError, number>({ mutationFn: id => api.del(`${base}/${id}`),
    onSuccess: () => { qc.invalidateQueries({ queryKey: ['assets-inventoryfeed'] }); qc.invalidateQueries({ queryKey: ['sync-schedules'] }) } })
}
export function useCheckInventoryFeed(id: number) {
  return useMutation<{ authentication: string; has_rows: boolean }, ApiRequestError>({ mutationFn: () => api.post(`${base}/${id}/check`) })
}
export function usePreviewInventoryFeed(id: number) {
  return useMutation<{ rows: FeedRow[]; truncated: boolean }, ApiRequestError>({ mutationFn: () => api.post(`${base}/${id}/preview`) })
}
export function useRunInventoryFeed(id: number) {
  return useMutation<{ job_id: number }, ApiRequestError>({ mutationFn: () => api.post(`${base}/${id}/run`) })
}
