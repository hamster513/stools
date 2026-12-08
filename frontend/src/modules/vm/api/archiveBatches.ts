import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { api, type ApiRequestError } from '@/api/client'
import { OS_LIFECYCLE_VIEW_KEYS } from '@/api/listCache'
import { QUEUE_ACCEPTED } from '@/platform/syncQueue/client'
import { invalidateData } from './queries'

export interface ArchiveFile {
  name: string; size: number; status: string; kind?: 'references' | 'news' | 'trivy' | 'oval' | 'os-lifecycle'; db_updated_at?: string
  error?: string; warning?: string; added?: number; updated?: number; duplicate?: boolean; records?: number
}
export interface ArchiveBatch {
  run_id: number; status: string; cancel_requested: boolean; created_at: string; finished_at: string | null
  files: ArchiveFile[]; message?: string; rebuild?: string; news_projection?: string
}
const URL = '/api/vm/refs/batches'
export const activeBatch = (status: string) => status === 'queued' || status === 'running'

export function useArchiveBatches() {
  const qc = useQueryClient()
  return useQuery<{ items: ArchiveBatch[] }, ApiRequestError>({
    queryKey: ['vm-archive-batches'],
    queryFn: async ({ queryKey, signal }) => {
      const history = await api.get<{ items: ArchiveBatch[] }>(URL, { signal })
      const previous = qc.getQueryData<typeof history>(queryKey)
      if (previous && !signal.aborted) {
        const finished = new Set(previous.items.filter(batch => !activeBatch(batch.status)).map(batch => batch.run_id))
        const completed = history.items.filter(batch => !activeBatch(batch.status) && !finished.has(batch.run_id))
        if (completed.length) {
          const lifecycle = completed.some(batch => batch.files.some(file => file.kind === 'os-lifecycle' && file.records !== undefined && !file.duplicate))
          invalidateData(qc, ['vm-jobs', 'vm-trends', 'vm-news-imports', 'th-intel', ...(lifecycle ? OS_LIFECYCLE_VIEW_KEYS : [])])
        }
      }
      return history
    },
    refetchInterval: query => query.state.data?.items.some(batch => activeBatch(batch.status)) ? 2000 : false,
  })
}
export function useUploadArchives() {
  const qc = useQueryClient()
  return useMutation<{ run_id: number }, ApiRequestError, File[]>({
    mutationFn: files => {
      const form = new FormData()
      for (const file of files) form.append('files', file)
      return api.postForm(URL, form)
    },
    onSuccess: result => {
      window.dispatchEvent(new CustomEvent(QUEUE_ACCEPTED, { detail: { id: result.run_id, status: 'queued' } }))
      qc.invalidateQueries({ queryKey: ['vm-archive-batches'] })
    },
  })
}
export function useCancelArchiveBatch() {
  const qc = useQueryClient()
  return useMutation<unknown, ApiRequestError, number>({
    mutationFn: id => api.post(`/api/settings/sync-runs/${id}/cancel`),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['vm-archive-batches'] }),
  })
}
