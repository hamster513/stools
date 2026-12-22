import { useMutation, useQuery, useQueryClient, type QueryClient } from '@tanstack/react-query'
import { api } from '@/api/client'
import { API, KEY, type Detail, type Summary } from './model'

type Refresh = { previous: string | null; until: number }
export function afterWrite(client: QueryClient) {
  const previous = client.getQueryData<Summary>([KEY, 'summary'])?.at ?? null
  client.setQueryData<Refresh>([KEY, 'refresh'], { previous, until: Date.now() + 120000 })
  void client.invalidateQueries({ queryKey: [KEY] })
}

export function useSummary() {
  const client = useQueryClient()
  const refresh = useMutation({
    mutationFn: () => api.post<{ message: string; run_id: number | null }>(API + '/refresh', {}),
    onSuccess: () => afterWrite(client),
  })
  const summary = useQuery({
    queryKey: [KEY, 'summary'],
    queryFn: ({ signal }) => api.get<Summary>(API + '/summary', { signal }),
    refetchInterval: query => {
      const current = query.state.data
      if (!current || query.state.error) return false
      if (!current.at) return 15000
      const request = client.getQueryData<Refresh>([KEY, 'refresh'])
      if (request && request.previous === current.at && Date.now() < request.until) return 5000
      return false
    },
  })
  return { summary, refresh }
}

export function useDetail(id: number | null, domain: string, at?: string | null, sample?: string | null) {
  const path = id ? '/' + id : '/domain/' + encodeURIComponent(domain) + (sample ? '?sample=' + encodeURIComponent(sample) : '')
  return useQuery({
    queryKey: [KEY, 'detail', path, at],
    queryFn: ({ signal }) => api.get<Detail>(API + path, { signal }),
    placeholderData: (previous, query) => query?.queryKey[2] === path ? previous : undefined,
  })
}
