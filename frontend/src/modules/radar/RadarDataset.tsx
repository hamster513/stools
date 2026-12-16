import { useEffect, useState, type ReactNode } from 'react'
import { QueryClientProvider, useQuery, useQueryClient } from '@tanstack/react-query'
import { api } from '@/api/client'
import { useMe, type MeResponse } from '@/api/auth'
import { createAppQueryClient, sessionKey } from '@/api/listCache'
import { ErrorState } from '@/components/ui/ErrorState'
import { Redirect, useRouter } from '@/lib/router'

function PackageCache({ me, children }: { me: MeResponse; children: ReactNode }) {
  const stand = useQueryClient()
  const [client] = useState(() => {
    const isolated = createAppQueryClient()
    isolated.setQueryData(['me'], me)
    return isolated
  })
  useEffect(() => client.getQueryCache().subscribe(event => {
    if (event.type === 'updated' && event.query.queryKey[0] === 'me' && event.action.type === 'success'
      && sessionKey(event.query.state.data as MeResponse | null) !== sessionKey(me)) {
      void stand.invalidateQueries({ queryKey: ['me'] })
    }
  }), [client, me, stand])
  return <QueryClientProvider client={client}>{children}</QueryClientProvider>
}

export function RadarDataset({ children }: { children: ReactNode }) {
  const { path, search } = useRouter()
  const me = useMe()
  const context = useQuery({
    queryKey: ['radar-context'],
    queryFn: () => api.get<{ package_id: string | null }>('/api/radar/context', { cache: 'no-store' }),
    staleTime: 0, gcTime: 0, refetchOnMount: 'always', refetchOnWindowFocus: 'always', retry: false,
  })
  if (context.error) return <ErrorState message={context.error.message} onRetry={() => { void context.refetch() }} />
  if (!context.data || !me.data) return <p role="status" className="p-4">Загрузка Радара…</p>
  const params = new URLSearchParams(search)
  const expected = params.get('radar_package')
  const current = context.data.package_id
  if (expected && expected !== (current ?? 'live')) return <div className="space-y-2 p-4">
    <p role="alert">Набор данных Радара сменился.</p>
    <a href="/radar" className="text-primary underline">Открыть текущий Радар</a>
  </div>
  if (!current) return children
  if (!expected) {
    params.set('radar_package', current)
    return <Redirect to={path + '?' + params + window.location.hash} />
  }
  return <PackageCache key={current + sessionKey(me.data)} me={me.data}>
    <div className="flex h-full min-h-0 flex-col"><p role="status" className="border-b border-grid px-4 py-2 text-sm">Диагностический срез Радара · Только чтение</p>
      <div className="min-h-0 flex-1">{children}</div>
    </div>
  </PackageCache>
}
