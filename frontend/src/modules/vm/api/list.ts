import { infiniteQueryOptions, queryOptions } from '@tanstack/react-query'
import { api, buildQuery, type QueryValue } from '../../../api/client.ts'
import { VM_LIST_QUERY_OPTIONS } from '../../../api/listCache.ts'

export function vmCountsQuery<Counts extends { total: number }>(
  path: string, key: readonly unknown[], filters: Record<string, QueryValue>, enabled: boolean,
) {
  return queryOptions({
    ...VM_LIST_QUERY_OPTIONS, enabled, queryKey: [...key, 'facets', filters],
    queryFn: ({ signal }) => api.get<Counts>(path + '/facets' + buildQuery(filters), { signal, cache: 'no-store' }),
  })
}

export function vmListQueries<Row, Facets>(
  path: string, key: readonly unknown[], query: Record<string, QueryValue>, enabled = true,
) {
  const { sort, ...filters } = query
  return {
    rows: infiniteQueryOptions({
      ...VM_LIST_QUERY_OPTIONS,
      enabled,
      queryKey: [...key, 'rows', query],
      initialPageParam: 0,
      queryFn: ({ pageParam, signal }) =>
        api.get<{ items: Row[]; has_more: boolean }>(
          path + '/rows' + buildQuery({ ...filters, sort, limit: 200, offset: pageParam }), { signal, cache: 'no-store' },
        ),
      getNextPageParam: (last, _pages, offset) => last.has_more ? offset + last.items.length : undefined,
    }),
    counts: vmCountsQuery<{ total: number; facets: Facets }>(path, key, filters, enabled),
  }
}
