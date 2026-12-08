import type { QueryValue } from '../../api/client.ts'

export function listLocation(path: string, search: URLSearchParams, changes: Record<string, QueryValue>): string {
  const next = new URLSearchParams(search)
  for (const [key, value] of Object.entries(changes)) {
    next.delete(key)
    if (value === undefined || value === '') continue
    for (const item of Array.isArray(value) ? value : [value]) next.append(key, String(item))
  }
  return next.size ? `${path}?${next}` : path
}

export function pageOffset(params: URLSearchParams): number {
  const n = Number(params.get('offset'))
  return Number.isSafeInteger(n) && n > 0 ? n : 0
}
