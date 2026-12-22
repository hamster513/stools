import { createContext, useContext } from 'react'
import type { Row, Utility } from './workbench'
export type Option = Omit<Utility, 'run'>
export type Entry = { id: string; title: string; section: string; to: string; hint: string }
export type Desk = {
  entries: Entry[]
  tools: Option[]
  rows: Row[]
  add: (r: Row[]) => void
  remove: (rows: Row[]) => void
  clear: () => void
  send: (to: string, text: string) => void
  incoming: string
  login: string
  error: string
}
export const DeskContext = createContext<Desk | null>(null)
export function useDesk() {
  return useContext(DeskContext)!
}
export function engine() {
  return new Worker(new URL('./analysis.worker.ts', import.meta.url), { type: 'module' })
}
export const bench = '/toolbox/work/'
export const grouping: Record<string, string> = {
  '': 'Blindspot',
  mail: 'Расследования',
  files: 'Расследования',
  ioc: 'Расследования',
  url: 'Расследования',
  'windows-events': 'Windows',
  pdql: 'Конструкторы запросов',
  compare: 'Данные и преобразования',
  validator: 'Данные и преобразования',
  data: 'Данные и преобразования',
  regex: 'Данные и преобразования',
  decoder: 'Данные и преобразования',
  base64: 'Данные и преобразования',
  ip: 'Сеть',
  linux: 'Linux',
  certificates: 'Сертификаты и криптография',
}
export function category(id: string) {
  if (id.startsWith('win-')) return 'Windows'
  if (id.startsWith('net-')) return 'Сеть'
  if (id.startsWith('linux-')) return 'Linux'
  if (id.startsWith('file-') && id !== 'file-metadata') return 'Сертификаты и криптография'
  if (['file-metadata', 'mail-route', 'url-tree', 'ioc-context', 'bulletin'].includes(id))
    return 'Расследования'
  if (['cve-list', 'sbom', 'cvss', 'sigma', 'yara', 'scanner', 'attack-map'].includes(id)) return 'Уязвимости'
  return 'Данные и преобразования'
}
export function saved(key: string): string[] {
  try {
    const x = JSON.parse(localStorage.getItem(key) || '[]')
    return Array.isArray(x) ? x.filter((s) => typeof s === 'string') : []
  } catch {
    return []
  }
}
export function persist(key: string, next: string[]) {
  try {
    localStorage.setItem(key, JSON.stringify(next))
    return true
  } catch {
    return false
  }
}
