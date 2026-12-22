import { isDiagnosticRadar, radarRequestUrl } from '@/lib/radarScope'
import { SummaryStrip } from '../applications/SummaryStrip'
import { useEffect, useRef, useState } from 'react'
import { useMutation, useQuery } from '@tanstack/react-query'
import { ArrowDown, ArrowUp, ChevronLeft, ChevronRight, FilterX, Search, Settings } from 'lucide-react'
import { api } from '@/api/client'
import { Button } from '@/components/ui/Button'
import { FIELD } from '@/components/ui/Field'
import { useDebouncedValue } from '@/hooks/useDebouncedValue'
import { useCan } from '@/lib/can'
import { Link, useRouter } from '@/lib/router'
import { FiltersButton, FilterChips } from '@/platform/filters/FiltersBar'
import { useFiltersPanel } from '@/platform/filters/useFiltersPanel'
import { ExportButton } from '@/platform/filters/ExportButton'
import { useColumnWidths, type ColumnDef } from '@/platform/table/useColumnWidths'
import { ColGroup, ResizableHeader } from '@/platform/table/ResizableHeader'
import { DomainDetail, DomainDrawer } from './DomainDetail'
import { AccessLabel, DnsLabel, ScanStatus } from './ScanStatus'
import { VIEWS, FILTERS, ISSUES, TLS, OPTIONS, day, when, listParams, viewOf, tabOf, technologyText, techEmpty, destinationHosts, type View } from './model'
import type { Domain, Registry } from './types'

const COLUMNS: ColumnDef[] = [{ key: 'name', label: 'Домен / DNS', width: 240 }, { key: 'technologies', label: 'Технологии и версии', width: 270, flex: true }, { key: 'http', label: 'Доступность', width: 240 }, { key: 'tls', label: 'TLS', width: 180 }, { key: 'scanned', label: 'Анализ технологий', width: 200 }]
const VIEW_KEY = 'stools-radar-domains-view'
const LINK = 'text-primary hover:underline focus-visible:ring-2 focus-visible:ring-focus-ring'
const active = (s?: string) => ['queued', 'pending', 'waiting', 'starting', 'running'].includes(s ?? '')
const syncLabels: Record<string, string> = { queued: 'в очереди', pending: 'в очереди', waiting: 'ожидает', starting: 'запускается', running: 'выполняется', done: 'завершено', partial: 'неполные данные', failed: 'ошибка', cancelled: 'отменено', skipped: 'пропущено', blocked: 'заблокировано' }
function TechPreview({ item }: { item: Domain }) {
  const values = technologyText(item), destinations = destinationHosts(item)
  return <div title={values.join(', ')} className="space-y-1">{values.length ? <><p className="truncate">{values.slice(0, 2).join(' · ')}</p>{values.length > 2 && <p className="text-xs text-text-secondary">Ещё {values.length - 2}</p>}</> : <span className="text-xs text-text-secondary">{techEmpty(item)}</span>}{destinations.length > 0 && <p className="truncate text-xs text-text-secondary" title={destinations.join(', ')}>Стек страницы: {destinations.join(', ')}</p>}{item.technologies.some(t => t.conflict) && <p className="text-xs text-kind-2">Разные версии</p>}</div>
}
function HttpPreview({ item }: { item: Domain }) {
  const redirect = item.redirects.at(-1)
  const codes = item.checks?.map(c => {
    const chain = c.first_code && c.first_code !== c.code ? c.first_code + ' → ' : ''
    return c.protocol.toUpperCase() + ' ' + chain + (c.code ?? '—')
  })
  return <div className="space-y-1 text-xs">
    <AccessLabel item={item} />
    <p className="break-words text-text-secondary">{codes?.join(' · ') || 'Нет данных'}</p>
    {redirect && <p className="truncate" title={redirect.domain}>→ {redirect.domain || 'Переход'}{!redirect.in_registry && <span className="text-kind-2"> · вне реестра</span>}</p>}
    {item.redirects.length > 1 && <p className="text-text-secondary">Переходов: {item.redirects.length}</p>}
  </div>
}
function TlsPreview({ item }: { item: Domain }) {
  return <div className={['error', 'expired', 'expiring'].includes(item.tls.state) ? 'text-kind-2' : 'text-text-secondary'}><p className="text-xs">{TLS[item.tls.state] ?? item.tls.state}</p>{item.tls.not_after && <p className="mt-1 text-xs">до {day(item.tls.not_after)}</p>}</div>
}
function RegistryTable({ items, selected, onSelect }: { items: Domain[]; selected: string; onSelect: (name: string) => void }) {
  const cols = useColumnWidths('radar-external-domains', COLUMNS)
  return <div className="overflow-x-auto rounded border border-grid" data-col-resize-root><table className="w-full text-left text-sm" style={cols.tableStyle}><ColGroup cols={cols} /><thead className="bg-surface text-xs text-text-secondary"><tr><ResizableHeader cols={cols} className="px-3 py-3" /></tr></thead><tbody>{items.map(item => <tr key={item.name} className={`border-t border-grid align-top hover:bg-row-hover ${selected === item.name ? 'bg-row-selected' : 'bg-app-bg'}`}>
    <td className="px-3 py-3"><button className={`block max-w-full truncate text-left font-medium ${LINK}`} title={item.name} onClick={() => onSelect(item.name)}>{item.name}</button><p className="mt-1 truncate font-mono text-xs text-text-secondary" title={item.addresses.join(', ')}>{item.addresses.join(', ') || 'IP не определён'}</p><p className="mt-1 text-xs"><DnsLabel item={item} />{item.dns_at && <span className="text-text-secondary"> · {day(item.dns_at)}</span>}</p></td>
    <td className="px-3 py-3"><button className="block w-full text-left focus-visible:ring-2 focus-visible:ring-focus-ring" aria-label={`Технологии ${item.name}`} onClick={() => onSelect(item.name)}><TechPreview item={item} /></button></td>
    <td className="px-3 py-3"><HttpPreview item={item} /></td><td className="px-3 py-3"><TlsPreview item={item} /></td>
    <td className="px-3 py-3"><ScanStatus item={item} name={item.name} compact table /><p className="text-xs text-text-secondary">Проверка · {when(item.last_scanned_at)}</p></td>
  </tr>)}</tbody></table></div>
}
function CompactList({ items, selected, onSelect, issues = false }: { items: Domain[]; selected: string; onSelect: (name: string) => void; issues?: boolean }) {
  return <ul className="divide-y divide-grid rounded border border-grid" aria-label={issues ? 'Очередь проверки доменов' : 'Домены для разбора'}>{items.map(item => <li key={item.name}><button aria-pressed={selected === item.name} onClick={() => onSelect(item.name)} className={`w-full px-3 py-3 text-left hover:bg-row-hover focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-focus-ring ${selected === item.name ? 'bg-row-selected' : ''}`}>
    <div className="flex gap-2"><span className="min-w-0 flex-1 truncate font-medium" title={item.name}>{item.name}</span><ChevronRight size={16} className="shrink-0 text-text-secondary" /></div>
    <p className="mt-1 truncate font-mono text-xs text-text-secondary">{item.addresses.join(', ') || 'Нет IP'}</p>
    <div className="mt-1 flex flex-wrap gap-x-3 gap-y-1 text-xs"><DnsLabel item={item} />{item.dns_at && <span>{day(item.dns_at)}</span>}<AccessLabel item={item} /><span>Анализ · {OPTIONS.scan_state[item.scan_state]}</span></div>
    {issues ? <><div className="mt-2 flex flex-wrap gap-1">{item.issues.map(i => <span className="rounded border border-grid px-1.5 py-0.5 text-xs text-kind-2" key={i}>{ISSUES[i] ?? i}</span>)}{!item.issues.length && <span className="text-xs text-text-secondary">Нет замечаний по доступным данным</span>}</div><p className="mt-2 text-xs text-text-secondary">Сбор: {when(item.last_scanned_at)}</p></> : <div className="mt-2 text-xs"><TechPreview item={item} /></div>}
  </button></li>)}</ul>
}
export function ExternalDomainsPage() {
  const { search, navigate } = useRouter(), { write } = useCan('radar')
  const params = new URLSearchParams(search)
  const [storedView, setStoredView] = useState(() => { try { return localStorage.getItem(VIEW_KEY) } catch { return null } })
  const view = viewOf(params.get('view') ?? storedView), selected = params.get('domain') ?? '', tab = tabOf(params.get('tab'))
  const [wide, setWide] = useState(() => window.matchMedia('(min-width: 1280px)').matches)
  useEffect(() => { const m = window.matchMedia('(min-width: 1280px)'); const updateWidth = () => setWide(m.matches); m.addEventListener('change', updateWidth); return () => m.removeEventListener('change', updateWidth) }, [])
  const split = view === 'review' && wide
  const detailPanel = useRef<HTMLDivElement>(null)
  useEffect(() => { detailPanel.current?.scrollTo({ top: 0 }) }, [selected])
  const q = params.get('q') ?? '', debouncedQ = useDebouncedValue(q, 250)
  const filters = useFiltersPanel('radar-external-domains')
  function update(changes: Record<string, string | null>, replace = false) {
    const next = new URLSearchParams(search)
    Object.entries(changes).forEach(([key, value]) => { if (value) next.set(key, value); else next.delete(key) })
    navigate('/radar/domains' + (next.size ? `?${next}` : ''), { replace })
  }
  const queryParams = listParams(search); if (debouncedQ) queryParams.set('q', debouncedQ); else queryParams.delete('q')
  if (view === 'issues' && !queryParams.get('issue')) queryParams.set('issue', 'any')
  const list = useQuery({ queryKey: ['radar-external-domains', queryParams.toString()], queryFn: () => api.get<Registry>(`/api/radar/external-domains?${queryParams}`), refetchInterval: query => active(query.state.data?.sync?.status) ? 3000 : false })
  const sync = useMutation({ mutationFn: () => api.post('/api/settings/sync-runs', { tasks: [{ module: 'radar', kind: 'external_domains', target_id: 0 }] }), onSuccess: () => list.refetch() })
  const data = list.data, offset = Number(queryParams.get('offset'))
  const chips = Object.entries(FILTERS).flatMap(([key, label]) => params.get(key) ? [{ label: `${label}: ${OPTIONS[key]?.[params.get(key)!] ?? params.get(key)}`, clear: () => update({ [key]: null, offset: null }) }] : [])
  const onSelect = (name: string) => update({ domain: name, report: null })
  const onClose = () => update({ domain: null, report: null })
  function switchView(next: View) {
    setStoredView(next)
    try { localStorage.setItem(VIEW_KEY, next) } catch { /* browser preference only */ }
    update({ view: next, ...((view === 'issues') !== (next === 'issues') && !params.get('issue') ? { offset: null } : {}), ...(next === 'review' && !selected && data?.items[0] ? { domain: data.items[0].name } : {}) })
  }
  const detail = selected ? <DomainDetail key={selected} name={selected} initial={data?.items.find(i => i.name === selected)} tab={tab} onTab={t => update({ tab: t }, true)} onClose={onClose} /> : null
  return <section className="space-y-3" aria-label="External domains">
    <header className="flex flex-wrap items-center gap-3"><h1 className="mr-1 text-xl font-semibold">External domains</h1><FiltersButton open={filters.open} onToggle={filters.toggle} count={chips.length} /><ExportButton total={data?.total} disabled={list.isFetching || !data || q !== debouncedQ} href={format => { const p = new URLSearchParams(queryParams); p.delete('offset'); p.delete('limit'); p.set('format', format); return radarRequestUrl(`/api/radar/external-domains/export?${p}`, window.location) }} />
      <label className="relative min-w-48 flex-1"><Search size={16} className="pointer-events-none absolute left-3 top-2.5 text-text-secondary" /><input className={`${FIELD} pl-9`} aria-label="Поиск доменов" placeholder="Домен, IP, технология или версия" value={q} onChange={e => update({ q: e.target.value, offset: null }, true)} /></label>
      {(chips.length > 0 || q) && <button className="flex items-center gap-1 text-xs text-text-secondary hover:text-text" onClick={() => update(Object.fromEntries(['q', 'offset', ...Object.keys(FILTERS)].map(k => [k, null])))}><FilterX size={15} />Сбросить</button>}
      <span className="text-xs text-text-secondary" aria-live="polite">{data ? `${data.total} доменов` : 'Загрузка…'}</span>
      {write && <Link className="rounded p-1 text-text-secondary hover:text-text" title="Сбор и загрузка отчётов" aria-label="Сбор и загрузка отчётов" to="/settings/radar#external-domains"><Settings size={18} /></Link>}
      <FilterChips chips={chips} />
    </header>
    {!isDiagnosticRadar(search) && <SummaryStrip />}
    <div className="flex flex-wrap items-center justify-between gap-3 border-b border-grid pb-3"><div className="inline-flex flex-wrap gap-1 rounded border border-grid p-1" role="group" aria-label="Представление доменов">{Object.entries(VIEWS).map(([key, title]) => <button aria-pressed={view === key} key={key} className={`rounded px-3 py-1.5 text-sm focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-focus-ring ${view === key ? 'bg-row-selected font-medium text-text' : 'text-text-secondary hover:bg-row-hover'}`} onClick={() => switchView(key as View)}>{title}</button>)}</div>
      <div className="flex flex-wrap items-center gap-2 text-xs"><label className="flex items-center gap-2 text-text-secondary">Порядок<select aria-label="Сортировка доменов" className="rounded border border-grid bg-surface px-2 py-1 text-text" value={queryParams.get('sort')!} onChange={e => update({ sort: e.target.value, offset: null })}><option value="name">По домену</option><option value="last_scan">По дате сбора</option><option value="tls_expiry">По сроку TLS</option></select></label><button aria-label={queryParams.get('direction') === 'asc' ? 'Порядок по возрастанию' : 'Порядок по убыванию'} className="rounded border border-grid p-1.5 hover:bg-row-hover" onClick={() => update({ direction: queryParams.get('direction') === 'asc' ? 'desc' : 'asc', offset: null })}>{queryParams.get('direction') === 'asc' ? <ArrowUp size={13} /> : <ArrowDown size={13} />}</button>
      {write && <Button disabled={sync.isPending || active(data?.sync?.status)} onClick={() => sync.mutate()}>Обновить DNS</Button>}{data?.sync && <span className="text-text-secondary">DNS: {syncLabels[data.sync.status] ?? data.sync.status}</span>}</div>
    </div>
    {(list.error || sync.error) && <p role="alert" className="text-sm text-danger">{(list.error || sync.error)?.message} <Button onClick={() => list.refetch()}>Повторить</Button></p>}
    <div className="flex flex-col items-start gap-4 lg:flex-row">
      {filters.open && <aside aria-label="Фильтры доменов" className="w-full shrink-0 space-y-4 rounded border border-grid bg-surface p-3 lg:w-56"><h2 className="text-sm font-semibold">Фильтры</h2>{Object.entries(FILTERS).map(([key, label]) => <label key={key} className="block text-xs text-text-secondary">{label}
        {key === 'ip' ? <input className={`${FIELD} mt-1`} aria-label={label} value={params.get(key) ?? ''} onChange={e => update({ [key]: e.target.value, offset: null }, true)} /> : <select className={`${FIELD} mt-1`} aria-label={label} value={params.get(key) ?? ''} onChange={e => update({ [key]: e.target.value, offset: null })}><option value="">Все</option>{Object.entries(OPTIONS[key] ?? Object.fromEntries([...new Set([...(data?.facets.technologies ?? []), ...(params.get('technology') ? [params.get('technology')!] : [])])].map(t => [t, t]))).map(([v, title]) => <option key={v} value={v}>{title}</option>)}</select>}
      </label>)}<p className="text-xs text-text-secondary">TLS «Скоро истекает»: до 30 дней. Фильтры действуют на весь реестр.</p></aside>}
      <div className="min-w-0 flex-1" aria-busy={list.isFetching}>
        {list.isPending && <p role="status" className="p-6 text-sm text-text-secondary">Загрузка доменов…</p>}
        {data && view === 'issues' && <p className="mb-3 text-xs text-text-secondary">Причины проверки — наблюдения из последних отчётов. «Вне реестра» означает отсутствие домена в списке, а не принадлежность другой организации.</p>}
        {data && <div className={split || view === 'issues' ? 'grid items-start gap-4 xl:grid-cols-[minmax(240px,1fr)_minmax(420px,2fr)]' : ''}>
          {view === 'issues' && <nav aria-label="Причины проверки" className="space-y-1 rounded border border-grid p-2"><button className={`w-full rounded px-3 py-2 text-left text-sm ${!params.get('issue') ? 'bg-row-selected' : 'hover:bg-row-hover'}`} onClick={() => update({ issue: null, offset: null })}>Все причины</button>{Object.entries(ISSUES).map(([code, title]) => <button key={code} aria-pressed={params.get('issue') === code} className={`flex w-full items-center gap-2 rounded px-3 py-2 text-left text-sm ${params.get('issue') === code ? 'bg-row-selected font-medium' : 'hover:bg-row-hover'}`} onClick={() => update({ issue: code, offset: null })}><span className="flex-1">{title}</span><span className="font-mono text-text-secondary">{data.facets.issues[code] ?? 0}</span></button>)}</nav>}
          {data.items.length > 0 ? view === 'registry' ? <RegistryTable items={data.items} selected={selected} onSelect={onSelect} /> : <CompactList items={data.items} selected={selected} onSelect={onSelect} issues={view === 'issues'} /> : <div className="rounded border border-grid p-6 text-sm text-text-secondary">{view === 'issues' && !q && !chips.length ? 'По доступным отчётам нет доменов, требующих проверки.' : q || chips.length ? 'По этим условиям домены не найдены. Измените фильтры.' : 'Домены ещё не найдены. Добавьте конфигурации nginx и обновите DNS в настройках Радара.'}</div>}
          {split && <div ref={detailPanel} className="sticky top-0 max-h-[calc(100dvh-260px)] overflow-y-auto rounded border border-grid">{selected && <div className="flex items-center justify-between gap-2 border-b border-grid bg-surface p-2 text-xs"><Button disabled={data.items.findIndex(i => i.name === selected) <= 0} onClick={() => onSelect(data.items[data.items.findIndex(i => i.name === selected) - 1].name)}>← Предыдущий домен</Button><Button disabled={data.items.findIndex(i => i.name === selected) < 0 || data.items.findIndex(i => i.name === selected) >= data.items.length - 1} onClick={() => onSelect(data.items[data.items.findIndex(i => i.name === selected) + 1].name)}>Следующий домен →</Button></div>}{detail || <p className="p-6 text-sm text-text-secondary">Выберите домен слева для последовательного разбора.</p>}</div>}
        </div>}
        {data && <footer className="mt-3 flex items-center justify-end gap-3 text-xs text-text-secondary"><span>{data.items.length ? `${offset + 1}–${offset + data.items.length}` : '0'} из {data.total}</span><button aria-label="Предыдущая страница доменов" disabled={!offset || list.isFetching} className="rounded border border-grid p-1.5 disabled:opacity-40" onClick={() => update({ offset: String(Math.max(0, offset - 50)) })}><ChevronLeft size={16} /></button><button aria-label="Следующая страница доменов" disabled={offset + 50 >= data.total || list.isFetching} className="rounded border border-grid p-1.5 disabled:opacity-40" onClick={() => update({ offset: String(offset + 50) })}><ChevronRight size={16} /></button></footer>}
      </div>
    </div>
    {selected && !split && <DomainDrawer onClose={onClose}>{detail}</DomainDrawer>}
  </section>
}
