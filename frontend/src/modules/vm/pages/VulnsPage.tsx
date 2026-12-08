import { useListState } from '@/hooks/useListState'
import { Activity, useEffect, useLayoutEffect, useMemo, useRef, useState } from 'react'
import { useQueryClient } from '@tanstack/react-query'
import { FilterX, Search, X } from 'lucide-react'
import { ApiRequestError, type QueryValue } from '@/api/client'
import { readViewState, viewOwner, writeViewState } from '@/api/listCache'
import { listLocation } from '../listLocation'
import { useMe } from '@/api/auth'
import { useCancelJob, useHost, useJob, useVulns } from '@/modules/vm/api/queries'
import { AssetLink } from '@/modules/assets/AssetLink'
import { CVSS_SOURCE_LABELS, LEVEL_LABELS, LEVELS, type CvssSource, type RiskLevel, type VulnItem, type VulnSort, type VulnsQuery } from '@/modules/vm/api/types'
import { ExportButton } from '@/platform/filters/ExportButton'
import { ListCount } from '@/modules/vm/components/ListCount'
import { exportHref } from '@/platform/filters/exportHref'
import { facetValues, useRememberedFacets } from '@/platform/filters/useRememberedFacets'
import { FiltersButton, FilterChips, type FilterChip } from '@/platform/filters/FiltersBar'
import { useFiltersPanel } from '@/platform/filters/useFiltersPanel'
import { BulkBar } from '@/platform/findings/BulkBar'
import { findingFacetChips, findingFacetParams, fromWire, listFrom, toWire, valueChips } from '@/platform/findings/facets'
import { useUsersDirectory } from '@/platform/findings/queries'
import { STATUSES, type FindingStatus } from '@/platform/findings/types'
import { useDebouncedValue } from '@/hooks/useDebouncedValue'
import { useCan } from '@/lib/can'
import { Link, useRouter, useSearchParams } from '@/lib/router'
import { KscVulns } from './KscVulns'
import { EmptyState } from '@/components/ui/EmptyState'
import { ErrorState } from '@/components/ui/ErrorState'
import { FullPageSpinner } from '@/components/ui/Spinner'
import { FacetPanel, type VulnFilters } from './vulns/FacetPanel'
import { VulnsTable } from './vulns/VulnsTable'
import { RiskDrawer } from './vulns/RiskDrawer'

function isTypingTarget(el: EventTarget | null): boolean {
  return el instanceof HTMLElement && (el.tagName === 'INPUT' || el.tagName === 'TEXTAREA' || el.isContentEditable)
}

const SORTS: VulnSort[] = ['risk_desc', 'risk_asc', 'cvss_desc', 'epss_desc', 'exploits_desc', 'host_asc', 'cve_asc']

/** Статусы из ссылки: коды (ключ повторяется; старые ссылки — через запятую) или `all`; незнакомые отбрасываются. */
function statusesFrom(params: URLSearchParams): FindingStatus[] | undefined {
  if (params.get('status') === 'all') return [...STATUSES]
  return listFrom<FindingStatus>(params, 'status', STATUSES)
}

/** Ключ пары `hostname|ip|cve` из ссылки («Мои находки»): CVE и IP — справа, имя — всё остальное. */
function splitKey(key: string | null): { hostname: string; cve: string } | null {
  const parts = key?.split('|') ?? []
  if (parts.length < 3) return null
  return { hostname: parts.slice(0, -2).join('|'), cve: parts[parts.length - 1] }
}

/**
 * Главный экран модуля: плоская таблица пар хост–CVE с фасетами и картой расчёта.
 * У пары — общий статус находки (platform/findings): по умолчанию показываются
 * открытые; галочки и полоса массовой смены, «выбрать всё по фильтру» меняет
 * пары фоновой задачей. `?key=` в адресе находит пару и открывает её карточку.
 */
export function VulnsPage() {
  const params = useSearchParams()
  const { search } = useRouter()
  const ksc = params.get('source') === 'ksc'
  const client = useQueryClient()
  const owner = viewOwner(client)
  const scannerSearch = ksc ? readViewState<string>(client, 'vm-vulns:scanner-link') ?? '' : search
  const kscSearch = ksc ? search : readViewState<string>(client, 'vm-vulns:ksc-link') ?? '?source=ksc'
  useLayoutEffect(() => {
    writeViewState(client, ksc ? 'vm-vulns:ksc-link' : 'vm-vulns:scanner-link', owner, search)
  }, [client, ksc, owner, search])
  const sourceClass = 'rounded px-3 py-2 text-xs focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-focus-ring'
  return <div className="flex h-full min-h-0 flex-col">
    <nav aria-label="Источник уязвимостей" className="flex shrink-0 items-center gap-2 border-b border-grid bg-surface px-4 py-1">
      <span className="text-xs text-text-secondary">Источник</span>
      <Link to={`/vm/vulns${scannerSearch}`} aria-current={!ksc ? 'page' : undefined} className={`${sourceClass} ${!ksc ? 'bg-row-selected text-text' : 'text-text-secondary hover:bg-row-hover'}`}>MaxPatrol VM и SBOM</Link>
      <Link to={`/vm/vulns${kscSearch}`} aria-current={ksc ? 'page' : undefined} className={`${sourceClass} ${ksc ? 'bg-row-selected text-text' : 'text-text-secondary hover:bg-row-hover'}`}>KSC · установленное ПО</Link>
    </nav>
    <div className="min-h-0 flex-1">
      <Activity mode={ksc ? 'hidden' : 'visible'}><ScannerVulnsPage search={scannerSearch} active={!ksc} /></Activity>
      {ksc && <KscVulns />}
    </div>
  </div>
}

function ScannerVulnsPage({ search, active }: { search: string; active: boolean }) {
  const params = useMemo(() => new URLSearchParams(search), [search])
  const { navigate } = useRouter()
  const linked = useMemo(() => splitKey(params.get('key')), [params])
  const minRisk = params.get('min_risk')
  // Адрес задаёт начальные фильтры: сюда ведут ссылки с обзора и из карточки.
  const filters = useMemo<VulnFilters>(() => ({
    level: listFrom<RiskLevel>(params, 'level', LEVELS),
    min_risk: minRisk && /^\d{1,3}$/.test(minRisk) && Number(minRisk) <= 100 ? Number(minRisk) : undefined,
    // `-` в адресе — «не задано» (пустое значение фасета).
    zone: fromWire(listFrom(params, 'zone')),
    criticality: fromWire(listFrom(params, 'criticality')),
    os: fromWire(listFrom(params, 'os')),
    cvss_source: listFrom<CvssSource>(params, 'cvss_source', Object.keys(CVSS_SOURCE_LABELS) as CvssSource[]),
    exploits: params.get('exploits') === 'true' ? true : undefined,
    msf: params.get('msf') === 'true' || undefined,
    // Сюда ведёт счётчик KEV с обзора.
    kev: params.get('kev') === 'true' ? true : undefined,
    // Пару по ссылке ищут при любом статусе: она могла быть закрыта.
    status: statusesFrom(params) ?? (linked ? [...STATUSES] : undefined),
    assignee: listFrom(params, 'assignee'),
    overdue: params.get('overdue') === 'true' || undefined,
    risk_expiring: params.get('risk_expiring') === 'true' || undefined,
  }), [params, minRisk, linked])
  const cveParam = params.get('cve') ?? linked?.cve ?? undefined
  const hostIdParam = params.get('host_id') ? Number(params.get('host_id')) : undefined
  const assetIdParam = params.get('asset_id') ? Number(params.get('asset_id')) : undefined
  const incomingSort = params.get('sort') as VulnSort
  const sort = SORTS.includes(incomingSort) ? incomingSort : 'risk_desc'
  const searchInput = params.get('q') ?? linked?.hostname ?? ''
  const settled = useDebouncedValue(searchInput, 250)
  const [selectedIndex, setSelectedIndex] = useListState('vm-vulns:selectedIndex', 0, params.size === 0)
  const linkedKey = params.get('key')
  const [openKey, setOpenKey] = useState(linkedKey)
  useEffect(() => { setOpenKey(linkedKey) }, [linkedKey])
  const [checked, setChecked] = useState<ReadonlySet<string>>(new Set())
  const [anchor, setAnchor] = useState<number | null>(null)
  const [allByFilter, setAllByFilter] = useState(false)
  const [jobId, setJobId] = useState<number | undefined>(undefined)
  const searchRef = useRef<HTMLInputElement>(null)
  const filtersPanel = useFiltersPanel('vm-vulns')
  const { write } = useCan()
  const me = useMe()
  const directory = useUsersDirectory('vm', write)
  const names = useMemo(() => new Map((directory.data ?? []).map((u) => [u.login, u.display_name || u.login])), [directory.data])
  const job = useJob(jobId)
  const cancelJob = useCancelJob()

  const host = useHost(hostIdParam)
  // Без сортировки — фильтр списка как он есть: его же получает массовая смена «всё по фильтру».
  const listFilter = useMemo<Omit<VulnsQuery, 'limit' | 'offset' | 'sort'>>(() => {
    const { status, assignee, overdue, risk_expiring, ...data } = filters
    return {
      ...data, status, assignee, overdue: overdue || undefined, risk_expiring: risk_expiring || undefined,
      q: searchInput || undefined, cve: cveParam, host_id: hostIdParam, asset_id: assetIdParam,
    }
  }, [filters, searchInput, cveParam, hostIdParam, assetIdParam])
  // В адрес списка и выгрузки «не задано» уходит маркером `-`; массовая смена получает listFilter как есть — JSON-список с ''.
  const queryArgs = useMemo(() => ({
    ...listFilter, criticality: toWire(listFilter.criticality), zone: toWire(listFilter.zone), os: toWire(listFilter.os), sort,
  }), [listFilter, sort])
  const { rows: query, counts } = useVulns(queryArgs, active && searchInput === settled)
  const items = useMemo(() => query.data?.pages.flatMap((p) => p.items) ?? [], [query.data])
  const { facets, total } = counts.isError ? {} : counts.data ?? {}
  // Память фасетов — на странице, а не в панели: панель по умолчанию закрыта и при закрытии забывала бы значения.
  const remembered = useRememberedFacets(facets ? {
    zone: facetValues(facets.zone), os: facetValues(facets.os), assignee: facetValues(facets.assignee),
    criticality: facetValues(facets.criticality).filter((c) => c.count > 0),
  } : undefined)

  const previousQuery = useRef(queryArgs)
  useEffect(() => {
    if (previousQuery.current === queryArgs) return
    previousQuery.current = queryArgs
    setSelectedIndex(0); setChecked(new Set()); setAnchor(null); setAllByFilter(false)
  }, [queryArgs, setSelectedIndex])
  // Массовая смена закончилась — список и карточки уже другие (useJob обновляет данные модуля).
  const jobStatus = job.data?.status
  useEffect(() => {
    if (jobStatus && jobStatus !== 'running') { setChecked(new Set()); setAnchor(null); setAllByFilter(false) }
  }, [jobStatus])

  const selected: VulnItem | null = items[selectedIndex] ?? null
  const openItem = items.find((i) => i.key === openKey) ?? null

  function update(changes: Record<string, QueryValue>) {
    // Составной фильтр может изменить статус и флаг одним нажатием.
    navigate(listLocation('/vm/vulns', new URLSearchParams(window.location.search), changes), { replace: true })
  }
  function toggle<K extends keyof VulnFilters>(key: K, value: VulnFilters[K]) {
    update({ [key]: ['criticality', 'os', 'zone'].includes(key) && Array.isArray(value) ? toWire(value) : value })
  }
  function clearAll() {
    navigate(listLocation('/vm/vulns', new URLSearchParams(), { sort: sort === 'risk_desc' ? undefined : sort }), { replace: true })
  }
  function check(i: number, shift: boolean) {
    const on = !checked.has(items[i].key)
    const [from, to] = shift && anchor !== null ? [Math.min(anchor, i), Math.max(anchor, i)] : [i, i]
    const next = new Set(checked)
    for (const item of items.slice(from, to + 1)) {
      if (on) next.add(item.key)
      else next.delete(item.key)
    }
    setChecked(next)
    setAnchor(i)
    setAllByFilter(false)
  }
  function clearSelection() {
    setChecked(new Set()); setAnchor(null); setAllByFilter(false)
  }
  // Что выбрано, пока панель свёрнута: фильтр из ссылки не должен действовать незаметно.
  // Чип на каждое значение; пустая строка — тоже значение фильтра («не задана», «без зоны»).
  const chips: FilterChip[] = findingFacetChips(filters, (next) => update(findingFacetParams(next)), names)
  chips.push(...valueChips('Риск', filters.level, (l) => LEVEL_LABELS[l], (v) => toggle('level', v)))
  if (filters.min_risk !== undefined) chips.push({ label: `Риск ≥ ${filters.min_risk}`, clear: () => toggle('min_risk', undefined) })
  chips.push(...valueChips('Критичность', filters.criticality, (c) => c || 'не задана', (v) => toggle('criticality', v)))
  chips.push(...valueChips('Зона', filters.zone, (z) => z || 'без зоны', (v) => toggle('zone', v)))
  if (filters.exploits) chips.push({ label: 'есть эксплойт в ExploitDB', clear: () => toggle('exploits', undefined) })
  if (filters.msf) chips.push({ label: 'есть модуль Metasploit', clear: () => toggle('msf', undefined) })
  if (filters.kev) chips.push({ label: 'В KEV: да', clear: () => toggle('kev', undefined) })
  chips.push(...valueChips('Источник CVSS', filters.cvss_source, (c) => CVSS_SOURCE_LABELS[c], (v) => toggle('cvss_source', v)))
  chips.push(...valueChips('ОС', filters.os, (o) => o || 'не определена', (v) => toggle('os', v)))

  useEffect(() => {
    function onKeyDown(e: KeyboardEvent) {
      if (e.key === 'Escape') {
        if (openKey !== null) return setOpenKey(null)
        if (document.activeElement instanceof HTMLElement) document.activeElement.blur()
        return
      }
      if (isTypingTarget(e.target)) return
      if (e.key === '/') { e.preventDefault(); searchRef.current?.focus(); return }
      if (e.key === 'j') { e.preventDefault(); setSelectedIndex((i) => Math.min(items.length - 1, i + 1)); return }
      if (e.key === 'k') { e.preventDefault(); setSelectedIndex((i) => Math.max(0, i - 1)); return }
      if (e.key === 'Enter' && selected) { e.preventDefault(); setOpenKey(selected.key) }
    }
    document.addEventListener('keydown', onKeyDown)
    return () => document.removeEventListener('keydown', onKeyDown)
  }, [items.length, selected, openKey, setSelectedIndex])

  const hasFilters = Object.values(filters).some((v) => v !== undefined) || searchInput !== '' || !!cveParam || hostIdParam !== undefined || assetIdParam !== undefined
  const running = job.data?.status === 'running' ? job.data : null
  const errorMessage = query.error instanceof ApiRequestError ? query.error.message : query.isError ? 'Не удалось загрузить уязвимости' : null

  return (
    <div className="flex h-full min-h-0 flex-col">
      <header className="flex shrink-0 flex-wrap items-center gap-3 border-b border-grid bg-surface px-4 py-2.5">
        <h1 className="text-sm font-semibold text-text">Уязвимости</h1>
        <FiltersButton open={filtersPanel.open} onToggle={filtersPanel.toggle} count={chips.length} />
        <ExportButton href={exportHref('/api/vm/export', queryArgs)} total={total} disabled={query.isPending} />
        {cveParam && (
          <span className="inline-flex items-center gap-1 rounded border border-grid px-2 py-0.5 font-mono text-xs text-text">
            {cveParam}
            <button type="button" onClick={() => update({ cve: undefined, key: undefined })} aria-label="Снять фильтр по CVE" className="text-text-secondary hover:text-text"><X size={11} aria-hidden /></button>
          </span>
        )}
        {hostIdParam !== undefined && (
          <span className="inline-flex items-center gap-1 rounded border border-grid px-2 py-0.5 font-mono text-xs text-text">
            {host.data?.host.hostname ?? `хост #${hostIdParam}`}
            <button type="button" onClick={() => update({ host_id: undefined })} aria-label="Снять фильтр по хосту" className="text-text-secondary hover:text-text"><X size={11} aria-hidden /></button>
          </span>
        )}
        {assetIdParam !== undefined && (
          <span className="inline-flex items-center gap-1 rounded border border-grid px-2 py-0.5 text-xs text-text">
            <Link to={`/assets/list?asset=${assetIdParam}`}>Актив #{assetIdParam}</Link>
            <button type="button" onClick={() => update({ asset_id: undefined })} aria-label="Снять фильтр по активу" className="text-text-secondary hover:text-text"><X size={11} aria-hidden /></button>
          </span>
        )}
        {host.data && (host.data.host.id < 0
          ? <Link to={`/assets/list?asset=${-host.data.host.id}`} className="text-xs underline">в Assets</Link>
          : <AssetLink source="vm" hostKey={`${host.data.host.hostname}|${host.data.host.ip}`} className="text-xs" />)}
        <div className="relative max-w-sm flex-1">
          <Search size={14} className="pointer-events-none absolute top-1/2 left-2.5 -translate-y-1/2 text-text-secondary" aria-hidden />
          <input
            ref={searchRef}
            value={searchInput}
            onChange={(e) => update({ q: e.target.value, key: undefined, cve: cveParam })}
            placeholder="Хост, IP или CVE… (/)"
            className="w-full rounded border border-border bg-app-bg py-1.5 pr-3 pl-8 text-xs text-text focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-focus-ring"
          />
        </div>
        {hasFilters && (
          <button type="button" onClick={clearAll} className="flex items-center gap-1.5 rounded px-2 py-1 text-xs text-text-secondary hover:bg-row-hover hover:text-text focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-focus-ring">
            <FilterX size={13} aria-hidden /> Сбросить
          </button>
        )}
        <ListCount loaded={query.data ? items.length : undefined} total={total} failed={counts.isError} onRetry={() => counts.refetch()} />
        {!filtersPanel.open && <FilterChips chips={chips} />}
      </header>

      {job.data && (
        <div className="flex shrink-0 items-center gap-3 border-b border-grid bg-surface px-4 py-1.5 text-[11px] text-text-secondary">
          <span className="text-text">Массовая смена статусов, задача #{job.data.id}:</span>
          {running
            ? <>
                <span className="font-mono tabular-nums">{running.processed.toLocaleString('ru-RU')} из {(running.total ?? 0).toLocaleString('ru-RU')}</span>
                <span>{running.message}</span>
                <button type="button" onClick={() => cancelJob.mutate(running.id)} disabled={running.cancel_requested} className="text-text underline disabled:no-underline disabled:opacity-60">{running.cancel_requested ? 'останавливается…' : 'остановить'}</button>
              </>
            : (() => {
                // Остановленная и упавшая задача пишет в message, сколько применено до остановки.
                const text = job.data.status === 'done' ? `готово: ${job.data.message}`
                  : job.data.status === 'cancelled' ? `остановлена: ${job.data.message}`
                  : `ошибка: ${job.data.error ?? ''} · ${job.data.message}`
                return <span className="min-w-0 truncate" title={text}>{text}</span>
              })()}
          {!running && <button type="button" onClick={() => setJobId(undefined)} aria-label="Скрыть" className="ml-auto text-text-secondary hover:text-text"><X size={12} aria-hidden /></button>}
        </div>
      )}
      {write && !running && (
        <BulkBar module="vm" scopeId={0} keys={[...checked]} total={total}
          onSelectAll={() => setAllByFilter(true)} filter={allByFilter ? listFilter : undefined}
          onJob={setJobId} onDone={clearSelection} onClear={clearSelection} />
      )}

      <div className="flex min-h-0 flex-1">
        {filtersPanel.open && <FacetPanel facets={facets} remembered={remembered} filters={filters} onToggle={toggle} total={total} myLogin={me.data?.login} names={names} />}
        <div className="min-w-0 flex-1 bg-app-bg">
          {query.isPending && <FullPageSpinner />}
          {errorMessage && <div className="p-6"><ErrorState message={errorMessage} onRetry={() => query.refetch()} /></div>}
          {!query.isPending && !errorMessage && items.length === 0 && (
            <div className="p-6">
              <EmptyState
                icon={FilterX}
                title={hasFilters ? 'Ничего не найдено' : 'Открытых уязвимостей нет'}
                description={hasFilters ? 'Ни одна пара не подходит под фильтры. Сбросьте их или измените запрос.' : 'Открытых пар хост–CVE нет: остальные — в фильтре по статусу. Если импорта ещё не было — импортируйте хосты из MaxPatrol VM в настройках модуля.'}
              />
            </div>
          )}
          {!query.isPending && !errorMessage && items.length > 0 && (
            <VulnsTable
              rememberKey={`vm-vulns:${JSON.stringify(queryArgs)}`}
              items={items}
              selectedIndex={selectedIndex}
              sort={sort}
              onSort={(next) => update({ sort: next === 'risk_desc' ? undefined : next })}
              onSelectIndex={setSelectedIndex}
              onOpen={(i) => setOpenKey(items[i].key)}
              onReachEnd={() => {
                if (query.hasNextPage && !query.isFetchingNextPage) query.fetchNextPage()
              }}
              {...(write ? { checked, onCheck: check, onCheckAll: (on: boolean) => { setChecked(on ? new Set(items.map((i) => i.key)) : new Set()); setAllByFilter(false) } } : {})}
            />
          )}
        </div>
      </div>

      <RiskDrawer item={openItem} onClose={() => setOpenKey(null)} />
    </div>
  )
}
