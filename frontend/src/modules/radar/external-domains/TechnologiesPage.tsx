import { useQuery } from '@tanstack/react-query'
import { FilterX, Search, X } from 'lucide-react'
import { api } from '@/api/client'
import { Button } from '@/components/ui/Button'
import { ErrorState } from '@/components/ui/ErrorState'
import { FIELD } from '@/components/ui/Field'
import { useDebouncedValue } from '@/hooks/useDebouncedValue'
import { useCan } from '@/lib/can'
import { isDiagnosticRadar } from '@/lib/radarScope'
import { Link, useRouter } from '@/lib/router'
import { DomainDrawer } from './DomainDetail'
import { when } from './model'
import { url as applicationsUrl } from '../applications/model'

const PAGE = 50
const API = '/api/radar/external-domains/technologies'
const LINK = 'text-primary hover:underline focus-visible:ring-2 focus-visible:ring-focus-ring'
const filters = { matched: 'Совпадение по версии', review: 'Требует проверки', unknown: 'Недостаточно данных' }
const labels = { ...filters, restricted: 'Сопоставление недоступно', no_match: 'Совпадений нет' }

type Technology = {
  name: string
  category: string | null
  domains: number
  versions: string[]
  unknown_domains: number
  matched: number | null
  review: number | null
  unknown: boolean
}
type Finding = { id: string; aliases: string[]; sources: string[]; status: 'matched' | 'review'; reason: string }
type Observation = {
  target: string
  final_url: string | null
  source_domain: string
  scanned_at: string
  report_id: number
  evidence: string[]
}
type Version = {
  domain: string
  version: string | null
  conflict: boolean
  observations: Observation[]
  status: keyof typeof labels
  reason: string
  findings: Finding[]
}
type Results<Row> = {
  total: number
  items: Row[]
  vm_access: boolean
  references: { ghsa: boolean; nvd: boolean } | null
}
type Change = (values: Record<string, string | null>, replace?: boolean) => void

function pageOffset(value: string | null) {
  const offset = Number(value)
  return Number.isSafeInteger(offset) && offset > 0 ? Math.floor(offset / PAGE) * PAGE : 0
}

function Pager({ total, offset, change }: { total: number; offset: number; change: (offset: number) => void }) {
  if (!offset && total <= PAGE) return null
  return <div className="flex flex-wrap items-center justify-end gap-3 text-xs text-text-secondary">
    <span>{offset < total ? `${offset + 1}–${Math.min(total, offset + PAGE)}` : 0} из {total}</span>
    <Button disabled={!offset} onClick={() => change(Math.max(0, offset - PAGE))}>Назад</Button>
    <Button disabled={offset + PAGE >= total} onClick={() => change(offset + PAGE)}>Далее</Button>
  </div>
}

function References({ available }: { available: Results<unknown>['references'] }) {
  if (!available || (available.ghsa && available.nvd)) return null
  const missing = [!available.ghsa && 'GHSA', !available.nvd && 'NVD'].filter(Boolean).join(' и ')
  return <p className="text-sm text-kind-2">Нет локальных данных {missing}. Сопоставление ограничено доступными справочниками VM.</p>
}

function ObservationList({ items }: { items: Observation[] }) {
  return <details className="text-xs">
    <summary className="cursor-pointer py-1 text-primary">Наблюдения и источники · {items.length}</summary>
    <ul className="divide-y divide-grid">
      {items.map((obs, index) => {
        const params = new URLSearchParams({ domain: obs.source_domain, tab: 'history', report: String(obs.report_id) })
        return <li className="space-y-1 break-all py-2" key={index}>
          <div className="flex flex-wrap justify-between gap-2">
            <Link className={LINK} to={`/radar/domains?${params}`}>Отчёт №{obs.report_id} · {obs.source_domain}</Link>
            <span className="text-text-secondary">{when(obs.scanned_at)}</span>
          </div>
          <p>{obs.target}{obs.final_url && obs.final_url !== obs.target && <> → {obs.final_url}</>}</p>
          {obs.evidence.map((value, i) => <p key={i} className="text-text-secondary">{value}</p>)}
        </li>
      })}
    </ul>
  </details>
}

function Findings({ findings }: { findings: Finding[] }) {
  return <details>
    <summary className="cursor-pointer py-1 text-primary">Сопоставление с бюллетенями · {findings.length}</summary>
    <ul className="divide-y divide-grid">
      {findings.map(f => <li key={f.id} className="space-y-1 py-2">
        <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
          {[...new Set([f.id, ...f.aliases])].map(id =>
            <Link className={`${LINK} font-mono`} key={id} to={`/vm/cve?q=${encodeURIComponent(id)}`}>{id}</Link>)}
          <span className="text-xs text-text-secondary">{f.sources.join(' · ')}</span>
        </div>
        <p><span className={f.status === 'matched' ? 'text-kind-1' : 'text-kind-2'}>{labels[f.status]}</span> · {f.reason}</p>
      </li>)}
    </ul>
  </details>
}

function TechnologyDetail({ name, domain, summary, vm, update, close }: {
  name: string; domain: string; summary?: Technology; vm: boolean; update: Change; close: () => void
}) {
  const { search } = useRouter()
  const params = new URLSearchParams(search)
  const offset = pageOffset(params.get('detail_offset'))
  const version = params.get('version')
  const missing = params.get('unknown_version') === 'true'
  const versions = new Set(summary?.versions)
  if (version) versions.add(version)
  const filter = params.get('detail_status') ?? ''
  const status = vm && Object.hasOwn(filters, filter) ? filter : ''
  const query = new URLSearchParams({ technology: name, offset: String(offset), limit: String(PAGE) })
  if (domain) query.set('domain', domain)
  if (status) query.set('status', status)
  if (missing) query.set('unknown_version', 'true')
  else if (version) query.set('version', version)
  const detail = useQuery({
    queryKey: ['radar-technologies', 'detail', query.toString(), vm],
    queryFn: ({ signal }) => api.get<Results<Version>>(`${API}/detail?${query}`, { signal }),
  })
  const data = detail.data
  const access = vm && data?.vm_access
  return <article aria-label={`Технология ${name}`}>
    <header className="sticky top-0 z-10 space-y-2 border-b border-grid bg-surface px-4 py-3">
      <div className="flex items-start justify-between gap-3">
        <h2 className="break-all text-lg font-semibold">{name}</h2>
        <Button variant="ghost" aria-label="Закрыть карточку технологии" onClick={close}><X size={18}/></Button>
      </div>
      <div className="flex flex-wrap items-center gap-x-4 gap-y-2 text-sm">
        {domain && <span className="break-all">{domain}</span>}
        {(versions.size > 0 || missing) && <label className="max-w-full">
          <select className={FIELD} aria-label="Версия технологии" value={missing ? '*' : version ?? ''} onChange={event => {
            const value = event.target.value
            update({ version: value === '*' ? null : value, unknown_version: value === '*' ? 'true' : null, detail_offset: null }, true)
          }}>
            <option value="">Все версии</option>
            {[...versions].map(v => <option key={v} value={v}>{v}</option>)}
            {(missing || !!summary?.unknown_domains) && <option value="*">Без версии</option>}
          </select>
        </label>}
        {vm && <label className="max-w-full">
          <select className={FIELD} aria-label="Результат по домену" value={status}
            onChange={event => update({ detail_status: event.target.value, detail_offset: null }, true)}>
            <option value="">Все результаты</option>
            {Object.entries(filters).map(([key,title]) => <option key={key} value={key}>{title}</option>)}
          </select>
        </label>}
        {data && <span className="text-text-secondary">Записей · {data.total}</span>}
      </div>
      {!isDiagnosticRadar(search) && <Link className={`${LINK} inline-block text-sm`} to={applicationsUrl({ technology: name, for_domain: domain })}>
        Приложения и ответственные →
      </Link>}
      {access && <References available={data.references} />}
    </header>
    <div className="space-y-3 p-4 text-sm">
      {detail.isPending && <p role="status">Загрузка версий и доменов…</p>}
      {detail.error && <ErrorState message={detail.error.message} onRetry={() => detail.refetch()} />}
      {data && !access && <p className="text-xs text-text-secondary">{data.items[0]?.reason}</p>}
      {data && !data.items.length && <p>По выбранным условиям нет наблюдений.</p>}
      <ul className="divide-y divide-grid">
        {data?.items.map(row => <li key={JSON.stringify([row.domain, row.version])} className="space-y-1 py-3">
          <div className="flex flex-wrap items-baseline gap-x-4 gap-y-1">
            <Link className={`${LINK} break-all font-medium`} to={`/radar/domains?domain=${encodeURIComponent(row.domain)}&tab=technologies`}>{row.domain}</Link>
            <span className="break-all font-mono">{row.version || 'Версия не определена'}</span>
            {row.conflict && <span className="text-xs text-kind-2">Версия спорная</span>}
          </div>
          {access && <p>
            <span className={row.status === 'matched' ? 'text-kind-1' : row.status === 'review' ? 'text-kind-2' : 'text-text-secondary'}>{labels[row.status]}</span>
            {row.reason && <> · {row.reason}</>}
          </p>}
          {access && !!row.findings.length && <Findings findings={row.findings} />}
          <ObservationList items={row.observations} />
        </li>)}
      </ul>
      {data && <Pager total={data.total} offset={offset} change={n => update({ detail_offset: String(n) }, true)} />}
    </div>
  </article>
}

export function TechnologiesPage() {
  const { search, navigate } = useRouter()
  const vm = useCan('vm').read && !isDiagnosticRadar(search)
  const params = new URLSearchParams(search)
  const q = params.get('q') ?? ''
  const debounced = useDebouncedValue(q, 250)
  const domain = params.get('domain') ?? ''
  const selected = params.get('technology')
  const offset = pageOffset(params.get('offset'))
  const filter = params.get('status') ?? ''
  const status = vm && Object.hasOwn(filters, filter) ? filter : ''
  const query = new URLSearchParams({ offset: String(offset), limit: String(PAGE) })
  if (debounced.trim()) query.set('q', debounced.trim())
  if (domain) query.set('domain', domain)
  if (status) query.set('status', status)
  const list = useQuery({
    queryKey: ['radar-technologies', 'list', query.toString(), vm],
    queryFn: ({ signal }) => api.get<Results<Technology>>(`${API}?${query}`, { signal }),
  })
  const data = list.data
  const access = vm && data?.vm_access
  const update: Change = (values, replace = false) => {
    const next = new URLSearchParams(search)
    for (const [k,v] of Object.entries(values)) {
      if (v) next.set(k,v)
      else next.delete(k)
    }
    navigate('/radar/technologies' + (next.size ? '?' + next : ''), { replace })
  }
  function show(technology: string | null, version?: string | null, result?: keyof typeof filters) {
    update({ technology, version: version ?? null, unknown_version: version === null ? 'true' : null,
      detail_status: result ?? null, detail_offset: null }, !technology)
  }
  return <section className="space-y-4" aria-label="Реестр технологий">
    <div className="flex flex-wrap items-center gap-3">
      <label className="relative min-w-40 flex-1">
        <Search aria-hidden size={16} className="pointer-events-none absolute left-3 top-2.5 text-text-secondary" />
        <input aria-label="Поиск технологий" className={`${FIELD} pl-9`} value={q} maxLength={255}
          placeholder="Название, версия или домен" onChange={e => update({ q: e.target.value, offset: null }, true)} />
      </label>
      {vm && <label>
        <select aria-label="Результат сопоставления" className={FIELD} value={status} onChange={e => update({ status: e.target.value, offset: null })}>
          <option value="">Все результаты</option>
          {Object.entries(filters).map(([key,title]) => <option key={key} value={key}>{title}</option>)}
        </select>
      </label>}
      {(status || q || domain) && <Button variant="ghost" onClick={() => update({ status: null, q: null, domain: null, offset: null })}><FilterX size={15}/>Сбросить</Button>}
      <span className="text-sm text-text-secondary" aria-live="polite">{data && `Технологий · ${data.total}`}</span>
    </div>
    {domain && <div className="flex flex-wrap items-center gap-4 text-sm">
      <Link className={`${LINK} break-all`} to={`/radar/domains?domain=${encodeURIComponent(domain)}&tab=technologies`}>{domain}</Link>
      <button className={LINK} onClick={() => update({ domain: null, offset: null })}>Все домены</button>
    </div>}
    {list.isPending && <p role="status" className="text-sm text-text-secondary">Загрузка технологий…</p>}
    {list.error && <ErrorState message={list.error.message} onRetry={() => list.refetch()} />}
    {access && <References available={data.references} />}
    {data && !access && <p className="text-xs text-text-secondary">{isDiagnosticRadar(search)
      ? 'В диагностическом срезе доступны версии и источники. Справочники VM отключены.'
      : 'Для сопоставления с GHSA и NVD нужен доступ к VM.'}</p>}
    {data && !data.items.length && <p className="text-sm text-text-secondary">
      {status || q || domain || offset ? 'По этим условиям технологии не найдены.' : 'В последних отчётах External domains нет технологий.'}
    </p>}
    {data && !!data.items.length && <div className="overflow-x-auto">
      <table className="w-full text-left text-sm tabular-nums">
        <thead className="border-b border-grid text-xs text-text-secondary"><tr>
          <th className="px-3 py-3">Технология</th>
          <th className="px-3 py-3 text-right">Доменов</th>
          <th className="px-3 py-3">Версии</th>
          <th className="px-3 py-3 text-right">Доменов без версии</th>
          {access && <><th className="px-3 py-3 text-right">Совпадений по версии</th><th className="px-3 py-3 text-right">На проверку</th></>}
        </tr></thead>
        <tbody className="divide-y divide-grid">{data.items.map(item => <tr key={item.name} className="align-top hover:bg-row-hover">
          <th scope="row" className="max-w-64 px-3 py-3 text-left font-medium">
            <button className={`${LINK} break-all text-left`} onClick={() => show(item.name)}>{item.name}</button>
            {access && item.unknown && !!item.versions.length && <div>
              <button className="mt-1 text-left text-xs font-normal text-text-secondary hover:underline focus-visible:ring-2 focus-visible:ring-focus-ring"
                onClick={() => show(item.name, undefined, 'unknown')}>Недостаточно данных</button>
            </div>}
          </th>
          <td className="px-3 py-3 text-right">{item.domains}</td>
          <td className="w-1/3 px-3 py-3"><div className="flex flex-wrap gap-x-3 gap-y-1 font-mono text-xs">
            {item.versions.slice(0, 5).map(v => <button key={v} className={`${LINK} break-all`} onClick={() => show(item.name, v)}>{v}</button>)}
            {item.versions.length > 5 && <button className={LINK} onClick={() => show(item.name)}>Ещё {item.versions.length - 5}</button>}
            {!item.versions.length && <span className="font-sans text-text-secondary">Не определены</span>}
          </div></td>
          <td className="px-3 py-3 text-right">{item.unknown_domains
            ? <button className={LINK} aria-label={`${item.name} — доменов без версии: ${item.unknown_domains}`} onClick={() => show(item.name, null)}>{item.unknown_domains}</button> : '0'}</td>
          {access && <><td className="px-3 py-3 text-right">{item.matched
            ? <button className={`${LINK} font-medium text-kind-1`} aria-label={`${item.name} — совпадений по версии: ${item.matched}`}
                onClick={() => show(item.name, undefined, 'matched')}>{item.matched}</button> : item.unknown ? '—' : '0'}</td>
            <td className="px-3 py-3 text-right">{item.review
              ? <button className={`${LINK} font-medium text-kind-2`} aria-label={`${item.name} — на проверку: ${item.review}`}
                  onClick={() => show(item.name, undefined, 'review')}>{item.review}</button> : item.unknown ? '—' : '0'}</td></>}
        </tr>)}</tbody>
      </table>
    </div>}
    {data && <Pager total={data.total} offset={offset} change={n => update({ offset: String(n) })} />}
    {selected && <DomainDrawer label="Карточка технологии" onClose={() => show(null)}>
      <TechnologyDetail key={selected} name={selected} vm={vm} domain={domain} update={update}
        summary={data?.items.find(item => item.name === selected)} close={() => show(null)} />
    </DomainDrawer>}
  </section>
}
