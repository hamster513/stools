import { ChevronLeft, ChevronRight } from 'lucide-react'
import { useEffect, useState, type FormEvent } from 'react'
import { Button } from '@/components/ui/Button'
import { ErrorState } from '@/components/ui/ErrorState'
import { Field, FIELD } from '@/components/ui/Field'
import { Link } from '@/lib/router'
import { useIndexSearch, type IndexFilters, type IndexItem, type IndexSource, type SearchInput } from './api'

const PAGE_SIZE = 25
const linkClass = 'rounded text-left text-primary hover:underline focus-visible:outline-2 focus-visible:outline-focus-ring'
const reasons: Record<IndexItem['reason'], string> = {
  exact: 'Точный идентификатор', name: 'Совпадение в названии',
  text: 'Совпадение в тексте', related: 'По связи с объектом',
}
const statuses: Record<IndexSource['status'], string> = {
  ready: 'Готово', pending: 'Ожидает индексации', indexing: 'Идёт индексация',
  error: 'Ошибка индексации', partial: 'Часть архивов недоступна',
}
const formatDate = (value: string) => new Date(value).toLocaleDateString('ru-RU')

function sourceStatus(source: IndexSource) {
  return source.status === 'partial' && source.missing
    ? `${statuses.partial} (${source.missing})` : statuses[source.status]
}

function sourceHref(href: string | null) {
  if (!href?.startsWith('/') || href.startsWith('//') || href.includes('\\')) return null
  try { return new URL(href, window.location.origin).origin === window.location.origin ? href : null }
  catch { return null }
}

function dossierInput(item: IndexItem): SearchInput | null {
  const id = item.entity_id
  if (!id) return null
  const prefix = id.split(':', 1)[0]
  const kind = prefix === 'kscgroup' ? 'group' : prefix
  if (kind !== 'host' && kind !== 'user' && kind !== 'group') return null
  return { kind, query: item.title.trim().slice(0, 255) || id, entity_id: id }
}

type Open = (input: SearchInput) => void
function ResultGroup({ title, items, onOpen }: { title: string; items: IndexItem[]; onOpen: Open }) {
  if (!items.length) return null
  return <section>
    <h3 className="font-medium">{title}</h3>
    <ul className="mt-1 divide-y divide-grid border-y border-grid">{items.map(item => {
      const href = sourceHref(item.href)
      const entity = dossierInput(item)
      return <li key={JSON.stringify([item.source, item.key])} className="space-y-1 py-2.5 text-sm">
        <div className="flex flex-wrap items-baseline gap-x-3 gap-y-1">
          {entity ? <button className={`${linkClass} break-words font-medium`} onClick={() => onOpen(entity)}>{item.title}</button>
            : href ? <Link className={`${linkClass} break-words font-medium`} to={href}>{item.title}</Link>
            : <span className="break-words font-medium">{item.title}</span>}
          {entity && <span className="text-xs text-text-secondary">Досье и граф</span>}
          {entity && href && <Link to={href} className={`${linkClass} text-xs`} aria-label={`Открыть в модуле: ${item.title}`}>Открыть в модуле</Link>}
        </div>
        <div className="flex flex-wrap gap-x-3 gap-y-1 text-xs text-text-secondary">
          <span>{item.label}</span><span>{reasons[item.reason]}</span>
          {item.historical && <span>Архив</span>}
          {item.observed_at && <time dateTime={item.observed_at}>{formatDate(item.observed_at)}</time>}
        </div>
        {item.snippet && <p className="break-words text-sm">{item.snippet}</p>}
      </li>
    })}</ul>
  </section>
}

function Filters({ value, sources, onApply }: { value: IndexFilters; sources: IndexSource[]; onApply: (filters: IndexFilters) => void }) {
  const [source, setSource] = useState(value.source ?? '')
  const [history, setHistory] = useState<NonNullable<IndexFilters['history']>>(value.history ?? 'all')
  const [since, setSince] = useState(value.since ?? '')
  const [until, setUntil] = useState(value.until ?? '')
  const invalid = Boolean(since && until && since > until)
  function apply(event: FormEvent) {
    event.preventDefault()
    if (!invalid) onApply({ source: source || undefined, history: history === 'all' ? undefined : history,
      since: since || undefined, until: until || undefined })
  }
  return <form onSubmit={apply} className="flex flex-wrap items-end gap-3" aria-label="Фильтры поиска по разделам">
    <div className="w-full sm:w-auto sm:min-w-52"><Field label="Источник"><select className={FIELD} value={source} onChange={e => setSource(e.target.value)}>
      <option value="">Все доступные источники</option>
      {source && !sources.some(s => s.source === source) && <option value={source}>Выбранный источник</option>}
      {sources.map(s => <option key={s.source} value={s.source}>{s.label}{s.count !== null && ` (${s.count})`}</option>)}
    </select></Field></div>
    <div><Field label="Записи"><select className={FIELD} value={history} onChange={e => setHistory(e.target.value as typeof history)}>
      <option value="all">Текущие и архивные</option><option value="current">Текущие</option><option value="archive">Архивные</option>
    </select></Field></div>
    <div><Field label="Дата с"><input className={FIELD} type="date" value={since} max={until || undefined} onChange={e => setSince(e.target.value)} /></Field></div>
    <div><Field label="Дата по"><input className={FIELD} type="date" value={until} min={since || undefined} onChange={e => setUntil(e.target.value)} /></Field></div>
    <Button type="submit" disabled={invalid}>Применить</Button>
    {(value.source || value.history || value.since || value.until) && <Button variant="ghost" onClick={() => onApply({})}>Сбросить фильтры</Button>}
    {value.source !== 'exposed-critical' && sources.some(s => s.source === 'exposed-critical') &&
      <Button variant="ghost" onClick={() => onApply({ ...value, source: 'exposed-critical' })}>Внешняя публикация + критические CVE</Button>}
    {invalid && <p role="alert" className="w-full text-sm text-kind-1">Начало периода должно быть раньше окончания или совпадать с ним.</p>}
  </form>
}

export interface IndexPage { filters: IndexFilters; offset: number }
export function IndexResults({ query, page, onPage, onOpen }: {
  query: string; page: IndexPage; onPage: (next: IndexPage, replace?: boolean) => void; onOpen: Open
}) {
  const { filters, offset } = page
  const rows = useIndexSearch({ query, ...filters, offset, limit: PAGE_SIZE, summary: false })
  const counts = useIndexSearch({ query, ...filters, summary: true })
  const rowSources = rows.data?.sources ?? []
  const rowCoverage = new Map(rowSources.map(source => [source.source, source]))
  const sources = (counts.data?.sources ?? rowSources).map(source => {
    const atFetch = rowCoverage.get(source.source)
    return atFetch && atFetch.status !== 'ready' && source.status === 'ready' ? { ...atFetch, count: source.count } : source
  })
  const scope = filters.source ? sources.filter(s => s.source === filters.source) : sources
  const incomplete = scope.filter(s => s.status !== 'ready')
  const items = rows.data?.items ?? []
  const total = counts.data?.total
  const pageCount = total == null ? null : Math.ceil(total / PAGE_SIZE)
  useEffect(() => {
    if (offset && rows.isSuccess && !items.length && pageCount !== null && offset >= pageCount * PAGE_SIZE) {
      onPage({ filters, offset: Math.max(0, pageCount - 1) * PAGE_SIZE }, true)
    }
  }, [offset, rows.isSuccess, items.length, pageCount, filters, onPage])
  const changed = rows.isSuccess && !items.length && !offset && (total ?? 0) > 0
  const more = rows.data?.has_more
  function refresh() { void rows.refetch(); void counts.refetch() }
  return <section aria-labelledby="search-index-heading" className="space-y-4">
    <h2 id="search-index-heading" className="text-lg font-semibold">Совпадения по разделам</h2>
    <Filters key={JSON.stringify(filters)} value={filters} sources={sources} onApply={next => onPage({ filters: next, offset: 0 })} />
    <p role="status" aria-atomic="true" className="text-sm text-text-secondary">
      {rows.isPending ? 'Ищем в доступных источниках…' : items.length > 0
        ? `Показаны ${offset + 1}–${offset + items.length}${total == null ? '' : ` из ${total}`}.`
        : rows.isSuccess && !changed && !incomplete.length && !offset && (sources.length || !filters.source)
          ? (sources.length ? 'Совпадений в доступных источниках по этим условиям нет.' : 'Нет доступных источников для поиска по разделам.')
          : rows.isSuccess && offset ? 'На этой странице больше нет записей.' : ''}
    </p>
    {(incomplete.length > 0 || changed) && <div className="space-y-1 border-l-2 border-border pl-3 text-sm">
      {incomplete.length ? <p>Результаты неполные. {incomplete.map(s => `${s.label} — ${sourceStatus(s)}`).join('. ')}.</p>
        : <p>Во время подсчёта появились новые совпадения.</p>}
      <button className={linkClass} onClick={refresh} disabled={rows.isFetching || counts.isFetching}>Обновить результаты</button>
    </div>}
    {sources.length > 0 && <details className="text-xs text-text-secondary">
      <summary className="cursor-pointer rounded py-1 focus-visible:outline-2 focus-visible:outline-focus-ring">Состояние источников ({sources.length})</summary>
      <ul className="mt-1 space-y-1">{sources.map(s => <li key={s.source}>
        {s.label} · {sourceStatus(s)}{s.count !== null && ` · совпадений: ${s.count}`}
        {s.indexed_at && <> · обновлён <time dateTime={s.indexed_at}>{formatDate(s.indexed_at)}</time></>}
      </li>)}</ul>
    </details>}
    {rows.isError && <ErrorState message={rows.error.message} onRetry={() => { void rows.refetch() }} />}
    {counts.isError && <p className="text-sm text-text-secondary">Не удалось подсчитать совпадения. <button className={linkClass} onClick={() => { void counts.refetch() }}>Повторить подсчёт</button></p>}
    <ResultGroup title="Прямые совпадения" items={items.filter(item => item.reason !== 'related')} onOpen={onOpen} />
    <ResultGroup title="Связанные объекты" items={items.filter(item => item.reason === 'related')} onOpen={onOpen} />
    {(offset > 0 || items.length > 0) && <nav aria-label="Страницы результатов поиска" className="flex items-center gap-2">
      <Button aria-label="Предыдущая страница" title="Предыдущая страница" disabled={!offset} onClick={() => onPage({ filters, offset: Math.max(0, offset - PAGE_SIZE) })}><ChevronLeft size={18} aria-hidden /></Button>
      <span aria-live="polite" aria-atomic="true" className="text-sm tabular-nums"><span className="sr-only">Страница </span>{Math.floor(offset / PAGE_SIZE) + 1} из {pageCount ?? '…'}</span>
      <Button aria-label="Следующая страница" title="Следующая страница" disabled={!more} onClick={() => onPage({ filters, offset: offset + PAGE_SIZE })}><ChevronRight size={18} aria-hidden /></Button>
    </nav>}
  </section>
}
