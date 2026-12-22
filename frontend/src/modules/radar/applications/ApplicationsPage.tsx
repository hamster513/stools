import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { FilterX, Plus, Search } from 'lucide-react'
import { api } from '@/api/client'
import { Button } from '@/components/ui/Button'
import { ErrorState } from '@/components/ui/ErrorState'
import { FIELD } from '@/components/ui/Field'
import { useDebouncedValue } from '@/hooks/useDebouncedValue'
import { useCan } from '@/lib/can'
import { Link, useRouter } from '@/lib/router'
import { STATUS_TITLES } from '@/platform/findings/types'
import { DomainDrawer } from '../external-domains/DomainDetail'
import { ScanStatus } from '../external-domains/ScanStatus'
import { when } from '../external-domains/model'
import { useSummary } from './api'
import { AppLinks, Severity } from './common'
import { Issues, Threats } from './Findings'
import { Dossier, CreateApplication } from './Dossier'
import {
  API, KEY, LIMIT, VIEWS, FILTERS, CRITICALITY, bindingLabel, queryOf, url,
  type App, type Domain, type Issue, type List, type Score, type Threat, type View,
} from './model'

function Registry({ items, search, bind, at }: {
  items: ((App & Score) | Domain)[]; search: string; bind?: string; at: string | null
}) {
  const apps = items.length > 0 && 'id' in items[0]
  return <div className="overflow-x-auto">
    <table className="w-full text-left text-sm">
      <thead className="text-xs text-text-secondary"><tr>
        {[...(apps ? ['Приложение', 'Домены и пути', 'Владелец'] : ['Домен', 'Приложения', 'Результаты проверки']),
          'Риск', 'Полнота', 'Замечания'].map(s => <th className="px-2 py-3" key={s}>{s}</th>)}
      </tr></thead>
      <tbody className="divide-y divide-grid border-t border-grid">
        {items.map(row => {
          const app = 'id' in row
          const name = app ? row.name : row.domain
          const detail = app ? { app: row.id } : { domain: row.domain }
          return <tr key={app ? row.id : row.domain} className="align-top hover:bg-row-hover">
            <th scope="row" className="max-w-64 break-words px-2 py-3 font-medium">
              <Link className="text-primary hover:underline" to={url(detail, search)}>{name}</Link>
              {app && <div className="mt-1 text-xs font-normal text-text-secondary">{bind ? 'Выбрать для привязки' : 'Критичность · ' + CRITICALITY[row.criticality]}</div>}
            </th>
            <td className="max-w-72 px-2 py-3">{app ? <div className="space-y-1 break-all">
              {row.bindings.slice(0, 3).map(b => <div key={bindingLabel(b)}>{bindingLabel(b)}</div>)}
              {row.bindings.length > 3 && <Link className="text-primary hover:underline" to={url(detail, search)}>Ещё {row.bindings.length - 3}</Link>}
              {!row.bindings.length && <span className="text-text-secondary">Нет привязок</span>}
            </div> : <AppLinks apps={row.apps} />}</td>
            <td className="max-w-52 break-words px-2 py-3">{app ? <>
              {row.owner || 'Не указан'}<div className="text-xs text-text-secondary">{row.department}</div>
            </> : <>
              <ScanStatus item={row} name={row.domain} compact /><div className="text-xs text-text-secondary">{when(row.scanned_at)}</div>
            </>}</td>
            <td className="px-2 py-3">{at ? <Severity level={row.risk} /> : '—'}</td>
            <td className="px-2 py-3 tabular-nums">{at ? row.completeness + '%' : '—'}</td>
            <td className="px-2 py-3 tabular-nums">{at ? <Link className="text-primary hover:underline" to={url({
              view: 'issues', ...(app ? { for_app: row.id } : { for_domain: row.domain }),
            })}>{row.issues_count}</Link> : '—'}</td>
          </tr>
        })}
      </tbody>
    </table>
  </div>
}

export function ApplicationsPage() {
  const { search, navigate } = useRouter()
  const { write } = useCan('radar')
  const { summary, refresh } = useSummary()
  const vm = useCan('vm').read && !!summary.data?.can_vm
  const assets = useCan('assets').read
  const p = new URLSearchParams(search)
  const requested = p.get('view') ?? 'apps'
  const view: View = Object.hasOwn(VIEWS, requested) ? requested as View : 'apps'
  const q = p.get('q') || '', term = useDebouncedValue(q, 250)
  const [submitted, setSubmitted] = useState<string | null>(null)
  const bulletin = p.get('bulletin') || ''
  const filter = p.get('filter') || ''
  const bind = write && view === 'apps' ? p.get('bind') || undefined : undefined
  const id = Number(p.get('app'))
  const app = Number.isSafeInteger(id) && id > 0 ? id : null
  const domain = p.get('domain') ?? ''
  const create = write && p.has('create')
  const query = queryOf(search, view)
  if (term.trim()) query.set('q', term.trim())
  else query.delete('q')
  const offset = Number(query.get('offset'))
  const allowed = view !== 'threats' || vm
  const at = summary.data?.at
  const list = useQuery({
    queryKey: [KEY, 'list', query.toString(), at],
    queryFn: ({ signal }) => api.get<List>(API + '?' + query, { signal }),
    enabled: allowed && !!summary.data,
  })
  const data = list.data
  function update(values: Record<string, string | number | null>, replace = false) {
    navigate(url(values, search), { replace })
  }
  function close() { update({ app: null, create: null, domain: null, sample: null }, true) }
  function saved(id: number) { update({ create: null, domain: null, bind: null, app: id, sample: null }, true) }
  const filters = new Map<string, string>(Object.entries(FILTERS[view]))
  if (view === 'issues') {
    for (const [status, label] of Object.entries(STATUS_TITLES)) if (!filters.has(status)) filters.set(status, label)
  }
  for (const m of summary.data?.metrics ?? []) {
    if (m.view === view && m.filter && !filters.has(m.filter)) filters.set(m.filter, m.label)
  }
  if (!vm) filters.delete('outdated')
  if (!assets) filters.delete('eol')
  const constrained = ['for_domain','for_app','technology','finding','scope','bulletin'].some(k => p.has(k))
  return <section className="space-y-4 text-sm">
    <div className="flex flex-wrap items-center justify-between gap-2 border-b border-grid pb-2">
      <nav className="flex flex-wrap gap-1" aria-label="Контроль приложений">
        {(Object.keys(VIEWS) as View[]).filter(v => vm || v !== 'threats').map(v => <Link key={v}
          to={url({ view: v })} aria-current={v === view ? 'page' : undefined}
          className={'rounded px-3 py-2 font-medium ' + (v === view ? 'bg-row-selected text-primary' : 'hover:bg-row-hover')}>
          {VIEWS[v]}
        </Link>)}
      </nav>
      {view === 'apps' && write && !bind && <Button variant="primary" onClick={() => update({ create: '1' })}>
        <Plus size={16} aria-hidden /> Создать приложение
      </Button>}
    </div>
    {summary.error && <ErrorState message={summary.error.message} onRetry={() => summary.refetch()} />}
    {summary.isPending && <p role="status">Загрузка сводки…</p>}
    {summary.data && <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-text-secondary">
      <span>{at ? 'Расчёт от ' + when(at) : 'Ожидается первый расчёт. Реестр приложений доступен независимо от него.'}</span>
      {write && <><Button className="text-xs" loading={refresh.isPending} onClick={() => refresh.mutate()}>Пересчитать</Button>
        <Link className="text-primary hover:underline" to="/settings/schedules">Расписание и очередь</Link></>}
      {refresh.data && <span role="status">{refresh.data.message}</span>}
      {refresh.error && <span role="alert" className="text-danger">{refresh.error.message}</span>}
    </div>}
    {!allowed && summary.data && <p role="alert">Для оценки влияния угроз нужен доступ к VM.</p>}
    {allowed && <>
      {bind && <p className="break-all rounded border border-grid p-3">Выберите приложение для домена <strong>{bind}</strong>. Проверьте порт и путь перед сохранением. <Link className="text-primary hover:underline" to={url({ view: 'apps' })}>Отмена</Link></p>}
      {view === 'threats' && <form className="flex flex-wrap items-end gap-2" onSubmit={e => {
        e.preventDefault()
        update({ bulletin: (submitted ?? bulletin).trim(), offset: null })
        setSubmitted(null)
      }}>
        <label className="min-w-40 flex-1 text-xs text-text-secondary">Проверить бюллетень
          <input className={FIELD + ' mt-1'} maxLength={40} value={submitted ?? bulletin}
            placeholder="CVE или GHSA" onChange={e => setSubmitted(e.target.value)} />
        </label>
        <Button type="submit" variant="primary">Проверить</Button>
        <p className="w-full text-xs text-text-secondary">Анализ по сохранённым версиям. Для подтверждения применимости сверьте условия бюллетеня.</p>
      </form>}
      <div className="flex flex-wrap items-center gap-2">
        <label className="relative min-w-40 flex-1">
          <Search size={16} aria-hidden className="pointer-events-none absolute left-3 top-2.5 text-text-secondary" />
          <input className={FIELD + ' pl-9'} aria-label="Поиск в списке" placeholder="Поиск в списке"
            value={q} maxLength={200} onChange={e => update({ q: e.target.value, offset: null }, true)} />
        </label>
        <label className="max-w-full">
          <select className={FIELD} aria-label="Отбор" value={filter} onChange={e => update({ filter: e.target.value, offset: null })}>
            <option value="">Все записи</option>
            {[...filters].map(([key, title]) => <option key={key} value={key}>{title}</option>)}
          </select>
        </label>
        {(filter || q || constrained || bind) && <Button variant="ghost" onClick={() => {
          setSubmitted(null); navigate(url({ view }))
        }}><FilterX size={15} aria-hidden /> Сбросить</Button>}
        <span className="text-xs text-text-secondary" aria-live="polite">{data && 'Записей · ' + data.total}</span>
      </div>
      {constrained && <div className="flex flex-wrap gap-3 break-all text-xs">
        {p.get('for_domain') && <Link to={url({ view: 'domains', domain: p.get('for_domain') })} className="text-primary hover:underline">{p.get('for_domain')}</Link>}
        {p.get('for_app') && <Link to={url({ app: p.get('for_app') })} className="text-primary hover:underline">Приложение №{p.get('for_app')}</Link>}
        {p.get('technology') && <span>Технология · {p.get('technology')}</span>}
        {p.get('finding') && <span>Выбранное замечание</span>}
        {bulletin && <span>Бюллетень · {bulletin}</span>}
      </div>}
      {list.isLoading && <p role="status">Загрузка списка…</p>}
      {list.error && <ErrorState message={list.error.message} onRetry={() => list.refetch()} />}
      {data && (data.items.length ? <>
        {view === 'issues' ? <Issues items={data.items as Issue[]} selected={!!p.get('finding')} />
          : view === 'threats' ? <Threats items={data.items as Threat[]} />
          : <Registry items={data.items as ((App & Score) | Domain)[]} search={search} bind={bind} at={data.at} />}
      </> : <p className="rounded border border-grid p-4 text-text-secondary">
        {filter || q || constrained || offset ? 'По выбранным условиям записей нет.' : view === 'apps'
          ? 'Пока нет приложений. Привязки доменов подтверждаются вручную.' : 'Нет данных для отображения.'}
      </p>)}
      {data && (!!offset || data.total > LIMIT) && <div className="flex flex-wrap items-center justify-end gap-3 text-xs">
        <span>{data.items.length ? offset + 1 + '–' + (offset + data.items.length) : 0} из {data.total}</span>
        <Button disabled={!offset} onClick={() => update({ offset: Math.max(0, offset - LIMIT) })}>Назад</Button>
        <Button disabled={offset + LIMIT >= data.total} onClick={() => update({ offset: offset + LIMIT })}>Далее</Button>
      </div>}
    </>}
    {(app || domain || create) && <DomainDrawer onClose={close} label={create ? 'Новое приложение' : 'Досье'}>
      {create ? <CreateApplication domain={p.get('create') === '1' ? '' : p.get('create') || ''} saved={saved} close={close} />
        : <Dossier key={JSON.stringify([app, domain, bind, p.get('sample')])} id={app} domain={domain} sample={p.get('sample')}
            vm={vm} at={at} bind={bind} close={close} saved={saved} />}
    </DomainDrawer>}
  </section>
}
