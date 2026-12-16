import { useMemo, useState, type FormEvent } from 'react'
import { useQueryClient } from '@tanstack/react-query'
import { readViewState, viewOwner, writeViewState } from '@/api/listCache'
import { ArrowLeft, Search, Network, FileText } from 'lucide-react'
import { Button } from '@/components/ui/Button'
import { FIELD, Field } from '@/components/ui/Field'
import { ErrorState } from '@/components/ui/ErrorState'
import { Link, useRouter, useSearchParams } from '@/lib/router'
import { ChangeHistory } from '@/platform/changes/ChangeHistory'
import { readGraphLookup } from './graph/dossierLink'
import { EvidenceTable } from './EvidenceTable'
import { DossierSections } from './DossierSections'
import { ObjectIcon } from './ObjectIcon'
import { IndexResults, type IndexPage } from './IndexResults'
import { GraphWorkspace } from './graph/GraphWorkspace'
import { useSearch, type Kind, type Entity, type SearchInput } from './api'
const KINDS: Record<Kind, string> = { auto: 'Любой объект', host: 'Хост', user: 'Пользователь', group: 'Группа', ip: 'IP-адрес', domain: 'Домен', cve: 'CVE' }
const TYPES = { host: 'Хост', user: 'Пользователь', group: 'Группа' }
type Mode = 'dossier' | 'graph' | 'changes'
interface View {
  lookup: SearchInput
  page?: IndexPage
  nested?: boolean
  mode?: Mode
}

function SearchForm({ lookup, onSearch }: { lookup?: SearchInput; onSearch: (input: SearchInput) => void }) {
  const [input, setInput] = useState(lookup?.query ?? '')
  const [kind, setKind] = useState<Kind>(lookup?.kind ?? 'auto')
  function submit(event: FormEvent) {
    event.preventDefault()
    if (input.trim()) onSearch({ query: input.trim(), kind })
  }
  return <form onSubmit={submit} className="flex flex-wrap items-end gap-3">
    <div className="w-full min-w-0 sm:min-w-64 sm:flex-1"><Field label="Поисковый запрос"><input className={FIELD} value={input} onChange={e => setInput(e.target.value)} maxLength={255} required autoComplete="off" placeholder="Имя, IP, CVE, название или фрагмент текста" /></Field></div>
    <div className="w-52"><Field label="Тип объекта для досье"><select className={FIELD} value={kind} onChange={e => setKind(e.target.value as Kind)}>{Object.entries(KINDS).map(([id,title]) => <option key={id} value={id}>{title}</option>)}</select></Field></div>
    <Button type="submit" variant="primary" disabled={!input.trim()}>Найти</Button>
  </form>
}

export function SearchPage() {
  const params = useSearchParams()
  const { navigate, path, search: locationSearch } = useRouter()
  const client = useQueryClient()
  const owner = viewOwner(client)
  // Only a random handle goes into browser history. Queries and filters live in authenticated session memory.
  const key: unknown = window.history.state?.stoolsSearchView
  const view = useMemo<View | null>(() => {
    const saved = owner && typeof key === 'string' ? readViewState<View>(client, key) : undefined
    if (saved) return saved
    const changes = params.get('view') === 'changes'
    const lookupParams = new URLSearchParams(params)
    if (changes) lookupParams.set('view', 'graph')
    const entry = readGraphLookup(lookupParams)
    return entry ? { lookup: entry, mode: changes ? 'changes' : 'graph' } : null
  }, [client, key, owner, params])
  const lookup = view?.lookup ?? null
  const search = useSearch(lookup)
  const data = search.data
  const dossier = data?.dossier
  const packageId = data?.radar_package ?? (lookup?.radar_package === 'live' ? undefined : lookup?.radar_package)
  const canShowChanges = !packageId && dossier?.entity.id.startsWith('host:')
  const mode = view?.mode === 'changes' && !canShowChanges ? 'graph'
    : view?.mode ?? (dossier?.external_access ? 'graph' : 'dossier')
  function go(next: View, replace = false) {
    const handle = 'platform-search:' + crypto.getRandomValues(new Uint32Array(2)).join('-')
    writeViewState(client, handle, owner, next)
    navigate(replace ? path + locationSearch : '/search', { replace })
    window.history.replaceState({ ...window.history.state, stoolsSearchView: handle }, '')
  }
  function submit(input: SearchInput) {
    if (view?.page && !view.page.offset && Object.values(view.page.filters).every(value => !value) &&
        lookup?.query === input.query && lookup.kind === input.kind) {
      void search.refetch()
      void client.invalidateQueries({ queryKey: ['search-index', { query: input.query }] })
      return
    }
    go({ lookup: input, page: { filters: {}, offset: 0 } })
  }
  function openLookup(input: SearchInput) { go({ lookup: input, nested: true }) }
  function open(entity: Entity) { openLookup({ query: entity.title, kind: entity.kind, entity_id: entity.id, radar_package: packageId }) }
  function setMode(mode: Mode) { if (view) go({ ...view, mode }, true) }
  const groups = data?.groups.filter(g => g.items.length) ?? []
  return <div className="h-full overflow-y-auto p-4 sm:p-6"><div className={`mx-auto w-full min-w-0 space-y-6 ${dossier && !view?.page && mode === 'graph' ? '' : 'max-w-7xl'}`}>
    <header><h1 className="flex items-center gap-2 text-xl font-semibold"><Search size={22} aria-hidden />Поиск</h1>
      <p className="mt-2 text-sm text-text-secondary">Ищите по идентификатору, названию и тексту в доступных источниках STools.</p></header>
    <SearchForm key={JSON.stringify(lookup)} lookup={lookup ?? undefined} onSearch={submit} />
    {view?.nested && <button onClick={() => window.history.back()} className="inline-flex items-center gap-1 text-sm text-primary hover:underline"><ArrowLeft size={14} aria-hidden />Назад к результату</button>}
    {view?.page && dossier && <section className="flex flex-wrap items-center gap-x-3 gap-y-2 border-y border-grid py-3">
      <ObjectIcon kind={dossier.entity.kind} /><span className="text-sm">{TYPES[dossier.entity.kind]} · <strong>{dossier.entity.title}</strong></span>
      <Button onClick={() => openLookup({ ...view.lookup, radar_package: packageId })}>Открыть досье и граф</Button>
    </section>}
    {view && data?.matching_radar_package && <section className="flex flex-wrap items-center gap-3 border-y border-grid py-3">
      <span>Совпадение в диагностическом срезе Радара</span>
      <Button onClick={() => go({ lookup: { ...view.lookup, radar_package: data.matching_radar_package! }, nested: true, mode: 'graph' })}>Открыть срез</Button>
    </section>}
    {packageId && <p className="text-sm text-text-secondary">Диагностический срез Радара · Только чтение</p>}
    {view?.page && <IndexResults query={view.lookup.query} page={view.page} onPage={(page, replace) => go({ ...view, page }, replace)} onOpen={openLookup} />}
    {view && search.isError && <section><h2 className="mb-2 font-medium">Поиск объекта для досье</h2><ErrorState message={search.error.message} onRetry={() => { void search.refetch() }} /></section>}
    {view && search.isPending && <p role="status" className="text-sm text-text-secondary">Собираем досье из доступных источников…</p>}
    {view && data && <>
      {data.notes.map(note => <p key={note} className="text-sm text-text-secondary">{note}</p>)}
      {data.matches.length > 1 && dossier && <details className="text-sm"><summary className="cursor-pointer">Активы с этим адресом ({data.matches.length}{data.has_more ? '+' : ''})</summary>
        <ul className="mt-2 space-y-1">{data.matches.map(entity => <li key={entity.id}><button className="text-primary hover:underline" onClick={() => open(entity)}>{entity.title}</button></li>)}</ul>
      </details>}
      {data.matches.length > 1 && !dossier && <section><h2 className="font-medium">Выберите объект ({data.matches.length}{data.has_more ? '+' : ''})</h2><p className="my-2 text-sm text-text-secondary">Совпадение имени или IP не означает, что это один объект.</p>
        <div className="overflow-x-auto"><table className="w-full text-left text-sm"><thead className="text-xs text-text-secondary"><tr><th className="py-2">Объект</th><th>Тип</th><th>Домен / идентификаторы</th></tr></thead><tbody>{data.matches.map(e => <tr key={e.id} className="border-t border-grid"><td className="py-3 pr-4"><button className="text-primary hover:underline" onClick={() => open(e)}>{e.title}</button></td><td className="pr-4">{TYPES[e.kind]}</td><td>{[e.domain,...e.facts.filter(f => ['IP','Логин','SID','UPN'].includes(f.label)).map(f => f.value)].filter(Boolean).join(' · ')}</td></tr>)}</tbody></table></div>
        {data.has_more && <p className="text-xs text-text-secondary">Показаны первые 20 объектов. Уточните домен, UPN или SID.</p>}
      </section>}
      {dossier && !view.page && <>
        <section className="border-y border-grid py-4"><div className="flex flex-wrap items-baseline gap-3"><ObjectIcon kind={dossier.entity.kind} /><span className="text-xs text-text-secondary">{TYPES[dossier.entity.kind]}</span><h2 className="break-all text-lg font-semibold">{dossier.entity.title}</h2>{dossier.entity.href && <Link to={dossier.entity.href} className="text-xs text-primary hover:underline">Открыть источник ↗</Link>}</div>
          <dl className="mt-3 flex flex-wrap gap-x-8 gap-y-2 text-sm">{[...(dossier.entity.domain ? [{label:'Домен',value:dossier.entity.domain}] : []),...dossier.entity.facts].map(f => <div key={f.label}><dt className="inline text-text-secondary">{f.label}: </dt><dd className="inline break-all">{f.value}</dd></div>)}</dl>
        </section>
        <div role="group" aria-label="Режим просмотра" className="flex flex-wrap gap-2">
          <Button aria-pressed={mode === 'dossier'} variant={mode === 'dossier' ? 'primary' : 'secondary'} onClick={() => setMode('dossier')}><FileText size={15} />Досье</Button>
          {canShowChanges && <Button aria-pressed={mode === 'changes'} variant={mode === 'changes' ? 'primary' : 'secondary'} onClick={() => setMode('changes')}>Изменения</Button>}
          <Button aria-pressed={mode === 'graph'} variant={mode === 'graph' ? 'primary' : 'secondary'} onClick={() => setMode('graph')}><Network size={15} />Граф</Button>
        </div>
        {mode === 'changes' && canShowChanges && <ChangeHistory key={dossier.entity.id} hostId={Number(dossier.entity.id.split(':')[1])} />}
        <div hidden={mode !== 'graph'}><GraphWorkspace key={`${packageId ?? 'live'}:${dossier.entity.id}`} dossier={dossier} packageId={packageId} /></div>
        <div hidden={mode !== 'dossier'} className="space-y-6">
        <DossierSections key={`${dossier.entity.id}:${search.dataUpdatedAt}`} dossier={dossier} onOpen={open} />
        </div>
      </>}
      {!data.matches.length && groups.map(g => <section key={g.id}><h2 className="font-semibold">{g.title}</h2><p className="my-2 text-xs text-text-secondary">{g.note}</p><EvidenceTable rows={g.items} onOpen={open} />{g.has_more && <p className="text-xs text-text-secondary">Первые 20 совпадений. Уточните запрос или откройте источник.</p>}</section>)}
      {!view.page && !dossier && !data.matches.length && !groups.length && <p className="text-sm text-text-secondary">Совпадений в доступных данных нет. Попробуйте другой идентификатор или тип объекта.</p>}
      {!data.matches.length && data.groups.some(g => g.status === 'denied') && <p className="text-xs text-text-secondary">Часть источников недоступна по вашим правам: {data.groups.filter(g => g.status === 'denied').map(g => g.title).join(', ')}.</p>}
    </>}
  </div></div>
}
