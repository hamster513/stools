import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { api } from '@/api/client'
import { Button } from '@/components/ui/Button'
import { FIELD } from '@/components/ui/Field'
import { Link, useRouter, useSearchParams } from '@/lib/router'
import { useMe } from '@/api/auth'
import { atLeast } from '@/platform/access/types'
import { VmWeeklyStats } from './VmWeeklyStats'

const names = { ad: 'AD', ksc: 'KSC', nginx: 'nginx', nettrace: 'NetTrace', external_domains: 'External domains' } as const
type Source = keyof typeof names
interface Ref { id: number; at: string; href: string }
interface Event { id: number; source: Source; label: string; field: string; before: unknown; after: unknown; current: Ref; previous: Ref; hosts: { id: number; name: string; by_ip: boolean }[] }
interface Coverage { source: Source; first?:string; scopes: number; baseline_only: number; comparisons: number; pending: number; partial: number; errors: number; notes: string[] }
interface Result { items: Event[]; coverage: Coverage[]; has_more: boolean }
const fields: Record<string,string> = { primary_group:'Основная группа', policy_journal:'Изменения политики KSC', ou:'Подразделение AD', groups:'Группы AD', policies:'Политики', management_group:'Группа управления KSC', policy_content:'Отпечатки настроек политик' }
const formatDate = (input: string) => new Date(input).toLocaleString('ru-RU')
const localDay = (d: Date) => [d.getFullYear(),String(d.getMonth()+1).padStart(2,'0'),String(d.getDate()).padStart(2,'0')].join('-')
function display(value: unknown): string {
  if (value == null) return '—'
  if (Array.isArray(value)) return value.length ? value.map(display).join(', ') : 'Пусто'
  if (typeof value === 'object') {
    const obj = value as Record<string,unknown>
    if ('name' in obj && Object.keys(obj).every(k => ['id','name'].includes(k))) return String(obj.name || obj.id)
    return Object.entries(obj).map(([k,v]) => k + ' · ' + display(v)).join(' / ')
  }
  return String(value)
}
function Value({ value }: { value: unknown }) {
  const text = display(value)
  return text.length <= 130 ? <span className="break-words">{text}</span> :
    <details><summary className="cursor-pointer break-all">{text.slice(0,110)}…</summary><p className="mt-1 whitespace-pre-wrap break-all">{text}</p></details>
}

export function ChangeHistory({ hostId }: { hostId?: number }) {
  const { data: me } = useMe()
  const { navigate } = useRouter()
  const params = useSearchParams()
  const [hostSource, setHostSource] = useState('')
  const source = hostId ? hostSource : params.get('source') ?? ''
  const domain = source === 'external_domains' ? params.get('domain') ?? '' : ''
  const [now] = useState(() => new Date())
  const [period,setPeriod] = useState(() => source === 'external_domains' ? '30' : '7')
  const [from,setFrom] = useState(() => localDay(new Date(now.getTime()-6*86400000)))
  const [to,setTo] = useState(() => localDay(now))
  const [offset,setOffset] = useState(0)
  const allowed = (Object.keys(names) as Source[]).filter(s => me && !(hostId && s === 'external_domains') &&
    atLeast(me.access,s==='ad'||s==='ksc'?s:'radar','read'))
  function filter(nextSource: string, nextDomain = '') {
    setOffset(0)
    if (hostId) {
      setHostSource(nextSource)
      return
    }
    const url = new URLSearchParams()
    if (nextSource) url.set('source',nextSource)
    if (nextDomain) url.set('domain',nextDomain)
    navigate(url.size ? '/changes?' + url : '/changes')
  }
  const custom = period === 'custom'
  const start = custom ? new Date(from+'T00:00:00') : new Date(now.getTime()-Number(period)*86400000)
  const end = custom ? new Date(to+'T00:00:00') : now
  if (custom) end.setDate(end.getDate()+1)
  const valid = end > start && end.getTime()-start.getTime() <= 366*86400000
  const query = new URLSearchParams({ since: valid ? start.toISOString() : '', until: valid ? end.toISOString() : '', offset:String(offset),limit:'50' })
  if (source) query.set('source',source)
  if (domain) query.set('domain', domain)
  if (hostId) query.set('host_id',String(hostId))
  const list = useQuery({ queryKey:['change-analysis',query.toString(),me?.login,allowed.join(',')], enabled: valid && allowed.length>0,
    queryFn:()=>api.get<Result>('/api/change-analysis?'+query), refetchInterval:q => q.state.data?.coverage.some(s=>s.pending) ? 3000 : false })
  const data=list.data
  const building=data?.coverage.reduce((n,s)=>n+s.pending,0) ?? 0
  const incomplete=data?.coverage.some(s=>s.errors || s.partial || s.baseline_only || s.notes.length || !s.scopes)
  return <section className="space-y-4">
    <h2 className="text-lg font-semibold">{hostId ? 'Изменения хоста' : 'Что изменилось?'}</h2>
    <div className="flex flex-wrap items-end gap-3 text-sm">
      <label>Период<select className={FIELD} value={period} onChange={e=>{setPeriod(e.target.value);setOffset(0)}}>
        <option value="1">За сутки</option><option value="7">За 7 дней</option><option value="30">За 30 дней</option><option value="custom">Свои даты</option>
      </select></label>
      {custom && <><label>С<input className={FIELD} type="date" value={from} onChange={e=>{setFrom(e.target.value);setOffset(0)}} /></label>
        <label>По<input className={FIELD} type="date" value={to} onChange={e=>{setTo(e.target.value);setOffset(0)}} /></label></>}
      <label>Источник<select className={FIELD} value={source} onChange={e=>filter(e.target.value)}>
        <option value="">Все доступные</option>{allowed.map(s=><option key={s} value={s}>{names[s]}</option>)}</select></label>
      {source === 'external_domains' && <form className="flex flex-wrap items-end gap-2" onSubmit={e=>{
        e.preventDefault()
        filter(source, String(new FormData(e.currentTarget).get('domain') ?? '').trim())
      }}>
        <label>Исходный домен<input key={domain} name="domain" type="search" defaultValue={domain}
          maxLength={254} placeholder="portal.example.org" className={FIELD} /></label>
        <Button type="submit">Применить</Button>
        {domain && <Button type="button" onClick={()=>filter(source)}>Все домены</Button>}
      </form>}
    </div>
    {!valid && <p role="alert">Выберите период до 366 дней.</p>}
    {me && !allowed.length && <p>Нет доступа к источникам истории.</p>}
    {valid && allowed.length>0 && list.isPending && <p role="status">Загрузка изменений…</p>}
    {list.error && <p role="alert">{list.error.message}</p>}
    {data && <>
      {building>0 && <p role="status">Идёт сравнение сохранённых снимков. Осталось пар: {building}.</p>}
      {incomplete && <details className="text-sm text-text-secondary"><summary className="cursor-pointer">Полнота истории</summary>
        <ul className="mt-2 space-y-1">{data.coverage.map(s=><li key={s.source}><strong>{names[s.source]}</strong> · пар за период: {s.comparisons}
          {s.first && <> · первый доступный снимок: {formatDate(s.first)}</>}{s.baseline_only>0 && <> · только начальный снимок: {s.baseline_only}</>}{!s.scopes && ' · снимков нет'}
          {s.partial>0 && <> · неполных сравнений: {s.partial}</>}{s.errors>0 && <> · ошибок: {s.errors}</>}
          {s.notes.length>0 && <div>{s.notes.map(n => n.split(' · ').map(part=>fields[part] ?? part).join(' · ')).join(' · ')}</div>}</li>)}</ul></details>}
      {data.items.length>0 ? <div className="overflow-x-auto"><table className="w-full text-left text-sm">
        <thead><tr>{['Обнаружено','Объект / изменение','Было','Стало','Источник'].map(h=><th key={h} className="p-2">{h}</th>)}</tr></thead>
        <tbody>{data.items.map(e=><tr key={e.id} className="border-t border-grid align-top">
          <td className="p-2 tabular-nums">{formatDate(e.current.at)}<small className="block text-text-secondary">{e.source==='nginx'?'Импорт':e.source==='nettrace'?'Синхронизация':'Сбор'}</small></td>
          <td className="p-2"><strong className="break-all">{e.label}</strong><div>{fields[e.field] ?? e.field}</div>
            {!hostId && e.hosts.map(h=><Link key={h.id} to={'/search?'+new URLSearchParams({view:'changes',asset:String(h.id),q:h.name})} className="block text-primary underline">{h.name}{h.by_ip ? ' · по IP из снимка' : ''}</Link>)}
            {hostId && e.hosts.some(h=>h.id===hostId && h.by_ip) && <small>По текущему адресу хоста в Assets</small>}</td>
          <td className="max-w-xs break-words p-2"><Value value={e.before} /></td><td className="max-w-xs break-words p-2"><Value value={e.after} /></td>
          <td className="p-2">{names[e.source]}<div className="whitespace-nowrap text-primary">
            <Link to={e.previous.href} title={formatDate(e.previous.at)}>#{e.previous.id}</Link> → <Link to={e.current.href} title={formatDate(e.current.at)}>#{e.current.id}</Link></div></td>
        </tr>)}</tbody></table></div> : !building && <p>За выбранный период в сопоставимых наблюдениях изменений не найдено.</p>}
      {(data.has_more || offset>0) && <div className="flex items-center gap-3"><Button disabled={!offset} onClick={()=>setOffset(n=>Math.max(n-50,0))}>Назад</Button>
        <span>{offset+1}–{offset+data.items.length}</span><Button disabled={!data.has_more||!!building} onClick={()=>setOffset(n=>n+50)}>Далее</Button></div>}
    </>}
  </section>
}

export function ChangeAnalysisPage() {
  const { data: me } = useMe()
  const [view, setView] = useState<'history' | 'vm'>('history')
  const canReadVm = !!me && atLeast(me.access, 'vm', 'read')
  const canReadHistory = !!me && (['ad', 'ksc', 'radar'] as const).some(area => atLeast(me.access, area, 'read'))
  const showVm = canReadVm && (!canReadHistory || view === 'vm')

  return <div className="h-full overflow-y-auto p-4 sm:p-6"><div className="mx-auto max-w-7xl space-y-5">
    <h1 className="text-xl font-semibold">Анализ изменений</h1>
    {canReadHistory && canReadVm && <div role="group" aria-label="Представление" className="flex flex-wrap gap-2">
      <Button className="min-h-11" variant={showVm ? 'secondary' : 'primary'} aria-pressed={!showVm} onClick={() => setView('history')}>История изменений</Button>
      <Button className="min-h-11" variant={showVm ? 'primary' : 'secondary'} aria-pressed={showVm} onClick={() => setView('vm')}>VM по ОС</Button>
    </div>}
    {showVm ? <VmWeeklyStats login={me.login} /> : <ChangeHistory />}
  </div></div>
}
