import { ExternalDomainReports, type ScanSummary } from './ExternalDomainReports'
import { useState } from 'react'
import { useMutation, useQuery } from '@tanstack/react-query'
import { api } from '@/api/client'
import { Button } from '@/components/ui/Button'
import { FIELD } from '@/components/ui/Field'
import { useCan } from '@/lib/can'
import { Link, useSearchParams } from '@/lib/router'

type Mail = { host: string; priority: number }
type Soa = { primary: string; contact: string; serial: number; refresh: number; retry: number; expire: number; minimum: number }
type RR = { owner: string; type: string; status: string; ttl?: number; at?: string; canonical?: string; values: (string | Mail | Soa)[] }
type Domain = { scans: ScanSummary[]; dns_current: boolean; name: string; addresses: string[]; dns: { zone: string | null; records: Record<string, RR>; errors: string[] };
  partial: boolean; verified_at: string; checked_at: string; sources: { hostname: string; snapshot_id: number }[] }
type Registry = { items: Domain[]; total: number; sync: { run_id: number; status: string } | null }
const statusText: Record<string, string> = { queued: 'в очереди', pending: 'в очереди', waiting: 'ожидает зависимости', starting: 'запускается', running: 'выполняется', done: 'завершена', failed: 'ошибка', partial: 'неполные данные', cancelled: 'отменена', skipped: 'пропущена', blocked: 'заблокирована' }
const active = (s?: string) => s === 'pending' || s === 'queued' || s === 'waiting' || s === 'starting' || s === 'running'
const date = (t?: string) => t ? new Date(t).toLocaleString('ru-RU') : '—'

function valueText(v: RR['values'][number]) {
  if (typeof v === 'string') return v
  if ('priority' in v) return v.host === '.' ? 'Почта не принимается (null MX)' : `${v.priority} · ${v.host}`
  return `${v.primary} · контакт ${v.contact} · serial ${v.serial} · refresh ${v.refresh} · retry ${v.retry} · expire ${v.expire} · minimum ${v.minimum}`
}
function recordText(rr?: RR) {
  if (!rr) return '—'
  return rr.values.map(valueText).join(', ') || (rr.status === 'error' ? 'Ошибка DNS' : 'Нет записи')
}
function DnsDetails({ item }: { item: Domain }) {
  return <details className="mt-1 text-xs"><summary className="cursor-pointer text-primary">Записи DNS</summary>
    <div className="mt-2 grid gap-2">
      <p>Проверено {date(item.checked_at)} · публичный адрес подтверждён {date(item.verified_at)}</p>
      {item.dns.errors.length > 0 && <p className="text-kind-2">Ошибки DNS · {item.dns.errors.join(', ')}</p>}
      {Object.entries(item.dns.records).map(([key, rr]) => <div key={key} className="border-t border-grid pt-1">
        <strong>{rr.type} · {rr.owner}</strong> <span className="text-text-secondary">{rr.ttl != null && `TTL ${rr.ttl} с`}</span>
        <div>{recordText(rr)}</div>
        {rr.canonical && rr.canonical !== rr.owner && <div>Каноническое имя · {rr.canonical}</div>}
        {rr.status === 'error' && rr.at && <div className="text-kind-2">Последний ответ · {date(rr.at)}</div>}
      </div>)}
      {item.sources.map(s => <Link key={s.snapshot_id} className="text-primary underline" to={`/radar/nginx/${s.snapshot_id}`}>{s.hostname}</Link>)}
    </div>
  </details>
}

function DomainRegistry({ selectedDomain }: { selectedDomain: string }) {
  const { write } = useCan('radar')
  const { write: collect } = useCan('assets')
  const [q, setQ] = useState(selectedDomain), [ip, setIp] = useState(''), [offset, setOffset] = useState(0)
  const list = useQuery({ queryKey: ['assets-external-domains', q, ip, offset, selectedDomain],
    queryFn: () => api.get<Registry>(`/api/assets/external-domains?${new URLSearchParams({ q, ip, domain: q === selectedDomain ? selectedDomain : '', offset: String(offset), limit: '50' })}`),
    refetchInterval: query => active(query.state.data?.sync?.status) ? 3000 : false })
  const sync = useMutation({ mutationFn: () => api.post('/api/settings/sync-runs', { tasks: [{ module: 'radar', kind: 'external_domains', target_id: 0 }] }),
    onSuccess: () => list.refetch() })
  const data = list.data
  return <section className="h-full space-y-4 overflow-y-auto p-4 md:p-6">
    <header className="flex flex-wrap items-center gap-3"><h1 className="text-xl font-semibold">External domains</h1>
      {write && <Button disabled={sync.isPending || active(data?.sync?.status)} onClick={() => sync.mutate()}>Обновить DNS</Button>}
      {collect && <Link className="text-sm text-primary hover:underline" to="/settings/assets#external-domains">Сбор и загрузка отчётов</Link>}
      {data?.sync && <span className="text-xs text-text-secondary">DNS · {statusText[data.sync.status] ?? data.sync.status} · №{data.sync.run_id}</span>}
    </header>
    <div className="flex flex-wrap gap-2">
      <input className={FIELD} aria-label="Домен" placeholder="Поиск по домену" value={q} onChange={e => { setQ(e.target.value); setOffset(0) }} />
      <input className={FIELD} aria-label="Публичный IP" placeholder="Публичный IP" value={ip} onChange={e => { setIp(e.target.value); setOffset(0) }} />
      {ip && <Button onClick={() => { setIp(''); setOffset(0) }}>Сбросить IP</Button>}
    </div>
    {list.isPending && <p role="status">Загрузка доменов…</p>}
    {(list.error || sync.error) && <p role="alert">{(list.error || sync.error)?.message}</p>}
    {data && <><p className="text-sm text-text-secondary">Доменов: {data.total}</p>
      {data.items.length ? <div className="overflow-x-auto"><table className="w-full text-left text-sm">
        <thead><tr>{['Домен', 'Публичные IP', 'NS зоны', 'MX домена'].map(t => <th className="p-2" key={t}>{t}</th>)}</tr></thead>
        <tbody>{data.items.map(item => <tr key={item.name} className="border-t border-grid align-top">
          <td className="p-2"><strong>{item.name}</strong>{item.partial && <div className="text-xs text-kind-2">Неполные данные DNS</div>}<DnsDetails item={item} />{item.dns_current === false && <p className="text-xs text-kind-2">Нет в текущем DNS-реестре · сохранена история сбора</p>}<ExternalDomainReports name={item.name} scans={item.scans ?? []} /></td>
          <td className="p-2">{item.addresses.map(addr => <button key={addr} className="block text-primary underline" onClick={() => { setIp(addr); setOffset(0) }}
            title="Показать все домены с этим IP">{addr}</button>)}</td>
          <td className="p-2">{recordText(item.dns.records['NS ' + item.dns.zone])}<div className="text-xs text-text-secondary">{item.dns.zone}</div></td>
          <td className="p-2">{recordText(item.dns.records['MX ' + item.name])}</td>
        </tr>)}</tbody></table></div> : <p>{q || ip ? 'Совпадений нет.' : 'Пока нет имён nginx с подтверждённым публичным A или AAAA.'}</p>}
      {(offset > 0 || data.total > 50) && <div className="flex items-center gap-2"><Button disabled={!offset} onClick={() => setOffset(offset - 50)}>Назад</Button>
        <span>{data.items.length ? `${offset + 1}–${offset + data.items.length}` : '0'} из {data.total}</span><Button disabled={offset + 50 >= data.total} onClick={() => setOffset(offset + 50)}>Далее</Button></div>}</>}
  </section>
}

export function ExternalDomainsPage() {
  const selectedDomain = useSearchParams().get('domain') ?? ''
  return <DomainRegistry key={selectedDomain} selectedDomain={selectedDomain} />
}
