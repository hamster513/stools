import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { api } from '@/api/client'
import { Button } from '@/components/ui/Button'
import { FIELD } from '@/components/ui/Field'
import { useCan } from '@/lib/can'
import { Link } from '@/lib/router'
import { LEVEL_LABELS } from '@/modules/vm/api/types'
import { LEVEL_TEXT } from '@/modules/vm/components/RiskBadge'
import { dateText } from './api'
import { EolNotice } from './EolNotice'
import type { PublicationServer } from './pathApi'

type Source = { snapshot_id: number; hostname: string }
type Domain = { name: string; addresses: string[]; sources: Source[]; verified_at: string; partial: boolean }
type Step = Source & { location: string; parents: string[]; names: string[]; listen: string[]; file: string; line: number; destination: string }
const statuses = { backend: 'Backend', local: 'Ответ самого nginx', unknown: 'Недостаточно данных о назначении',
  internal: 'Нужен внутренний переход nginx', cycle: 'Цикл между конфигурациями', depth: 'Достигнут предел глубины' }
type Route = { steps: Step[]; ambiguous: boolean; status: keyof typeof statuses; address: string | null; port: number | null;
  asset?: PublicationServer | null; asset_ambiguous?: boolean }
type Details = { paths: Route[]; warnings: string[]; missing_sources: Source[]; truncated: boolean }

function Endpoint({ row, vm }: { row: Route; vm: boolean }) {
  const asset = row.asset
  const level = asset?.host_level ?? (vm ? asset?.vm_level : undefined)
  const address = row.address && (row.port ? `${row.address.includes(':') ? '[' + row.address + ']' : row.address}:${row.port}` : row.address)
  return <div className="space-y-1">
    <div>{statuses[row.status]} {address && <code className="break-all">{address}</code>}</div>
    {row.ambiguous && <p className="text-xs text-kind-2">Возможный маршрут · несколько вариантов</p>}
    {row.asset_ambiguous && <p className="text-xs text-kind-2">Несколько активов соответствуют адресу или имени</p>}
    {asset && <Link className={`break-all underline ${asset.os_eol ? 'text-risk-critical' : 'text-primary'}`} to={`/assets/list?asset=${asset.id}`}>{asset.name}</Link>}
    <EolNotice host={asset} />
    {level && <div className={`text-xs font-medium ${LEVEL_TEXT[level]}`}>Риск хоста · {LEVEL_LABELS[level]}{asset?.host_score != null && ` · ${vm ? '' : '≥ '}${asset.host_score}`}</div>}
    {vm && asset && <div className="text-xs">
      {asset.vm_critical !== undefined && asset.vm_high !== undefined
        ? <Link className="text-primary underline" to={`/vm/vulns?asset_id=${asset.id}`}>Открытые находки · Critical {asset.vm_critical} · High {asset.vm_high}</Link>
        : <span className="text-text-secondary">Нет данных VM</span>}
    </div>}
  </div>
}

function ApplicationPaths({ name }: { name: string }) {
  const { read: vm } = useCan('vm')
  const query = useQuery({ queryKey: ['radar-domain-applications', name, vm],
    queryFn: () => api.get<Details>(`/api/radar/domains/${encodeURIComponent(name)}/applications`) })
  if (query.isPending) return <p role="status">Загрузка маршрутов nginx…</p>
  if (query.error) return <p role="alert">{query.error.message} <Button onClick={() => query.refetch()}>Повторить</Button></p>
  const data = query.data
  return <div className="space-y-3 border-t border-grid p-3">
    {data.warnings.map(w => <p key={w} className="text-kind-2">{w}</p>)}
    {!!data.missing_sources.length && <p className="text-kind-2">Конфигурация источника изменилась либо в ней отсутствует точное имя домена · {data.missing_sources.map(s => s.hostname).join(', ')}</p>}
    {data.paths.length ? <table className="w-full text-left text-sm">
      <thead><tr><th scope="col" className="p-2">Конфигурация и location</th><th scope="col" className="p-2">Конечное назначение</th></tr></thead>
      <tbody>{data.paths.map((row, i) => <tr key={i} className="border-t border-grid align-top">
        <td className="p-2"><ol className="space-y-1">{row.steps.map((s, j) => <li key={j}>
          {j > 0 && <span aria-label="Далее">↳ </span>}<Link className="break-all text-primary underline" to={`/radar/nginx/${s.snapshot_id}`}>{s.hostname}</Link>
          {' · '}<code className="break-all">{[...s.parents, s.location].join(' → ')}</code>
          <div className="break-all text-xs text-text-secondary">{[s.names.join(', '), s.listen.join(', '), s.file && s.file + ':' + s.line, s.destination].filter(Boolean).join(' · ')}</div>
        </li>)}</ol></td><td className="p-2"><Endpoint row={row} vm={vm} /></td>
      </tr>)}</tbody></table> : <p>В текущих конфигурациях нет маршрутов с точной привязкой к этому домену.</p>}
    {data.truncated && <p className="text-kind-2">Показаны первые {data.paths.length} маршрутов. Остальные доступны в конфигурациях nginx.</p>}
  </div>
}

export function DomainsPage() {
  const { read: assets } = useCan('assets')
  const [q, setQ] = useState(''), [offset, setOffset] = useState(0), [opened, setOpened] = useState('')
  const list = useQuery({ queryKey: ['radar-external-domains', q, offset], enabled: assets,
    queryFn: () => api.get<{ items: Domain[]; total: number }>(`/api/assets/external-domains?${new URLSearchParams({ q, offset: String(offset), limit: '50' })}`) })
  if (!assets) return <p>Для просмотра реестра External domains нужны права чтения Assets.</p>
  return <section className="space-y-3">
    <input className={`${FIELD} w-full`} aria-label="Поиск по домену" placeholder="Поиск по домену" value={q}
      onChange={e => { setQ(e.target.value); setOffset(0); setOpened('') }} />
    {list.isPending && <p role="status">Загрузка доменов…</p>}
    {list.error && <p role="alert">{list.error.message} <Button onClick={() => list.refetch()}>Повторить</Button></p>}
    {list.data && <><div className="flex flex-wrap gap-3 text-sm text-text-secondary"><span>Доменов · {list.data.total}</span>
      <Link className="text-primary underline" to="/assets/external-domains">Реестр External domains</Link></div>
      {list.data.items.length ? <ul className="divide-y divide-grid rounded border border-grid">{list.data.items.map(item =>
        <li key={item.name}><button type="button" aria-expanded={opened === item.name} className="w-full p-3 text-left hover:bg-row-hover"
          onClick={() => setOpened(opened === item.name ? '' : item.name)}>
          <span className="break-all font-medium text-primary">{item.name}</span>
          <span className="mt-1 block break-words text-xs text-text-secondary">{item.addresses.join(', ')} · Источников nginx {item.sources.length} · Подтверждён {dateText(item.verified_at)}{item.partial && ' · Неполные данные DNS'}</span>
        </button>{opened === item.name && <ApplicationPaths name={item.name} />}</li>)}</ul>
        : <p>{q ? 'Совпадений нет.' : 'В реестре External domains пока нет доменов.'}</p>}
      {(offset > 0 || list.data.total > 50) && <div className="flex items-center gap-3">
        <Button disabled={!offset} onClick={() => { setOffset(offset - 50); setOpened('') }}>Назад</Button>
        <span className="text-sm">Страница {offset / 50 + 1}</span>
        <Button disabled={offset + 50 >= list.data.total} onClick={() => { setOffset(offset + 50); setOpened('') }}>Далее</Button>
      </div>}</>}
  </section>
}
