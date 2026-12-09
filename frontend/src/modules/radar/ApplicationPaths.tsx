import { useQuery } from '@tanstack/react-query'
import { api } from '@/api/client'
import { Button } from '@/components/ui/Button'
import { useCan } from '@/lib/can'
import { Link } from '@/lib/router'
import { LEVEL_LABELS } from '@/modules/vm/api/types'
import { LEVEL_TEXT } from '@/modules/vm/components/RiskBadge'
import { EolNotice } from './EolNotice'
import type { PublicationServer } from './pathApi'

type Source = { snapshot_id: number; hostname: string }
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

export function ApplicationPaths({ name }: { name: string }) {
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
