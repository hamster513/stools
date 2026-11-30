import { useState } from 'react'
import { X } from 'lucide-react'
import { useDockerNetworkHosts, useDockerNetworks } from '@/modules/assets/api/queries'
import { num } from '@/modules/assets/api/types'
import { Button } from '@/components/ui/Button'
import { clickableRow, ROW_FOCUS } from '@/components/ui/clickableRow'
import { ErrorState } from '@/components/ui/ErrorState'
import { Spinner } from '@/components/ui/Spinner'
import { cn } from '@/lib/cn'
import { Link } from '@/lib/router'

const SOURCES = { vm_software: 'ПО MaxPatrol', ksc_software: 'ПО KSC', vm_docker: 'Инвентаризация Docker MaxPatrol' }

export function DockerNetworkHosts({ cidr }: { cidr: string }) {
  const [offset, setOffset] = useState(0)
  const query = useDockerNetworkHosts(cidr, offset)
  if (query.isLoading) return <div className="p-4"><Spinner /></div>
  if (query.error) return <ErrorState message={query.error.message} onRetry={() => void query.refetch()} />
  const data = query.data
  if (!data?.total) return <p className="text-text-secondary">Хосты с подтверждённым Docker не найдены.</p>
  return <div>
    <ul className="divide-y divide-grid">
      {data.items.map(host => <li key={host.id} className="py-2 text-xs">
        <Link to={`/assets/list?asset=${host.id}`} className="break-all text-primary hover:underline">{host.fqdn || host.name || host.ip || `хост #${host.id}`}</Link>
        <div className="mt-1 break-all font-mono text-text">{host.ips.join(', ')}</div>
        <div className="text-[11px] text-text-secondary">{SOURCES[host.source]}</div>
      </li>)}
    </ul>
    <div className="mt-2 flex items-center justify-between gap-2 text-xs text-text-secondary">
      <span>{num(offset + 1)}–{num(offset + data.items.length)} из {num(data.total)}</span>
      {data.total > 100 && <div className="flex gap-1">
        <Button variant="ghost" disabled={offset === 0} onClick={() => setOffset(Math.max(0, offset - 100))}>Назад</Button>
        <Button variant="ghost" disabled={offset + data.items.length >= data.total} onClick={() => setOffset(offset + 100)}>Далее</Button>
      </div>}
    </div>
  </div>
}

export function DockerNetworksPanel() {
  const query = useDockerNetworks()
  const [selected, setSelected] = useState<string | null>(null)
  if (query.isLoading) return <div className="p-4"><Spinner /></div>
  if (query.error) return <ErrorState message={query.error.message} onRetry={() => void query.refetch()} />
  const items = query.data?.items ?? []
  return <div className="flex min-h-0 flex-1 flex-col bg-app-bg md:flex-row">
    <div className="min-w-0 flex-1 overflow-auto">
      <p className="border-b border-grid px-4 py-3 text-xs text-text-secondary">Сети обнаружены на хостах с Docker. Границы /16 заданы правилом классификации. Одинаковый CIDR на разных хостах не означает общую сеть.</p>
      <div className="grid grid-cols-[1fr_auto] border-b border-grid bg-surface px-4 py-2 text-[11px] text-text-secondary uppercase"><span>CIDR · Docker</span><span>Хостов</span></div>
      {items.map(n => <div key={n.cidr} {...clickableRow(() => setSelected(n.cidr))} className={cn(ROW_FOCUS, 'grid cursor-pointer grid-cols-[1fr_auto] border-b border-grid px-4 py-3 text-xs', selected === n.cidr ? 'bg-row-selected' : 'hover:bg-row-hover')}>
        <span className="font-mono text-text">{n.cidr}</span><span className="font-mono tabular-nums text-text">{num(n.host_count)}</span>
      </div>)}
      {!items.length && <p className="p-4 text-xs text-text-secondary">Docker-сети не обнаружены. Нужны адреса заданного диапазона и подтверждение установленного Docker.</p>}
    </div>
    {selected && <aside aria-label={`Docker-сеть ${selected}`} className="flex min-h-0 w-full flex-col border-t border-grid bg-surface md:w-[400px] md:border-t-0 md:border-l">
      <div className="flex items-center justify-between border-b border-grid px-4 py-2.5">
        <h2 className="font-mono text-sm text-text">{selected}</h2>
        <button type="button" aria-label="Закрыть список хостов" onClick={() => setSelected(null)} className="rounded p-1 text-text-secondary hover:text-text focus-visible:ring-2 focus-visible:ring-focus-ring"><X size={16} /></button>
      </div>
      <div className="min-h-0 flex-1 overflow-auto px-4 py-2"><DockerNetworkHosts key={selected} cidr={selected} /></div>
    </aside>}
  </div>
}
