import { ChevronRight } from 'lucide-react'
import { dateText } from './api'
import { allowedPorts, observedPorts } from './portSummary'
import type { FirewallAccess } from './firewall'
import type { ExternalObservation, PublicationGroup, PublicationRow } from './pathApi'

type Item = PublicationGroup | PublicationRow

function routes(item: Item) {
  return 'mappings' in item ? item.mappings : [{
    publication: item.publication, scanfactory: item.scanfactory, sources: [item],
  }]
}

function Allowed({ access }: { access?: FirewallAccess }) {
  const { all, limited, unknown } = allowedPorts(access)
  return <>
    {all && <span className="block font-medium">Всем · {all}</span>}
    {limited && <span className="block font-medium">Части IP · {limited}</span>}
    {unknown && <span className="block text-xs text-kind-2">{all || limited ? 'Есть спорные условия' : 'Нет точного решения'}</span>}
    {!all && !limited && !unknown && <span className="text-text-secondary">Запрещено</span>}
  </>
}

export function AllowedPorts({ item }: { item: Item }) {
  const mappings = routes(item)
  const labels = new Set(mappings.map(m => String(m.publication.external)))
  const targets = new Set(mappings.map(m => String(m.publication.internal)))
  const distinct = new Map<string, { label: string; access?: FirewallAccess }>()
  for (const { publication, sources } of mappings) {
    const address = targets.size > 1 ? String(publication.external) + ' → ' + String(publication.internal)
      : labels.size > 1 ? String(publication.external) : ''
    const decisions = sources.map(s => JSON.stringify(allowedPorts(s.firewall_access)))
    const conflict = new Set(decisions).size > 1
    sources.forEach((source, i) => {
      const device = 'source_name' in source ? source.source_name : source.device_name
      const label = [address, conflict && device].filter(Boolean).join(' · ')
      distinct.set(JSON.stringify([label, decisions[i]]), { label, access: source.firewall_access })
    })
  }
  return <>
    {[...distinct].map(([key, { label, access }]) => <span className="mb-1 block" key={key}>
      {label && <span className="block text-xs text-text-secondary">{label}</span>}
      <Allowed access={access} />
    </span>)}
    <span className="text-xs text-primary">Правила и источники</span>
  </>
}

const scanStatus = {
  ip_only: 'Есть IP без данных о портах',
  absent: 'IP нет в выгрузке',
  no_match: 'Порт не подтверждён',
  unmatched: 'Не удалось сопоставить',
  observed: 'Наблюдался извне',
}

export function ScanFactoryPorts({ item }: { item: Item }) {
  const mappings = routes(item)
  const available = mappings.flatMap(m => m.scanfactory ? [m.scanfactory] : [])
  if (!available.length) return <span className="text-text-secondary">Нет выгрузки</span>
  const labels = new Set(mappings.map(m => String(m.publication.external)))
  const byAddress = new Map<string, ExternalObservation[]>()
  for (const { publication, scanfactory } of mappings) {
    if (!scanfactory) continue
    const address = String(publication.external)
    const group = byAddress.get(address) ?? []
    group.push(scanfactory)
    byAddress.set(address, group)
  }
  return <details className="max-w-72 break-words">
    <summary className="flex cursor-pointer list-none items-start gap-1 rounded-sm focus-visible:outline [&::-webkit-details-marker]:hidden">
      <ChevronRight aria-hidden size={14} className="mt-0.5 shrink-0 [[open]>summary>&]:rotate-90" />
      <span>{[...byAddress].map(([ip, results]) => {
        const ports = observedPorts({ ...results[0], ports: results.flatMap(r => r.ports) })
        return <span className="block" key={ip}>
          {labels.size > 1 && <span className="block text-xs text-text-secondary">{ip}</span>}
          {ports ? <span className="font-medium">{ports}</span>
            : <span className="text-text-secondary">{scanStatus[results[0].status]}</span>}
        </span>
      })}
      <span className="block text-xs text-text-secondary">Импорт {dateText(available[0].imported_at)}</span>
      {available[0].complete === false && <span className="text-xs text-kind-2">Неполная выгрузка</span>}</span>
    </summary>
    <div className="mt-1 space-y-2 border-l border-grid pl-2 text-xs">
      <p>Наблюдение относится к внешнему адресу в момент проверки. По нему нельзя установить, какой сервер за NAT ответил.</p>
      {mappings.map(({ publication: pub, scanfactory: scan }, i) => scan && <div key={i}>
        <p>{String(pub.external)} → {String(pub.internal)} · {String(pub.protocol).toUpperCase()}/{String(pub.ports)}</p>
        <p>{observedPorts(scan) || scanStatus[scan.status]}</p>
        {scan.ports.map(p => p.observed_at &&
          <p key={p.protocol + p.port}>{p.protocol.toUpperCase()}/{p.port} · {dateText(p.observed_at)}</p>)}
      </div>)}
    </div>
  </details>
}
