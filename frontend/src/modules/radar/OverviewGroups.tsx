import { useState, type ReactNode } from 'react'
import { Link } from '@/lib/router'
import { LEVEL_LABELS } from '@/modules/vm/api/types'
import { LEVEL_TEXT } from '@/modules/vm/components/RiskBadge'
import { NatGraphLink } from './DossierGraphLink'
import type { PublicationGroup, PublicationMapping, PublicationRow, PublicationServer } from './pathApi'

export function DestinationServers({ item, showSeverity }: { item: Pick<PublicationRow, 'nginx_destinations' | 'nginx_destination_hosts' | 'nginx_incomplete'>; showSeverity: boolean }) {
  const destinations = item.nginx_destination_hosts ?? item.nginx_destinations?.map(address => ({
    addresses: [address], server: null, ambiguous: false,
  })) ?? []
  return <>
    {destinations.length ? <ul className="space-y-1">
      {destinations.map(({ server, addresses, ambiguous }) => {
        const raw = addresses.join(', ')
        const level = showSeverity ? server?.vm_level : undefined
        const risk = level ? LEVEL_LABELS[level] : showSeverity && server?.source === 'asset'
          ? (server.vm_score === null ? 'Нет открытых уязвимостей' : 'Нет данных VM') : ''
        const details = [raw, ambiguous && 'Несколько совпадений', risk].filter(Boolean).join(' · ')
        return <li key={server ? server.source + server.id : raw}>
          {server ? <Link to={server.source === 'asset' ? `/assets/list?asset=${server.id}` : `/radar/nginx/${server.id}`}
            className={`break-all underline ${level ? LEVEL_TEXT[level] : 'text-text-secondary'}`}
            title={details}>{server.name}{level && <span className="sr-only"> · {LEVEL_LABELS[level]}</span>}</Link>
            : <span className="break-all font-mono text-xs" title={details}>{raw}</span>}
        </li>
      })}
    </ul> : !item.nginx_incomplete && <span className="text-text-secondary" title="В известных конфигах назначений не найдено">—</span>}
    {item.nginx_incomplete && <span className="text-xs text-text-secondary">{destinations.length ? 'Часть адресов не определена' : 'Недостаточно данных'}</span>}
  </>
}

export function PublicationHost({ server, overview, showSeverity }: { server?: PublicationServer; overview: boolean; showSeverity: boolean }) {
  return server ? <>
    <Link className={`underline ${overview && showSeverity && server.vm_level ? LEVEL_TEXT[server.vm_level] : 'text-primary'}`} to={server.source === 'asset' ? `/assets/list?asset=${server.id}` : `/radar/nginx/${server.id}`}
      title={overview && showSeverity && server.vm_level ? `Открыть карточку актива · ${LEVEL_LABELS[server.vm_level]}` : server.source === 'asset' ? 'Открыть карточку актива' : 'Открыть конфигурацию nginx'}>{server.name}</Link>
    {server.vip && <span className="ml-1 text-xs text-text-secondary" title="Участник группы с этим виртуальным IP">VIP</span>}
    {overview && showSeverity && <div className="mt-0.5 text-xs text-text-secondary">{server.vm_critical !== undefined && server.vm_high !== undefined
      ? <Link to={`/vm/vulns?asset_id=${server.id}`} className="hover:underline" title="Открытые уязвимости этого сервера в VM">Критичных: {server.vm_critical} · Высоких: {server.vm_high}</Link>
      : 'Нет данных VM'}</div>}
  </> : <span title="Для этого адреса нет доступной привязки к серверу">—</span>
}

function CompactList({ items }: { items: ReactNode[] }) {
  if (!items.length) return <>—</>
  return <>{items.slice(0, 3)}{items.length > 3 && <details><summary className="cursor-pointer text-xs text-primary">Ещё {items.length - 3}</summary>{items.slice(3)}</details>}</>
}

function MappingSources({ group }: { group: PublicationGroup }) {
  const [open, setOpen] = useState(false)
  const references = group.mappings.reduce((n, m) => n + m.sources.length, 0)
  return <details className="mt-1" onToggle={event => setOpen(event.currentTarget.open)}><summary className="cursor-pointer text-xs text-primary">Публикации ({group.mappings.length}) · записи ({references})</summary>
  {open && <ul className="mt-2 space-y-2">{group.mappings.map(m => {
    const p = m.publication
    return <li key={JSON.stringify([p.external,p.internal,p.protocol,p.ports])}>
      <span className="text-xs">{p.external || '—'} → {p.internal || '—'} · {p.protocol.toUpperCase()}/{p.ports}</span>
      <ul className="text-xs">{m.sources.map(s => <li key={s.device_row_id + '/' + s.publication_index}>
        <Link className="text-primary underline" to={`/radar/access/${s.device_row_id}/${s.publication_index}`}>
          {s.source_name}{s.source_name !== s.device_name && ` (${s.device_name})`} · запись {s.publication_index + 1}
        </Link>
      </li>)}</ul></li>
  })}</ul>}
</details>
}

export function OverviewGroupRows({ groups, showSeverity }: { groups: PublicationGroup[]; showSeverity: boolean }) {
  return <tbody>{groups.map(group => {
    const external = new Map<string, PublicationMapping>()
    const internal = new Map<string, Set<string>>()
    for (const mapping of group.mappings) {
      const pub = mapping.publication
      external.set(pub.external, mapping)
      const services = internal.get(pub.internal) ?? new Set<string>()
      services.add(pub.protocol.toUpperCase() + '/' + pub.ports)
      internal.set(pub.internal, services)
    }
    return <tr key={group.key} className="border-t border-grid align-top hover:bg-row-hover">
      <td className="p-2"><CompactList items={[...external].map(([address, m]) => <div key={address} className="mb-1">
        <div>{address || '—'}</div><NatGraphLink record={m.publication} />
      </div>)} />
        <MappingSources group={group} />
      </td>
      <td className="p-2"><CompactList items={[...internal].map(([address, services]) => <div key={address} className="mb-1">
        <div>{address || '—'}</div><div className="text-xs text-text-secondary">{[...services].join(' · ')}</div>
      </div>)} /></td>
      <td className="p-2"><CompactList items={group.servers.map(server => <div key={server.source + server.id} className="mb-1">
        <PublicationHost server={server} overview showSeverity={showSeverity} /></div>)} /></td>
      <td className="p-2"><DestinationServers item={group} showSeverity={showSeverity} /></td>
    </tr>
  })}</tbody>
}
