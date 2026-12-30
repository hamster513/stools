import { FirewallAccessCell, NetworkPathCell } from './FirewallAccess'
import { ScanFactoryPorts } from './PublicationPorts'
import { useState, type ReactNode } from 'react'
import { Link } from '@/lib/router'
import { LEVEL_LABELS } from '@/modules/vm/api/types'
import { LEVEL_TEXT } from '@/modules/vm/components/RiskBadge'
import { NatGraphLink } from './DossierGraphLink'
import { EolNotice } from './EolNotice'
import type { DestinationReason, PublicationGroup, PublicationMapping, PublicationRow, PublicationServer } from './pathApi'

const reasonText: Record<DestinationReason['code'], string> = {
  variable: 'В назначении есть переменная. По конфигурации нельзя вычислить конечный сервер.',
  invalid_target: 'Не удалось прочитать адрес назначения из конфигурации.',
  no_targets: 'В конфигурации нет адресов назначения для этого маршрута.',
  unknown_handler: 'Не удалось определить, как nginx обрабатывает запрос на этом маршруте.',
  internal_route: 'Это внутренний маршрут nginx. Для него нужен контекст запроса.',
  listener_protocol: 'Протокол соединения или режим TLS не соответствует слушателю nginx.',
  address_hint: 'IP встречается в условии map. Привязка этого IP к слушателю nginx не подтверждена.',
  nat_port: 'По публикации и правилу NAT нельзя определить внутренний порт.',
  cycle: 'Цепочка вернулась к уже пройденному слушателю nginx.',
  catalog_limit: 'Каталог nginx превышает лимит расчёта (1000 серверов или 32 МиБ).',
}

function ReasonDetails({ item }: { item: PublicationRow | PublicationGroup }) {
  const reasons = item.nginx_destination_reasons ?? []
  const publications = reasons.map(() => [] as ReactNode[])
  if ('mappings' in item) {
    for (const { publication: p, sources } of item.mappings) {
      for (const s of sources) {
        for (const index of s.reason_indices ?? []) {
          publications[index]?.push(<div key={s.device_row_id + '/' + s.publication_index}>
            <Link to={`/radar/access/${s.device_row_id}/${s.publication_index}`} className="text-primary underline">
              {p.external} → {p.internal} · {p.protocol.toUpperCase()}/{p.ports} · {s.source_name} · запись {s.publication_index + 1}
            </Link>
          </div>)
        }
      }
    }
  }
  return <ul className="mt-1 space-y-2 border-l border-grid pl-2 text-xs">
    {reasons.map((r, i) => <li key={i} className="break-words">
      {r.server && <div className="font-medium">{[r.server, r.site, r.location].filter(Boolean).join(' → ')}</div>}
      <div>{reasonText[r.code]} {r.detail && <code>{r.detail}</code>}</div>
      {r.file && <div className="text-text-secondary">{r.file}{r.line > 0 && `:${r.line}`}</div>}
      {publications[i].length > 0 && <CompactList items={publications[i]} />}
      {'device_row_id' in item && <Link className="text-primary underline" to={`/radar/access/${item.device_row_id}/${item.publication_index}`}>
        {String(item.publication.external)} → {String(item.publication.internal)} · {item.device_name} · запись {item.publication_index + 1}
      </Link>}
    </li>)}
  </ul>
}

export function DestinationServers({ item, vmReadable }: { item: PublicationRow | PublicationGroup; vmReadable: boolean }) {
  const [open, setOpen] = useState(false)
  const rawAddresses = 'nginx_destinations' in item ? item.nginx_destinations : undefined
  const destinations = item.nginx_destination_hosts ?? rawAddresses?.map(address => ({
    addresses: [address], server: null, ambiguous: false,
  })) ?? []
  return <>
    {destinations.length ? <ul className="space-y-1">
      {destinations.map(({ server, addresses, ambiguous }) => {
        const raw = addresses.join(', ')
        const level = server?.host_level ?? (vmReadable ? server?.vm_level : undefined)
        const risk = level ? LEVEL_LABELS[level] : vmReadable && !ambiguous && server?.source === 'asset'
          ? (server.vm_score === null ? 'Нет открытых уязвимостей' : 'Нет данных VM') : ''
        const details = [raw, ambiguous && 'Несколько совпадений', risk].filter(Boolean).join(' · ')
        return <li key={server ? server.source + server.id + String(ambiguous) : raw}>
          {server ? <Link to={server.source === 'asset' ? `/assets/list?asset=${server.id}` : `/radar/nginx/${server.id}`}
            className={`break-all underline ${level ? LEVEL_TEXT[level] : 'text-text-secondary'}`}
            title={details}>{server.name}{level && <span className="sr-only"> · {LEVEL_LABELS[level]}</span>}</Link>
            : <span className="break-all font-mono text-xs" title={details}>{raw}</span>}
          {ambiguous && <span className="block text-xs text-text-secondary">Несколько совпадений</span>}
          <EolNotice host={server} />
        </li>
      })}
    </ul> : !item.nginx_incomplete && <span className="text-text-secondary" title="В известных конфигах назначений не найдено">—</span>}
    {item.nginx_incomplete && <details className="mt-1" onToggle={event => setOpen(event.currentTarget.open)}>
      <summary className="cursor-pointer rounded-sm py-1 text-xs text-primary focus-visible:outline">
        {destinations.length ? 'Часть адресов не определена' : 'Недостаточно данных'}
      </summary>
      {open && (item.nginx_destination_reasons?.length ? <ReasonDetails item={item} />
        : <p className="text-xs text-text-secondary">В полученной выдаче нет подробностей.</p>)}
    </details>}
  </>
}

export function PublicationHost({ server, overview, vmReadable }: { server?: PublicationServer; overview: boolean; vmReadable: boolean }) {
  const level = server?.host_level ?? (vmReadable ? server?.vm_level : undefined)
  return server ? <>
    <Link className={`underline ${level && (overview || server.os_eol) ? LEVEL_TEXT[level] : 'text-primary'}`} to={server.source === 'asset' ? `/assets/list?asset=${server.id}` : `/radar/nginx/${server.id}`}
      title={level ? `Открыть карточку актива · ${LEVEL_LABELS[level]}` : server.source === 'asset' ? 'Открыть карточку актива' : 'Открыть конфигурацию nginx'}>{server.name}</Link>
    {server.vip && <span className="ml-1 text-xs text-text-secondary" title="Участник группы с этим виртуальным IP">VIP</span>}
    <EolNotice host={server} />
    {overview && vmReadable && <div className="mt-0.5 text-xs text-text-secondary">{server.vm_critical !== undefined && server.vm_high !== undefined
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

export function OverviewGroupRows({ groups, vmReadable }: { groups: PublicationGroup[]; vmReadable: boolean }) {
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
        <PublicationHost server={server} overview vmReadable={vmReadable} /></div>)} /></td>
      <td className="p-2"><FirewallAccessCell item={group} overview /></td>
      <td className="p-2"><ScanFactoryPorts item={group} /></td>
      <td className="p-2"><NetworkPathCell item={group} /></td>
      <td className="p-2"><DestinationServers item={group} vmReadable={vmReadable} /></td>
    </tr>
  })}</tbody>
}
