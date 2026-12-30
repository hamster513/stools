import { useState } from 'react'
import { ChevronRight } from 'lucide-react'
import { dateText } from './api'
import { AllowedPorts } from './PublicationPorts'
import { Link } from '@/lib/router'
import { accessLabels, actionNames, firewallRulesUrl, groupSegments, ingressLabels, type FirewallAccess, type FirewallStatus } from './firewall'
import type { PublicationGroup, PublicationRow } from './pathApi'

const accessColors: Record<FirewallStatus, string> = {
  all: 'text-kind-1', subset: 'text-kind-2', blocked: 'text-text', unknown: 'text-text-secondary',
}

function describeSources(sources: string[], exclusions?: string[]) {
  const list = sources.map(v => v === '0.0.0.0/0' ? 'Все внешние IPv4' : v).join(', ')
  return exclusions?.length ? list + ', кроме ' + exclusions.join(', ') : list
}

export function FirewallEvidence({ access, device }: { access?: FirewallAccess; device: number }) {
  const collected = access?.collected_at ?? access?.snapshot?.collected_at
  const policy = access?.package ?? access?.policy_source?.name
  const mixed = new Set(access?.segments?.map(segment => segment.status)).size > 1
  return <div className="space-y-1 break-words">
    {(collected || policy) && <p className="text-text-secondary">{[policy && 'Пакет ' + policy, collected && 'Снимок ' + dateText(collected)].filter(Boolean).join(' · ')}</p>}
    {access?.reason ? <p>{access.reason}</p> : !access && <p>В сохранённой выгрузке отсутствует анализ правил firewall.</p>}
    {access?.segments?.length && (access.analysis_version ?? 0) < 3
      ? <p className="text-kind-2">Старая оценка. Для пересчёта запустите синхронизацию NetTrace.</p> : null}
    {groupSegments(access?.segments ?? []).map(({ segment, services }, i) => <details className="rounded border border-grid p-2" key={i}>
      <summary className="cursor-pointer rounded-sm focus-visible:outline">
        <span className="font-medium">{services.join(' · ')}</span>
        {mixed && <span className={'block ' + accessColors[segment.status]}>
          {segment.status === 'subset' ? 'Часть внешних источников' : accessLabels[segment.status]}
        </span>}
        {!!segment.rule_ids.length && <span className="block text-primary">
          {segment.rules?.length && segment.rules.length <= 6 && segment.rules.every(rule => rule.number)
            ? segment.rules.map(rule => '№' + rule.number).join(' → ') : 'Правил в расчёте · ' + segment.rule_ids.length}
        </span>}
      </summary>
      <div className="mt-2 space-y-1">
        {segment.reasons.map(r => <p key={r}>{r}</p>)}
        {!!segment.sources.length && <p>Разрешено · {describeSources(segment.sources, segment.exclusions)}</p>}
        {!!segment.uncertain_sources?.length && <p className="text-kind-2">Спорные источники · {describeSources(segment.uncertain_sources, segment.uncertain_exclusions)}</p>}
        {segment.status === 'unknown' && !!segment.uncertain_sources?.length &&
          <p>Если условие не выполнено, решение зависит от следующего правила или действия слоя по умолчанию.</p>}
        {segment.rule_ids.map(id => {
          const rule = segment.rules?.find(r => r.rule_id === id)
          return <div key={id}><Link to={firewallRulesUrl(device, id)} className="break-words text-primary underline">
            {rule ? [rule.layer, rule.number && '№' + rule.number, rule.name || rule.rule_id, rule.action && actionNames[rule.action]].filter(Boolean).join(' · ') : 'Правило ' + id}
          </Link></div>
        })}
      </div>
    </details>)}
    <Link className="inline-block py-1 text-primary underline" to={firewallRulesUrl(device)}>Правила устройства</Link>
  </div>
}

export function IngressEvidence({ access }: { access?: FirewallAccess }) {
  const status = access?.ingress_status ?? 'unknown'
  return <p className="break-words">
    {ingressLabels[status]}
    {!!access?.interfaces?.length && <span className="font-mono"> · {access.interfaces.join(', ')}</span>}
  </p>
}

function MappingEvidence({ group, path = false }: { group: PublicationGroup; path?: boolean }) {
  return group.mappings.map(m => <div className="space-y-1" key={JSON.stringify(m.publication)}>
    <p className="font-medium">{m.publication.external} → {m.publication.internal} · {m.publication.protocol.toUpperCase()}/{m.publication.ports}</p>
    {m.sources.map(s => <div key={s.device_row_id + '/' + s.publication_index} className="space-y-1 border-l border-grid pl-2">
      <Link className="break-words text-primary underline" to={`/radar/access/${s.device_row_id}/${s.publication_index}`}>{s.source_name} · запись {s.publication_index + 1}</Link>
      {path ? <IngressEvidence access={s.firewall_access} /> : <>
        {(group.mappings.length > 1 || m.sources.length > 1) && <p>{accessLabels[s.firewall_access?.status ?? 'unknown']}</p>}
        <FirewallEvidence device={s.device_row_id} access={s.firewall_access} />
      </>}
    </div>)}
  </div>)
}

export function NetworkPathCell({ item }: { item: PublicationGroup | PublicationRow }) {
  const [open, setOpen] = useState(false)
  const sources = 'mappings' in item ? item.mappings.flatMap(m => m.sources) : [item]
  const first = sources[0]
  if (!first) return <>—</>
  if (sources.length === 1) return <>
    <IngressEvidence access={first.firewall_access} />
    <Link className="text-xs text-primary underline" to={`/radar/access/${first.device_row_id}/${first.publication_index}`}>Проверка в NetTrace</Link>
  </>
  const states = new Set(sources.map(s => s.firewall_access?.ingress_status ?? 'unknown'))
  return <details onToggle={e => setOpen(e.currentTarget.open)}>
    <summary className="cursor-pointer rounded-sm focus-visible:outline">
      {states.size === 1 ? ingressLabels[first.firewall_access?.ingress_status ?? 'unknown'] : 'Разные условия входа'}
      <span className="block text-xs text-primary">Выбрать публикацию · {sources.length}</span>
    </summary>
    {open && 'mappings' in item && <div className="mt-1 min-w-44 space-y-3 text-xs"><MappingEvidence group={item} path /></div>}
  </details>
}

export function FirewallAccessCell({ item, overview = false }: { item: PublicationGroup | PublicationRow; overview?: boolean }) {
  const [open, setOpen] = useState(false)
  const statuses = new Set<FirewallStatus>()
  if ('mappings' in item) {
    for (const m of item.mappings) for (const s of m.sources) statuses.add(s.firewall_access?.status ?? 'unknown')
  } else statuses.add(item.firewall_access?.status ?? 'unknown')
  const [status = 'unknown'] = statuses
  return <details onToggle={e => setOpen(e.currentTarget.open)}>
    <summary className={`cursor-pointer rounded-sm py-1 text-sm focus-visible:outline ${overview ? 'flex list-none items-start gap-1 text-text [&::-webkit-details-marker]:hidden' : statuses.size > 1 ? 'text-text' : accessColors[status]}`}>
      {overview ? <><ChevronRight aria-hidden size={14} className="mt-0.5 shrink-0 [[open]>summary>&]:rotate-90" /><span><AllowedPorts item={item} /></span></> : statuses.size > 1 ? 'Разные результаты' : accessLabels[status]}
    </summary>
    {open && <div className="mt-1 min-w-44 space-y-3 text-xs">
      {'mappings' in item ? <MappingEvidence group={item} /> : <FirewallEvidence device={item.device_row_id} access={item.firewall_access} />}
    </div>}
  </details>
}
