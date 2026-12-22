import { FileText, UsersRound, X } from 'lucide-react'
import { Button } from '@/components/ui/Button'
import { Link } from '@/lib/router'
import { riskOf, routeCaption } from './exposureView'
import { riskDescription } from './risk'
import { serviceSummary } from './networkServices'
import { ObjectIcon } from '../ObjectIcon'
import type { Graph, GraphNode, RouteStep } from './model'

const ROLE_NAMES: Partial<Record<GraphNode['kind'], string>> = { nat: 'Правило NAT', proxy: 'Прокси nginx', entry: 'Внешний адрес', sensor: 'Внешнее наблюдение', endpoint: 'Назначение' }

function RouteSteps({ steps }: { steps: RouteStep[] }) {
  return <ul className="space-y-2 break-words text-xs">{steps.map((step, i) => <li key={i}>
    <span className="font-medium">{step.label}</span>{!!step.services?.length && <span> · {serviceSummary(step.services)}</span>}<div className="text-text-secondary">{step.from} → {step.to}</div>
  </li>)}</ul>
}

export function NodeDetails({ node, graph, pending, onPreview, onUsers, onNavigate, onClose }: { node: GraphNode; graph: Graph; pending: boolean; onPreview: () => void; onUsers?: () => void; onNavigate: (id: string) => void; onClose: () => void }) {
  const risk = riskOf(node)
  const related = graph.edges.filter(edge => edge.relation && (edge.relation.from === node.id || edge.relation.to === node.id))
  const findings = node.kind === 'software' ? new Map(related.flatMap(edge => edge.evidence.map(item => [item.id, item] as const))) : null
  return <aside aria-label="Сведения об узле" className="max-h-[65dvh] min-w-0 xl:max-h-[calc(100dvh-7rem)] space-y-4 overflow-y-auto border-t border-grid bg-surface p-4 xl:border-l xl:border-t-0">
    <div className="flex items-start gap-2"><ObjectIcon kind={node.kind} /><div className="min-w-0 flex-1"><p className="mb-1 text-xs text-text-secondary">Выбранный объект{node.id === graph.rootId ? ' · начало графа' : ''}</p><h3 className="break-words font-semibold">{node.title}</h3>{node.entity?.domain && <p className="mt-1 break-all text-xs text-text-secondary">{node.entity.domain}</p>}</div><Button variant="ghost" aria-label="Закрыть сведения об узле" onClick={onClose}><X size={16} /></Button></div>
    {risk && <p className="text-sm">{node.row?.target && !node.entity ? 'Риск хоста · ' : ''}{riskDescription(risk)}</p>}
    {node.row && !node.roles && <p className="text-sm text-text-secondary">{node.row.reason}</p>}
    {findings && <section><h4 className="text-sm font-medium">Находки · {findings.size}</h4>
      <ul className="mt-1 space-y-1 text-sm">{[...findings.values()].map(item => <li key={item.id}>{item.href ? <Link className="text-primary hover:underline" to={item.href}>{item.title}</Link> : item.title} · {item.source}</li>)}</ul>
    </section>}
    <dl className="space-y-1 text-xs">{(node.entity?.facts ?? (!node.roles && node.row ? node.row.facts : [])).map(f => <div key={f.label}><dt className="inline text-text-secondary">{f.label}: </dt><dd className="inline break-words">{f.value}</dd></div>)}</dl>
    {node.roles && <details className="space-y-2"><summary className="cursor-pointer text-sm font-medium">{node.kind === 'firewall' ? 'Публикации' : 'Объекты Радара'} ({node.roles.length})</summary>
      <ul className="space-y-2 text-xs">{node.roles.map(role => <li key={role.id} className="break-words">
        <p>{ROLE_NAMES[role.kind]} · {role.title}</p>
        <p className="text-text-secondary">{routeCaption(role)}</p>
        {role.row?.href && <Link className="text-primary hover:underline" to={role.row.href}>Открыть в Радаре ↗</Link>}
      </li>)}</ul>
    </details>}
    {node.internalSteps && <details className="space-y-2"><summary className="cursor-pointer text-sm font-medium">Связи внутри хоста ({node.internalSteps.length})</summary><RouteSteps steps={node.internalSteps} /></details>}
    {(node.entity || node.row?.target) && <Button disabled={pending} onClick={onPreview}><FileText size={14} />Досье узла</Button>}
    {onUsers && <Button disabled={pending} onClick={onUsers}><UsersRound size={15} />Пользователи хоста</Button>}
    {(node.entity?.href || node.row?.href) && <Link to={(node.entity?.href || node.row?.href)!} className="block text-xs text-primary hover:underline">Открыть источник ↗</Link>}
    <details open={related.length === 1} className="space-y-3"><summary className="cursor-pointer text-sm font-medium">Основания видимых связей ({related.length})</summary>
      {!related.length && <p className="text-xs text-text-secondary">Раскройте категорию связей или откройте досье узла.</p>}
      {related.map(edge => {
        const neighborId = edge.relation!.from === node.id ? edge.relation!.to : edge.relation!.from
        return <details key={edge.id} open={related.length === 1} className="space-y-2 border-t border-grid pt-3 text-xs"><summary className="cursor-pointer font-medium">{edge.label} · {graph.nodes.find(n => n.id === neighborId)?.title ?? edge.evidence[0]?.context}</summary>
          <button className="min-h-8 rounded px-2 text-focus-ring hover:bg-row-hover focus-visible:outline-focus-ring" onClick={() => onNavigate(neighborId)}>Перейти к связанному узлу</button>
          {edge.steps && <RouteSteps steps={edge.steps} />}
          {edge.evidence.map((item, i) => <div key={i} className="space-y-1 break-words"><p>{item.reason}</p><p className="text-text-secondary">{item.note}</p><p className="text-text-secondary">Контекст: {item.context}</p>{item.facts.map(f => <p key={f.label}>{f.label}: {f.value}</p>)}<p>{item.href ? <Link className="text-primary hover:underline" to={item.href}>{item.source} ↗</Link> : item.source} · {item.date_label}: {item.observed_at ? new Date(item.observed_at).toLocaleString('ru-RU') : 'дата не указана'}</p></div>)}
        </details>
      })}
    </details>
  </aside>
}
