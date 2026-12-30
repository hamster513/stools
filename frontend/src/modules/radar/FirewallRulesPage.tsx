import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { api } from '@/api/client'
import { Button } from '@/components/ui/Button'
import { FIELD } from '@/components/ui/Field'
import { Link } from '@/lib/router'
import { dateText } from './api'
import { actionNames, firewallRulesUrl } from './firewall'
import { NETTRACE } from './nettraceApi'

import { conditionName, diagnostic, limitationName, type Rule, type Cell, type Ports, type PolicyObject, type Ref } from './firewallDiagnostic'

type Header = { complete?: boolean; incomplete_reasons?: string[]; snapshot?: { id: string; collected_at: string }; policy_source?: { name: string } }
type Catalogue = {
  status: string; device: { name: string }; snapshot_set_id: string; total: number; items: Rule[]; objects: PolicyObject[]
  policies: { id: string; name: string; kind: string; default_action?: string; default_action_source?: string }[]; rules_meta: Header; objects_meta: Header
}
const statuses: Record<string,string> = {
  no_scope: 'У ключа отсутствует право firewall:read.', no_snapshot: 'NetTrace не собрал снимок политики.',
  unsupported_platform: 'Для этой платформы NetTrace не выгружает правила фильтрации.',
  unavailable: 'Каталог правил недоступен. Проверьте версию API и повторите синхронизацию.',
}
function RuleDiagnostic({ rule, catalog }: { rule: Rule; catalog: Map<string, PolicyObject> }) {
  const [open, setOpen] = useState(false)
  const [message, setMessage] = useState('')
  const report = open ? diagnostic(rule, catalog) : ''
  async function copy() {
    try {
      await navigator.clipboard.writeText(report)
      setMessage('Сводка скопирована')
    } catch {
      setMessage('Выделите текст сводки и скопируйте вручную')
    }
  }
  return <details onToggle={event => setOpen(event.currentTarget.open)} className="space-y-2 border-t border-grid pt-2">
    <summary className="cursor-pointer text-primary focus-visible:outline">Диагностика правила</summary>
    {open && <>
      <p className="text-xs text-text-secondary">По текущему снимку. В сводке только категории и счётчики, без имён, адресов и идентификаторов.</p>
      <textarea className={FIELD + ' w-full font-mono text-xs'} aria-label="Обезличенная сводка" rows={Math.min(16, report.split('\n').length + 1)} readOnly value={report} onFocus={e => e.currentTarget.select()} />
      <div className="flex flex-wrap items-center gap-2"><Button onClick={copy}>Скопировать сводку</Button><span role="status">{message}</span></div>
    </>}
  </details>
}

function describePorts(ports?: Ports) {
  if (!ports) return 'не определены'
  return ports.any ? 'любые' : ports.ranges.map(([lo, hi]) => lo === hi ? String(lo) : `${lo}–${hi}`).join(', ')
}

function ObjectRef({ item, catalog, parents }: { item: Ref; catalog: Map<string, PolicyObject>; parents: string[] }) {
  const [open, setOpen] = useState(false)
  if (item.kind !== 'ref') return <>{item.raw ?? item.value ?? item.name ?? item.object_type ?? item.type ?? 'Не определено'}
    {item.kind === 'unresolved' && ' · ссылка не разрешена'}{item.kind === 'unsupported' && ' · тип не поддерживается'}</>
  const group = item.id ? catalog.get(item.id) : undefined
  if (!group) return <>{item.name ?? item.id} · нет описания объекта</>
  if (parents.includes(group.id)) return <>{group.name} · циклическая ссылка</>
  return <details onToggle={e => setOpen(e.currentTarget.open)}><summary className="cursor-pointer text-primary">{group.name || String(group.protocol ?? '').toUpperCase() || group.type || 'Объект'}</summary>
    {open && <div className="ml-2 border-l border-grid pl-2">
      {group.members ? <ul>{group.members.map((member, i) => <li key={i}><ObjectRef item={member} catalog={catalog} parents={[...parents, group.id]} /></li>)}</ul>
        : group.protocol ? <p>{String(group.protocol).toUpperCase()} · порты источника {describePorts(group.source_ports)} · порты назначения {describePorts(group.destination_ports)}</p>
        : <p>{group.value ?? group.raw ?? 'Значение неизвестно'}</p>}
    </div>}
  </details>
}

function CellDetails({ cell, catalog }: { cell?: Cell; catalog: Map<string, PolicyObject> }) {
  if (!cell) return <>Нет данных</>
  return <>{cell.negated === true && <strong>Кроме </strong>}{cell.negated == null && <span className="text-kind-2">Отрицание неизвестно · </span>}
    {cell.any ? 'Любой' : cell.items?.length ? <ul className="space-y-0.5">{cell.items.map((item, i) => <li key={i}><ObjectRef item={item} catalog={catalog} parents={[]} /></li>)}</ul> : 'Нет элементов'}</>
}

export function FirewallRulesPage({ device, selected }: { device: number; selected: string }) {
  const [q, setQ] = useState(''), [offset, setOffset] = useState(0)
  const params = new URLSearchParams({ q, offset: String(offset), limit: '25' })
  if (selected) params.set('rule_id', selected)
  const query = useQuery({ queryKey:['radar','nettrace','firewall-rules', device, selected, q, offset],
    queryFn: ({ signal }) => api.get<Catalogue>(`${NETTRACE}/devices/${device}/firewall-rules?${params}`, { signal }) })
  const data = query.data
  const layers = new Map(data?.policies?.map(p => [p.id, p]))
  const catalog = new Map(data?.objects?.map(o => [o.id, o]))
  const header = data?.rules_meta
  const reasons = [...new Set([...(header?.incomplete_reasons ?? []), ...(data?.objects_meta?.incomplete_reasons ?? [])])]
  return <section className="space-y-3">
    <Link className="text-sm text-primary underline" to={selected ? firewallRulesUrl(device) : '/radar/nettrace'}>← {selected ? 'Все правила устройства' : 'Устройства NetTrace'}</Link>
    <h2 className="text-lg font-semibold">Правила firewall{data?.device?.name && ' · ' + data.device.name}</h2>
    {header?.snapshot && <p className="break-all text-xs text-text-secondary">Снимок политики · {dateText(header.snapshot.collected_at)} · {header.snapshot.id}{header.policy_source?.name && ' · пакет ' + header.policy_source.name}</p>}
    {!selected && <label className="block space-y-1 text-sm"><span>Поиск по правилам</span>
      <input className={FIELD+' w-full'} value={q} maxLength={255} onChange={e=>{setQ(e.target.value);setOffset(0)}} placeholder="Имя, номер или идентификатор правила" /></label>}
    {query.isPending && <p role="status">Загрузка правил…</p>}{query.error && <p role="alert">{query.error.message}</p>}
    {data && (data.status !== 'ok' ? <p>{statuses[data.status] ?? 'Для этого снимка правила firewall не загружены.'}</p> : <>
      {!!reasons.length && <p className="text-sm text-kind-2">{reasons.map(limitationName).join(' ')}</p>}
      {!data.items.length && <p>{selected ? 'Правило отсутствует в сохранённой политике этого устройства.' : q ? 'Совпадений нет.' : 'В этой политике правила отсутствуют.'}</p>}
      {data.items.map(rule => {
        const layer = layers.get(rule.policy_id)
        return <details key={rule.rule_id} open={selected ? true : undefined} className="space-y-2 rounded border border-grid p-3 text-sm">
          <summary className="cursor-pointer break-words font-medium">№{rule.number ?? '—'} · {rule.name || 'Без имени'} · {Object.hasOwn(actionNames, rule.action) ? actionNames[rule.action] : 'Не определено'}
            {layer && ' · ' + layer.name}{rule.enabled !== true && (rule.enabled === false ? ' · выключено' : ' · состояние неизвестно')}</summary>
          <p className="break-all text-xs text-text-secondary">{rule.rule_id}{rule.action_raw && ' · ' + rule.action_raw}</p>
          {layer && <p>{layer.kind === 'inline' ? 'Вложенный слой' : 'Упорядоченный слой'} · {layer.name}
            {layer.default_action_source === 'platform_default' && ' · по умолчанию ' + (actionNames[layer.default_action ?? ''] ?? layer.default_action) + ' (допущение модели)'}</p>}
          {rule.parent_rule_id && <Link className="text-primary underline" to={firewallRulesUrl(device,rule.parent_rule_id)}>Открыть родительское правило</Link>}
          {rule.target_policy_id && <p>Переход в слой · {layers.get(rule.target_policy_id)?.name ?? rule.target_policy_id}</p>}
          <dl className="grid gap-3 sm:grid-cols-3">{([['Источник',rule.source],['Назначение',rule.destination],['Сервис',rule.service]] as const).map(([label,cell]) =>
            <div key={label}><dt className="text-xs text-text-secondary">{label}</dt><dd className="break-words"><CellDetails cell={cell} catalog={catalog}/></dd></div>)}</dl>
          {rule.conditions?.map((c,i)=><div key={i}>Дополнительное условие · {conditionName(c.type)}
            {Array.isArray(c.raw) && !!c.raw.length && <details><summary className="cursor-pointer text-primary">Данные NetTrace</summary><span className="break-all">{c.raw.join(', ')}</span></details>}
          </div>)}
          {rule.incomplete_reasons?.map(r=><p key={r} className="text-kind-2">{limitationName(r)}</p>)}
          <RuleDiagnostic rule={rule} catalog={catalog} />
        </details>
      })}
      {data.total > 25 && <div className="flex items-center gap-3"><Button disabled={!offset} onClick={() => setOffset(offset-25)}>Назад</Button>
        <span className="text-sm">{offset+1}–{Math.min(offset+25,data.total)} из {data.total}</span><Button disabled={offset+25 >= data.total} onClick={()=>setOffset(offset+25)}>Далее</Button></div>}
    </>)}
  </section>
}
