import { useState } from 'react'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import { api } from '@/api/client'
import { Button } from '@/components/ui/Button'
import { useCan } from '@/lib/can'
import { Link } from '@/lib/router'
import { FindingWorkBlock } from '@/platform/findings/FindingWorkBlock'
import { useFindingState } from '@/platform/findings/queries'
import { STATUS_TITLES } from '@/platform/findings/types'
import { day, technologyHref, when } from '../external-domains/model'
import { AppLinks, ReportLink, Severity } from './common'
import { API, CHANGE, KEY, MATCH, url, type Issue, type Threat } from './model'

function IssueForm({ item }: { item: Issue }) {
  const client = useQueryClient()
  const ref = { module: 'radar', scope_id: item.scope, key: item.key }
  const state = useFindingState(ref)
  if (state.error) return <p role="alert" className="text-danger">
    {state.error.message} <Button onClick={() => state.refetch()}>Повторить</Button>
  </p>
  return <FindingWorkBlock module="radar" scopeId={item.scope} findingKey={item.key}
    title={item.title} severity={item.severity} onChanged={() => void client.invalidateQueries({ queryKey: [KEY] })} />
}

function IssueItem({ item, selected }: { item: Issue; selected: boolean }) {
  const [open, setOpen] = useState(selected)
  return <li className="space-y-2 py-3 text-sm">
    <div className="flex flex-wrap items-baseline gap-x-3 gap-y-1">
      <Link className="break-all font-medium text-primary hover:underline" to={url({ view: 'domains', domain: item.domain })}>{item.domain}</Link>
      <span className="text-xs text-text-secondary">{item.source}</span>
      <Severity level={item.severity} />
      <span className="rounded border border-grid px-2 py-0.5 text-xs">{STATUS_TITLES[item.status] ?? item.status}</span>
    </div>
    <div className="grid gap-2 sm:grid-cols-[minmax(0,2fr)_minmax(0,1fr)]">
      <div className="break-words">
        <h4 className="font-medium">{item.title}</h4>
        <p className="text-text-secondary">{item.detail}</p>
        {item.frozen && <p className="mt-1 text-xs text-kind-2">Недостаточно сопоставимых данных. Автоматическое закрытие приостановлено.</p>}
      </div>
      <AppLinks apps={item.apps} />
    </div>
    <div className="flex flex-wrap gap-x-4 gap-y-1 text-xs text-text-secondary">
      <span>Исполнитель · {item.assignee || 'Не назначен'}</span>
      {item.department && <span>Подразделение · {item.department}</span>}
      <span>Срок · {item.due ? day(item.due + 'T12:00:00') : 'Не задан'}</span>
    </div>
    <details open={open} onToggle={e => setOpen(e.currentTarget.open)}>
      <summary className="cursor-pointer py-1 text-primary">Обработка и история решений</summary>
      {open && <div className="mt-2 max-w-2xl rounded border border-grid p-3"><IssueForm item={item} /></div>}
    </details>
  </li>
}

export function Issues({ items, selected = false }: { items: Issue[]; selected?: boolean }) {
  return <ul className="divide-y divide-grid">
    {items.map(item => <IssueItem key={JSON.stringify([item.scope, item.key, selected])} item={item} selected={selected} />)}
  </ul>
}

function Explanation({ row }: { row: Threat }) {
  const { domain, name, version, id } = row
  const explain = useMutation({
    mutationFn: () => api.post<{ text: string }>(API + '/explain', { domain, name, version, id }),
  })
  return <div className="mt-2">
    {explain.data ? <details open>
      <summary className="cursor-pointer text-primary">Пояснение локальной модели</summary>
      <p className="mt-1 text-xs text-text-secondary">Справочное пояснение. Результат сопоставления остаётся без изменений.</p>
      <p className="mt-1 whitespace-pre-wrap break-words">{explain.data.text}</p>
    </details> : <Button loading={explain.isPending} onClick={() => explain.mutate()}>Объяснить локальной моделью</Button>}
    {explain.error && <p role="alert" className="text-danger">{explain.error.message}</p>}
  </div>
}

export function Threats({ items }: { items: Threat[] }) {
  const radar = useCan('radar'), vm = useCan('vm')
  return <ul className="divide-y divide-grid">
    {items.map((row, i) => <li key={JSON.stringify([row.id, row.domain, row.name, row.version, row.path, row.port, i])}
      className="grid gap-3 break-words py-3 text-sm lg:grid-cols-[minmax(0,1fr)_minmax(0,1.3fr)_minmax(0,1fr)]">
      <div className="space-y-1">
        <div className="flex flex-wrap gap-x-3 gap-y-1">
          {[...new Set([row.id, ...row.aliases])].filter(Boolean).map(id => <Link key={id}
            className="break-all font-mono font-medium text-primary hover:underline" to={'/vm/cve?q=' + encodeURIComponent(id)}>{id}</Link>)}
        </div>
        <p className="text-xs text-text-secondary">{row.sources.join(' · ')}</p>
        {row.change && <p className="text-xs">{CHANGE[row.change]}{row.changed_at && ' · ' + when(row.changed_at)}</p>}
        <div className="flex flex-wrap items-baseline gap-x-3 gap-y-1">
          <Severity level={row.severity} />
          {row.kev != null && <span className={row.kev ? 'text-kind-1' : 'text-text-secondary'}>KEV · {row.kev ? 'Да' : 'Нет'}</span>}
          {row.epss != null && <span>EPSS · {Number((row.epss * 100).toFixed(3)).toLocaleString('ru-RU')}%</span>}
        </div>
      </div>
      <div className="space-y-1">
        <Link className="text-primary hover:underline" to={technologyHref(row.domain, row.name)}>{row.name} {row.version || '· версия неизвестна'}</Link>
        <h4 className={row.status === 'matched' ? 'font-medium text-kind-1' : row.status === 'review' ? 'font-medium text-kind-2' : 'font-medium'}>{MATCH[row.status]}</h4>
        <p className="text-text-secondary">{row.reason}</p>
        {radar.write && vm.write && row.id && <Explanation row={row} />}
      </div>
      <div className="space-y-2">
        <Link className="break-all text-primary hover:underline" to={url({ view: 'domains', domain: row.domain })}>{row.domain}{row.port && ':' + row.port}{row.path}</Link>
        <AppLinks apps={row.apps} />
        <ReportLink origin={row} />
      </div>
    </li>)}
  </ul>
}
