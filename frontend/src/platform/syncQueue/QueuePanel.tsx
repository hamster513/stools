import { useState } from 'react'
import { ChevronRight, History } from 'lucide-react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { api, type ApiRequestError } from '@/api/client'
import { useMe } from '@/api/auth'
import { atLeast, type Area } from '@/platform/access/types'
import { Button } from '@/components/ui/Button'
import { duration } from '@/platform/settings/scheduleActivity'
import { STATUS, active, type QueueRun, type QueueTask } from './types'

const tone: Record<string, string> = {
  done: 'bg-attack-confirmed/15 text-attack-confirmed', running: 'bg-attack-suggested/15 text-attack-suggested',
  starting: 'bg-attack-suggested/15 text-attack-suggested', partial: 'bg-risk-high/15 text-risk-high',
  failed: 'bg-risk-critical/15 text-risk-critical', blocked: 'bg-risk-critical/15 text-risk-critical',
  waiting: 'bg-risk-medium/15 text-risk-medium',
}
const neutral = 'bg-row-selected text-text-secondary'
function Status({ status }: { status: string }) {
  return <span className={`inline-flex items-center gap-1.5 rounded px-2 py-0.5 text-xs font-medium ${tone[status] ?? neutral}`}>
    <span aria-hidden className="h-1.5 w-1.5 rounded-full bg-current"/>{STATUS[status] ?? status}</span>
}

export function QueuePanel({ tasks, tz }: { tasks: QueueTask[]; tz: string }) {
  const { data: me } = useMe()
  const [expanded, setExpanded] = useState(false)
  const [before, setBefore] = useState<number | null>(null)
  const qc = useQueryClient()
  const query = useQuery<{ items: QueueRun[]; next_before: number | null }, ApiRequestError>({
    queryKey: ['sync-runs', before], queryFn: () => api.get('/api/settings/sync-runs' + (before ? `?before=${before}` : '')),
    enabled: expanded, refetchInterval: expanded && !before ? 5000 : false,
  })
  const action = useMutation<unknown, ApiRequestError, { id: number; kind: 'cancel' | 'retry' }>({
    mutationFn: ({ id, kind }) => api.post(`/api/settings/sync-runs/${id}/${kind}`),
    onSuccess: () => { setBefore(null); qc.invalidateQueries({ queryKey: ['sync-runs'] }); qc.invalidateQueries({ queryKey: ['sync-activity'] }) },
  })
  const format = new Intl.DateTimeFormat('ru-RU', { timeZone: tz, day: '2-digit', month: '2-digit', hour: '2-digit', minute: '2-digit' })
  return <section className="rounded-lg border border-grid bg-surface">
    <h2><button type="button" className="flex w-full items-center gap-2 rounded-lg px-4 py-3 text-left font-semibold hover:bg-row-hover focus-visible:ring-2 focus-visible:ring-focus-ring"
      aria-expanded={expanded} aria-controls="sync-history-list" onClick={() => setExpanded(!expanded)}>
      <History size={17} className="text-text-secondary" />История выполнения
      <ChevronRight size={16} aria-hidden className={`ml-auto text-text-secondary ${expanded ? 'rotate-90' : ''}`}/>
    </button></h2>
    <div id="sync-history-list" hidden={!expanded}>{expanded && <>
      {query.isLoading && <p className="px-4 py-2 text-sm" role="status">Загрузка истории…</p>}
      {query.isError && <p className="px-4 py-2 text-sm" role="alert">{query.error.message} <Button variant="ghost" onClick={() => query.refetch()}>Повторить</Button></p>}
      {action.isError && <p className="px-4 py-2 text-sm text-risk-critical" role="alert">{action.error.message}</p>}
      {query.isSuccess && !query.data.items.length && <p className="px-4 py-3 text-sm text-text-secondary">Запусков пока нет.</p>}
      {!!query.data?.items.length && <div className="overflow-x-auto border-y border-grid"><table className="w-full text-left text-xs">
        <thead className="bg-app-bg text-text-secondary"><tr>{['Запуск', 'Задача', 'Начало', 'До старта', 'Длительность', 'Статус', 'Действия'].map(h => <th key={h} className={['Запуск', 'Начало', 'До старта', 'Длительность'].includes(h) ? 'hidden px-3 py-2 font-medium md:table-cell' : 'px-2 py-2 font-medium md:px-3'}>{h}</th>)}</tr></thead>
        <tbody>{query.data.items.map(run => {
          const canManage = !!me && run.steps.every(s => {
            if (s.key === 'vm/trends_pull/0') {
              const pollsSources = s.is_root && (run.origin === 'manual' || !active(run.status))
              return atLeast(me.access, 'vm', pollsSources ? 'admin' : 'write')
            }
            return tasks.find(t => t.key === s.key)?.can_run ??
              atLeast(me.access, s.module as Area, s.module === 'platform' || s.module === 'attack' || s.kind.startsWith('ref_') ? 'admin' : 'write')
          })
          return run.steps.map((step, index) => {
            const began = step.job_id !== null && step.started_at ? Date.parse(step.started_at) : null
            const end = step.finished_at ? Date.parse(step.finished_at) : step.status === 'running' ? Date.now() : null
            return <tr key={step.id} className="border-t border-grid align-top">
              <td className="hidden whitespace-nowrap px-3 py-2 md:table-cell">{index === 0 && <><strong>#{run.id}</strong>{(run.steps.length > 1 || run.status !== step.status) && <div className="mt-1"><Status status={run.status}/></div>}
                <span className="block text-text-secondary" title={run.actor}>{run.origin === 'schedule' ? 'Расписание' : 'Вручную'} · {format.format(new Date(run.created_at))}</span></>}</td>
              <td className="min-w-28 px-2 py-2 font-medium md:min-w-36 md:px-3">{step.title}
                <div className="mt-0.5 font-normal text-text-secondary md:hidden">#{run.id} · {format.format(began ?? Date.parse(run.created_at))}
                  {began !== null && end !== null && ` · ${duration((end - began) / 1000)}`}</div>{!step.is_root && <div className="font-normal text-text-secondary">Зависимость</div>}</td>
              <td className="hidden whitespace-nowrap px-3 py-2 md:table-cell tabular-nums">{began !== null ? format.format(began) : '—'}</td>
              <td className="hidden whitespace-nowrap px-3 py-2 md:table-cell tabular-nums">{duration(began !== null ? (began - Date.parse(run.created_at)) / 1000 : null)}</td>
              <td className="hidden whitespace-nowrap px-3 py-2 md:table-cell tabular-nums">{duration(end !== null && began !== null ? (end - began) / 1000 : null)}</td>
              <td className="px-2 py-2 md:px-3"><Status status={step.status}/>
                {step.message && <div className="mt-1 max-w-md break-words text-text-secondary">{step.message}</div>}
                {step.checked_at && <span className="text-text-secondary">Данные от {format.format(new Date(step.checked_at))}</span>}</td>
              <td className="px-3 py-1">{index === 0 && canManage && <>
                {active(run.status) && <Button variant="ghost" disabled={run.cancel_requested || action.isPending}
                  onClick={() => action.mutate({ id: run.id, kind: 'cancel' })}>{run.cancel_requested ? 'Отмена запрошена' : 'Отменить ожидающие'}</Button>}
                {['partial','failed','cancelled'].includes(run.status) && !run.steps.some(s => s.kind === 'archive_import') &&
                  <Button variant="ghost" disabled={action.isPending} onClick={() => action.mutate({ id: run.id, kind: 'retry' })}>Повторить незавершённые</Button>}
              </>}</td>
            </tr>
          })
        })}</tbody></table></div>}
      {(before || query.data?.next_before) && <div className="flex gap-2 px-3 py-2">
        {before && <Button variant="ghost" onClick={() => setBefore(null)}>Последние запуски</Button>}
        {query.data?.next_before && <Button variant="ghost" onClick={() => setBefore(query.data!.next_before)}>Более ранние</Button>}
      </div>}
    </>}</div>
  </section>
}
