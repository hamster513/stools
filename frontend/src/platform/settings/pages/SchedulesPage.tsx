import { useEffect, useRef, useState } from 'react'
import { ListPlus, Play, Search, SlidersHorizontal, X } from 'lucide-react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { api, type ApiRequestError } from '@/api/client'
import { Link } from '@/lib/router'
import { useMe } from '@/api/auth'
import { Button } from '@/components/ui/Button'
import { atLeast } from '@/platform/access/types'
import { ScheduleBlock } from '@/platform/collector/ScheduleBlock'
import type { ScheduleIn, ScheduleView } from '@/platform/collector/types'
import { DependencyEditor } from '@/platform/syncQueue/DependencyEditor'
import { QueuePanel } from '@/platform/syncQueue/QueuePanel'
import { taskKey, type QueueRun, type QueueTask, type TaskRequest } from '@/platform/syncQueue/types'
import { scheduleText } from '../scheduleText'
import { duration, type Activity, type Runtime } from '../scheduleActivity'
import { ScheduleTimeline } from './ScheduleTimeline'

const MODULES = { radar: 'Радар', platform: 'Платформа', ad: 'Active Directory', ksc: 'Антивирус', assets: 'Активы', vm: 'Уязвимости', siem: 'SIEM', attack: 'ATT&CK' }
const CONNECTIONS = [
  { module: 'ad', kind: 'collect', title: 'Active Directory', anchor: 'connections' },
  { module: 'ksc', kind: 'collect', title: 'Антивирус (KSC)', anchor: 'connections' },
  { module: 'assets', kind: 'dns', title: 'DNS', anchor: 'dns' },
  { module: 'assets', kind: 'rt', title: 'RackTables', anchor: 'racktables' },
] as const
interface Task { module: keyof typeof MODULES; kind: string; target_id: number; title: string; schedule: ScheduleView | null }
interface Catalog { items: Task[]; tz: string }

function Editor({ task }: { task: Task }) {
  const qc = useQueryClient()
  const url = `/api/settings/schedules/${task.module}/${task.kind}/${task.target_id}`
  const refresh = () => qc.invalidateQueries({ predicate: ({ queryKey }) => {
    const key = String(queryKey[0])
    return key === 'sync-schedules' || key === 'sync-activity' || key.startsWith(task.module)
  } })
  const save = useMutation<ScheduleView, ApiRequestError, ScheduleIn>({ mutationFn: data => api.put(url, data), onSuccess: refresh })
  const remove = useMutation<void, ApiRequestError, void>({ mutationFn: () => api.del(url), onSuccess: refresh })
  return <ScheduleBlock title={task.title} enableLabel="Включить запуск по расписанию" current={task.schedule}
    note="В назначенное время задача попадёт в общую очередь вместе с зависимостями." save={save} remove={remove} />
}

function TaskDetails({ task, meta, tasks, admin, stats, when, close }: {
  task: Task; meta?: QueueTask; tasks: QueueTask[]; admin: boolean; stats?: Runtime
  when: (iso?: string | null) => string; close: () => void
}) {
  const ref = useRef<HTMLDialogElement>(null)
  useEffect(() => { if (!ref.current?.open) ref.current?.showModal() }, [])
  return <dialog ref={ref} onClose={close} aria-labelledby="sync-task-title"
    className="fixed inset-0 m-auto max-h-[88dvh] w-[min(42rem,94vw)] overflow-y-auto rounded-lg border border-grid bg-surface p-0 text-text shadow-xl backdrop:bg-black/60">
    <div className="sticky top-0 z-10 flex items-center justify-between gap-2 border-b border-grid bg-surface px-4 py-3">
      <div><p className="text-xs text-text-secondary">{MODULES[task.module]}</p><h2 id="sync-task-title" className="font-semibold">{task.title}</h2></div>
      <button type="button" className={iconButton} aria-label="Закрыть настройки задачи" onClick={() => ref.current?.close()}><X size={17}/></button>
    </div>
    <div className="space-y-4 p-4">
      <dl className="grid gap-x-4 gap-y-2 text-xs sm:grid-cols-2">{[
        ['Расписание', scheduleText(task.schedule)], ['Следующий запуск', task.schedule?.enabled ? when(task.schedule.next_run_at) : '—'],
        ['Последняя постановка по расписанию', when(task.schedule?.last_run_at)], ['Последнее подтверждение данных', when(meta?.last_updated_at)],
        ['Типичная длительность за 30 дней', duration(stats?.median)], ['Последняя успешная задача', duration(stats?.last)],
        ['Успешных замеров за 30 дней', String(stats?.count ?? 0)],
      ].map(([label, value]) => <div key={label}><dt className="text-text-secondary">{label}</dt><dd className="mt-0.5 font-medium">{value}</dd></div>)}</dl>
      {meta?.update && <details className="rounded border border-grid p-3 text-xs">
        <summary className="cursor-pointer">Сервер обновлений · каталог от {when(meta.update.catalog_at)}</summary>
        <dl className="mt-2 grid gap-2 sm:grid-cols-2">{[
          ['Полученная версия', when(meta.update.local)], ['Применено', when(meta.update.applied_at)],
          ['Доступная версия', when(meta.update.available)], ['Пакет', meta.update.size ? meta.update.size.toLocaleString('ru-RU') + ' байт' : '—'],
        ].map(([label, value]) => <div key={label}><dt className="text-text-secondary">{label}</dt><dd>{value}</dd></div>)}</dl>
        {meta.update.state === 'error' && <p className="mt-2 text-danger">Последняя загрузка на сервере завершилась ошибкой.</p>}
        {meta.update.state === 'partial' && <p className="mt-2 text-risk-medium">Получены данные от части источников.</p>}
        {task.module === 'attack' && <p className="mt-2">Матрицу необходимо подтвердить отдельно.</p>}
      </details>}
      {admin && <div className="border-t border-grid"><Editor key={task.schedule?.id ?? 'new'} task={task}/></div>}
      {admin && meta && <DependencyEditor task={meta} tasks={tasks}/>}
      {!admin && meta && <div className="border-t border-grid pt-3 text-xs"><h3 className="font-semibold">Зависимости</h3>
        {meta.dependencies.length ? <ul>{meta.dependencies.map(d => <li key={d.key} className="mt-1">{tasks.find(t => t.key === d.key)?.title ?? d.key} · свежесть {d.max_age_minutes} мин</li>)}</ul> : <p>Доступных зависимостей нет.</p>}
        {meta.hidden_dependencies > 0 && <p>Скрытых зависимостей · {meta.hidden_dependencies}</p>}</div>}
    </div>
  </dialog>
}

const iconButton = 'inline-flex h-8 w-8 shrink-0 items-center justify-center rounded text-text-secondary hover:bg-row-hover hover:text-text focus-visible:ring-2 focus-visible:ring-focus-ring disabled:opacity-40'
const filterControl = 'min-h-8 rounded border border-grid bg-app-bg px-2 py-1 text-xs text-text focus-visible:ring-2 focus-visible:ring-focus-ring'

export function SchedulesPage() {
  const { data: me } = useMe()
  const qc = useQueryClient()
  const [open, setOpen] = useState('')
  const [selected, setSelected] = useState<Set<string>>(new Set())
  const [search, setSearch] = useState(''), [module, setModule] = useState(''), [mode, setMode] = useState('')
  const [span, setSpan] = useState<'week' | 'day'>('day'), [day, setDay] = useState<string | null>(null)
  const query = useQuery<Catalog, ApiRequestError>({ queryKey: ['sync-schedules'], queryFn: () => api.get('/api/settings/schedules'), refetchInterval: 30_000 })
  const queueTasks = useQuery<{ items: QueueTask[] }, ApiRequestError>({
    queryKey: ['sync-tasks'], queryFn: () => api.get('/api/settings/sync-tasks'), refetchInterval: 30_000,
  })
  const calendar = useQuery<Activity, ApiRequestError>({ queryKey: ['sync-activity', span, day],
    queryFn: () => api.get(`/api/settings/sync-activity?span=${span}${day ? `&day=${day}` : ''}`), refetchInterval: 30_000 })
  const submit = useMutation<QueueRun, ApiRequestError, TaskRequest[]>({
    mutationFn: tasks => api.post('/api/settings/sync-runs', { tasks }),
    onSuccess: () => { setSelected(new Set()); qc.invalidateQueries({ queryKey: ['sync-runs'] }); qc.invalidateQueries({ queryKey: ['sync-activity'] }) },
  })
  const tasks = queueTasks.data?.items ?? [], byKey = new Map(tasks.map(t => [t.key, t]))
  const items = query.data?.items ?? [], metaFor = (t: Task) => byKey.get(taskKey(t))
  const visible = items.filter(t => (!module || t.module === module) && (!mode || (t.schedule?.enabled ? 'on' : t.schedule ? 'off' : 'manual') === mode)
    && `${t.title} ${MODULES[t.module]}`.toLocaleLowerCase('ru').includes(search.trim().toLocaleLowerCase('ru')))
  const runnable = tasks.filter(t => t.can_run && t.kind !== 'storage_cleanup')
  const chosen = runnable.filter(t => selected.has(t.key))
  const selectable = visible.map(metaFor).filter((t): t is QueueTask => !!t && t.can_run && t.kind !== 'storage_cleanup')
  const allVisible = selectable.length > 0 && selectable.every(t => selected.has(t.key))
  const toggleVisible = () => setSelected(prev => {
    const next = new Set(prev)
    for (const t of selectable) { if (allVisible) next.delete(t.key); else if (next.size < 100) next.add(t.key) }
    return next
  })
  const missing = query.data && me ? CONNECTIONS.filter(c => atLeast(me.access, c.module, 'read') &&
    !items.some(task => task.module === c.module && task.kind === c.kind)) : []
  const tz = query.data?.tz ?? calendar.data?.tz ?? 'UTC'
  const format = new Intl.DateTimeFormat('ru-RU', { timeZone: tz, day: '2-digit', month: '2-digit', hour: '2-digit', minute: '2-digit' })
  const when = (iso?: string | null) => iso ? format.format(new Date(iso)) : '—'
  const enqueue = (rows: QueueTask[]) => submit.mutate(rows.map(({ module, kind, target_id }) => ({ module, kind, target_id })))
  const editing = items.find(t => taskKey(t) === open)
  return <div className="mx-auto w-full max-w-7xl space-y-4 px-3 py-4 text-text sm:px-5">
    <h1 className="text-xl font-semibold">Расписание и очередь задач</h1>
    {calendar.isLoading && <div role="status" className="rounded border border-grid p-4 text-sm text-text-secondary">Загрузка занятости…</div>}
    {calendar.isError && <p role="alert" className="text-sm">{calendar.error.message} <Button variant="ghost" onClick={() => calendar.refetch()}>Повторить загрузку шкалы</Button></p>}
    {calendar.data && <ScheduleTimeline data={calendar.data} span={span} setSpan={setSpan} go={setDay} />}
    <section className="overflow-hidden rounded-lg border border-grid bg-surface" aria-labelledby="sync-list-title">
      <div className="flex flex-wrap items-center justify-between gap-2 px-4 py-3">
        <h2 id="sync-list-title" className="font-semibold">Задачи <span className="ml-1 text-xs font-normal tabular-nums text-text-secondary">{visible.length} / {items.length}</span></h2>
        <div className="flex flex-wrap items-center gap-2">
          {selected.size > 0 && <button className="text-xs text-text-secondary hover:underline" onClick={() => setSelected(new Set())}>Снять выбор</button>}
          <Button variant="primary" disabled={!chosen.length} loading={submit.isPending} onClick={() => enqueue(chosen)}>
            <ListPlus size={15}/> В очередь{chosen.length > 0 && ` · ${chosen.length}`}</Button></div>
      </div>
      <div className="flex flex-wrap items-center gap-2 border-t border-grid px-3 py-2">
        <label className="relative min-w-36 flex-1"><Search className="pointer-events-none absolute left-2 top-2 text-text-secondary" size={14}/>
          <input type="search" aria-label="Поиск задач" placeholder="Найти задачу" className={`${filterControl} w-full pl-7`} value={search} onChange={e => setSearch(e.target.value)}/></label>
        <select className={filterControl} aria-label="Модуль" value={module} onChange={e => setModule(e.target.value)}><option value="">Все модули</option>
          {Object.entries(MODULES).filter(([id]) => items.some(t => t.module === id)).map(([id, title]) => <option key={id} value={id}>{title}</option>)}</select>
        <select className={filterControl} aria-label="Состояние расписания" value={mode} onChange={e => setMode(e.target.value)}>
          <option value="">Все расписания</option><option value="on">Включено</option><option value="off">Выключено</option><option value="manual">Вручную</option></select>
      </div>
      {query.isLoading && <p role="status" className="px-4 py-2 text-sm">Загрузка задач…</p>}
      {query.isError && <p role="alert" className="px-4 py-2">{query.error.message} <Button variant="ghost" onClick={() => query.refetch()}>Повторить</Button></p>}
      {queueTasks.isError && <p role="alert" className="px-4 py-2 text-sm">{queueTasks.error.message}</p>}
      {submit.isError && <p role="alert" className="px-4 py-2 text-sm text-risk-critical">{submit.error.message}</p>}
      {submit.isSuccess && <p role="status" className="px-4 py-2 text-xs text-attack-confirmed">Запуск #{submit.data.id} в очереди</p>}
      {query.isSuccess && !visible.length && <p className="border-t border-grid px-4 py-4 text-sm text-text-secondary">{items.length ? 'По этим фильтрам задач нет.' : 'Нет доступных задач.'}</p>}
      {!!visible.length && <div className="overflow-x-auto"><table className="w-full text-left text-xs"><thead className="border-y border-grid bg-app-bg text-text-secondary"><tr>
        <th className="w-8 px-2"><input type="checkbox" aria-label="Выбрать видимые задачи" checked={allVisible} disabled={!selectable.length}
          ref={node => { if (node) node.indeterminate = !allVisible && selectable.some(t => selected.has(t.key)) }} onChange={toggleVisible}/></th>
        {['Задача', 'Расписание', 'Следующий старт', 'Медиана · 30 дней', ''].map(h => <th key={h} className={`px-2 py-2 font-medium last:w-10 ${h === 'Медиана · 30 дней' || h === 'Следующий старт' ? 'hidden md:table-cell' : ''}`}>{h || <span className="sr-only">Действия</span>}</th>)}
      </tr></thead><tbody>{visible.map(task => {
        const key = taskKey(task), meta = metaFor(task), stats = calendar.data?.stats[key]
        const canRun = meta?.can_run && task.kind !== 'storage_cleanup'
        return <tr key={key} className="border-b border-grid last:border-0 hover:bg-row-hover">
          <td className="px-2 py-1"><input aria-label={`Выбрать: ${task.title}`} type="checkbox" checked={selected.has(key)} disabled={!canRun || (!selected.has(key) && selected.size >= 100)}
            onChange={e => setSelected(prev => { const next = new Set(prev); if (e.target.checked) next.add(key); else next.delete(key); return next })}/></td>
          <td className="min-w-36 px-2 py-1"><button className="text-left font-medium hover:underline focus-visible:ring-2 focus-visible:ring-focus-ring" onClick={() => setOpen(key)}>{task.title}</button><div className="text-[11px] text-text-secondary">{MODULES[task.module]}</div></td>
          <td className="min-w-24 max-w-48 px-2 py-1">{scheduleText(task.schedule)}</td>
          <td className="hidden whitespace-nowrap px-2 py-1 tabular-nums md:table-cell">{task.schedule?.enabled ? when(task.schedule.next_run_at) : '—'}</td>
          <td className="hidden whitespace-nowrap px-2 py-1 tabular-nums md:table-cell" title={stats ? `Последняя · ${duration(stats.last)}. Успешных замеров · ${stats.count}` : 'Нет успешных замеров за 30 дней'}>{duration(stats?.median)}</td>
          <td className="px-1 py-1"><div className="flex justify-end gap-0.5">
            {canRun && <button className={iconButton} aria-label={`В очередь: ${task.title}`} title="В очередь" disabled={submit.isPending} onClick={() => enqueue([meta!])}><Play size={14}/></button>}
            {meta?.can_run && task.kind === 'storage_cleanup' && <Link className="self-center text-attack-suggested hover:underline" to="/settings/storage">Расчёт очистки</Link>}
            <button className={iconButton} aria-label={`Сведения и расписание: ${task.title}`} title="Сведения и расписание" onClick={() => setOpen(key)}><SlidersHorizontal size={15}/></button>
          </div></td></tr>
      })}</tbody></table></div>}
    </section>
    <QueuePanel tasks={tasks} tz={tz}/>
    {!!missing.length && <details className="rounded border border-grid px-3 py-2 text-xs"><summary className="cursor-pointer">Источники без подключений · {missing.length}</summary>
      <ul className="mt-2 space-y-1">{missing.map(c => <li key={c.module + c.kind}>{c.title}{me && atLeast(me.access, c.module, 'admin') && <Link className="ml-3 text-attack-suggested hover:underline" to={`/settings/${c.module}#${c.anchor}`}>Настроить подключение</Link>}</li>)}</ul>
    </details>}
    {editing && <TaskDetails key={open} task={editing} meta={metaFor(editing)} tasks={tasks} stats={calendar.data?.stats[open]}
      admin={!!me && atLeast(me.access, editing.module, 'admin')} when={when} close={() => setOpen('')}/>}
  </div>
}
