import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { AlertTriangle, FlaskConical, History, Play, RefreshCw, SlidersHorizontal, Square } from 'lucide-react'
import { api, buildQuery, errorText } from '@/api/client'
import { Button } from '@/components/ui/Button'
import { FIELD, Field } from '@/components/ui/Field'
import { useCan } from '@/lib/can'
import { Link, useRouter, useSearchParams } from '@/lib/router'
import { base, date, nameOf, pageSize, period, route, useReport, type Filters, type Run, type Settings } from './api'
import { Overview, Registry } from './Report'
import { Queries, RunStatus, Targets } from './Review'
import { Setup } from './Setup'

function runLabel(run: Run) {
  return (run.demo ? 'ДЕМО · ' : '') + '#' + run.id + ' · ' + period(run)
}

function Warning({ message }: { message: string }) {
  return (
    <p role="alert" className="flex items-start gap-2 rounded border border-kind-3/60 bg-surface p-3 break-words">
      <AlertTriangle size={16} aria-hidden className="mt-0.5 shrink-0" />
      {message}
    </p>
  )
}

function HistoryList({ runs, select }: { runs: Run[]; select: (id: number) => void }) {
  return (
    <section className="rounded border border-grid bg-surface p-3">
      <h2 className="mb-2 font-semibold">История запусков</h2>
      {!runs.length && <p>Проверок пока нет.</p>}
      <ol className="max-h-80 divide-y divide-grid overflow-y-auto">
        {runs.map(run => (
          <li key={run.id} className="flex flex-wrap items-center justify-between gap-2 py-2">
            <div className="min-w-0 space-y-0.5">
              <button type="button" className="cursor-pointer rounded text-left font-medium underline focus-visible:ring-2 focus-visible:ring-focus-ring"
                onClick={() => select(run.id)}>{runLabel(run)}</button>
              <p className="text-xs text-text-secondary">
                Старт {date(Date.parse(run.started_at))} · {run.all_sources ? 'Все источники' : 'Пилот'} · Запросов {run.requests}
              </p>
              {(run.error || run.problem) && <p className="text-xs break-words">{run.error || run.problem}</p>}
            </div>
            <RunStatus run={run} />
          </li>
        ))}
      </ol>
    </section>
  )
}

function Search({ value, change }: { value: string; change: (patch: Filters) => void }) {
  const [text, setText] = useState(value)
  return (
    <form className="flex min-w-0 flex-1 items-end gap-2" onSubmit={event => {
      event.preventDefault()
      change({ q: text.trim() })
    }}>
      <div className="min-w-0 flex-1">
        <Field label="Поиск по источникам">
          <input type="search" maxLength={200} className={FIELD} value={text} onChange={event => setText(event.target.value)} placeholder="Хост, IP, продукт…" />
        </Field>
      </div>
      <Button type="submit">Найти</Button>
    </form>
  )
}

type Action = 'run' | 'demo' | `runs/${number}/cancel` | `runs/${number}/resume`

export function MonitoringPage() {
  const { write, admin } = useCan('siem')
  const { read: assetsRead } = useCan('assets')
  const { navigate } = useRouter()
  const params = useSearchParams()
  const [panel, setPanel] = useState<'history' | 'setup' | null>(null)
  const client = useQueryClient()
  const filters: Filters = {
    run_id: Number(params.get('run_id')) || undefined,
    asset_id: assetsRead ? Number(params.get('asset_id')) || undefined : undefined,
    q: params.get('q') || undefined,
    kind: params.get('kind') || undefined,
    group_by: params.get('group_by') || undefined,
    offset: Number(params.get('offset')) || undefined,
  }
  function change(patch: Filters) {
    navigate(route + buildQuery({ ...filters, offset: undefined, ...patch }))
  }
  function select(id?: number) {
    setPanel(null)
    change({ run_id: id, asset_id: runs.find(item => item.id === id)?.demo ? undefined : filters.asset_id })
  }

  const settings = useQuery({
    queryKey: ['monitoring', 'settings'],
    queryFn: () => api.get<Settings>(base + '/settings'),
  })
  const history = useQuery({
    queryKey: ['monitoring', 'runs'],
    queryFn: () => api.get<{ items: Run[] }>(base + '/runs'),
    refetchInterval: query => query.state.data?.items.some(run => run.status === 'running') ? 2500 : 30000,
  })
  const action = useMutation({
    mutationFn: (path: Action) => api.post<{ job_id: number }>(base + '/' + path, {}),
    onSuccess: async (result, path) => {
      if (path === 'demo' || path === 'run') {
        setPanel(null)
        navigate(route + buildQuery({ run_id: result.job_id }))
      } else if (path.endsWith('/resume')) select(result.job_id)
      await client.invalidateQueries({ queryKey: ['monitoring'] })
    },
  })

  const config = settings.data?.config
  const connected = settings.data?.connected
  const configured = settings.data?.configured ?? (config && (config.all_sources || config.asset_ids.length > 0))
  const runs = history.data?.items ?? []
  const active = runs.find(item => item.status === 'running')
  const latest = runs.find(item => !item.demo)
  const success = runs.find(item => !item.demo && item.status === 'done' && item.windows === item.completed)
  const report = useReport({ ...filters, run_id: filters.run_id ?? success?.id, limit: pageSize }, !!filters.run_id || !history.isPending)
  const run = report.data?.run
  const busy = action.isPending || !!active
  const selected = filters.asset_id
  const currentAsset = run?.targets.find(asset => asset.id === selected)
  const hasFilters = !!(filters.q || filters.kind || selected)
  const stale = latest && (latest.status === 'failed' || latest.status === 'cancelled')
  const refresh = () => client.invalidateQueries({ queryKey: ['monitoring'] })

  return (
    <div className="min-h-0 flex-1 overflow-y-auto text-sm">
      <header className="flex flex-wrap items-center justify-between gap-2 border-b border-grid bg-surface px-4 py-3">
        <div>
          <Link className="text-xs underline md:hidden" to="/siem">К разделу SIEM</Link>
          <h1 className="text-lg font-semibold">Контроль сбора</h1>
          <p className="text-xs text-text-secondary">Источники событий и динамика EPS</p>
        </div>
        <div className="flex flex-wrap gap-2">
          <Button aria-label="Обновить отчёт" onClick={refresh}><RefreshCw size={15} aria-hidden /></Button>
          <Button aria-expanded={panel === 'history'} onClick={() => setPanel(panel === 'history' ? null : 'history')}>
            <History size={15} aria-hidden />История
          </Button>
          {admin && (
            <Button disabled={!settings.data || busy} aria-expanded={panel === 'setup'}
              onClick={() => setPanel(panel === 'setup' ? null : 'setup')}>
              <SlidersHorizontal size={15} aria-hidden />Настроить сбор
            </Button>
          )}
          {write && (
            <>
              <Button loading={action.isPending && action.variables === 'demo'} disabled={busy || panel === 'setup'}
                onClick={() => action.mutate('demo')}>
                <FlaskConical size={15} aria-hidden />Демо
              </Button>
              <Button variant="primary" loading={action.isPending && action.variables === 'run'}
                disabled={!configured || !connected || busy || panel === 'setup' || settings.isError || settings.isFetching}
                onClick={() => action.mutate('run')}>
                <Play size={15} aria-hidden />{config?.all_sources ? 'Запустить сбор всех источников' : 'Запустить сбор'}
              </Button>
            </>
          )}
        </div>
      </header>
      <div className="space-y-3 p-3 sm:p-4">
        {[settings.error, history.error, report.error, action.error].map((error, index) => error &&
          <Warning key={index} message={errorText(error, 'Не удалось обновить данные. Повторите попытку.')!} />)}
        {config && (
          <div className="flex flex-wrap gap-x-4 gap-y-1 text-xs text-text-secondary">
            <span>{connected ? 'Подключение настроено' : 'Подключение к SIEM не настроено'}</span>
            <span>{config.all_sources ? 'Все источники' : !configured ? 'Пилот не настроен' : assetsRead ? 'Пилот · активов ' + config.asset_ids.length : 'Пилот настроен'}</span>
            <span>{config.hours} ч · по {config.window_minutes} мин · отступ {config.delay_minutes} мин</span>
            <span>Последний успешный сбор · {success?.finished_at ? date(Date.parse(success.finished_at)) : 'нет в истории'}</span>
          </div>
        )}
        {panel === 'setup' && settings.data && admin && (
          <Setup settings={settings.data} canReadAssets={assetsRead} close={() => setPanel(null)} />
        )}
        {panel === 'history' && <HistoryList runs={runs} select={select} />}
        {active && active.id !== run?.id && (
          <div className="flex flex-wrap items-center gap-2 rounded border border-grid bg-surface p-2" role="status">
            <RunStatus run={active} /><Button onClick={() => select(active.id)}>Открыть {runLabel(active)}</Button>
          </div>
        )}
        {run && !run.demo && connected === false && <Warning message="SIEM не подключена. Показаны сохранённые данные за выбранный период." />}
        {stale && !run?.demo && latest.id !== run?.id && (
          <Warning message={'Последний запуск #' + latest.id + ' не завершён. ' + (latest.error || latest.problem || latest.message) +
            (run ? ' Показан сохранённый результат #' + run.id + '.' : '')} />
        )}
        {(runs.length > 0 || run) && (
          <div className="flex flex-wrap items-end gap-2">
            <div className="min-w-0 max-w-full">
              <Field label="Период и запуск">
                <select className={FIELD} value={filters.run_id ?? ''} onChange={event => select(Number(event.target.value) || undefined)}>
                  <option value="">Последний успешный сбор SIEM</option>
                  {run && !runs.some(item => item.id === run.id) && <option value={run.id}>{runLabel(run)}</option>}
                  {runs.map(item => <option key={item.id} value={item.id}>{runLabel(item)}</option>)}
                </select>
              </Field>
            </div>
            <Field label="Тип источника">
              <select className={FIELD} value={filters.kind || ''} onChange={event => change({ kind: event.target.value })}>
                <option value="">Все типы</option><option value="source">Внешние</option>
                <option value="internal">Внутренние SIEM</option><option value="unknown">Без идентификации</option>
              </select>
            </Field>
            <div className="min-w-0 grow basis-60"><Search key={filters.q} value={filters.q || ''} change={change} /></div>
            {hasFilters && <Button onClick={() => change({ asset_id: undefined, q: undefined, kind: undefined })}>Сбросить фильтры</Button>}
          </div>
        )}
        {selected != null && <p>Актив · {currentAsset ? nameOf(currentAsset) : '#' + selected}</p>}
        {report.isPending && <p role="status">Загружаем отчёт…</p>}
        {report.data && !run && (
          <section className="space-y-2 rounded border border-grid bg-surface p-5">
            <h2 className="font-semibold">Нет успешного сбора из SIEM</h2>
            <p>{configured ? 'После сбора здесь появятся источники и график EPS.' : 'Для первого сбора выберите активы пилота и проверьте план запросов.'}</p>
            {write && <p className="text-text-secondary">Кнопка «Демо» создаёт отдельный пример без обращения к SIEM. Данные пилота сохранятся.</p>}
            {runs.some(item => item.demo) && <Button onClick={() => select(runs.find(item => item.demo)?.id)}>Открыть последний демопример</Button>}
          </section>
        )}
        {run && report.data && (
          <>
            <section className="space-y-2 rounded border border-grid bg-surface p-3" aria-label="Результат сбора">
              {run.demo && <p role="status" className="rounded bg-row-selected p-2 font-semibold">ДЕМО · Тестовые данные без обращения к SIEM</p>}
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div>
                  <h2 className="font-semibold">{runLabel(run)}</h2>
                  <p className="text-xs text-text-secondary">
                    {run.all_sources ? 'Все источники' : 'Пилот'} · Запросов {run.requests} · Начало {date(Date.parse(run.started_at))}
                  </p>
                </div>
                <RunStatus run={run} />
                {write && run.status === 'running' && (
                  <Button variant="danger" disabled={action.isPending} onClick={() => action.mutate(`runs/${run.id}/cancel`)}>
                    <Square size={14} aria-hidden />Остановить
                  </Button>
                )}
                {write && (run.status === 'cancelled' || run.status === 'failed') && (
                  <Button disabled={busy || (!run.demo && !connected)} onClick={() => action.mutate(`runs/${run.id}/resume`)}>
                    <Play size={14} aria-hidden />Продолжить
                  </Button>
                )}
              </div>
              {run.status === 'running' && (
                <div role="status">
                  <progress aria-label="Ход сбора" className="w-full" value={run.progress} max={100} />
                  <p className="text-xs">{run.message}</p>
                </div>
              )}
              {(run.status !== 'done' || run.completed !== run.windows || run.problem) && (
                <Warning message={'Неполный период. Учитываются только проверенные окна. ' + (run.error || run.problem || '')} />
              )}
              {run.note && <p className="text-xs text-text-secondary">{run.note}</p>}
              {assetsRead && !run.demo && <Targets items={run.targets} select={id => change({ asset_id: id, kind: undefined, q: undefined })} />}
              <Queries plan={run} />
            </section>
            <Overview report={report.data} />
            <Registry report={report.data} filters={filters} change={change} />
          </>
        )}
      </div>
    </div>
  )
}
