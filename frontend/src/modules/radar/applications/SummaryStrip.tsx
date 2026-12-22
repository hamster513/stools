import { ChevronRight, RefreshCw } from 'lucide-react'
import { Link } from '@/lib/router'
import { useCan } from '@/lib/can'
import { Button } from '@/components/ui/Button'
import { day, when } from '../external-domains/model'
import { metricUrl, ROOT, url, type Summary } from './model'
import { useSummary } from './api'

function Trend({ trend }: Pick<Summary, 'trend'>) {
  const max = Math.max(1, ...trend.map(row => row.count))
  return <details>
    <summary className="cursor-pointer rounded py-1 text-primary">Динамика устаревших компонентов</summary>
    <div className="mt-1 max-h-44 max-w-lg space-y-1 overflow-y-auto" tabIndex={0} role="region" aria-label="По датам расчёта">
      {trend.map(({ date, count }) => <div key={date} className="flex items-center gap-2 tabular-nums">
        <time dateTime={date}>{day(date + 'T12:00:00')}</time>
        <div className="h-2 flex-1 overflow-hidden rounded bg-row-selected" aria-hidden="true">
          <div className="h-full bg-primary" style={{ width: count * 100 / max + '%' }} />
        </div>
        <span className="min-w-8 text-right">{count}</span>
      </div>)}
    </div>
  </details>
}

export function SummaryStrip() {
  const { summary, refresh } = useSummary()
  const { write } = useCan('radar')
  const vm = useCan('vm').read && summary.data?.can_vm
  const data = summary.data
  return <section aria-label="Сводка внешнего периметра" className="space-y-2 border-y border-grid py-2 text-xs">
    <div className="flex flex-wrap items-center gap-x-4 gap-y-1">
      <Link to={ROOT} className="inline-flex items-center gap-1 font-semibold text-primary hover:underline">
        Внешние приложения <ChevronRight size={14} aria-hidden />
      </Link>
      <Link to={url({ view: 'issues' })} className="text-primary hover:underline">Замечания</Link>
      {vm && <Link to={url({ view: 'threats' })} className="text-primary hover:underline">Влияние угроз</Link>}
      <span className="text-text-secondary">{summary.isPending ? 'Загрузка сводки…' : data?.at ? 'Расчёт от ' + when(data.at) : data ? 'Ожидается первый расчёт' : ''}</span>
      {write && <Button variant="ghost" className="ml-auto px-1 text-xs" loading={refresh.isPending} onClick={() => refresh.mutate()}>
        <RefreshCw size={13} aria-hidden /> Пересчитать
      </Button>}
    </div>
    {refresh.data && <p role="status">{refresh.data.message} <Link to="/settings/schedules" className="text-primary underline">Очередь{refresh.data.run_id ? ' · №' + refresh.data.run_id : ''}</Link></p>}
    {refresh.error && <p role="alert" className="text-danger">{refresh.error.message}</p>}
    {summary.error && <p role="alert" className="text-danger">{summary.error.message} <Button onClick={() => summary.refetch()}>Повторить</Button></p>}
    {data && <div className="flex flex-wrap gap-px overflow-hidden rounded border border-grid bg-grid">
      {data.metrics.filter(m => vm || m.view !== 'threats').map(metric => <Link
        key={metric.view + ':' + metric.filter} to={metricUrl(metric)}
        className="group flex flex-[1_1_150px] items-center justify-between gap-2 bg-surface px-3 py-2 hover:bg-row-hover focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-focus-ring">
        <span>{metric.label}</span>
        <span className="text-lg font-semibold tabular-nums text-primary group-hover:underline">{metric.count}</span>
      </Link>)}
    </div>}
    {!!data?.trend.length && <Trend trend={data.trend} />}
  </section>
}
