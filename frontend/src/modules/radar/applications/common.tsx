import { Link } from '@/lib/router'
import { ApiRequestError } from '@/api/client'
import { useCan } from '@/lib/can'
import { when } from '../external-domains/model'
import { url, type AppRef, type Origin, type Score } from './model'
import { useDetail } from './api'

const levels: Record<string, string> = { low: 'Низкий', medium: 'Средний', high: 'Высокий', critical: 'Критический', info: 'Информационный' }
const tones: Record<string, string> = { critical: 'text-kind-1', high: 'text-kind-2', medium: 'text-text', low: 'text-text-secondary' }

export function Severity({ level }: { level: string | null }) {
  if (!level || !Object.hasOwn(levels, level)) return <span className="text-text-secondary">Не оценено</span>
  return <span className={tones[level] || 'text-text-secondary'}>{levels[level]}</span>
}

export function ReportLink({ origin }: { origin: Origin }) {
  if (!origin.report_id || !origin.source_domain) return null
  const params = new URLSearchParams({ domain: origin.source_domain, tab: 'history', report: String(origin.report_id) })
  return <Link to={'/radar/domains?' + params} className="text-xs text-primary hover:underline">
    Отчёт №{origin.report_id} · {origin.source_domain} · {when(origin.scanned_at)}
  </Link>
}

export function AppLinks({ apps }: { apps: AppRef[] }) {
  if (!apps.length) return <span className="text-text-secondary">Без приложения</span>
  return <ul className="space-y-1">
    {apps.map(app => <li key={app.id} className="break-words">
      <Link to={url({ app: app.id })} className="text-primary hover:underline">{app.name}</Link>
      <span className="block text-xs text-text-secondary">{app.owner || 'Владелец не указан'}{app.department && ' · ' + app.department}</span>
    </li>)}
  </ul>
}

export function ScoreDetails({ data }: { data: Score & { at: string | null } }) {
  if (!data.at) return <p className="text-xs text-text-secondary">Пока нет расчёта. Проверьте очередь в разделе «Приложения».</p>
  return <div className="grid gap-3 sm:grid-cols-2">
    <div>
      <h3 className="font-medium">Риск · <Severity level={data.risk} /></h3>
      <ul className="mt-1 list-disc space-y-0.5 pl-4 text-xs text-text-secondary">
        {data.factors.map((s, i) => <li key={i}>{s}</li>)}
      </ul>
    </div>
    <div>
      <h3 className="font-medium">Полнота доступных данных · {data.completeness}%</h3>
      {!!data.missing.length && <div className="mt-1 text-xs text-text-secondary">Пробелы в данных
        <ul className="list-disc space-y-0.5 pl-4">{data.missing.map((s, i) => <li key={i}>{s}</li>)}</ul>
      </div>}
    </div>
  </div>
}

export function DomainApplications({ name }: { name: string }) {
  const { write } = useCan('radar')
  const { data, isPending, error } = useDetail(null, name)
  return <section className="space-y-2 border-b border-grid pb-3">
    <div className="flex flex-wrap items-baseline gap-3">
      <Link className="font-semibold text-primary hover:underline" to={url({ view: 'domains', domain: name })}>Досье домена</Link>
      {data && <span className="text-xs text-text-secondary">{when(data.at)} · Замечания · {data.issues_count}</span>}
    </div>
    {isPending && <p role="status">Загрузка приложений…</p>}
    {error && (error instanceof ApiRequestError && error.status === 404
      ? <p className="text-xs text-text-secondary">Домен ещё не вошёл в расчёт приложений. Проверьте очередь пересчёта.</p>
      : <p role="alert" className="text-xs text-danger">{error.message}</p>)}
    {data && <><ScoreDetails data={data} /><AppLinks apps={data.apps} /></>}
    {write && <div className="flex flex-wrap gap-3 text-xs">
      <Link className="text-primary hover:underline" to={url({ create: name })}>Создать приложение для домена</Link>
      <Link className="text-primary hover:underline" to={url({ bind: name })}>Привязать к существующему</Link>
    </div>}
  </section>
}
