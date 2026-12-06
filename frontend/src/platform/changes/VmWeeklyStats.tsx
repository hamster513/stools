import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { api } from '@/api/client'
import { FIELD, Field } from '@/components/ui/Field'

const families = {
  all: 'Все ОС', windows: 'Windows', linux: 'Linux', macos: 'macOS',
  other: 'Прочие ОС', unknown: 'ОС не определена',
} as const
const metrics = { unique_cves: 'Уникальные CVE', findings: 'Находки' } as const
const sources = { vm: 'VM', sbom: 'SBOM', 'vm+sbom': 'VM и SBOM' } as const
type Family = keyof typeof families
type Metric = keyof typeof metrics
interface Week {
  week_start: string
  measured_at: string | null
  source_at: string | null
  coverage: keyof typeof sources | null
  counts: Record<Family, Record<Metric, number>> | null
}
interface WeeklyStats { since: string; until: string; weeks: Week[] }

const day = new Intl.DateTimeFormat('ru-RU', { dateStyle: 'short', timeZone: 'UTC' })
const moment = new Intl.DateTimeFormat('ru-RU', { dateStyle: 'short', timeStyle: 'short', timeZone: 'UTC' })
const number = new Intl.NumberFormat('ru-RU')
const signed = new Intl.NumberFormat('ru-RU', { signDisplay: 'exceptZero' })
const fieldClass = FIELD + ' min-h-11'

function comparable(before: Week | undefined, after: Week) {
  return !!before?.counts && !!after.counts && !!after.coverage && before.coverage === after.coverage
}

function WeeklyChart({ weeks }: { weeks: Week[] }) {
  const [family, setFamily] = useState<Family>('all')
  const [metric, setMetric] = useState<Metric>('unique_cves')
  const values = weeks.map(week => week.counts?.[family][metric])
  const measured = values.filter(v => v !== undefined)
  const max = Math.max(1, ...measured)
  const x = (i: number) => weeks.length === 1 ? '50%' : (2 + i / (weeks.length - 1) * 96) + '%'
  const y = (v: number) => 136 - v / max * 128

  return <figure className="min-w-0 space-y-3 rounded border border-grid bg-surface p-3 sm:p-4">
    <figcaption className="font-semibold">Динамика по неделям</figcaption>
    <div className="grid max-w-2xl gap-3 sm:grid-cols-2">
      <Field label="Семейство ОС на графике"><select className={fieldClass} value={family} onChange={e => setFamily(e.target.value as Family)}>
        {Object.entries(families).map(([key, name]) => <option key={key} value={key}>{name}</option>)}
      </select></Field>
      <Field label="Показатель на графике"><select className={fieldClass} value={metric} onChange={e => setMetric(e.target.value as Metric)}>
        {Object.entries(metrics).map(([key, name]) => <option key={key} value={key}>{name}</option>)}
      </select></Field>
    </div>
    <p className="text-sm">{families[family]} · {metrics[metric]} <span className="text-text-secondary">· Недель с замером: {measured.length} из {weeks.length}</span></p>
    <div className="grid grid-cols-[auto_minmax(0,1fr)] gap-x-2 text-xs tabular-nums text-text-secondary">
      <div aria-hidden="true" className="flex h-[144px] flex-col justify-between text-right"><span>{number.format(max)}</span><span>0</span></div>
      <svg width="100%" height="164" role="img" aria-label={`Недельная динамика: ${families[family]}, ${metrics[metric]}`}>
        <desc>{weeks.map((week, i) => day.format(new Date(week.week_start)) + ' — ' + (values[i] == null ? 'нет замера' : number.format(values[i]))).join('. ')}</desc>
        {[8, 72, 136].map(tick => <line key={tick} x1="2%" x2="98%" y1={tick} y2={tick} className="stroke-grid" />)}
        {weeks.map((week, i) => {
          const value = values[i], previous = values[i - 1]
          if (value == null) return <text key={week.week_start} x={x(i)} y="158" textAnchor="middle" className="fill-text-secondary">×</text>
          return <g key={week.week_start}>
            <title>{day.format(new Date(week.week_start))} · {number.format(value)}</title>
            {previous != null && comparable(weeks[i - 1], week) && <line x1={x(i - 1)} y1={y(previous)} x2={x(i)} y2={y(value)} className="stroke-primary" strokeWidth="2" />}
            <circle cx={x(i)} cy={y(value)} r="3.5" className="fill-primary" />
          </g>
        })}
      </svg>
      <div aria-hidden="true" className="col-start-2 flex justify-between">
        <span>{day.format(new Date(weeks[0].week_start))}</span>
        {weeks.length > 1 && <span>{day.format(new Date(weeks[weeks.length - 1].week_start))}</span>}
      </div>
    </div>
    <p className="text-xs text-text-secondary">× — неделя без замера. Линия соединяет соседние недели с одинаковым охватом источников.</p>
  </figure>
}

function Observation({ label, week }: { label: string; week?: Week }) {
  return <div className="rounded border border-grid p-3 text-sm">
    <h4 className="font-semibold">{label}{week && <> · неделя с {day.format(new Date(week.week_start))}</>}</h4>
    {week?.counts ? <dl className="mt-1 text-text-secondary">
      <div><dt className="inline">Замер</dt>{' '}<dd className="inline">{week.measured_at ? moment.format(new Date(week.measured_at)) + ' UTC' : '—'}</dd></div>
      <div><dt className="inline">Исходные данные от</dt>{' '}<dd className="inline">{week.source_at ? moment.format(new Date(week.source_at)) + ' UTC' : '—'}</dd></div>
      <div><dt className="inline">Охват</dt>{' · '}<dd className="inline">{week.coverage ? sources[week.coverage] : 'неизвестен'}</dd></div>
    </dl> : <p className="mt-1 text-text-secondary">{week ? 'Замера нет' : 'Предыдущая неделя за пределами периода'}</p>}
  </div>
}

function WeekComparison({ weeks }: { weeks: Week[] }) {
  const [selection, setSelection] = useState('')
  const selected = weeks.findIndex(w => w.week_start === selection)
  const index = selected >= 0 ? selected : weeks.length - 1
  const after = weeks[index], before = weeks[index - 1]
  const canCompare = comparable(before, after)
  let note
  if (!after.counts) note = 'За выбранную неделю замера нет.'
  else if (!before?.counts) note = weeks.slice(0, index).some(w => w.counts)
    ? 'За предыдущую неделю замера нет. Разницу вычислить нельзя.'
    : 'Первый замер за показанный период. Предыдущего значения для сравнения нет.'
  else if (!canCompare) note = 'Охват источников различается или неизвестен. Разница не рассчитана.'

  return <section className="min-w-0 space-y-3" aria-labelledby="vm-comparison">
    <h3 id="vm-comparison" className="font-semibold">Сравнение с предыдущей неделей</h3>
    <div className="max-w-sm"><Field label="Неделя для сравнения"><select className={fieldClass} value={after.week_start} onChange={e => setSelection(e.target.value)}>
      {[...weeks].reverse().map(week => <option key={week.week_start} value={week.week_start}>С {day.format(new Date(week.week_start))}{!week.counts && ' · нет замера'}</option>)}
    </select></Field></div>
    <div className="grid gap-2 sm:grid-cols-2"><Observation label="Было" week={before} /><Observation label="Стало" week={after} /></div>
    {note && <p role="status" className="text-sm text-text-secondary">{note}</p>}
    <div className="grid gap-4 xl:grid-cols-2">
      {(Object.keys(metrics) as Metric[]).map(metric => <div key={metric} className="min-w-0 overflow-x-auto rounded border border-grid">
        <table className="w-full text-right text-sm tabular-nums">
          <caption className="bg-surface p-2 text-left font-semibold">{metrics[metric]}</caption>
          <thead className="text-xs text-text-secondary"><tr>
            <th scope="col" className="p-2 text-left">Семейство ОС</th>
            {['Было', 'Стало', 'Разница'].map(label => <th scope="col" key={label} className="p-2">{label}</th>)}
          </tr></thead>
          <tbody>{(Object.keys(families) as Family[]).map(family => {
            const was = before?.counts?.[family][metric], now = after.counts?.[family][metric]
            return <tr key={family} className={'border-t border-grid' + (family === 'all' ? ' bg-surface font-semibold' : '')}>
              <th scope="row" className="p-2 text-left font-medium">{families[family]}</th>
              <td className="p-2">{was == null ? '—' : number.format(was)}</td>
              <td className="p-2">{now == null ? '—' : number.format(now)}</td>
              <td className="p-2">{canCompare && was != null && now != null ? signed.format(now - was) : '—'}</td>
            </tr>
          })}</tbody>
        </table>
      </div>)}
    </div>
    <p className="text-xs text-text-secondary">В общем итоге уникальных CVE каждая уязвимость учтена один раз, даже если затронула несколько семейств ОС.</p>
  </section>
}

export function VmWeeklyStats({ login }: { login: string }) {
  const { data, isPending, error } = useQuery({
    queryKey: ['vm-weekly-stats', login],
    queryFn: () => api.get<WeeklyStats>('/api/vm/weekly-stats'),
  })
  return <section className="space-y-4" aria-labelledby="vm-weekly-heading">
    <div><h2 id="vm-weekly-heading" className="text-lg font-semibold">Уязвимости VM по ОС</h2>
      <p className="mt-1 text-sm text-text-secondary">Последние 90 календарных дней{data && <> · {day.format(new Date(data.since))} — {day.format(new Date(data.until))}</>}. Неделя начинается в понедельник по UTC. Каждая находка — пара «хост и CVE».</p>
    </div>
    {isPending && <p role="status">Загрузка недельных замеров…</p>}
    {error && <p role="alert">{error.message}</p>}
    {data && (data.weeks.length ? <><WeeklyChart weeks={data.weeks} /><WeekComparison weeks={data.weeks} /></> : <p>За выбранный период замеров нет.</p>)}
  </section>
}
