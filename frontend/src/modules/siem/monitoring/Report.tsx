import { useId, useState } from 'react'
import { AlertTriangle, ChevronDown, ChevronRight, Unlink } from 'lucide-react'
import { Bar, BarChart, CartesianGrid, ReferenceArea, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts'
import { errorText } from '@/api/client'
import { Button } from '@/components/ui/Button'
import { Field, FIELD } from '@/components/ui/Field'
import { useCan } from '@/lib/can'
import { Link } from '@/lib/router'
import { date, nameOf, number, pageSize, time, useReport, type Filters, type Report, type Row } from './api'

const matches: Record<string, string> = {
  uuid: 'Совпал UUID', fqdn: 'Совпал FQDN', ip: 'Совпал IP', ambiguous: 'Несколько кандидатов',
  conflict: 'Признаки расходятся', unmatched: 'Нет соответствия', stale: 'Данные устарели',
  internal: 'Внутренний источник SIEM', unknown: 'Без идентификации', mixed: 'Разные привязки',
}

function Chart({ series }: Pick<Report, 'series'>) {
  const hatch = useId()
  const gaps = series.filter(point => point.eps == null).length
  if (!series.length) return null
  return (
    <figure className="min-w-0 space-y-2">
      <figcaption className="flex flex-wrap items-center justify-between gap-1">
        <span className="font-semibold">EPS по окнам</span>
        <span className="text-xs text-text-secondary">Оценка по хранилищу · Время местное</span>
      </figcaption>
      {gaps > 0 && (
        <p className="flex items-center gap-2 text-xs"><AlertTriangle size={15} aria-hidden />
          Пропуски отмечены штриховкой ({gaps}). Среднее за весь период недоступно.
        </p>
      )}
      <div className="h-40 min-w-0 text-xs">
        <ResponsiveContainer width="100%" height="100%">
          <BarChart data={series} margin={{ top: 5, right: 4, bottom: 0, left: 0 }}>
            <defs>
              <pattern id={hatch} width={8} height={8} patternUnits="userSpaceOnUse" patternTransform="rotate(45)">
                <rect width={2} height={8} fill="var(--color-text-secondary)" />
              </pattern>
            </defs>
            {series.filter(point => point.eps == null).map(point =>
              <ReferenceArea key={point.ts} x1={point.ts} x2={point.ts} fill={'url(#' + hatch + ')'} fillOpacity={0.45} />)}
            <CartesianGrid vertical={false} stroke="var(--color-grid)" />
            <XAxis dataKey="ts" tickFormatter={value => time(value * 1000)} minTickGap={24} stroke="var(--color-text-secondary)" />
            <YAxis tickFormatter={number} width={66} stroke="var(--color-text-secondary)" />
            <Tooltip filterNull={false} cursor={{ fill: 'var(--color-row-hover)' }} content={({ active, payload }) => {
              const point = payload?.[0]?.payload as Report['series'][number] | undefined
              return active && point && (
                <div className="rounded border border-border bg-surface p-2 text-xs text-text">
                  <div>{date(point.ts * 1000)}</div>
                  {point.eps == null ? 'Пропуск' : number(point.eps) + ' EPS · Событий ' + number(point.count)}
                </div>
              )
            }} />
            <Bar dataKey="eps" fill="var(--color-primary)" maxBarSize={54} isAnimationActive={false} />
          </BarChart>
        </ResponsiveContainer>
      </div>
      <details className="text-xs">
        <summary className="cursor-pointer text-text-secondary">Значения по окнам</summary>
        <div className="mt-1 max-h-40 overflow-auto">
          <table className="w-full text-right tabular-nums">
            <thead className="sticky top-0 bg-surface"><tr><th className="text-left">Начало окна</th><th>События</th><th>EPS</th></tr></thead>
            <tbody>{series.map(point => (
              <tr className="border-t border-grid" key={point.ts}>
                <td className="py-1 text-left">{date(point.ts * 1000)}</td>
                <td>{number(point.count)}</td><td>{point.eps == null ? 'Пропуск' : number(point.eps)}</td>
              </tr>
            ))}</tbody>
          </table>
        </div>
      </details>
    </figure>
  )
}

export function Overview({ report }: { report: Report }) {
  const { summary, missing, run } = report
  const { read } = useCan('assets')
  const complete = run?.status === 'done' && run.completed === run.windows
  const metrics = [
    ['События', number(summary.events)],
    ['Средний EPS', number(complete ? summary.eps : null)],
    ['Пиковый EPS', number(complete ? summary.peak : null)],
    ['Устройства', number(summary.devices)],
    ['Источники', number(summary.sources)],
    ...(read ? [['Без привязки', number(summary.unmatched)]] : []),
  ]
  return (
    <section className="min-w-0 space-y-3 rounded border border-grid bg-surface p-3" aria-label="Обзор">
      <dl className="grid grid-cols-2 gap-3 sm:grid-cols-3 xl:grid-cols-6">
        {metrics.map(([label, value]) => (
          <div key={label}>
            <dt className="text-xs text-text-secondary">{label}</dt>
            <dd className="text-lg font-semibold tabular-nums">{value}</dd>
          </div>
        ))}
      </dl>
      <div className="flex flex-wrap gap-x-4 gap-y-1 border-t border-grid pt-2 text-xs">
        <span>Внутренние события · {number(summary.internal)}</span>
        <span>События без идентификации · {number(summary.unknown)}</span>
        {read && !run?.all_sources && <span>Весь пилот · активы с событиями  {summary.observed} из {summary.expected}</span>}
      </div>
      {read && missing.length > 0 && (
        <details>
          <summary className="cursor-pointer text-sm font-medium">
            {complete ? 'Активы без событий' : 'Пока нет подтверждённых событий'} · {missing.length}
          </summary>
          <ul className="mt-1 max-h-36 overflow-auto text-xs">
            {missing.map(asset => (
              <li key={asset.id} className="break-all py-1">
                {run?.demo ? nameOf(asset) : <Link className="underline" to={'/assets/list?asset=' + asset.id}>{nameOf(asset)}</Link>}
                {' · '}{asset.ip || 'IP неизвестен'} · {asset.uuid || 'UUID неизвестен'}
              </li>
            ))}
          </ul>
        </details>
      )}
      <Chart series={report.series} />
    </section>
  )
}

function Details({ row, runId, demo, filters }: { row: Row; runId: number; demo: boolean; filters: Filters }) {
  const { read } = useCan('assets')
  const detail = useReport({ ...filters, offset: undefined, limit: 1, run_id: runId, source_key: row.key })
  return (
    <div className="space-y-3 border-y border-grid bg-app-bg p-3 text-left text-sm">
      <dl className="grid gap-3 text-xs sm:grid-cols-2 xl:grid-cols-4">
        <div><dt className="text-text-secondary">Источник</dt><dd className="break-all">{row.host || '—'} · {row.ip || '—'}</dd></div>
        <div><dt className="text-text-secondary">UUID источника</dt><dd className="break-all">{row.uuid || '—'}</dd></div>
        <div><dt className="text-text-secondary">Первое событие</dt><dd>{date(row.first_ms)}</dd></div>
        <div><dt className="text-text-secondary">Последнее событие</dt><dd>{date(row.last_ms)}</dd></div>
      </dl>
      {read && <p className="flex flex-wrap items-center gap-2">
        {!row.asset_id && <Unlink size={14} aria-hidden />}
        {matches[row.match] || 'Привязка неизвестна'}
        {row.asset_id != null && !demo && <Link className="underline" to={'/assets/list?asset=' + row.asset_id}>Открыть актив #{row.asset_id}</Link>}
      </p>}
      {detail.isPending && <p role="status">Загружаем динамику…</p>}
      {detail.error && <p role="alert">{errorText(detail.error, 'Не удалось загрузить динамику')}</p>}
      {detail.data && <Chart series={detail.data.series} />}
    </div>
  )
}

function RecordRow({ row, report, filters }: { row: Row; report: Report; filters: Filters }) {
  const group = filters.group_by || 'source'
  const [open, setOpen] = useState(false)
  const { read } = useCan('assets')
  const title = group === 'product' ? row.product || 'Без продукта' : row.host || row.ip || row.uuid || (row.kind === 'internal' ? 'SIEM' : 'Без идентификации')
  const subtitle = group === 'product' ? row.vendor : [row.host && row.ip, row.vendor, row.product, row.subsystem].filter(Boolean).join(' · ')
  const run = report.run!
  const complete = run.status === 'done' && run.completed === run.windows
  const Icon = open ? ChevronDown : ChevronRight
  return (
    <>
      <tr className="border-t border-grid hover:bg-row-hover">
        <th scope="row" className="sticky left-0 min-w-40 bg-surface py-2 text-left font-normal">
            <button type="button" className="flex w-full cursor-pointer items-start gap-1.5 rounded px-2 text-left hover:underline focus-visible:ring-2 focus-visible:ring-focus-ring"
              aria-expanded={open} onClick={() => setOpen(!open)}>
              <Icon size={15} className="shrink-0" aria-hidden />
              <span className="break-all"><strong>{title}</strong>
                <span className="block text-text-secondary">{subtitle}</span>
                {read && matches[row.match] && (
                  <span className="flex items-center gap-1 text-text-secondary">
                    {row.asset_id == null && !run.demo && row.kind === 'source' && <Unlink size={12} aria-hidden />}
                    {matches[row.match]}
                  </span>
                )}
              </span>
            </button>
        </th>
        <td>{number(row.count)}</td><td>{number(complete ? row.eps : null)}</td><td>{number(complete ? row.peak : null)}</td>
        <td>{row.share == null ? '—' : number(row.share) + '%'}</td>
        <td>{date(row.first_ms)}</td><td>{date(row.last_ms)}</td>
      </tr>
      {open && <tr><td colSpan={7}><Details row={row} runId={run.id} demo={run.demo} filters={filters} /></td></tr>}
    </>
  )
}

export function Registry({ report, filters, change }: { report: Report; filters: Filters; change: (patch: Filters) => void }) {
  const offset = filters.offset || 0
  const group = filters.group_by || 'source'
  return (
    <section aria-label="Реестр источников" className="min-w-0 space-y-2 rounded border border-grid bg-surface p-3">
      <div className="flex flex-wrap items-end justify-between gap-2">
        <h2 className="py-1 font-semibold">Реестр · {number(report.total)}</h2>
        <Field label="Группировка">
          <select className={FIELD} value={group} onChange={event => change({ group_by: event.target.value })}>
            <option value="source">Источники и подсистемы</option><option value="device">Устройства</option><option value="product">Продукты</option>
          </select>
        </Field>
      </div>
      {report.items.length === 0 ? <p className="py-2 text-text-secondary">За выбранный период и с этими фильтрами источников нет.</p> : (
        <div className="max-h-[65vh] overflow-auto">
          <table className="w-full text-right text-xs tabular-nums [&_td]:px-2 [&_th]:py-2">
            <thead className="sticky top-0 z-10 bg-surface text-text-secondary">
              <tr><th className="sticky left-0 bg-surface text-left">{group === 'product' ? 'Продукт' : group === 'device' ? 'Устройство' : 'Источник'}</th>
                {['События', 'Средний EPS', 'Пик EPS', 'Доля', 'Первое событие', 'Последнее событие'].map(title =>
                  <th key={title} className="px-2 whitespace-nowrap">{title}</th>)}
              </tr>
            </thead>
            <tbody>
              {report.items.map(row => <RecordRow key={group + row.key} filters={filters} row={row} report={report} />)}
            </tbody>
          </table>
        </div>
      )}
      {(offset > 0 || report.total > pageSize) && (
        <div className="flex flex-wrap items-center justify-end gap-2">
          <Button disabled={!offset} onClick={() => change({ offset: Math.max(0, offset - pageSize) })}>Назад</Button>
          <span className="text-xs">{offset + 1}–{offset + report.items.length} из {report.total}</span>
          <Button disabled={offset + pageSize >= report.total} onClick={() => change({ offset: offset + pageSize })}>Далее</Button>
        </div>
      )}
    </section>
  )
}
