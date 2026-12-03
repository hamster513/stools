import { useState } from 'react'
import { ArrowLeft, Download, FileText } from 'lucide-react'
import { downloadLocal } from '@/modules/toolbox/lib/download'
import { reportCsv } from '../lib/matrixExport'
import {
  coverageLabels, exposureText, layerText, reportDetails, reportTotals, selectionText, techniqueName, type MatrixView,
} from '../lib/matrixView'

const action = 'inline-flex min-h-9 items-center gap-2 rounded border border-grid bg-surface px-3 text-sm text-text hover:border-primary focus-visible:ring-2 focus-visible:ring-focus-ring disabled:opacity-60'

export function CoverageReport({ view, at, onBack }: { view: MatrixView; at: Date; onBack: () => void }) {
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const date = at.toLocaleString('ru-RU', { dateStyle: 'medium', timeStyle: 'short' })
  const filename = 'stools-attack-coverage-' + at.toISOString().slice(0, 10)
  const totals = reportTotals(view)
  const columns = view.columns.filter(c => c.visible.length)
  const details = reportDetails(view)
  async function pdf() {
    setBusy(true)
    setError('')
    try {
      const { saveReportPdf } = await import('../lib/reportPdf')
      await saveReportPdf(view, date, filename + '.pdf')
    } catch {
      setError('Не удалось сформировать PDF. Повторите выгрузку.')
    } finally { setBusy(false) }
  }
  return <article className="h-full overflow-y-auto p-4 text-text md:p-7">
    <div className="mx-auto max-w-6xl space-y-6">
      <nav className="flex flex-wrap items-center justify-between gap-3" aria-label="Действия отчёта">
        <button type="button" className={action} onClick={onBack}><ArrowLeft size={15} /> К матрице</button>
        <div className="flex gap-2">
          <button type="button" className={action} onClick={() => downloadLocal(filename + '.csv', reportCsv(view, date), 'text/csv;charset=utf-8')}><Download size={15} /> CSV</button>
          <button type="button" className={action} disabled={busy} onClick={() => void pdf()}><FileText size={15} />{busy ? 'Формируется PDF…' : 'Скачать PDF'}</button>
        </div>
      </nav>
      {error && <p role="alert" className="text-sm text-risk-high">{error}</p>}
      <header className="rounded-lg border border-grid bg-surface p-5 md:p-7">
        <div className="flex flex-wrap items-baseline justify-between gap-2 text-xs text-text-secondary">
          <span className="font-mono">Enterprise ATT&CK {view.version}</span><time dateTime={at.toISOString()}>{date}</time>
        </div>
        <h1 className="mb-3 mt-4 text-3xl font-semibold tracking-tight">Отчёт о покрытии ATT&CK</h1>
        <p className="text-sm text-text-secondary">Слои · {layerText(view)}</p>
        <p className="mt-1 text-sm text-text-secondary">Выборка · {selectionText(view)}</p>
        <dl className="mt-6 grid grid-cols-2 gap-4 border-t border-grid pt-5 md:grid-cols-4">
          {([
            ['Техник в выборке', view.visible.length, 'text-text'],
            ['Закрыты', totals.confirmed, 'text-attack-confirmed'],
            ['Требуют подтверждения', totals.suggested, 'text-attack-suggested'],
            ['Без покрытия', totals.uncovered, 'text-risk-high'],
          ] as const).map(([label, count, color], i) => <div key={label}>
            <dt className="text-xs text-text-secondary">{label}</dt>
            <dd className={'mt-1 font-mono text-3xl font-semibold ' + color}>{i && !view.coverageOn ? '—' : count}</dd>
          </div>)}
        </dl>
      </header>
      {!view.coverageOn && <p role="status" className="rounded border border-grid p-3 text-sm">Включите доступный слой покрытия в матрице, чтобы оценить техники.</p>}
      {!columns.length ? <p className="text-sm text-text-secondary">По выбранным фильтрам техник нет.</p> : <>
        <section>
          <h2 className="text-xl font-semibold">Покрытие тактик</h2>
          <p className="my-2 text-sm text-text-secondary">Статус учитывает все техники тактики в выбранных слоях. Столбец «В выборке» учитывает фильтры.</p>
          <div className="overflow-x-auto rounded border border-grid"><table className="w-full text-left text-sm">
            <thead className="bg-surface text-xs text-text-secondary"><tr>{['Тактика', 'Статус', 'Подтверждено', 'В выборке'].map(t => <th key={t} className="p-3">{t}</th>)}</tr></thead>
            <tbody>{columns.map(c => <tr key={c.tactic.shortname} className="border-t border-grid">
              <th className="px-3 py-2 font-medium first-letter:uppercase">{c.name}</th>
              <td className="p-2">{c.state}</td><td className="min-w-32 p-2">
                {view.coverageOn ? <><div className="font-mono text-xs">{c.confirmed} / {c.all.length}</div>
                  <div aria-hidden className="mt-1 flex h-1 w-24 overflow-hidden rounded bg-grid">
                    <div className="bg-attack-confirmed" style={{ width: `${100 * c.confirmed / c.all.length}%` }} />
                    <div className="bg-attack-suggested" style={{ width: `${100 * c.suggested / c.all.length}%` }} />
                  </div></> : '—'}
              </td><td className="p-2 font-mono">{c.visible.length}</td>
            </tr>)}</tbody>
          </table></div>
        </section>
        {view.coverageOn && <section className="pb-6">
          <h2 className="text-xl font-semibold">Техники для разбора</h2>
          <p className="my-2 text-sm text-text-secondary">{details.length
            ? `Без покрытия и с экспозицией по выбранным слоям — ${totals.gaps} уникальных техник.`
            : 'По выбранным фильтрам нет техник без покрытия или с ожидающей подтверждения привязкой.'}</p>
          {!!details.length && <div className="overflow-x-auto rounded border border-grid"><table className="w-full text-left text-sm">
            <thead className="bg-surface text-xs text-text-secondary"><tr>{['Тактика', 'Техника', 'Статус', 'Экспозиция'].map(t => <th key={t} className="p-3">{t}</th>)}</tr></thead>
            <tbody>{details.map(({ column, row }) => <tr key={column.tactic.shortname + row.cell.technique_id} className="border-t border-grid">
              <td className="p-3 align-top text-text-secondary">{column.name}</td>
              <td className="p-3"><span className="mr-2 font-mono text-xs text-text-secondary">{row.cell.technique_id}</span>{techniqueName(row)}</td>
              <td className={row.status === 'suggested' ? 'p-3 text-attack-suggested' : 'p-3'}>{coverageLabels[row.status]}</td>
              <td className="p-3">{exposureText(row) || '—'}</td>
            </tr>)}</tbody>
          </table></div>}
        </section>}
      </>}
    </div>
  </article>
}
