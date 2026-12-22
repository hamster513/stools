import { useState } from 'react'
import { Button } from '@/components/ui/Button'
import type { DataComparison } from '../lib/structured'
import { downloadLocal } from '../lib/download'
import { CopyButton } from './CopyButton'

const labels = { same: 'Без изменений', added: 'Добавлено', removed: 'Удалено', changed: 'Изменено' }
const symbols = { same: ' ', added: '+', removed: '−', changed: '±' }
export function DiffResult({ result }: { result: DataComparison }) {
  const [showAll, setShowAll] = useState(false)
  const [page, setPage] = useState(0)
  const rows = result.lines,
    data = rows ? (showAll ? rows : rows.filter((r) => r.kind !== 'same')) : result.changes
  const report = JSON.stringify(rows ? rows.filter((r) => r.kind !== 'same') : result.changes, null, 2)
  const size = 200
  return (
    <section aria-label="Различия" className="min-w-0 space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h2 className="font-semibold" role="status">
          {result.total ? 'Различий · ' + result.total : 'Различий нет'}
        </h2>
        {rows && (
          <label className="flex items-center gap-2">
            <input
              type="checkbox"
              checked={showAll}
              onChange={(e) => {
                setShowAll(e.target.checked)
                setPage(0)
              }}
            />
            Показать совпадающие строки
          </label>
        )}
      </div>
      {result.coarse && (
        <p role="alert" className="text-kind-1">
          Слишком много изменений для точного выравнивания. Несопоставленный блок показан целиком как удаление
          и вставка.
        </p>
      )}
      {!rows && result.total > 0 && (
        <p className="text-xs text-text-secondary">
          Пути JSON Pointer. В отчёте первые {data.length} различий, до 500 символов на значение. Порядок
          ключей объекта не влияет на результат.
        </p>
      )}
      {!!data.length && (
        <div className="overflow-auto rounded border border-grid">
          <table className="w-full min-w-[400px] table-fixed text-left font-mono text-xs">
            <thead className="bg-surface">
              <tr>
                {!rows && <th className="w-1/4 p-2">Путь</th>}
                <th className="p-2">A · исходный</th>
                <th className="border-l border-grid p-2">B · новый</th>
              </tr>
            </thead>
            <tbody>
              {data.slice(page * size, (page + 1) * size).map((row, i) => (
                <tr key={i} className="border-t border-grid">
                  {'path' in row && <td className="break-all p-2">{row.path || 'Корень'}</td>}
                  {(['before', 'after'] as const).map((side) => {
                    const left = side === 'before'
                    const n = 'path' in row ? undefined : left ? row.a : row.b
                    const text = row[side]
                    const accent = text !== undefined && row.kind !== 'same'
                    return (
                      <td
                        key={side}
                        className={
                          'border-grid align-top ' +
                          (!left ? 'border-l ' : '') +
                          (accent ? (left ? 'bg-kind-1/10' : 'bg-kind-accepted/10') : '')
                        }
                      >
                        <div className="flex min-h-7 gap-2 p-1.5">
                          <span
                            className={
                              'shrink-0 select-none text-right ' +
                              (accent ? (left ? 'text-kind-1' : 'text-kind-accepted') : 'text-text-secondary')
                            }
                          >
                            {n}{' '}
                            <span title={labels[row.kind]}>
                              {text !== undefined ? symbols[row.kind] : ''}
                            </span>
                          </span>
                          <span className="min-w-0 whitespace-pre-wrap break-all">{text}</span>
                        </div>
                      </td>
                    )
                  })}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {data.length > size && (
        <div className="flex flex-wrap items-center gap-2">
          <Button disabled={!page} onClick={() => setPage(page - 1)}>
            Назад
          </Button>
          <span>
            Страница {page + 1} из {Math.ceil(data.length / size)}
          </span>
          <Button disabled={(page + 1) * size >= data.length} onClick={() => setPage(page + 1)}>
            Далее
          </Button>
        </div>
      )}
      {!!result.total && (
        <div className="flex flex-wrap gap-2">
          <CopyButton text={report} label="Скопировать отчёт" />
          <Button onClick={() => downloadLocal('differences.json', report)}>Скачать отчёт</Button>
        </div>
      )}
    </section>
  )
}
