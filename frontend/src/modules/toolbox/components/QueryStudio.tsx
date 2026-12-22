import { useState } from 'react'
import { Plus, Trash2 } from 'lucide-react'
import { Button } from '@/components/ui/Button'
import { FIELD } from '@/components/ui/Field'
import type { QueryDraft } from '@/modules/siem/hunting/draft'
import {
  buildFilter,
  comparisons,
  filterFields,
  newRow,
  type FilterMode,
  type FilterBlock,
  type FilterRow,
} from '../lib/queryTools'
import { CopyButton } from './CopyButton'

type Join = FilterBlock['join']
const panel = 'min-w-0 space-y-3 rounded border border-grid bg-surface p-4'

function Logic({ label, join, change }: { label: string; join: Join; change: (join: Join) => void }) {
  return (
    <label className="flex items-center gap-2 text-xs">
      {label}
      <select className={FIELD + ' w-auto'} value={join} onChange={(e) => change(e.target.value as Join)}>
        <option value="and">И · все</option>
        <option value="or">ИЛИ · любое</option>
      </select>
    </label>
  )
}

export function QueryStudio({ mode, initialText = '' }: { mode: FilterMode; initialText?: string }) {
  return <Editor key={mode + initialText} mode={mode} initialText={initialText} />
}

function Editor({ mode, initialText }: { mode: FilterMode; initialText: string }) {
  const siem = mode === 'siem'
  const [join, setJoin] = useState<Join>('and')
  const [blocks, setBlocks] = useState<FilterBlock[]>(() => {
    const values = initialText
      .split(/\r?\n/)
      .map((s) => s.trim())
      .filter(Boolean)
    return [
      {
        join: values.length > 1 ? 'or' : 'and',
        rows:
          values.length > 100
            ? []
            : values.length
              ? values.map((value) => newRow(mode, value))
              : [newRow(mode)],
      },
    ]
  })
  const [bulk, setBulk] = useState(initialText)
  const [bulkError, setBulkError] = useState(
    blocks[0].rows.length === 0 ? 'Передано больше 100 значений. Разделите список.' : '',
  )
  function load() {
    const rows = bulk
      .split(/\r?\n/)
      .map((s) => s.trim())
      .filter(Boolean)
    if (!rows.length || rows.length > 100) {
      setBulkError('Введите от 1 до 100 значений. Текущие группы сохранены.')
      return
    }
    setBulkError('')
    setBlocks([{ join: 'or', rows: rows.map((s) => newRow(mode, s)) }])
  }
  const update = (i: number, patch: Partial<FilterBlock>) =>
    setBlocks(blocks.map((b, n) => (n === i ? { ...b, ...patch } : b)))
  const count = blocks.reduce((sum, b) => sum + b.rows.length, 0)
  let result: Pick<QueryDraft, 'query' | 'fields' | 'fields_label' | 'is_full_pdql'> | undefined
  let issue = ''
  try {
    result = buildFilter(mode, blocks, join)
  } catch (e) {
    issue = e instanceof Error ? e.message : 'Проверьте условия.'
  }
  return (
    <div className="h-full overflow-y-auto p-4 md:p-6">
      <div className="mx-auto max-w-7xl space-y-4 text-sm">
        <h2 className="text-base font-semibold">
          {siem ? 'Фильтр событий MaxPatrol SIEM' : 'LDAP-фильтр Active Directory'}
        </h2>
        <p className="text-xs text-text-secondary">
          {siem
            ? 'Проверьте поля для каждого индикатора. Фильтр и колонки можно перенести в редактор Threat Hunting.'
            : 'Значения экранируются по RFC 4515. Для поиска по части значения выберите «Содержит».'}{' '}
          Запрос собирается локально и не запускается.
        </p>
        <div className="grid items-start gap-4 xl:grid-cols-[minmax(0,1.55fr)_minmax(0,1fr)]">
          <div className="min-w-0 space-y-3">
            <details className={panel} open={!!bulkError || undefined}>
              <summary className="cursor-pointer">Список значений · до 100 строк</summary>
              <textarea
                rows={4}
                spellCheck={false}
                aria-label="Значения по одному на строку"
                value={bulk}
                onChange={(e) => setBulk(e.target.value)}
                className={FIELD + ' w-full font-mono'}
              />
              {bulkError && (
                <p role="alert" className="text-kind-1">
                  {bulkError}
                </p>
              )}
              <Button onClick={load}>Заменить группы списком ИЛИ</Button>
            </details>
            <div className="flex flex-wrap items-center justify-between gap-2">
              <Logic label="Между группами" join={join} change={setJoin} />
              <Button
                disabled={count >= 100}
                onClick={() => setBlocks([...blocks, { join: 'and', rows: [newRow(mode)] }])}
              >
                <Plus size={14} />
                Группа
              </Button>
            </div>
            {blocks.map((block, i) => {
              const setRows = (rows: FilterRow[]) => update(i, { rows })
              const patch = (j: number, changes: Partial<FilterRow>) =>
                setRows(block.rows.map((r, k) => (k === j ? { ...r, ...changes } : r)))
              return (
                <section key={i} className={panel}>
                  <div className="flex flex-wrap items-center gap-2">
                    <Logic
                      label={`Группа ${i + 1}`}
                      join={block.join}
                      change={(join) => update(i, { join })}
                    />
                    <Button disabled={count >= 100} onClick={() => setRows([...block.rows, newRow(mode)])}>
                      <Plus size={14} />
                      Условие
                    </Button>
                    {blocks.length > 1 && (
                      <Button variant="ghost" onClick={() => setBlocks(blocks.filter((_, n) => i !== n))}>
                        Удалить группу
                      </Button>
                    )}
                  </div>
                  {block.rows.map((row, j) => (
                    <div className="grid items-center gap-2 sm:grid-cols-[1fr_1fr_1.4fr_auto]" key={j}>
                      <select
                        aria-label="Поле"
                        className={FIELD + ' min-w-0'}
                        value={row.field}
                        onChange={(e) => patch(j, { field: e.target.value })}
                      >
                        {Object.entries(filterFields[mode]).map(([key, label]) => (
                          <option key={key} value={key}>
                            {label} · {key}
                          </option>
                        ))}
                      </select>
                      <select
                        aria-label="Сравнение"
                        className={FIELD + ' min-w-0'}
                        value={row.op}
                        onChange={(e) => patch(j, { op: e.target.value as FilterRow['op'] })}
                      >
                        {Object.entries(comparisons).map(([key, label]) =>
                          siem && key === 'present' ? null : (
                            <option key={key} value={key}>
                              {label}
                            </option>
                          ),
                        )}
                      </select>
                      <input
                        className={FIELD + ' min-w-0'}
                        aria-label="Значение"
                        placeholder="Значение"
                        disabled={row.op === 'present'}
                        value={row.value}
                        onChange={(e) => patch(j, { value: e.target.value })}
                      />
                      <button
                        type="button"
                        className="p-1 text-text-secondary disabled:opacity-30"
                        aria-label="Удалить условие"
                        disabled={block.rows.length < 2}
                        onClick={() => setRows(block.rows.filter((_, n) => j !== n))}
                      >
                        <Trash2 size={15} />
                      </button>
                    </div>
                  ))}
                </section>
              )
            })}
          </div>
          <section className={panel + ' xl:sticky xl:top-0'}>
            <h3 className="font-semibold">
              {siem ? 'Черновик SIEM · режим фильтра' : 'Готовый LDAP-фильтр'}
            </h3>
            {issue && (
              <p role="status" className="text-kind-1">
                {issue}
              </p>
            )}
            {result && (
              <>
                <pre className="max-h-96 overflow-auto font-mono text-xs break-all whitespace-pre-wrap">
                  {result.query}
                </pre>
                <CopyButton
                  key={result.query}
                  label={siem ? 'Скопировать фильтр для черновика SIEM' : 'Скопировать LDAP'}
                  text={result.query}
                />
                {siem && (
                  <>
                    <p className="text-xs text-text-secondary">
                      Вставьте фильтр в поле запроса, затем перенесите поля и подписи в том же порядке.
                      Проверка на сервере SIEM не выполнялась.
                    </p>
                    <p className="font-mono text-xs break-all">{result.fields}</p>
                    <CopyButton label="Скопировать поля" text={result.fields} />
                    <p className="text-xs">{result.fields_label}</p>
                    <CopyButton label="Скопировать подписи" text={result.fields_label} />
                  </>
                )}
              </>
            )}
          </section>
        </div>
      </div>
    </div>
  )
}
