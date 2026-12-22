import { useState } from 'react'
import { Button } from '@/components/ui/Button'
import { Field, FIELD } from '@/components/ui/Field'
import { CopyButton } from '../components/CopyButton'
import {
  compareLists,
  compareNetworks,
  COMPARE_LIMIT,
  type SetResults,
  type NetworkResults,
} from '../lib/compare'
import { downloadLocal } from '../lib/download'

import { parseDocument, compareDocuments, type DataFormat, type DataComparison } from '../lib/structured'
import { lineDiff } from '../lib/lineDiff'
import { DiffResult } from '../components/DiffResult'
import { CsvDelimiter } from '../components/CsvDelimiter'
const OPERATIONS = {
  intersection: 'Общее: A ∩ B',
  onlyA: 'Только в A: A − B',
  onlyB: 'Только в B: B − A',
  union: 'Объединение: A ∪ B',
}
type Operation = keyof typeof OPERATIONS | 'coverage'
const coverageNames = { covered: 'Покрыта', partial: 'Частично покрыта', uncovered: 'Не покрыта' }
const modes = { text: 'Текст', documents: 'Документы', lists: 'Списки', networks: 'Подсети' }
type Mode = keyof typeof modes
const hints = {
  text: 'Строки выводятся рядом. Вставки и удаления выравниваются, пробелы учитываются.',
  documents: 'JSON сравнивается по значениям. Для JSONL, CSV и XML сравниваются строки после форматирования.',
  lists: 'Один элемент на строку, до 5000 строк. Пустые строки пропускаются.',
  networks: 'Один IPv4, IPv6 или CIDR на строку, до 5000 строк.',
}
export function ComparePage() {
  const [a, setA] = useState(''),
    [b, setB] = useState(''),
    [mode, setMode] = useState<Mode>('text')
  const [format, setFormat] = useState<DataFormat>('json')
  const [delimiter, setDelimiter] = useState(',')
  const [trim, setTrim] = useState(true),
    [ignoreCase, setIgnoreCase] = useState(false),
    [op, setOp] = useState<Operation>('intersection')
  const [result, setResult] = useState<SetResults | NetworkResults | null>(null),
    [error, setError] = useState(''),
    [loading, setLoading] = useState(false)
  const [diff, setDiff] = useState<DataComparison | null>(null)
  const clear = () => {
    setResult(null)
    setDiff(null)
    setError('')
  }
  function compare() {
    clear()
    let side = ''
    try {
      for (const [name, value] of [
        ['A', a],
        ['B', b],
      ])
        if (new TextEncoder().encode(value).length > COMPARE_LIMIT)
          throw new Error(name + ' превышает 1 МиБ.')
      if (mode === 'text') {
        const { rows, coarse } = lineDiff(a, b)
        setDiff({ lines: rows, coarse, total: rows.filter((r) => r.kind !== 'same').length, changes: [] })
      } else if (mode === 'documents') {
        side = 'A'
        const left = parseDocument(a, format, delimiter)
        side = 'B'
        const right = parseDocument(b, format, delimiter)
        side = ''
        setDiff(compareDocuments(left, right))
      } else setResult(mode === 'lists' ? compareLists(a, b, { trim, ignoreCase }) : compareNetworks(a, b))
    } catch (e) {
      setError(
        (side ? 'Документ ' + side + ' · ' : '') + (e instanceof Error ? e.message : 'Не удалось сравнить.'),
      )
    }
  }
  async function file(f: File | undefined, side: 'a' | 'b') {
    if (!f) return
    clear()
    setLoading(true)
    try {
      if (f.size > COMPARE_LIMIT) throw new Error('Лимит файла — 1 МиБ.')
      const text = new TextDecoder('utf-8', { fatal: true }).decode(await f.arrayBuffer())
      if (side === 'a') setA(text)
      else setB(text)
    } catch (e) {
      setError(
        side.toUpperCase() + ' · ' + (e instanceof Error ? e.message : 'Не удалось прочитать файл UTF-8.'),
      )
    } finally {
      setLoading(false)
    }
  }
  const output = result
    ? op === 'coverage'
      ? 'coverage' in result
        ? result.coverage.map((r) => r.network + '\t' + coverageNames[r.status])
        : []
      : result[op]
    : []
  const text = output.join('\n'),
    shown = output.slice(0, 500).join('\n')
  const label = mode === 'documents' ? 'Документ' : mode === 'text' ? 'Текст' : 'Список'
  return (
    <div className="h-full min-w-0 overflow-y-auto p-4 sm:p-6">
      <div className="mx-auto max-w-6xl space-y-4 text-sm">
        <fieldset disabled={loading} className="min-w-0 space-y-4">
          <div role="group" aria-label="Режим сравнения" className="flex flex-wrap gap-1">
            {(Object.keys(modes) as Mode[]).map((k) => (
              <Button
                key={k}
                aria-pressed={mode === k}
                variant={mode === k ? 'primary' : 'secondary'}
                onClick={() => {
                  setMode(k)
                  setOp('intersection')
                  clear()
                }}
              >
                {modes[k]}
              </Button>
            ))}
          </div>
          <p className="text-xs text-text-secondary">
            {hints[mode]} Обработка в браузере, UTF-8 до 1 МиБ на сторону.
          </p>
          {mode === 'documents' && (
            <div className="flex flex-wrap items-end gap-3">
              <label>
                Формат
                <select
                  className={FIELD}
                  value={format}
                  onChange={(e) => {
                    setFormat(e.target.value as DataFormat)
                    clear()
                  }}
                >
                  {(['json', 'jsonl', 'xml', 'csv'] as const).map((f) => (
                    <option key={f} value={f}>
                      {f.toUpperCase()}
                    </option>
                  ))}
                </select>
              </label>
              {format === 'csv' && (
                <CsvDelimiter
                  value={delimiter}
                  change={(d) => {
                    setDelimiter(d)
                    clear()
                  }}
                />
              )}
            </div>
          )}
          {mode === 'lists' && (
            <div className="flex flex-wrap gap-4">
              <label>
                <input
                  type="checkbox"
                  checked={trim}
                  onChange={(e) => {
                    setTrim(e.target.checked)
                    clear()
                  }}
                />{' '}
                Убрать пробелы по краям
              </label>
              <label>
                <input
                  type="checkbox"
                  checked={ignoreCase}
                  onChange={(e) => {
                    setIgnoreCase(e.target.checked)
                    clear()
                  }}
                />{' '}
                Без учёта регистра
              </label>
            </div>
          )}
          <div className="grid gap-3 md:grid-cols-2">
            {(
              [
                ['a', a, setA],
                ['b', b, setB],
              ] as const
            ).map(([key, value, set]) => (
              <div key={key} className="min-w-0 space-y-2">
                <Field label={label + ' ' + key.toUpperCase()}>
                  <textarea
                    className={FIELD + ' min-h-52 resize-y font-mono text-xs'}
                    aria-label={label + ' ' + key.toUpperCase()}
                    value={value}
                    spellCheck={false}
                    onChange={(e) => {
                      set(e.target.value)
                      clear()
                    }}
                    placeholder={
                      mode === 'networks'
                        ? '192.0.2.0/24\n2001:db8::/32'
                        : 'Вставьте данные или выберите файл'
                    }
                  />
                </Field>
                <input
                  aria-label={'Загрузить ' + key.toUpperCase()}
                  type="file"
                  className="max-w-full text-xs text-text-secondary"
                  onChange={(e) => {
                    void file(e.target.files?.[0], key)
                    e.target.value = ''
                  }}
                />
              </div>
            ))}
          </div>
          <div className="flex flex-wrap gap-2">
            <Button variant="primary" onClick={compare}>
              Сравнить
            </Button>
            <Button
              onClick={() => {
                setA(b)
                setB(a)
                clear()
              }}
            >
              Поменять A и B
            </Button>
            <Button
              onClick={() => {
                setA('')
                setB('')
                clear()
              }}
            >
              Очистить
            </Button>
          </div>
        </fieldset>
        {diff && <DiffResult result={diff} />}

        {mode === 'networks' && (
          <p className="text-xs text-text-secondary">
            CIDR или одиночный IP. Адрес с маской приводится к сети. Сравниваются все адреса диапазона,
            включая адрес сети и broadcast; IPv4 и IPv6 считаются отдельно. Результат объединяет смежные
            диапазоны в минимальный набор CIDR.
          </p>
        )}
        {loading && (
          <p role="status" className="text-sm text-text-secondary">
            Читаем файл…
          </p>
        )}
        {error && (
          <p role="alert" className="rounded border border-kind-1/40 p-3 text-sm text-text">
            {error}
          </p>
        )}
        {result && (
          <section aria-label="Результат сравнения" className="space-y-3 rounded border border-border p-4">
            <p role="status" className="text-sm text-text-secondary">
              Дубликатов удалено: A — {result.duplicatesA}, B — {result.duplicatesB}. Пустые строки пропущены.
            </p>
            <div className="flex flex-wrap gap-2">
              {Object.entries(OPERATIONS).map(([key, label]) => (
                <Button
                  key={key}
                  aria-pressed={op === key}
                  variant={op === key ? 'primary' : 'secondary'}
                  onClick={() => setOp(key as Operation)}
                >
                  {label} · {result[key as keyof typeof OPERATIONS].length}
                </Button>
              ))}
              {'coverage' in result && (
                <Button
                  aria-pressed={op === 'coverage'}
                  variant={op === 'coverage' ? 'primary' : 'secondary'}
                  onClick={() => setOp('coverage')}
                >
                  Покрытие A списком B
                </Button>
              )}
            </div>
            {op === 'coverage' && (
              <p className="text-xs text-text-secondary">
                Каждая исходная сеть A проверяется против объединения всех сетей B.
              </p>
            )}
            <Field label="Результат">
              <textarea
                maxLength={1024 * 1024}
                className={`${FIELD} min-h-48 resize-y font-mono text-xs`}
                aria-label="Результат"
                value={shown}
                readOnly
                placeholder="В выбранной операции результатов нет"
              />
            </Field>
            <p className="text-xs text-text-secondary">
              Элементов: {output.length}.
              {output.length > 500
                ? ' Показаны первые 500; копирование и скачивание содержат весь результат.'
                : ''}
            </p>
            <div className="flex flex-wrap gap-3">
              <CopyButton text={text} />
              <Button disabled={!text} onClick={() => downloadLocal('comparison.txt', text)}>
                Скачать результат
              </Button>
            </div>
          </section>
        )}
      </div>
    </div>
  )
}
