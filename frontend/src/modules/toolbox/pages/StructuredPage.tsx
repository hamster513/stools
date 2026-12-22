import {AddToCase} from '../components/AddToCase'
import { useMemo, useRef, useState } from 'react'
import { Link } from '@/lib/router'
import { Button } from '@/components/ui/Button'
import { FIELD } from '@/components/ui/Field'
import { CopyButton } from '../components/CopyButton'
import { CsvDelimiter } from '../components/CsvDelimiter'
import { cellText, MAX_INPUT_BYTES, selectRows, TABLE_LIMIT } from '../lib/structured'
import { downloadLocal } from '../lib/download'
import { formats, filterEntries, parseLogs, type ParsedLogs, type LogFormat } from '../lib/logs'

const preview = 65536
const labels = new Map(
  Object.entries({
    time: 'Время',
    source: 'Источник',
    level: 'Уровень',
    message: 'Сообщение',
    status: 'Статус',
    app: 'Приложение',
    method: 'Метод',
    agent: 'User-Agent',
  }),
)
const fieldName = (name: string) => labels.get(name) ?? (name || 'Пустое имя')
function Results({ data }: { data: ParsedLogs }) {
  const { entries, structured, unknown, formatted } = data
  const [query, setQuery] = useState('')
  const [onlyUnknown, setOnly] = useState(false)
  const [fields, setFields] = useState(() => data.fields.slice(0, 30))
  const [page, setPage] = useState(0)
  const rows = useMemo(
    () => (structured ? selectRows(structured.rows, fields, query) : []),
    [structured, fields, query],
  )
  const logs = useMemo(() => filterEntries(entries, query, onlyUnknown), [entries, query, onlyUnknown])
  const total = structured ? rows.length : logs.length
  const start = page * TABLE_LIMIT
  const shown = structured
    ? rows.slice(start, start + TABLE_LIMIT)
    : logs.slice(start, start + TABLE_LIMIT).map((e) => e.values)
  function exportRows() {
    if (structured) downloadLocal('selection.json', JSON.stringify(rows))
    else downloadLocal('selection.log', logs.map((e) => e.raw).join('\n') + '\n')
  }
  return (
    <div className="min-w-0 space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2 rounded border border-grid bg-surface p-3">
        <strong role="status">
          {data.label}
          {!structured && ' · разобрано ' + (entries.length - unknown) + ' из ' + entries.length}
        </strong>
        {!!unknown && (
          <label className="flex items-center gap-2">
            <input
              type="checkbox"
              checked={onlyUnknown}
              onChange={(e) => {
                setOnly(e.target.checked)
                setPage(0)
              }}
            />
            Только нераспознанные · {unknown}
          </label>
        )}
      </div>
      {data.extension !== 'xml' && (
        <>
          <div className="flex flex-wrap items-center gap-2">
            <input
              type="search"
              aria-label="Поиск по записям"
              placeholder={structured ? 'Поиск по выбранным полям' : 'Поиск по исходным строкам'}
              className={FIELD + ' min-w-0 flex-1 basis-52'}
              value={query}
              onChange={(e) => {
                setQuery(e.target.value)
                setPage(0)
              }}
            />
            <AddToCase count={total} collect={()=>structured?rows.map(r=>Object.fromEntries(Object.entries(r).map(([k,v])=>[k,String(v)]))):logs.map(r=>({Источник:r.kind,Строка:String(r.line),Время:String(r.values.time??''),Сообщение:r.raw}))}/>
            <Button disabled={!total} onClick={exportRows}>
              {structured ? 'Скачать выборку JSON' : 'Скачать отобранные строки'}
            </Button>
          </div>
          {!!data.fields.length && (
            <details className="rounded border border-grid p-2 text-xs">
              <summary className="cursor-pointer">
                Поля таблицы · {fields.length} из {data.fields.length}
              </summary>
              <p className="mt-2 text-text-secondary">
                Доступны первые 100 полей, одновременно до 30. Выгрузка сохраняет все поля отобранных записей.
              </p>
              <div className="mt-2 flex max-h-40 flex-wrap gap-3 overflow-auto">
                {data.fields.slice(0, 100).map((f) => (
                  <label key={f} className="flex max-w-full items-center gap-1 break-all">
                    <input
                      type="checkbox"
                      checked={fields.includes(f)}
                      disabled={fields.length >= 30 && !fields.includes(f)}
                      onChange={(e) => {
                        setFields(e.target.checked ? [...fields, f] : fields.filter((k) => k !== f))
                        setPage(0)
                      }}
                    />
                    {fieldName(f)}
                  </label>
                ))}
              </div>
            </details>
          )}
          <div className="flex flex-wrap items-center gap-2 text-xs text-text-secondary">
            <span>
              {total
                ? 'Показано ' + (start + 1) + '–' + (start + shown.length) + ' из ' + total
                : 'Нет подходящих записей'}
            </span>
            {total > TABLE_LIMIT && (
              <>
                <Button disabled={!page} onClick={() => setPage(page - 1)}>
                  Назад
                </Button>
                <Button disabled={start + shown.length >= total} onClick={() => setPage(page + 1)}>
                  Далее
                </Button>
              </>
            )}
          </div>
          {!!total && (
            <div className="max-h-[55vh] overflow-auto rounded border border-grid">
              <table className="w-full text-left text-xs">
                <thead className="sticky top-0 z-10 bg-surface">
                  <tr>
                    <th className="p-2">{structured ? '№' : 'Строка'}</th>
                    {!structured && <th className="p-2">Формат</th>}
                    {fields.map((f) => (
                      <th key={f} className="max-w-60 break-words p-2">
                        {fieldName(f)}
                      </th>
                    ))}
                    <th className="p-2">{structured ? 'Запись' : 'Исходная строка'}</th>
                  </tr>
                </thead>
                <tbody>
                  {shown.map((row, i) => {
                    const entry = structured ? undefined : logs[start + i]
                    const raw = entry?.raw ?? JSON.stringify(row)
                    return (
                      <tr
                        key={page + '-' + (entry?.line ?? i)}
                        className="border-t border-grid align-top hover:bg-row-hover"
                      >
                        <td className="p-2 text-text-secondary">{entry?.line ?? start + i + 1}</td>
                        {entry && (
                          <td
                            className={
                              'p-2 whitespace-nowrap ' + (entry.kind === 'unknown' ? 'text-kind-1' : '')
                            }
                          >
                            {entry.kind === 'unknown' ? 'Не распознано' : formats[entry.kind]}
                          </td>
                        )}
                        {fields.map((f) => (
                          <td key={f} className="max-w-72 min-w-24 break-words p-2">
                            {Object.hasOwn(row, f) ? cellText(row[f]).slice(0, 500) : '—'}
                          </td>
                        ))}
                        <td className="min-w-48 max-w-96 p-2">
                          <details>
                            <summary className="cursor-pointer break-all text-text-secondary">
                              {entry?.kind === 'unknown' ? raw.slice(0, 100) || 'Пустая строка' : 'Показать'}
                            </summary>
                            <pre className="mt-2 max-h-48 overflow-auto whitespace-pre-wrap break-all">
                              {raw || 'Пустая строка'}
                            </pre>
                          </details>
                        </td>
                      </tr>
                    )
                  })}
                </tbody>
              </table>
            </div>
          )}
        </>
      )}
      <details
        open={!!structured || data.extension === 'jsonl'}
        className="space-y-2 rounded border border-grid p-3"
      >
        <summary className="cursor-pointer">
          {data.extension === 'txt' ? 'Весь журнал' : 'Форматированный документ'}
        </summary>
        <textarea
          aria-label="Полный документ"
          readOnly
          value={formatted.slice(0, preview)}
          className={FIELD + ' mt-2 min-h-44 resize-y font-mono text-xs'}
        />
        {formatted.length > preview && (
          <p className="text-xs text-text-secondary">
            Показаны первые 65 536 символов. Копирование и скачивание сохраняют весь документ.
          </p>
        )}
        <div className="flex flex-wrap gap-2">
          <CopyButton text={formatted} />
          <Button onClick={() => downloadLocal('document.' + data.extension, formatted)}>
            Скачать весь документ
          </Button>
        </div>
      </details>
    </div>
  )
}
export function StructuredPage({initialText=''}:{initialText?:string}) {
  const [mode, setMode] = useState<LogFormat>('auto')
  const [delimiter, setDelimiter] = useState(',')
  const [input, setInput] = useState(initialText)
  const [name, setName] = useState('')
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const [data, setData] = useState<ParsedLogs>()
  const [generation, setGeneration] = useState(0)
  const file = useRef<HTMLInputElement>(null)
  function clear() {
    setError('')
    setData(undefined)
  }
  async function open(f: File) {
    clear()
    setBusy(true)
    try {
      if (f.size > MAX_INPUT_BYTES) throw new Error('Файл превышает 1 МиБ.')
      const value = new TextDecoder('utf-8', { fatal: true }).decode(await f.arrayBuffer())
      setInput(value)
      setName(f.name)
    } catch {
      setError(f.size > MAX_INPUT_BYTES ? 'Файл превышает 1 МиБ.' : 'Не удалось прочитать файл UTF-8.')
    } finally {
      setBusy(false)
    }
  }
  function parse() {
    clear()
    try {
      setData(parseLogs(input, mode, delimiter))
      setGeneration((g) => g + 1)
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Ошибка разбора.')
    }
  }
  return (
    <div className="h-full min-w-0 overflow-y-auto p-4 md:p-6">
      <div className="mx-auto max-w-7xl space-y-4 text-sm">
        <p className="text-xs text-text-secondary">
          Текст и файлы UTF-8 до 1 МиБ. Обработка в браузере. Для EVTX откройте{' '}
          <Link to="/toolbox/windows-events" className="underline">
            События Windows
          </Link>
          , для двух документов —{' '}
          <Link to="/toolbox/compare" className="underline">
            Сравнение
          </Link>
          .
        </p>
        <fieldset disabled={busy} className="min-w-0 space-y-3">
          <div className="flex flex-wrap items-end gap-3">
            <label>
              Формат
              <select
                className={FIELD}
                value={mode}
                onChange={(e) => {
                  clear()
                  setMode(e.target.value as LogFormat)
                }}
              >
                {Object.entries(formats).map(([v, label]) => (
                  <option key={v} value={v}>
                    {label}
                  </option>
                ))}
              </select>
            </label>
            {mode === 'csv' && (
              <CsvDelimiter
                value={delimiter}
                change={(d) => {
                  clear()
                  setDelimiter(d)
                }}
              />
            )}
            <input
              type="file"
              className="hidden"
              aria-label="Файл журнала"
              ref={file}
              onChange={(e) => {
                const f = e.target.files?.[0]
                if (f) void open(f)
                e.target.value = ''
              }}
            />
            <Button onClick={() => file.current?.click()}>Загрузить файл</Button>
            <span className="break-all text-xs text-text-secondary">{busy ? 'Чтение файла…' : name}</span>
          </div>
          <textarea
            className={FIELD + ' resize-y font-mono text-xs'}
            aria-label="Журнал или документ"
            rows={data ? 5 : 12}
            value={input}
            onChange={(e) => {
              clear()
              setInput(e.target.value)
              setName('')
            }}
            spellCheck={false}
            placeholder="Вставьте строки Syslog, Nginx, Apache, key=value, JSONL или документ JSON, CSV, XML"
          />
          <div className="flex flex-wrap gap-2">
            <Button variant="primary" onClick={parse}>
              Разобрать
            </Button>
            <Button
              onClick={() => {
                clear()
                setInput('')
                setName('')
              }}
            >
              Очистить
            </Button>
          </div>
        </fieldset>
        {error && (
          <p role="alert" className="break-words rounded border border-kind-1/50 p-3">
            {error}
          </p>
        )}
        {data && <Results data={data} key={generation} />}
      </div>
    </div>
  )
}
