import {AddToCase} from '../components/AddToCase'
import { useEffect, useRef, useState } from 'react'
import { FileUp, Search } from 'lucide-react'
import { Button } from '@/components/ui/Button'
import { FIELD } from '@/components/ui/Field'
import { useIndexSearch } from '@/platform/search/api'
import { IndicatorMatches } from '../components/IndicatorList'
import { CopyButton } from '../components/CopyButton'
import type { Cursor, EvtxMessage, EvtxSummary, Progress } from '../lib/evtx'
import { MAX_INPUT_BYTES } from '../lib/structured'
import {
  isEvtx,
  decodeEvents,
  eventSummary,
  filterEvents,
  parseEvents,
  type EventFilters,
  type WindowsEvent,
} from '../lib/windowsEvents'

function SearchResult({ query }: { query: string }) {
  const result = useIndexSearch({ query, summary: false, limit: 3 })
  return (
    <div role="status">
      {result.isPending ? 'Поиск…' : <IndicatorMatches hit={result.isError ? null : result.data} />}
    </div>
  )
}
function EventDetails({ event: e }: { event: WindowsEvent }) {
  const [query, setQuery] = useState('')
  return (
    <section
      aria-label="Карточка события"
      className="min-w-0 space-y-3 rounded border border-grid bg-surface p-4"
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h3 className="font-semibold">
          {e.id} · {e.title}
        </h3>
        <CopyButton text={eventSummary(e)} label="Скопировать сводку" />
      </div>
      <div className="space-y-1 break-all text-xs text-text-secondary">
        <p>{e.provider || 'Поставщик не указан'}</p>
        <p>
          {e.utc ||
            (!e.time
              ? 'Время не указано'
              : /([+-]\d\d:\d\d|Z)$/i.test(e.time)
                ? 'Некорректное время'
                : 'Часовой пояс не указан')}
        </p>
        {e.time && e.utc !== e.time && <p>Исходное время · {e.time}</p>}
      </div>
      {!e.known && <p>Нет расшифровки для этого поставщика и Event ID. См. исходные поля ниже.</p>}
      <dl className="grid gap-x-4 gap-y-1 sm:grid-cols-[minmax(7rem,auto)_1fr]">
        {e.info.map(([k, v], i) => (
          <div key={i} className="contents">
            <dt className="text-text-secondary">{k}</dt>
            <dd className="mb-1 min-w-0 break-words">
              <bdi>{v}</bdi>
            </dd>
          </div>
        ))}
      </dl>
      {!!e.queries.length && (
        <div className="space-y-2 border-t border-grid pt-3">
          <h4 className="font-semibold">Найти в STools</h4>
          <p className="text-xs text-text-secondary">
            Нажмите на значение, чтобы отправить только его во внутренний поиск.
          </p>
          <div className="flex flex-wrap gap-2">
            {e.queries.map((q) => (
              <Button
                key={q}
                className="max-w-full"
                variant={query === q ? 'primary' : 'secondary'}
                aria-pressed={query === q}
                onClick={() => setQuery(q === query ? '' : q)}
              >
                <Search className="shrink-0" size={14} aria-hidden />
                <bdi className="min-w-0 break-all">{q}</bdi>
              </Button>
            ))}
          </div>
          {query && <SearchResult query={query} />}
        </div>
      )}
      <details className="border-t border-grid pt-3">
        <summary className="cursor-pointer font-semibold">Исходные поля</summary>
        <pre className="mt-2 max-h-80 overflow-auto whitespace-pre-wrap break-all rounded bg-app-bg p-3 text-xs">
          {e.raw}
        </pre>
      </details>
    </section>
  )
}

const empty: EventFilters = { id: '', user: '', ip: '', host: '' }
function Timeline({ rows }: { rows: WindowsEvent[] }) {
  const [filters, setFilters] = useState(empty)
  const [selected, setSelected] = useState<number>()
  const [limit, setLimit] = useState(50)
  const visible = filterEvents(rows, filters)
  const current = visible.find((e) => e.index === selected) ?? visible[0]
  const ids = [...new Set(rows.map((e) => e.id))].sort()
  const undated = visible.filter((e) => !e.utc).length
  function update(f: EventFilters) {
    setFilters(f)
    setLimit(50)
    setSelected(undefined)
  }
  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h2 className="font-semibold" role="status">
          Хронология · {visible.length} из {rows.length}
        </h2>
        <AddToCase count={visible.length} collect={()=>visible.map(e=>({Время:e.utc||e.time,Хост:e.computer,Пользователь:e.actor||e.target,Код:e.id,Событие:e.title,IP:e.ip,Источник:e.provider,Запись:String(e.index+1)}))}/>
        <Button variant="ghost" onClick={() => update(empty)}>
          Сбросить фильтры
        </Button>
      </div>
      <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-4">
        <label>
          Event ID
          <select
            aria-label="Event ID"
            className={FIELD + ' mt-1 w-full'}
            value={filters.id}
            onChange={(e) => update({ ...filters, id: e.target.value })}
          >
            <option value="">Все события</option>
            {ids.map((id) => (
              <option key={id}>{id}</option>
            ))}
          </select>
        </label>
        {(['user', 'ip', 'host'] as const).map((key) => (
          <label key={key}>
            {{ user: 'Пользователь', ip: 'IP-адрес', host: 'Компьютер' }[key]}
            <input
              className={FIELD + ' mt-1 w-full'}
              autoComplete="off"
              spellCheck={false}
              value={filters[key]}
              onChange={(e) => update({ ...filters, [key]: e.target.value })}
            />
          </label>
        ))}
      </div>
      <p className="text-xs text-text-secondary">
        По возрастанию времени UTC.
        {undated > 0 ? ' Записей без точного UTC в конце списка — ' + undated + '.' : ''}
      </p>
      {!current ? (
        <p>Нет событий с такими параметрами.</p>
      ) : (
        <div className="grid items-start gap-4 xl:grid-cols-[minmax(0,2fr)_minmax(0,3fr)]">
          <div
            className="max-h-72 min-w-0 divide-y divide-grid overflow-y-auto rounded border border-grid xl:max-h-[60vh]"
            aria-label="События"
            role="group"
          >
            {visible.slice(0, limit).map((e, i) => (
              <div key={e.index}>
                {!e.utc && (i === 0 || visible[i - 1].utc) && (
                  <h3 className="bg-surface px-3 py-2 font-semibold">Без точного времени UTC</h3>
                )}
                <button
                  type="button"
                  className={
                    'block w-full space-y-1 break-words border-l-2 px-3 py-2 text-left focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-focus-ring ' +
                    (current === e
                      ? 'border-primary bg-row-selected'
                      : 'border-transparent hover:bg-row-hover')
                  }
                  aria-pressed={current === e}
                  onClick={() => setSelected(e.index)}
                >
                  <span className="block text-xs text-text-secondary">
                    {e.utc?.replace('T', ' ') || e.time || 'Время не указано'}
                  </span>
                  <span className="block font-semibold">
                    {e.id} · {e.title}
                  </span>
                  <span className="block text-xs">
                    <bdi>
                      {[e.target || e.actor, e.computer, e.ip].filter(Boolean).join(' · ') || e.provider}
                    </bdi>
                  </span>
                </button>
              </div>
            ))}
            {visible.length > limit && (
              <Button className="w-full" onClick={() => setLimit(limit + 50)}>
                Показать ещё · осталось {visible.length - limit}
              </Button>
            )}
          </div>
          <EventDetails key={current.index} event={current} />
        </div>
      )}
    </div>
  )
}
export function WindowsEventsPage() {
  const picker = useRef<HTMLInputElement>(null)
  const generation = useRef(0)
  const [file, setFile] = useState<File>()
  const [text, setText] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [rows, setRows] = useState<WindowsEvent[]>([])
  const cancel = useRef<() => void>(undefined)
  const [progress, setProgress] = useState<Progress>()
  const [page, setPage] = useState<EvtxSummary & { number: number }>()
  useEffect(
    () => () => {
      cancel.current?.()
    },
    [],
  )
  function stop() {
    generation.current++
    cancel.current?.()
    cancel.current = undefined
    setProgress(undefined)
    setBusy(false)
  }
  function reset(value = '', source?: File) {
    stop()
    setFile(source)
    setText(value)
    setRows([])
    setPage(undefined)
    setError('')
  }

  function startWorker(source: File, id: number, start?: Cursor) {
    const worker = new Worker(new URL('../lib/evtx.worker.ts', import.meta.url), { type: 'module' })
    let timer: number
    cancel.current = () => {
      window.clearTimeout(timer)
      worker.terminate()
    }
    function fail(message: string) {
      if (generation.current !== id) return
      stop()
      setError(message)
    }
    function watch() {
      window.clearTimeout(timer)
      timer = window.setTimeout(
        () => fail('Разбор EVTX остановлен. За 15 секунд не прочитано ни одного блока.'),
        15000,
      )
    }
    worker.onerror = () => fail('Не удалось запустить или завершить разбор EVTX.')
    worker.onmessageerror = () => fail('Не удалось получить события EVTX.')
    worker.onmessage = ({ data }: MessageEvent<EvtxMessage>) => {
      if (id !== generation.current) return
      if (data.kind === 'progress') {
        watch()
        setProgress(data.progress)
      } else if (data.kind === 'error') fail(data.error)
      else {
        stop()
        setRows(data.rows)
        setPage({ ...data.summary, number: start && page ? page.number + 1 : 1 })
      }
    }
    setProgress({ read: start ? (page?.read ?? 0) : 0, count: 0 })
    watch()
    worker.postMessage({ file: source, start })
  }
  async function run(start?: Cursor) {
    const id = ++generation.current
    setBusy(true)
    setError('')
    if (!start) {
      setRows([])
      setPage(undefined)
    }
    try {
      if (file) {
        const signature = new Uint8Array(await file.slice(0, 8).arrayBuffer())
        if (id !== generation.current) return
        if (isEvtx(signature) || file.name.toLowerCase().endsWith('.evtx')) {
          startWorker(file, id, start)
          return
        }
        if (file.size > MAX_INPUT_BYTES) throw new Error('Текстовый файл превышает 1 МиБ.')
      }
      const raw = file ? decodeEvents(new Uint8Array(await file.arrayBuffer())) : text
      if (id === generation.current) setRows(parseEvents(raw))
    } catch (e) {
      if (id === generation.current) {
        stop()
        setError(e instanceof Error ? e.message : 'Не удалось разобрать событие.')
      }
    } finally {
      if (id === generation.current && !cancel.current) setBusy(false)
    }
  }
  return (
    <div className="h-full min-w-0 overflow-y-auto p-4 md:p-6">
      <div className="mx-auto max-w-6xl space-y-4 text-sm">
        <p className="text-text-secondary">
          Откройте EVTX до 256 МиБ или вставьте текст. Для XML, JSON и JSONL лимит — 1 МиБ. Журнал
          обрабатывается в браузере.
        </p>
        <form
          className="space-y-3"
          onSubmit={(e) => {
            e.preventDefault()
            if (!busy) void run()
          }}
        >
          <input
            className="hidden"
            type="file"
            ref={picker}
            aria-label="Файл событий"
            accept=".xml,.json,.jsonl,.ndjson,.txt,.evtx"
            onChange={(e) => {
              const f = e.target.files?.[0]
              e.target.value = ''
              if (f) reset('', f)
            }}
          />
          {!file && (
            <textarea
              className={FIELD + ' w-full resize-y font-mono text-xs'}
              aria-label="События Windows"
              value={text}
              placeholder="Вставьте событие или журнал…"
              rows={rows.length ? 3 : 8}
              onChange={(e) => reset(e.target.value)}
              autoCapitalize="off"
              autoComplete="off"
              spellCheck={false}
            />
          )}
          {file && (
            <p className="break-all">
              <bdi>{file.name}</bdi> · {file.size.toLocaleString('ru-RU')} байт
            </p>
          )}
          <div className="flex flex-wrap items-center gap-2">
            <Button type="submit" variant="primary" loading={busy} disabled={!file && !text.trim()}>
              Разобрать
            </Button>
            {busy && <Button onClick={stop}>Отменить</Button>}
            <Button onClick={() => picker.current?.click()}>
              <FileUp size={16} aria-hidden />
              {file ? 'Сменить файл' : 'Выбрать файл'}
            </Button>
            <Button onClick={() => reset()}>Очистить</Button>
          </div>
        </form>
        {progress && file && (
          <div className="space-y-1 text-xs text-text-secondary" role="status">
            Разбор EVTX · {Math.floor((progress.read / file.size) * 100)} % файла · событий в порции{' '}
            {progress.count.toLocaleString('ru-RU')}
            <progress
              aria-label="Прочитано из EVTX"
              className="block h-1.5 w-full accent-primary"
              max={file.size}
              value={progress.read}
            />
          </div>
        )}
        {page && file && (
          <section
            aria-label="Результат чтения EVTX"
            className="space-y-2 rounded border border-border p-3 text-xs"
          >
            <div className="flex flex-wrap items-center justify-between gap-2">
              <p role="status">
                EVTX · {page.next || page.number > 1 ? 'Порция ' + page.number + ' · ' : ''}
                {rows.length
                  ? 'Прочитано событий ' + rows.length.toLocaleString('ru-RU')
                  : 'Нет доступных событий'}
                {' · '}
                {Math.floor((page.read / file.size) * 100)} % файла
              </p>
              {page.next && (
                <Button disabled={busy} onClick={() => void run(page.next)}>
                  Следующая порция
                </Button>
              )}
            </div>
            {(page.next || page.number > 1) && (
              <p>
                Хронология и фильтры относятся только к текущей порции.
                {page.next ? ' Следующая порция заменит текущую.' : ' Достигнут конец файла.'}
              </p>
            )}
            {(page.truncated || page.broken > 0 || page.skipped > 0 || page.badHeader || page.dirty) && (
              <p role="alert" className="text-kind-1">
                Журнал может быть неполным.
                {page.truncated && ' Файл обрезан.'}
                {page.badHeader && ' Контрольная сумма заголовка не совпадает.'}
                {page.dirty && ' В заголовке отмечены несохранённые изменения.'}
                {!!page.broken && ' Блоков с ошибками в порции — ' + page.broken + '.'}
                {!!page.skipped && ' Пропущено записей в порции — ' + page.skipped + '.'}
              </p>
            )}
          </section>
        )}
        {error && (
          <p className="break-words rounded border border-kind-1/50 p-3" role="alert">
            {error}
          </p>
        )}
        {!!rows.length && <Timeline key={page?.number} rows={rows} />}
        {!rows.length && (
          <p className="text-xs text-text-secondary">
            Расшифровка Windows Security для 4624, 4625, 4634, 4648, 4672, 4688 и 4740. Для других событий
            доступны исходные поля. EVTX читается порциями до 50 000 событий или 64 МиБ декодированного XML.
          </p>
        )}
      </div>
    </div>
  )
}
