import { useEffect, useRef, useState } from 'react'
import { Button } from '@/components/ui/Button'
import { Link } from '@/lib/router'
import { api } from '@/api/client'
import { CopyButton } from '../components/CopyButton'
import { ResultGrid } from '../components/ResultGrid'
import { timeline } from '../lib/evidence'
import { useDesk, engine } from '../lib/desk'
import { downloadLocal } from '../lib/download'
import type { Report } from '../lib/workbench'
import { QueryStudio } from '../components/QueryStudio'

const area =
  'min-h-32 w-full resize-y rounded border border-border bg-app-bg p-3 font-mono text-xs focus-visible:outline-focus-ring'
function Session() {
  const desk = useDesk()
  const [showTime, setTime] = useState(true)
  const [confirm, setConfirm] = useState(false)
  const entries = desk.rows.map((r, i) => ({ ...r, Позиция: String(i + 1) }))
  const rows = showTime ? timeline(entries) : entries
  return (
    <>
      <p>
        Материалы хранятся в этой вкладке до перезагрузки, выхода из TBX или очистки. Время без известной зоны
        показано отдельно.
      </p>
      <div className="flex flex-wrap gap-2">
        <Button
          aria-pressed={showTime}
          variant={showTime ? 'primary' : 'secondary'}
          onClick={() => setTime(!showTime)}
        >
          {showTime ? 'Хронология UTC' : 'Порядок добавления'}
        </Button>
        <Button disabled={!rows.length} onClick={() => setConfirm(!confirm)}>
          Очистить сессию
        </Button>
        {confirm && (
          <Button
            onClick={() => {
              desk.clear()
              setConfirm(false)
            }}
          >
            Удалить все материалы из вкладки
          </Button>
        )}
      </div>
      {rows.length ? (
        <ResultGrid key={String(showTime) + rows.length} rows={rows} session tool="Расследование" />
      ) : (
        <div className="rounded border border-grid bg-surface p-6">
          <h2 className="mb-3 text-lg font-semibold">Начните с источника</h2>
          <p className="mb-3 text-text-secondary">
            После разбора отметьте нужные строки и нажмите «В расследование».
          </p>
          <div className="flex flex-wrap gap-4">
            {desk.entries
              .filter((t) =>
                ['bulletin', 'linux-host', 'win-correlation', 'net-pcap', 'mail-route'].includes(t.id),
              )
              .map((t) => (
                <Link className="underline" key={t.id} to={t.to}>
                  {t.title}
                </Link>
              ))}
          </div>
        </div>
      )}
    </>
  )
}
export function WorkbenchPage({ id }: { id: string }) {
  const desk = useDesk()
  const tool = desk.tools.find((t) => t.id === id)
  const [input, setInput] = useState(desk.incoming),
    [schema, setSchema] = useState('')
  const [files, setFiles] = useState<File[]>([]),
    [busy, setBusy] = useState(false)
  const [result, setResult] = useState<Report>(),
    [error, setError] = useState('')
  const worker = useRef<Worker | null>(null),
    timer = useRef<number>(0)
  const file = useRef<HTMLInputElement>(null)
  function stop() {
    worker.current?.terminate()
    worker.current = null
    window.clearTimeout(timer.current)
    setBusy(false)
  }
  useEffect(
    () => () => {
      worker.current?.terminate()
      window.clearTimeout(timer.current)
    },
    [],
  )
  function reset() {
    stop()
    setResult(undefined)
    setError('')
  }
  function text(v: string) {
    reset()
    setInput(v)
    setFiles([])
    if (file.current) file.current.value = ''
  }
  async function run() {
    reset()
    setBusy(true)
    try {
      if (input.length > 67108864 || new Blob([input]).size > 67108864)
        throw Error('Размер текста превышает 64 МиБ.')
      if (id === 'xsd') {
        setResult(await api.post<Report>('/api/toolbox/xsd', { xml: input, schema_text: schema }))
        setBusy(false)
        return
      }
      const w = engine()
      worker.current = w
      w.onmessage = ({ data }) => {
        if (data.error) setError(data.error)
        else setResult(data.result)
        stop()
      }
      w.onerror = () => {
        setError('Ошибка локального обработчика. Проверьте формат исходника.')
        stop()
      }
      timer.current = window.setTimeout(() => {
        stop()
        setError('Время обработки истекло. Разделите данные на части.')
      }, 60000)
      w.postMessage({ id, files, input })
    } catch (e) {
      stop()
      setError(e instanceof Error ? e.message : 'Не удалось обработать данные')
    }
  }
  const special = id === 'session' || id === 'ldap' || id === 'siem',
    xsd = id === 'xsd'
  return (
    <div className="h-full overflow-y-auto p-4 md:p-6">
      <div className="mx-auto max-w-7xl space-y-4 text-sm">
        <h1 className="text-xl font-semibold">{desk.entries.find((t) => t.id === id)?.title || 'ToolBox'}</h1>
        {id === 'session' && <Session />}
        {(id === 'ldap' || id === 'siem') && <QueryStudio mode={id} initialText={desk.incoming} />}
        {!special && !tool && !xsd && (
          <p>{desk.error || (desk.tools.length ? 'Инструмент не найден' : 'Загрузка каталога…')}</p>
        )}
        {(tool || xsd) && (
          <section className="space-y-3 rounded border border-grid bg-surface p-4">
            <p>
              {xsd
                ? 'Вставьте XML и самодостаточную XSD. Оба документа будут переданы на сервер STools.'
                : tool?.hint}
            </p>
            {!xsd && (
              <p className="text-xs text-text-secondary">
                Локально в браузере · до {tool?.multiple ? '32 файлов' : 'одного файла'} · всего до 64 МиБ ·
                до 50 000 строк результата
              </p>
            )}
            {(!tool?.binary || tool.example) && (
              <textarea
                disabled={busy}
                aria-label="Исходные данные"
                placeholder={
                  xsd
                    ? 'XML'
                    : files.length
                      ? 'Выбран файл. Введите текст, чтобы заменить его.'
                      : 'Вставьте данные или выберите файл'
                }
                value={input}
                className={area}
                onChange={(e) => text(e.target.value)}
              />
            )}
            {xsd && (
              <textarea
                disabled={busy}
                aria-label="Схема XSD"
                className={area}
                placeholder="XSD"
                value={schema}
                onChange={(e) => {
                  reset()
                  setSchema(e.target.value)
                }}
              />
            )}
            {!xsd && (
              <input
                ref={file}
                aria-label="Файлы для анализа"
                type="file"
                disabled={busy}
                multiple={tool?.multiple}
                className="max-w-full file:mr-3 file:cursor-pointer file:rounded file:border file:border-border file:px-3 file:py-2"
                onChange={(e) => {
                  reset()
                  setFiles(Array.from(e.target.files ?? []))
                  setInput('')
                }}
              />
            )}
            {files.length > 0 && <p className="break-all text-xs">{files.map((f) => f.name).join(' · ')}</p>}
            <div className="flex flex-wrap gap-2">
              <Button
                variant="primary"
                disabled={busy || (!files.length && !input.trim()) || (xsd && !schema.trim())}
                onClick={run}
              >
                {busy ? 'Обработка…' : xsd ? 'Проверить на сервере' : 'Разобрать'}
              </Button>
              {busy && !xsd && <Button onClick={stop}>Отменить</Button>}
              {tool?.example && (
                <Button disabled={busy} onClick={() => text(tool.example!)}>
                  Загрузить пример
                </Button>
              )}
              <Button
                disabled={busy}
                onClick={() => {
                  text('')
                  setSchema('')
                }}
              >
                Очистить
              </Button>
            </div>
            {error && (
              <p role="alert" className="break-all text-kind-1">
                {error}
              </p>
            )}
          </section>
        )}
        {result && (
          <>
            {result.summary && (
              <p role="status" className="whitespace-pre-wrap break-words font-semibold">
                {result.summary}
              </p>
            )}
            {result.notes?.slice(0, 100).map((v, i) => (
              <div className="break-words border-l-2 border-border px-3 text-text-secondary" key={i}>
                {v}
              </div>
            ))}
            {(result.notes?.length ?? 0) > 100 && (
              <p>Показаны первые 100 замечаний из {result.notes?.length}</p>
            )}
            {id === 'attack-map' && (
              <a href="/attack" target="_blank" rel="noreferrer" className="underline">
                Открыть матрицу ATT&CK
              </a>
            )}
            {result.text && (
              <section>
                <pre className="max-h-80 overflow-auto whitespace-pre-wrap break-all rounded border border-grid p-3">
                  {result.text}
                </pre>
                <div className="mt-2 flex gap-2">
                  <CopyButton text={result.text} />
                  <Button onClick={() => downloadLocal('result.txt', result.text!)}>Скачать текст</Button>
                </div>
              </section>
            )}
            <ResultGrid rows={result.rows} tool={tool?.title ?? id} />
          </>
        )}
      </div>
    </div>
  )
}
