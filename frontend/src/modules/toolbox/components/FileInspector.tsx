import { useEffect, useRef, useState } from 'react'
import { FileSearch, Upload } from 'lucide-react'
import { Button } from '@/components/ui/Button'
import { useIndexSearch } from '@/platform/search/api'
import { IndicatorMatches } from './IndicatorList'
import { CopyButton } from './CopyButton'
import type { FileReport } from '../lib/fileInspector'
import type { MailFile } from '../lib/mail'

function HashMatches({ hash }: { hash: string }) {
  const search = useIndexSearch({ query: hash, summary: false, limit: 3 })
  if (search.isPending) return <p role="status">Поиск SHA-256…</p>
  return (
    <div role="status">
      <IndicatorMatches hit={search.isError ? null : search.data} />
    </div>
  )
}

function Details({ report: r }: { report: FileReport }) {
  const [lookup, setLookup] = useState(false)
  const a = r.archive
  return (
    <section
      aria-label="Результат анализа файла"
      className="min-w-0 space-y-4 rounded border border-grid bg-surface p-4 text-sm"
    >
      <div className="flex flex-wrap items-center gap-2">
        <FileSearch size={18} aria-hidden />
        <h2 role="status" className="font-semibold">
          {r.format}
          {a?.family ? ' · Office Open XML' : ''}
        </h2>
        <span className="break-all text-text-secondary">
          <bdi>{r.name}</bdi>
        </span>
      </div>
      {r.mismatch && (
        <p className="border-l-2 border-kind-1 pl-3" role="alert">
          Расширение .<bdi>{r.extension}</bdi> не соответствует обнаруженному формату {r.format}.
        </p>
      )}
      {r.warning && <p className="border-l-2 border-kind-1 pl-3">{r.warning}</p>}
      <dl className="grid gap-3 sm:grid-cols-3">
        {Object.entries({
          Размер: r.size.toLocaleString('ru-RU') + ' байт',
          Расширение: r.extension || 'Нет',
          'Заявленный тип': r.type || 'Не указан',
        }).map(([field, value]) => (
          <div key={field} className="min-w-0">
            <dt className="text-xs text-text-secondary">{field}</dt>
            <dd className="break-all">
              <bdi>{value}</bdi>
            </dd>
          </div>
        ))}
      </dl>
      <div className="space-y-2 border-t border-grid pt-3">
        <h3 className="font-semibold">SHA-256</h3>
        <code className="block break-all text-xs">{r.sha256}</code>
        <div className="flex flex-wrap items-center gap-2">
          <CopyButton text={r.sha256} label="Скопировать SHA-256" />
          <Button onClick={() => setLookup(!lookup)}>
            {lookup ? 'Скрыть совпадения' : 'Найти SHA-256 в STools'}
          </Button>
          <span className="text-xs text-text-secondary">Во внутренний поиск отправляется только хеш.</span>
        </div>
        {lookup && <HashMatches hash={r.sha256} />}
      </div>
      {a && (
        <section className="space-y-2 border-t border-grid pt-3">
          <h3 className="font-semibold">Содержимое архива · {a.total}</h3>
          {a.macros && (
            <p className="border-l-2 border-kind-1 pl-3">Есть признак макросов VBA — vbaProject.bin.</p>
          )}
          {a.encrypted > 0 && <p>Зашифрованных записей · {a.encrypted}</p>}
          {a.total > a.entries.length && (
            <p>
              Показаны первые {a.entries.length} из {a.total} записей. Сводка учитывает весь каталог.
            </p>
          )}
          {a.entries.length > 0 && (
            <div className="max-h-80 overflow-auto rounded border border-grid">
              <table className="w-full text-left text-xs">
                <thead className="sticky top-0 bg-surface text-text-secondary">
                  <tr>
                    <th className="p-2">Имя</th>
                    <th className="p-2 text-right">Размер, байт</th>
                    <th className="p-2">Признаки</th>
                  </tr>
                </thead>
                <tbody>
                  {a.entries.map((entry, i) => (
                    <tr className="border-t border-grid" key={i}>
                      <td className="break-all p-2 font-mono">
                        <bdi>{entry.name}</bdi>
                      </td>
                      <td className="p-2 text-right tabular-nums">{entry.size.toLocaleString('ru-RU')}</td>
                      <td className="p-2">
                        {[entry.encrypted ? 'Шифрование' : '', entry.macro ? 'VBA' : '']
                          .filter(Boolean)
                          .join(', ') || '—'}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
          <p className="text-xs text-text-secondary">
            Размеры и признаки взяты из каталога без распаковки. Отсутствие отметки VBA не исключает других
            макросов.
          </p>
        </section>
      )}
      {!!r.hex && (
        <details className="border-t border-grid pt-3">
          <summary className="cursor-pointer font-semibold">
            HEX · первые {Math.min(256, r.size)} байт
          </summary>
          <pre className="mt-2 overflow-auto rounded bg-app-bg p-3 font-mono text-xs">{r.hex}</pre>
        </details>
      )}
      <p className="text-xs text-text-secondary">
        Определение формата по сигнатуре не подтверждает безопасность или целостность файла.
      </p>
    </section>
  )
}

type Source = { mail: File | string; file: MailFile }
export function FileInspector({ source }: { source?: Source }) {
  const picker = useRef<HTMLInputElement>(null)
  const [file, setFile] = useState<File>()
  const [report, setReport] = useState<FileReport>()
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const cancel = useRef<() => void>(() => {})
  useEffect(() => () => cancel.current(), [])
  function reset(next?: File) {
    cancel.current()
    setFile(next)
    setBusy(false)
    setError('')
    setReport(undefined)
  }
  async function check() {
    const original = source?.mail ?? file
    if (original === undefined) return
    if (typeof original !== 'string' && original.size > 16 * 1024 * 1024) {
      setError('Файл превышает 16 МиБ.')
      return
    }
    let stopped = false,
      worker: Worker | undefined
    const timer = setTimeout(() => finish('Время анализа превысило 20 секунд.'), 20000)
    cancel.current = () => {
      stopped = true
      clearTimeout(timer)
      worker?.terminate()
    }
    function finish(message = '', data?: FileReport) {
      if (stopped) return
      cancel.current()
      setBusy(false)
      setError(message)
      setReport(data)
    }
    setBusy(true)
    setError('')
    setReport(undefined)
    try {
      const input = typeof original === 'string' ? original : await original.arrayBuffer()
      if (stopped) return
      worker = new Worker(new URL('../lib/investigation.worker.ts', import.meta.url), { type: 'module' })
      worker.onmessage = ({ data }) => finish(data.error, data.result)
      worker.onerror = () => finish('Не удалось запустить локальный анализ.')
      worker.postMessage(
        {
          kind: source ? 'attachment' : 'file',
          input,
          name: file?.name,
          type: file?.type,
          msg: typeof original !== 'string' && /\.msg$/i.test(original.name),
          file: source?.file,
        },
        typeof input === 'string' ? [] : [input],
      )
    } catch {
      finish('Не удалось прочитать файл. Выберите его заново.')
    }
  }
  return (
    <div className="min-w-0 space-y-3">
      {!source && (
        <>
          <input
            ref={picker}
            type="file"
            className="hidden"
            aria-label="Файл для проверки"
            onChange={(e) => {
              const f = e.target.files?.[0]
              e.target.value = ''
              if (f) reset(f)
            }}
          />
          <button
            type="button"
            className="flex w-full flex-col items-center gap-2 rounded border border-dashed border-border bg-surface px-4 py-8 hover:bg-row-hover focus-visible:ring-2 focus-visible:ring-focus-ring"
            onClick={() => picker.current?.click()}
            onDragOver={(e) => e.preventDefault()}
            onDrop={(e) => {
              e.preventDefault()
              const f = e.dataTransfer.files[0]
              if (f) reset(f)
            }}
          >
            <Upload size={23} aria-hidden />
            <span className="break-all font-semibold">{file ? <bdi>{file.name}</bdi> : 'Выбрать файл'}</span>
            <span className="text-xs text-text-secondary">
              {file
                ? file.size.toLocaleString('ru-RU') + ' байт · нажмите для замены'
                : 'Или перетащите его сюда · до 16 МиБ'}
            </span>
          </button>
        </>
      )}
      <div className="flex flex-wrap items-center gap-2">
        {(!source || !report) && (
          <Button
            variant={source ? 'secondary' : 'primary'}
            loading={busy}
            disabled={!source && !file}
            onClick={check}
          >
            {source ? 'Проверить' : 'Проверить файл'}
          </Button>
        )}
        {(busy || report || error || file) && (
          <Button onClick={() => reset()}>{busy ? 'Отменить' : source ? 'Закрыть' : 'Очистить'}</Button>
        )}
        {busy && <span role="status">Чтение и проверка файла…</span>}
      </div>
      {error && (
        <p role="alert" className="rounded border border-kind-1/50 p-3">
          {error}
        </p>
      )}
      {report && <Details report={report} />}
    </div>
  )
}
export function FileInspectorPage() {
  return (
    <div className="h-full min-w-0 overflow-y-auto p-4 md:p-6">
      <div className="mx-auto max-w-5xl space-y-4 text-sm">
        <p className="text-text-secondary">
          Проверка формата, SHA-256 и содержимого ZIP и Office. Файл остаётся в браузере. Вложения и макросы
          не запускаются.
        </p>
        <FileInspector />
      </div>
    </div>
  )
}
