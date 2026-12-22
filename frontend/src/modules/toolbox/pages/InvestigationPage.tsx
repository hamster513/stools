import { useEffect, useRef, useState } from 'react'
import { Button } from '@/components/ui/Button'
import { FIELD } from '@/components/ui/Field'
import { useCan } from '@/lib/can'
import { FileInspector } from '../components/FileInspector'
import { IndicatorList, UrlDetails } from '../components/IndicatorList'
import { inspectUrl, type Indicator, type UrlReport } from '../lib/indicators'
import type { MailReport } from '../lib/mail'

type Kind = 'mail' | 'ioc' | 'url'
type Result = { mail: MailReport } | { ioc: Indicator[] } | { url: UrlReport }
const titles = { mail: 'Разобрать письмо', ioc: 'Извлечь IOC', url: 'Разобрать URL' }
const hints = {
  mail: 'Выберите EML или MSG до 16 МиБ либо вставьте почтовые заголовки. Вложения не открываются, HTML показывается как текст.',
  ioc: 'Вставьте отчёт, лог или список либо выберите текстовый файл UTF-8 до 1 МиБ. Обезвреженные адреса восстанавливаются для анализа.',
  url: 'Вставьте ссылку HTTP(S), в том числе обезвреженную. Переходов по ссылке и запросов DNS не будет.',
}
function MailDetails({ mail: m, original }: { mail: MailReport; original: File|string }) {
  return (
    <div className="space-y-4 text-sm">
      <section className="space-y-3 rounded border border-grid bg-surface p-4">
        <h2 className="font-semibold">Письмо</h2>
        <dl className="grid gap-x-4 gap-y-1 sm:grid-cols-[auto_1fr]">
          {Object.entries(m.fields)
            .filter(([, v]) => v)
            .map(([k, v]) => (
              <div key={k} className="contents">
                <dt className="text-text-secondary">{k}</dt>
                <dd className="break-all">
                  <bdi>{v}</bdi>
                </dd>
              </div>
            ))}
        </dl>
        {m.warnings.map((w, i) => (
          <p key={i} className="border-l-2 border-kind-1 pl-3">
            {w}
          </p>
        ))}
        <h3 className="font-semibold">SPF · DKIM · DMARC</h3>
        <p className="break-all font-mono">
          {m.checks.join(' · ') || 'Нет результатов в Authentication-Results'}
        </p>
        <p className="text-xs text-text-secondary">
          Это сведения из заголовков письма. Они могут быть подделаны. Подписи и DNS независимо не
          проверяются.
        </p>
        {!!m.auth.length && (
          <details>
            <summary className="cursor-pointer">Заголовки проверок</summary>
            {m.auth.map((v, i) => (
              <p className="mt-2 break-all font-mono text-xs" key={i}>
                {v}
              </p>
            ))}
          </details>
        )}
      </section>
      <details className="rounded border border-grid p-3">
        <summary className="cursor-pointer font-semibold">Маршрут доставки · {m.route.length}</summary>
        <ol className="ml-5 list-decimal space-y-3 pt-3">
          {m.route.map((v, i) => (
            <li className="break-all font-mono text-xs" key={i}>
              {v}
            </li>
          ))}
        </ol>
        <p className="text-xs text-text-secondary">
          {m.route.length ? 'Received в порядке от первого узла к последнему.' : 'Нет заголовков Received.'}
        </p>
      </details>
      <details className="rounded border border-grid p-3">
        <summary className="cursor-pointer font-semibold">Текст письма</summary>
        <pre className="mt-3 max-h-80 overflow-auto whitespace-pre-wrap break-words text-xs">
          {m.body || 'Нет текста'}
        </pre>
      </details>
      <section>
        <h3 className="mb-2 font-semibold">Вложения · {m.files.length}</h3>
        {m.files.map((f, i) => (
          <div key={i} className="space-y-2 break-words border-t border-grid py-2">
            <bdi>{f.name}</bdi> · {f.type} · {f.size} байт
            <p className="break-all font-mono text-xs">SHA-256 · {f.sha256}</p>
            <FileInspector source={{ mail: original, file: f }} />
          </div>
        ))}
      </section>
      <IndicatorList rows={m.indicators} />
    </div>
  )
}
export function InvestigationPage({ kind, onScrub,initialText='' }: { initialText?:string;kind: Kind; onScrub?: (file: File) => void }) {
  const { write } = useCan()
  const [text, setText] = useState(initialText),
    [file, setFile] = useState<File>()
  const [error, setError] = useState(''),
    [result, setResult] = useState<Result>()
  const [busy, setBusy] = useState(false)
  const generation = useRef(0),
    worker = useRef<Worker | null>(null)
  const picker = useRef<HTMLInputElement>(null)
  useEffect(
    () => () => {
      generation.current++
      worker.current?.terminate()
    },
    [],
  )
  function reset(value = '', selected?: File) {
    generation.current++
    worker.current?.terminate()
    setBusy(false)
    setText(value)
    setFile(selected)
    setResult(undefined)
    setError('')
  }
  async function run() {
    const id = ++generation.current
    setResult(undefined)
    setError('')
    setBusy(true)
    try {
      if (kind === 'url') {
        setResult({ url: inspectUrl(text) })
        setBusy(false)
        return
      }
      const limit = kind === 'mail' ? 16 : 1
      if ((file?.size ?? new TextEncoder().encode(text).length) > limit * 1024 * 1024)
        throw new Error('Лимит ввода — ' + limit + ' МиБ.')
      let input: string | ArrayBuffer = file ? await file.arrayBuffer() : text
      if (generation.current !== id) return
      if (kind === 'ioc' && typeof input !== 'string') {
        try {
          input = new TextDecoder('utf-8', { fatal: true }).decode(input)
        } catch {
          throw new Error('Для извлечения IOC нужен текстовый файл UTF-8.')
        }
      }
      const task = new Worker(new URL('../lib/investigation.worker.ts', import.meta.url), { type: 'module' })
      worker.current = task
      const finish = (message?: string) => {
        task.terminate()
        clearTimeout(timer)
        if (generation.current !== id) return
        setBusy(false)
        if (message) setError(message)
      }
      const timer = setTimeout(() => finish('Разбор занял более 20 секунд. Сократите входные данные.'), 20000)
      task.onmessage = ({ data }) => {
        if (generation.current === id && !data.error)
          setResult(kind === 'mail' ? { mail: data.result } : { ioc: data.result })
        finish(data.error)
      }
      task.onerror = () => finish('Не удалось запустить локальный анализ.')
      task.postMessage(
        { kind, input, msg: file && /\.msg$/i.test(file.name) },
        typeof input === 'string' ? [] : [input],
      )
    } catch (e) {
      if (generation.current === id) {
        setError(e instanceof Error ? e.message : 'Ошибка чтения данных.')
        setBusy(false)
      }
    }
  }
  const label =
    kind === 'mail'
      ? 'Заголовки или исходный текст письма'
      : kind === 'ioc'
        ? 'Текст для извлечения IOC'
        : 'Адрес URL'
  return (
    <div className="h-full min-w-0 overflow-y-auto p-4 md:p-6">
      <div className="mx-auto max-w-5xl space-y-4 text-sm text-text">
        <p className="text-text-secondary">{hints[kind]} Разбор выполняется в браузере.</p>
        <form
          className="space-y-3"
          onSubmit={(e) => {
            e.preventDefault()
            if (!busy) void run()
          }}
        >
          {kind !== 'url' && (
            <div className="flex flex-wrap items-center gap-3">
              <input
                ref={picker}
                className="hidden"
                aria-label="Файл для анализа"
                type="file"
                accept={kind === 'mail' ? '.eml,.msg' : '.txt,.log,.json,.csv,.xml,.md,text/*'}
                onChange={(e) => {
                  const f = e.target.files?.[0]
                  e.target.value = ''
                  if (!f) return
                  if (kind === 'mail' && !/\.(eml|msg)$/i.test(f.name)) {
                    reset()
                    setError('Выберите EML или MSG.')
                    return
                  }
                  reset('', f)
                }}
              />
              <Button onClick={() => picker.current?.click()}>
                {file ? 'Сменить файл' : 'Выбрать файл'}
              </Button>
              {file && (
                <>
                  <span className="break-all">
                    <bdi>{file.name}</bdi> · {file.size} байт
                  </span>
                  <Button onClick={() => reset()}>Ввести текст</Button>
                </>
              )}
            </div>
          )}
          {!file && (
            <div>
              <label className="mb-1 block" htmlFor="analysis-input">
                {label}
              </label>
              <textarea
                id="analysis-input"
                className={FIELD + ' w-full resize-y font-mono text-xs'}
                rows={kind === 'url' ? 3 : result ? 4 : 9}
                spellCheck={false}
                autoComplete="off"
                autoCapitalize="off"
                value={text}
                onChange={(e) => reset(e.target.value)}
                placeholder={
                  kind === 'mail'
                    ? 'From: …'
                    : kind === 'ioc'
                      ? 'CVE-2026-1234, 192.0.2.1, example[.]org'
                      : 'hxxps://example[.]org/path?key=value'
                }
              />
            </div>
          )}
          <div className="flex flex-wrap gap-2">
            <Button type="submit" variant="primary" loading={busy} disabled={!file && !text.trim()}>
              {titles[kind]}
            </Button>
            <Button onClick={() => reset()}>{busy ? 'Отменить' : 'Очистить'}</Button>
            {write && onScrub && file && result && (
              <Button onClick={() => onScrub(file)}>Открыть в Blindspot</Button>
            )}
          </div>
        </form>
        {error && (
          <p role="alert" className="rounded border border-kind-1/50 p-3">
            {error}
          </p>
        )}
        {result &&
          ('mail' in result ? (
            <MailDetails mail={result.mail} original={file ?? text} />
          ) : 'ioc' in result ? (
            <IndicatorList rows={result.ioc} />
          ) : (
            <UrlDetails report={result.url} />
          ))}
      </div>
    </div>
  )
}
