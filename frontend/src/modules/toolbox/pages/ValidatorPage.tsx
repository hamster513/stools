import { useEffect, useRef, useState } from 'react'
import { Button } from '@/components/ui/Button'
import { ValidatorEditor } from '../components/ValidatorEditor'
import { FIELD } from '@/components/ui/Field'
import { MAX_INPUT_BYTES } from '../lib/structured'
import { decodeValidationFile, validateDocument } from '../lib/validator'
import type { ValidationFormat, ValidationResult } from '../lib/validator'

export function ValidatorPage() {
  const [format, setFormat] = useState<ValidationFormat>('json')
  const [input, setInput] = useState('')
  const [filename, setFilename] = useState('')
  const [reading, setReading] = useState(false)
  const [result, setResult] = useState<ValidationResult | null>(null)
  const file = useRef<HTMLInputElement>(null)
  const jump = useRef<() => void>(null)
  const notice = useRef<HTMLDivElement>(null)
  const generation = useRef(0)

  useEffect(() => { if (result && result.status !== 'valid') notice.current?.focus({ preventScroll: !!result.line }) }, [result])
  useEffect(() => () => { generation.current++ }, [])

  function edit(text: string) {
    generation.current++; setReading(false); setInput(text); setFilename(''); setResult(null)
  }
  async function loadFile(selected?: File) {
    if (!selected) return
    const id = ++generation.current
    setResult(null); setReading(true)
    try {
      if (selected.size > MAX_INPUT_BYTES) throw new Error('Файл превышает 1 МиБ.')
      const text = decodeValidationFile(new Uint8Array(await selected.arrayBuffer()))
      if (generation.current !== id) return
      setInput(text); setFilename(selected.name)
      if (/\.xml$/i.test(selected.name)) setFormat('xml')
      else if (/\.json$/i.test(selected.name)) setFormat('json')
    } catch (error) {
      if (generation.current === id) setResult({ status: 'unsupported', message: error instanceof Error ? error.message : 'Не удалось прочитать файл.' })
    } finally { if (generation.current === id) setReading(false) }
  }

  return (
    <div className="h-full min-w-0 overflow-y-auto p-4 md:p-6">
      <div className="mx-auto max-w-5xl space-y-4">
        <p className="text-sm text-text-secondary">Проверка синтаксиса JSON и XML. Текст и файлы обрабатываются в браузере и не отправляются на сервер. До 1 МиБ, файлы в UTF-8.</p>
        <form className="space-y-4" onSubmit={event => { event.preventDefault(); if (!reading) setResult(validateDocument(input, format)) }}>
          <div className="flex flex-wrap items-end gap-3">
            <label className="space-y-1 text-sm text-text" htmlFor="validator-format">
              <span id="validator-format-label" className="block">Формат</span>
              <select aria-labelledby="validator-format-label" id="validator-format" className={FIELD} value={format} onChange={event => { generation.current++; setReading(false); setFormat(event.target.value as ValidationFormat); setResult(null) }}>
                <option value="json">JSON</option><option value="xml">XML</option>
              </select>
            </label>
            <Button type="button" onClick={() => file.current?.click()}>Загрузить файл</Button>
            <input ref={file} type="file" accept=".json,.xml,.txt,application/json,application/xml,text/xml,text/plain" aria-label="Файл для проверки" className="hidden" onChange={event => { void loadFile(event.target.files?.[0]); event.target.value = '' }} />
            {filename && <span className="min-w-0 break-all text-xs text-text-secondary">{filename}</span>}
          </div>
          <div className="space-y-1">
            <label id="validator-input-label" htmlFor="validator-input" className="block text-sm text-text">Документ</label>
            <ValidatorEditor ref={jump} value={input} onChange={edit} format={format} result={result} />
          </div>
          <div className="flex flex-wrap items-center gap-3">
            <Button type="submit" variant="primary" disabled={reading}>Проверить</Button>
            <Button type="button" onClick={() => edit('')}>Очистить</Button>
            {reading && <span role="status" className="text-sm text-text-secondary">Чтение файла…</span>}
          </div>
        </form>
        {result && <div ref={notice} id="validator-result" tabIndex={-1} role={result.status === 'valid' ? 'status' : 'alert'} className={`min-w-0 rounded border p-4 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-focus-ring ${result.status === 'valid' ? 'border-kind-accepted/50 bg-kind-accepted/5' : 'border-kind-1/50 bg-kind-1/5'}`}>
          <h2 className="text-sm font-semibold text-text">{result.status === 'valid' ? 'Синтаксис корректен' : result.status === 'invalid' ? 'Ошибка проверки' : 'Проверка не выполнена'}</h2>
          <p className="mt-1 whitespace-pre-wrap break-words text-sm text-text">{result.message}</p>
          {result.line && (
            <button type="button" className="mt-2 text-sm text-text underline underline-offset-4 focus-visible:ring-2 focus-visible:ring-focus-ring" onClick={() => jump.current?.()}>
              Строка {result.line}{result.column ? ', столбец ' + result.column : ''}
            </button>
          )}
          {result.excerpt !== undefined && <pre className="mt-2 max-w-full overflow-x-auto rounded bg-surface p-3 font-mono text-xs text-text">{result.excerpt}</pre>}
        </div>}
        <p className="text-xs text-text-secondary">Проверяется только синтаксис, без XSD и JSON Schema. DTD и объявления ENTITY не поддерживаются. Исходный документ не изменяется.</p>
      </div>
    </div>
  )
}
