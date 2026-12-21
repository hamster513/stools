import { useImperativeHandle, useLayoutEffect, useMemo, useRef, useState, type Ref } from 'react'
import type { ValidationFormat, ValidationResult } from '../lib/validator'

type Props = {
  ref: Ref<() => void>
  value: string
  onChange: (value: string) => void
  format: ValidationFormat
  result: ValidationResult | null
}

const lineHeight = 20
const inset = 8

export function ValidatorEditor({ ref, value, onChange, format, result }: Props) {
  const field = useRef<HTMLTextAreaElement>(null)
  const marker = useRef<HTMLSpanElement>(null)
  const [view, setView] = useState({ top: 0, left: 0, height: 300, width: 0 })
  const text = useMemo(() => value.replace(/\r\n?/g, '\n'), [value])
  const count = useMemo(() => {
    let n = 1
    for (let i = 0; i < text.length; i++) if (text[i] === '\n') n++
    return n
  }, [text])
  const line = result?.line
  const offset = result?.offset
  const prefix = useMemo(() => {
    if (!offset) return ''
    return text.slice(text.lastIndexOf('\n', offset - 1) + 1, offset)
  }, [text, offset])
  const token =
    offset !== undefined && result?.tokenLength
      ? text.slice(offset, offset + result.tokenLength)
      : (text.slice(offset, (offset ?? 0) + 2).match(/^[^\n]/u)?.[0] ?? ' ')
  const first = Math.max(1, Math.floor((view.top - inset) / lineHeight) + 1)
  const last = Math.min(count, first + Math.ceil(view.height / lineHeight) + 1)
  const y = (number: number) => inset + (number - 1) * lineHeight - view.top

  function sync() {
    const el = field.current
    if (!el) return
    const { scrollTop: top, scrollLeft: left, clientHeight: height, clientWidth: width } = el
    setView((prev) =>
      prev.top === top && prev.left === left && prev.height === height && prev.width === width
        ? prev
        : { top, left, height, width },
    )
  }

  useLayoutEffect(() => {
    const observer = new ResizeObserver(sync)
    observer.observe(field.current!)
    return () => observer.disconnect()
  }, [])

  function reveal(row: number | undefined) {
    const el = field.current
    if (!el || !row) return
    el.scrollTop = inset + (row - 1) * lineHeight - (el.clientHeight - lineHeight) / 2
    const x = marker.current?.offsetLeft ?? 0
    el.scrollLeft = Math.max(0, x + inset - el.clientWidth / 2)
    el.scrollIntoView({ block: 'nearest' })
  }

  useLayoutEffect(() => {
    reveal(line)
    sync()
  }, [line, result, text])

  useImperativeHandle(ref, () => () => {
    const el = field.current
    if (!el || offset === undefined) return
    el.focus({ preventScroll: true })
    el.setSelectionRange(offset, offset)
    reveal(line)
    sync()
  })

  return (
    <div
      className="flex overflow-hidden rounded border border-border bg-app-bg font-mono text-xs text-text focus-within:ring-2 focus-within:ring-focus-ring"
      style={{ lineHeight: lineHeight + 'px', tabSize: 4 }}
    >
      <div
        aria-hidden="true"
        className="relative shrink-0 select-none overflow-hidden border-r border-border bg-surface text-right text-text-secondary"
        style={{ width: Math.max(4, String(count).length + 2) + 'ch', height: view.height }}
      >
        {Array.from({ length: Math.max(0, last - first + 1) }, (_, i) => {
          const number = first + i
          return (
            <div
              key={number}
              className={
                'absolute inset-x-0 pr-[1ch] ' +
                (line === number ? 'border-l-2 border-kind-1 bg-kind-1/15 font-bold text-kind-1' : '')
              }
              style={{ top: y(number) }}
            >
              {number}
            </div>
          )
        })}
      </div>
      <div className="relative min-w-0 flex-1">
        <textarea
          ref={field}
          id="validator-input"
          aria-labelledby="validator-input-label"
          aria-invalid={result?.status === 'invalid'}
          aria-describedby={result ? 'validator-result' : undefined}
          className="block h-[300px] min-h-[160px] w-full resize-y overflow-auto bg-transparent placeholder:text-text-secondary focus:outline-none"
          style={{ padding: inset, font: 'inherit', lineHeight: 'inherit', tabSize: 'inherit' }}
          wrap="off"
          value={value}
          onScroll={sync}
          onChange={(event) => onChange(event.target.value)}
          spellCheck={false}
          autoCapitalize="off"
          autoComplete="off"
          placeholder={format === 'json' ? '{"example": true}' : '<example>Текст</example>'}
        />
        {line && offset !== undefined && (
          <div
            aria-hidden="true"
            className="pointer-events-none absolute left-0 top-0 select-none overflow-hidden"
            style={{ height: view.height, width: view.width }}
          >
            <div className="absolute inset-x-0 bg-kind-1/10" style={{ top: y(line), height: lineHeight }}>
              {result.column && (
                <div className="absolute whitespace-pre text-transparent" style={{ left: inset - view.left }}>
                  {prefix}
                  <span ref={marker} className="border-b-2 border-kind-1 bg-kind-1/20">
                    {token}
                  </span>
                </div>
              )}
            </div>
          </div>
        )}
      </div>
    </div>
  )
}
