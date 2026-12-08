import { useEffect, useRef, useState } from 'react'
import { Check, Copy } from 'lucide-react'

/** Copies the original command, including whitespace, without its surrounding description. */
export function CopyableCommand({ text }: { text: string }) {
  const [state, setState] = useState<'idle' | 'copying' | 'copied' | 'error'>('idle')
  const timer = useRef<ReturnType<typeof setTimeout>>(undefined)
  const active = useRef(false)

  useEffect(() => {
    active.current = true
    return () => {
      active.current = false
      clearTimeout(timer.current)
    }
  }, [])

  async function copy() {
    clearTimeout(timer.current)
    setState('copying')
    try {
      await navigator.clipboard.writeText(text)
      if (!active.current) return
      setState('copied')
      timer.current = setTimeout(() => setState('idle'), 2500)
    } catch {
      if (active.current) setState('error')
    }
  }

  const label = state === 'copied' ? 'Скопировано' : 'Копировать команду'
  return (
    <div className="mt-1">
      <div className="relative min-h-8 rounded bg-app-bg pr-10">
        <pre className="overflow-x-auto px-2 py-1 font-mono text-[11px] text-text">{text}</pre>
        <button
          type="button"
          onClick={copy}
          disabled={state === 'copying'}
          aria-label={label}
          title={label}
          className="absolute top-0 right-0 inline-flex h-8 w-8 items-center justify-center rounded text-text-secondary hover:bg-row-hover hover:text-text focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-focus-ring disabled:opacity-50"
        >
          {state === 'copied' ? <Check size={14} className="text-kind-accepted" aria-hidden /> : <Copy size={14} aria-hidden />}
        </button>
      </div>
      <span role="status" className={state === 'error' ? 'mt-1 block text-[11px] text-kind-1' : 'sr-only'}>
        {state === 'copied' ? 'Команда скопирована' : state === 'error' ? 'Не удалось скопировать: браузер не разрешил доступ к буферу обмена. Можно выделить и скопировать текст вручную.' : ''}
      </span>
    </div>
  )
}
