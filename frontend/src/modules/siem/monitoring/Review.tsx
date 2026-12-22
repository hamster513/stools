import { useState } from 'react'
import { AlertTriangle, CheckCircle2, CircleSlash, Copy, Loader2 } from 'lucide-react'
import { Button } from '@/components/ui/Button'
import { nameOf, type Asset, type Run } from './api'

export function Targets({ items, select }: { items: Asset[]; select?: (id: number) => void }) {
  if (!items.length) return null
  return (
    <details>
      <summary className="cursor-pointer py-1 font-medium">Активы пилота · {items.length}</summary>
      <div className="max-h-52 overflow-auto">
        <table className="w-full text-left text-xs [&_td]:px-1 [&_td]:py-1.5 [&_th]:p-1">
          <thead className="sticky top-0 bg-surface text-text-secondary">
            <tr><th>Актив</th><th>IP</th><th>UUID из VM</th></tr>
          </thead>
          <tbody>
            {items.map(asset => (
              <tr className="border-t border-grid" key={asset.id}>
                <td className="break-all">
                  {select
                    ? <button className="cursor-pointer rounded text-left underline focus-visible:ring-2 focus-visible:ring-focus-ring"
                        type="button" onClick={() => select(asset.id)}>{nameOf(asset)}</button>
                    : nameOf(asset)}
                  <div className="text-text-secondary">{[asset.dc && 'Контроллер домена', asset.os].filter(Boolean).join(' · ')}</div>
                </td>
                <td>{asset.ip || '—'}</td>
                <td className="break-all">{asset.uuid || 'Не подтверждён'}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </details>
  )
}

function Query({ text, title }: { text: string; title: string }) {
  const [result, setResult] = useState('')
  async function copy() {
    try {
      await navigator.clipboard.writeText(text)
      setResult('Скопировано')
    } catch {
      setResult('Копирование недоступно. Выделите текст запроса вручную.')
    }
  }
  if (!text) return null
  return (
    <div className="min-w-0 space-y-1">
      <div className="flex flex-wrap items-center justify-between gap-1">
        <h4 className="text-xs font-medium">{title}</h4>
        <span role="status" className="text-xs text-text-secondary">{result}</span>
        <Button onClick={copy}><Copy size={14} aria-hidden />Копировать PDQL</Button>
      </div>
      <pre className="max-h-44 overflow-auto rounded bg-app-bg p-2 text-xs whitespace-pre-wrap break-all">{text}</pre>
    </div>
  )
}

export function Queries({ plan }: { plan: Pick<Run, 'pdql' | 'control'> }) {
  if (!plan.pdql && !plan.control) return null
  return (
    <details className="min-w-0 space-y-2">
      <summary className="cursor-pointer py-1 text-sm font-medium">Запросы PDQL для сверки в MaxPatrol</summary>
      <p className="text-xs text-text-secondary">Запросы охватывают весь план сбора. Фильтры реестра в них не входят.</p>
      <Query key={plan.pdql} text={plan.pdql} title="Агрегация за период" />
      <Query key={plan.control} text={plan.control} title="Контрольный подсчёт" />
    </details>
  )
}

const statuses = {
  done: { label: 'Завершён', Icon: CheckCircle2 },
  failed: { label: 'Ошибка', Icon: AlertTriangle },
  cancelled: { label: 'Остановлен', Icon: CircleSlash },
  running: { label: 'В работе', Icon: Loader2 },
}

export function RunStatus({ run }: { run: Run }) {
  const { Icon, label } = statuses[run.status]
  return (
    <span className="inline-flex items-center gap-1.5 font-medium">
      <Icon aria-hidden size={15} className={run.status === 'running' ? 'motion-safe:animate-spin' : undefined} />
      {label} · {run.completed}/{run.windows} окон
    </span>
  )
}
