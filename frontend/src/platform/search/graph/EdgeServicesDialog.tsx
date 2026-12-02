import { useEffect, useId, useRef } from 'react'
import { X } from 'lucide-react'
import { Button } from '@/components/ui/Button'
import { Link } from '@/lib/router'
import type { Edge } from './model'
import { serviceLabel, serviceSummary } from './networkServices'

export function EdgeServicesDialog({ edge, from, to, onClose }: { edge: Edge; from: string; to: string; onClose: () => void }) {
  const ref = useRef<HTMLDialogElement>(null)
  const titleId = useId()
  useEffect(() => {
    if (ref.current && !ref.current.open) ref.current.showModal()
  }, [])
  const sources = new Map(edge.evidence.filter(item => item.href).map(item => [item.href, item]))
  return <dialog ref={ref} aria-labelledby={titleId} onClose={onClose}
    className="m-auto max-h-[85dvh] w-[calc(100%-2rem)] max-w-xl overflow-y-auto rounded-lg border border-border bg-surface p-0 text-text shadow-xl backdrop:bg-black/60">
    <div className="flex items-start gap-3 border-b border-grid p-4">
      <div className="min-w-0 flex-1">
        <h2 id={titleId} className="text-base font-semibold">Протоколы и порты</h2>
        <p className="mt-1 break-words text-sm text-text-secondary">{from} → {to}</p>
      </div>
      <Button variant="ghost" aria-label="Закрыть окно" onClick={() => ref.current?.close()}><X size={16} /></Button>
    </div>
    <div className="space-y-4 p-4 text-sm">
      <ul aria-label="Все протоколы и порты" className="flex flex-wrap gap-2">
        {edge.services?.map(service => <li key={serviceLabel(service)} className="rounded border border-border px-2 py-1 font-mono text-xs">{serviceLabel(service)}</li>)}
      </ul>
      <div>
        <h3 className="mb-2 font-medium">Маршруты</h3>
        <ul className="divide-y divide-grid">{(edge.steps ?? [{ from, to, label: edge.label }]).map((step, index) =>
          <li key={index} className="break-words py-2">
            <p>{step.label}{!!edge.steps && !!step.services?.length && <span className="ml-2 font-mono text-xs">{serviceSummary(step.services)}</span>}</p>
            {edge.steps && <p className="text-xs text-text-secondary">{step.from} → {step.to}</p>}
          </li>)}
        </ul>
      </div>
      {sources.size > 0 && <div>
        <h3 className="mb-1 font-medium">Источники</h3>
        <ul className="space-y-1">{[...sources.values()].map(item => <li key={item.href}>
          <Link to={item.href} className="break-words text-primary hover:underline">{item.source} · {item.title}</Link>
        </li>)}</ul>
      </div>}
    </div>
  </dialog>
}
