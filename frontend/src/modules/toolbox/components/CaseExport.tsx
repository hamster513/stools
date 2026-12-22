import { useState } from 'react'
import { Button } from '@/components/ui/Button'
import type { Row } from '../lib/workbench'
import { caseReport } from '../lib/summary'
import { downloadLocal } from '../lib/download'
import { useDesk } from '../lib/desk'

export function CaseExport({ rows }: { rows: Row[] }) {
  const [show, setShow] = useState(false)
  const desk = useDesk()
  const report = show ? caseReport(rows) : ''
  function print() {
    const frame = document.createElement('iframe')
    frame.hidden = true
    document.body.append(frame)
    const doc = frame.contentDocument
    if (doc && frame.contentWindow) {
      const pre = doc.createElement('pre')
      pre.style.whiteSpace = 'pre-wrap'
      pre.style.overflowWrap = 'anywhere'
      pre.textContent = report
      doc.body.append(pre)
      frame.contentWindow.print()
    }
    window.setTimeout(() => frame.remove(), 30000)
  }
  return (
    <div className="space-y-2 rounded border border-grid p-3">
      <button className="font-semibold" aria-expanded={show} onClick={() => setShow(!show)}>
        {show ? 'Скрыть отчёт' : 'Подготовить отчёт'}
      </button>
      {show && (
        <>
          <p className="text-xs text-text-secondary">
            Сводка и выбранные поля без оригиналов файлов. Перед распространением проверьте имена, адреса и
            тексты событий.
          </p>
          <pre className="max-h-80 overflow-auto whitespace-pre-wrap break-words bg-app-bg p-2 text-xs">
            {report}
          </pre>
          <div className="flex flex-wrap gap-2">
            <Button onClick={print}>Печать</Button>
            <Button onClick={() => downloadLocal('investigation.txt', report)}>Скачать отчёт</Button>
            <Button onClick={() => desk.send('/toolbox/scrub/new', report)}>Передать в Blindspot</Button>
          </div>
        </>
      )}
    </div>
  )
}
