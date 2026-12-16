import { useScrollToAnchor } from '@/platform/settings/useScrollToAnchor'
import { ExternalDomainsSection } from './external-domains/CollectionSection'
import { useRef, useState } from 'react'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import { Upload } from 'lucide-react'
import { Button } from '@/components/ui/Button'
import { useCan } from '@/lib/can'
import { useRouter } from '@/lib/router'
import { ScanFactorySettings } from './ScanFactory'
import { NettraceSettings } from './NettraceSettings'
import { RadarDataset } from './RadarDataset'
import { sendFiles, type Preview, type Snapshot } from './api'

export function RadarSettingsPage() {
  return <RadarDataset><Settings /></RadarDataset>
}

function Settings() {
  useScrollToAnchor(true)
  const { write } = useCan('radar')
  const { navigate } = useRouter()
  const qc = useQueryClient()
  const input = useRef<HTMLInputElement>(null)
  const [files, setFiles] = useState<File[]>([])
  const [error, setError] = useState('')
  const preview = useMutation({ mutationFn: (selected: File[]) => sendFiles<{ items: Preview[] }>('preview', selected) })
  const save = useMutation({ mutationFn: (selected: File[]) => sendFiles<{ items: Snapshot[]; dns_run_id: number }>('import', selected), onSuccess: () => qc.invalidateQueries({ queryKey: ['radar'] }) })
  const busy = preview.isPending || save.isPending
  function select(list: FileList | null) {
    preview.reset(); save.reset(); setError('')
    const selected = Array.from(list ?? [])
    setFiles(selected)
    if (selected.some(f => /[.]zip$/i.test(f.name))) {
      if (selected.length !== 1) setError('Выберите один ZIP отдельно от файлов .conf.')
      else if (selected[0].size > 64 * 1024 ** 2) setError('ZIP должен быть не больше 64 МиБ.')
    } else if (selected.length > 32) setError('Можно выбрать не более 32 файлов.')
    else if (selected.some(f => !f.name.toLowerCase().endsWith('.conf'))) setError('Выберите файлы имя-сервера.conf.')
    else if (selected.some(f => f.size > 2 * 1024 ** 2)) setError('Один файл не должен превышать 2 МиБ.')
    else if (selected.reduce((n, f) => n + f.size, 0) > 16 * 1024 ** 2) setError('Пачка не должна превышать 16 МиБ.')
  }
  const failure = error || preview.error?.message || save.error?.message
  return <div className="space-y-6 p-4 md:p-6">
    <h1 className="text-xl font-semibold">Радар</h1>
    <section className="space-y-4 rounded border border-border bg-panel p-4">
      <h2 className="font-semibold">Конфигурации nginx</h2>
      <p className="text-sm text-text-secondary">Загрузите полные выгрузки nginx -T. Имя файла без .conf — имя сервера. Можно вместе выбрать внешние и внутренние серверы. Доступность из интернета по одному конфигу не определяется.</p>
      <p className="text-sm text-text-secondary">Для большой выгрузки выберите один ZIP до 64 МиБ. Поддерживаются вложенные папки, до 1024 элементов, до 2 МиБ на конфиг и до 256 МиБ конфигов после распаковки. Отдельно можно выбрать до 32 файлов .conf общим размером до 16 МиБ. Включаемые файлы должны присутствовать в выгрузке. Полный текст во вкладке «Источники» доступен с правом записи в Радар.</p>
      {write && <>
        <input ref={input} className="hidden" aria-label="Файлы конфигураций nginx" type="file" accept=".conf,.zip" multiple disabled={busy} onChange={e => select(e.target.files)} />
        <div className="flex flex-wrap items-center gap-3"><Button disabled={busy} onClick={() => input.current?.click()}>Выбрать конфигурации или ZIP</Button><span className="text-sm text-text-secondary">{files.length ? `Выбрано файлов: ${files.length}` : 'Файлы не выбраны'}</span></div>
        <Button disabled={!files.length || !!error || busy} loading={preview.isPending} onClick={() => { save.reset(); preview.mutate(files) }}><Upload size={16} />Предварительный просмотр</Button>
      </>}
      {failure && <p role="alert" className="text-sm text-kind-1">{failure}</p>}
      {preview.data && <div className="space-y-3">
        {preview.data.items.map((item, i) => <div key={`${item.filename}-${i}`} className="rounded border border-border p-3 text-sm">
          <strong className="break-all">{item.filename}</strong>
          {item.error ? <p className="text-kind-1">{item.error}</p> : item.summary ? <p>{item.summary.hostname} · vhost: {item.summary.vhosts} · HTTP-маршруты: {item.summary.routes} · stream: {item.summary.streams} · ограничений разбора: {item.summary.warnings}</p> : item.document && <>
            <p>Сервер: {item.document.hostname}. HTTP-серверов: {item.document.servers.length}. HTTP-маршрутов: {item.document.servers.reduce((n, s) => n + s.routes.length, 0)}. Маршрутов stream: {item.document.streams?.length ?? 0}.</p>
            <p className="text-text-secondary">Новый снимок будет сохранён; неизменившийся файл повторно не сохраняется.</p>
            {!!item.document.warnings.length && <details className="mt-2"><summary className="cursor-pointer">Ограничения разбора: {item.document.warnings.length}</summary><ul className="mt-2 list-disc space-y-1 pl-5">{item.document.warnings.map(w => <li key={w}>{w}</li>)}</ul></details>}
          </>}
        </div>)}
        {write && <Button variant="primary" loading={save.isPending} disabled={busy || !!save.data || preview.data.items.some(i => i.error)} onClick={() => save.mutate(files)}>Сохранить снимки</Button>}
      </div>}
      {save.data && <div role="status" className="space-y-2 text-sm"><p>Сохранено: {save.data.items.filter(i => !i.unchanged).length}. Без изменений: {save.data.items.filter(i => i.unchanged).length}. Проверка External domains поставлена в очередь, запуск №{save.data.dns_run_id}.</p><Button onClick={() => navigate('/radar/nginx')}>Открыть серверы nginx</Button></div>}
    </section>
    <ExternalDomainsSection />
    <NettraceSettings />
    <ScanFactorySettings />
  </div>
}
