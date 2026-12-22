import { radarRequestUrl } from '@/lib/radarScope'
import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { api, formatDetail } from '@/api/client'
import { Button } from '@/components/ui/Button'
import { useCan } from '@/lib/can'
import { Link } from '@/lib/router'
import { FIELD, Section } from '@/platform/collector/ui'

type Status = { domains: number; scanner_available: boolean; imports: { id: number; filename: string; imported_at: string; imported_by: string }[] }
type Imported = { id: number; unchanged: boolean; targets: number; domains: number; missing_targets: number }

export function ExternalDomainsSection() {
  const { write } = useCan('radar')
  const client = useQueryClient()
  const [file, setFile] = useState<File | null>(null)
  const [fileError, setFileError] = useState('')
  const status = useQuery({ queryKey: ['external-domain-collection'], queryFn: () => api.get<Status>('/api/radar/external-domains/collection') })
  const prepare = useMutation({ mutationFn: async () => {
    const response = await fetch(radarRequestUrl('/api/radar/external-domains/collection/prepare', window.location), { method: 'POST', credentials: 'include' })
    if (!response.ok) {
      const body = await response.json().catch(() => null)
      throw new Error(body?.detail ? formatDetail(body.detail) : `Ошибка подготовки: ${response.status}`)
    }
    const url = URL.createObjectURL(await response.blob())
    const anchor = document.createElement('a'); anchor.href = url
    anchor.download = response.headers.get('content-disposition')?.match(/filename="([^"]+)"/)?.[1] ?? 'external-domains.zip'
    document.body.appendChild(anchor); anchor.click(); anchor.remove()
    setTimeout(() => URL.revokeObjectURL(url), 1000)
  } })
  const upload = useMutation({ mutationFn: () => {
    const form = new FormData(); form.append('file', file!)
    return api.postForm<Imported>('/api/radar/external-domains/collection/import', form)
  }, onSuccess: () => {
    for (const key of ['external-domain-collection', 'assets-external-domains', 'radar-domain-reports', 'radar-external-domains', 'radar-domain-latest', 'radar-technologies']) client.invalidateQueries({ queryKey: [key] })
  } })
  const busy = prepare.isPending || upload.isPending
  const error = fileError || status.error?.message || prepare.error?.message || upload.error?.message
  return <Section id="external-domains" title="External domains" about={<>Сбор веб-стека и TLS для доменов из <Link className="text-primary hover:underline" to="/radar/domains">реестра External domains</Link>. Сканирование выполняется на Kali, результаты загружаются сюда.</>}>
    <div className="space-y-3 text-xs">
      <p className="text-text-secondary">В комплект попадут HTTP и HTTPS всех текущих внешних доменов{status.data ? ` (${status.data.domains})` : ''}.</p>
      {write && <Button loading={prepare.isPending} disabled={busy || !status.data?.domains || !status.data.scanner_available} onClick={() => prepare.mutate()}>Подготовить данные для сбора</Button>}
      {status.data && !status.data.scanner_available && <p role="alert" className="text-danger">Комплект сканера отсутствует в образе API.</p>}
      {status.data?.domains === 0 && <p className="text-text-secondary">Сначала обновите DNS в реестре External domains.</p>}
      <ol className="list-decimal space-y-1 pl-5 text-text-secondary">
        <li>Распакуйте скачанный ZIP на Kali Linux и выполните <code className="text-text">./start.sh</code>.</li>
        <li>При первом запуске нужны интернет и sudo для установки недостающих зависимостей.</li>
        <li>Загрузите созданный <code className="text-text">external-domains-results-*.zip</code>. Прерванный сбор также сохраняет частичные результаты.</li>
      </ol>
      {prepare.isSuccess && <p role="status">Комплект подготовлен и передан на скачивание.</p>}
      {write && <div className="space-y-2 border-t border-grid pt-3">
        <label className="block text-text-secondary">Архив отчётов (.zip, до 64 МБ)
          <input type="file" aria-label="Архив отчётов External domains" accept=".zip" className={`${FIELD} mt-1`} disabled={busy} onChange={event => {
            const selected = event.target.files?.[0] ?? null
            setFileError(''); setFile(null); upload.reset()
            if (selected && (!selected.name.toLowerCase().endsWith('.zip') || selected.size > 64 * 1024 * 1024)) setFileError('Выберите ZIP размером до 64 МБ')
            else setFile(selected)
          }} />
        </label>
        <Button loading={upload.isPending} disabled={!file || busy || upload.isSuccess} onClick={() => upload.mutate()}>Загрузить отчёты</Button>
      </div>}
      {upload.data && <div role="status" className="rounded border border-grid p-3">
        <p>{upload.data.unchanged ? 'Этот отчёт уже загружен.' : 'Отчёты импортированы.'} Доменов: {upload.data.domains}, адресов HTTP/HTTPS: {upload.data.targets}.</p>
        {upload.data.missing_targets > 0 && <p className="text-kind-2">Нет результатов для {upload.data.missing_targets} адресов задания. Доступные результаты сохранены.</p>}
        <Link className="text-primary hover:underline" to="/radar/domains">Открыть External domains</Link>
      </div>}
      {error && <p role="alert" className="text-danger">{error}</p>}
      {!!status.data?.imports.length && <div className="border-t border-grid pt-3"><h3 className="mb-2 font-semibold">Последние загрузки</h3>
        {status.data.imports.map(item => <p key={item.id} className="break-words text-text-secondary">{new Date(item.imported_at).toLocaleString('ru-RU')} · {item.filename} · {item.imported_by}</p>)}
      </div>}
    </div>
  </Section>
}
