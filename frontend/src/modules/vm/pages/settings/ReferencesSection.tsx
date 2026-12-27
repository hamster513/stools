import { useRef, useState } from 'react'
import { Download, Upload } from 'lucide-react'
import { Link } from '@/lib/router'
import { ApiRequestError } from '@/api/client'
import { useDownloadRef, useRefs, useUploadRef } from '@/modules/vm/api/queries'
import type { RefDownloadMode, RefState } from '@/modules/vm/api/types'
import { Button } from '@/components/ui/Button'
import { useCan } from '@/lib/can'
import { cn } from '@/lib/cn'
import { Section } from '@/platform/collector/ui'
import { ArchiveBatchUpload } from './ArchiveBatchUpload'
import { NewsArchiveSection } from './NewsArchiveSection'

const ABOUT: Record<string, string> = {
  trivy: 'База уязвимостей для проверки пакетов в SBOM хостов. После обновления STools перепроверяет хосты автоматически.',
  oval: 'Официальные OVAL-бюллетени РЕД ОС и Astra Linux для проверки пакетов хоста с учётом выпуска ОС.',
  'os-lifecycle': 'Даты окончания обычной и расширенной поддержки выпусков ОС используются для оценки риска хостов.',
  ghsa: 'GitHub Advisory Database: GHSA, связи с CVE, пакеты и диапазоны версий. Включает уязвимости без CVE; ZIP официального репозитория.',
  epss: 'Вероятность эксплуатации за 30 дней от FIRST; в скоринге даёт 2–30 баллов. Если EPSS нет — 8 баллов; эксплойт или KEV может дать больше.',
  nvd: 'Балл CVSS, метрики и описания CVE; фиды по годам, можно грузить частями.',
  exploitdb: 'Публичные эксплойты; наличие даёт 24 балла в блоке эксплуатации, если нет более сильного сигнала.',
  msf: 'Модули Metasploit: 24 балла, готовые good/great/excellent — 32. В блоке эксплуатации учитывается самый сильный сигнал.',
  kev: 'Каталог эксплуатируемых уязвимостей CISA: 40 баллов в блоке эксплуатации и итоговый приоритет не ниже High (80).',
}
const ACCEPT: Record<string, string> = { trivy: '.zip,application/zip', oval: '.zip,application/zip', 'os-lifecycle': '.zip,application/zip', ghsa: '.zip', epss: '.csv,.gz', nvd: '.json,.gz', exploitdb: '.csv', msf: '.json', kev: '.json,.csv' }
const SNAPSHOT_NOTE = 'Источник публикует снимок. При обновлении добавляются новые записи и меняются существующие. Записи вне снимка сохраняются. Полная загрузка заменяет справочник.'
const SOURCE: Record<string, string> = { network: 'сеть', file: 'файл', bundle: 'архив', bundled: 'встроенная база', local: 'локальная база' }

function RefCard({ r }: { r: RefState }) {
  // Аудитору остаётся состояние справочника: что загружено, когда и откуда.
  const { admin } = useCan('vm')
  const trivy = r.name === 'trivy'
  const lifecycle = r.name === 'os-lifecycle'
  const failedSources = r.lifecycle_sources?.filter(item => item.error).length ?? 0
  const download = useDownloadRef()
  const direct = (r.update_mode ?? 'direct') === 'direct'
  const files = r.update_mode === 'files'
  const upload = useUploadRef()
  const inputRef = useRef<HTMLInputElement>(null)
  const thisYear = new Date().getFullYear()
  const [years, setYears] = useState(`2002-${thisYear}`)
  const [mode, setMode] = useState<RefDownloadMode>('auto')
  const fullDownload = mode === 'full' || (mode === 'auto' && !r.loaded_at)
  const unavailable = mode === 'updates' && !r.update_available
  const busy = r.active_job_id !== null || download.isPending || upload.isPending

  function parseYears(): number[] | undefined {
    const m = years.match(/^(\d{4})\s*-\s*(\d{4})$/)
    if (m) {
      const [a, b] = [Number(m[1]), Number(m[2])]
      return Array.from({ length: b - a + 1 }, (_, i) => a + i)
    }
    const list = years.split(/[,\s]+/).map(Number).filter((y) => y >= 1999)
    return list.length ? list : undefined
  }
  const error = download.error ?? upload.error
  const errorText = error instanceof ApiRequestError ? error.message : error ? 'Не удалось запустить' : null
  const counts = r.last_counts
  const detail = /^(delta|snapshot): \+\d+, -\d+$/.test(r.detail) ? '' : r.detail
  const source = r.partial_window ? 'обновление за период' : SOURCE[r.source ?? ''] ?? 'файл'
  const date = r.loaded_at ? new Date(r.loaded_at) : null
  const modeNote = trivy
    ? (mode === 'full' ? 'Скачивает полный снимок из официального реестра Trivy и проверяет его перед установкой.' : 'При изменении версии в официальном реестре Trivy скачивается полный снимок.')
    : lifecycle ? 'Для автономного обновления загрузите os-lifecycle-full.zip или os-lifecycle-updates.zip из единого загрузчика.'
    : r.name === 'oval' ? 'Для автономного обновления выберите oval-full.zip или oval-updates.zip из комплекта выгрузки.'
    : r.update_capability === 'delta' ? 'Получаем новые и изменённые записи, сохраняя остальную базу.' : SNAPSHOT_NOTE


  return (
    <div id={trivy ? 'trivy' : undefined} className="rounded border border-grid bg-app-bg p-3">
      <div className="mb-1 flex items-center justify-between">
        <span className="text-sm font-medium text-text">{r.title}</span>
        <span className={cn('text-[11px]', r.stale ? 'text-risk-medium' : 'text-text-secondary')}>
          {date ? <>{trivy ? date.toLocaleString('ru-RU') : date.toLocaleDateString('ru-RU')} · {source}</> : trivy ? 'база недоступна' : 'не загружен'}
          {r.stale && date && (trivy ? ' · устарела' : ' · устарел')}
        </span>
      </div>
      <p className="mb-2 text-[11px] text-text-secondary">{ABOUT[r.name]}</p>
      <div className="mb-2 font-mono text-[11px] tabular-nums text-text-secondary">
        {r.loaded_at && (r.records === null ? detail : <>Всего записей в базе: {r.records.toLocaleString('ru-RU')}{detail && ` · ${detail}`}</>)}
      </div>
      {r.partial_window && <p className="mb-2 text-[11px] text-risk-medium">
        Архив проверяет изменения за {new Date(r.partial_window.since).toLocaleString('ru-RU')} — {new Date(r.partial_window.until).toLocaleString('ru-RU')}.
        {' '}Записи вне этого обновления сохраняются.
        {!r.checkpoint && ' Для источника пока нет подтверждённой исходной версии.'}
      </p>}
      {r.last_checked_at && <p className="mb-2 text-[11px] text-text-secondary">
        {lifecycle ? 'Последняя успешная проверка источника' : r.partial_window ? 'Последняя полная проверка' : 'Проверено'}: {new Date(r.last_checked_at).toLocaleString('ru-RU')}
      </p>}
      {!!r.lifecycle_sources?.length && <details className="mb-2 text-xs" open={failedSources > 0}>
        <summary className="cursor-pointer text-text">Источники ({r.lifecycle_sources.length}){failedSources > 0 && ` · с ошибками: ${failedSources}`}</summary>
        <ul className="mt-1 space-y-1">
          {r.lifecycle_sources.map(item => <li key={item.id} className="text-text-secondary">
            <a className="break-all text-primary underline" href={item.source_url} target="_blank" rel="noreferrer">{item.id}</a>
            {' · '}{item.last_success_at ? `проверен ${new Date(item.last_success_at).toLocaleString('ru-RU')}, выпусков: ${item.count}` : 'успешных проверок пока нет'}
            {item.error && <p className="break-words text-kind-1">Ошибка{item.checked_at && ` ${new Date(item.checked_at).toLocaleString('ru-RU')}`}: {item.error}</p>}
          </li>)}
        </ul>
      </details>}
      {r.last_mode === 'unchanged' ? <p className="mb-2 text-[11px] text-text-secondary">Обновлений нет</p> : counts && (
        <p className="mb-2 text-[11px] text-text-secondary">
          {counts.received !== undefined
            ? <>Записей в снимке: {counts.received.toLocaleString('ru-RU')} · Добавлено или изменено: {counts.upserted.toLocaleString('ru-RU')}</>
            : <>Обработано записей: {counts.upserted.toLocaleString('ru-RU')}</>}
          {(counts.received !== undefined || r.last_mode !== 'snapshot') && <> · Удалено записей: {counts.deleted.toLocaleString('ru-RU')}</>}
          {!!counts.links_changed && <> · Изменено связей с CVE: {counts.links_changed.toLocaleString('ru-RU')}</>}
        </p>
      )}
      {r.pending_rebuild && <p className="mb-2 text-[11px] text-risk-medium">Ожидается пересчёт риска по обновлённой базе.</p>}
      {admin && !files && !lifecycle && <label className="mb-2 block text-[11px] text-text-secondary">
        <span>Режим загрузки</span>
        <select aria-label={`Режим загрузки: ${r.title}`} className="mt-1 w-full rounded border border-border bg-surface px-2 py-1 text-xs text-text focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-focus-ring" value={mode} onChange={e => setMode(e.target.value as RefDownloadMode)} disabled={busy}>
          <option value="auto">Автоматически</option>
          <option value="updates" disabled={!r.update_available}>Только обновления</option>
          <option value="full">Полная загрузка</option>
        </select>
      </label>}
      <p className="mb-2 text-[11px] text-text-secondary">{modeNote}{trivy && ' Для загрузки с диска выберите trivy-full.zip или trivy-updates.zip.'}</p>
      {lifecycle && <p className="mb-2 text-xs"><Link to="/settings/schedules" className="text-primary underline">Расписание обновления</Link></p>}
      {r.update_reason && <p className="mb-2 text-[11px] text-risk-medium">{r.update_reason}</p>}
      {admin && direct && r.name === 'nvd' && fullDownload && (
        <label className="mb-2 block text-[11px] text-text-secondary">
          <span>Годы для скачивания</span>
          <input className="mt-1 w-full rounded border border-border bg-surface px-2 py-1 font-mono text-xs text-text focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-focus-ring" value={years} onChange={(e) => setYears(e.target.value)} placeholder="2002-2026 или 2023, 2024" />
        </label>
      )}
      <div className="flex flex-wrap items-center gap-2">
        {admin && (
          <>
            <Button onClick={() => download.mutate({ name: r.name, mode, years: direct && r.name === 'nvd' && fullDownload ? parseYears() : undefined })} loading={download.isPending} disabled={busy || unavailable || files} title={files ? 'Сеть отключена в настройках обновлений' : direct ? r.url : 'Сервер обновлений'}>
              <Download size={13} aria-hidden /> {files ? 'Только файлы' : lifecycle ? 'Проверить источники' : fullDownload ? 'Скачать базу' : 'Проверить обновления'}
            </Button>
            <Button onClick={() => inputRef.current?.click()} disabled={busy}>
              <Upload size={13} aria-hidden /> {lifecycle ? 'Загрузить ZIP' : 'Загрузить полный файл'}
            </Button>
            <input ref={inputRef} aria-label={'Полный файл справочника ' + r.title} type="file" accept={ACCEPT[r.name]} multiple={r.name === 'nvd'} className="hidden" onChange={(e) => { const files = Array.from(e.target.files ?? []); if (files.length) upload.mutate({ name: r.name, files }); e.target.value = '' }} />
          </>
        )}
        {r.active_job_id !== null && <span className="text-[11px] text-text-secondary">идёт задача #{r.active_job_id}</span>}
        {(errorText || (!busy && r.last_error)) && <span role="alert" className="text-[11px] text-kind-1">{errorText || r.last_error}</span>}
      </div>
    </div>
  )
}

export function ReferencesSection() {
  const refs = useRefs()
  return (
    <Section
      id="references"
      title="Справочники"
      about="Справочники можно обновлять по сети вручную и по расписанию или загружать из файлов по одному и пачками. В автоматическом режиме для пустого справочника загружается полная база."
    >
      <ArchiveBatchUpload />
      <div className="grid gap-3 md:grid-cols-2">
        {(refs.data ?? []).map((r) => <RefCard key={r.name} r={r} />)}
      </div>
      <div className="mt-4"><NewsArchiveSection /></div>
    </Section>
  )
}
