import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { api } from '@/api/client'
import { Button } from '@/components/ui/Button'
import { Link } from '@/lib/router'

type Data = Record<string, unknown>
export type ScanSummary = { id: number; target: string; scanned_at: string; status: string; http_status: number | null; technologies: Data[]; redirects?: unknown; redirect_links?: Record<string, string>; skip_reason?: string | null; certificate_names_count?: number; certificate_names_truncated?: boolean }
type Report = { id: number; imported_at: string; imported_by: string; filename: string; bundle_id: string; run_id: string; data: Data; report_metadata: unknown[] }
const when = (v: unknown) => typeof v === 'string' ? new Date(v).toLocaleString('ru-RU') : '—'
const text = (v: unknown): string => v == null ? '—' : Array.isArray(v) ? v.map(text).join(', ') || '—' : typeof v === 'boolean' ? v ? 'Да' : 'Нет' : typeof v === 'object' ? JSON.stringify(v) : String(v)
const STATUS: Record<string, string> = { completed: 'Завершено', partial: 'Неполные данные', skipped: 'Пропущено', aborted: 'Прервано' }
function JsonDetails({ title, data }: { title: string; data: unknown }) {
  const [open, setOpen] = useState(false)
  return <details onToggle={event => setOpen(event.currentTarget.open)}><summary className="cursor-pointer text-primary">{title}</summary>{open && <pre className="mt-2 max-h-80 overflow-auto whitespace-pre-wrap break-words rounded bg-app-bg p-3 text-xs">{JSON.stringify(data, null, 2)}</pre>}</details>
}
const LABELS: Record<string, string> = {
  status_code: 'Код ответа', title: 'Заголовок страницы', server: 'Сервер', redirects: 'Перенаправления',
  verification_status: 'Проверка сертификата', certificate: 'Сертификат', subject: 'Владелец', issuer: 'Издатель',
  subject_alt_names: 'Имена сертификата (SAN)', not_before_utc: 'Действует с (UTC)', not_after_utc: 'Действует до (UTC)',
  signature_algorithm: 'Алгоритм подписи', public_key_algorithm: 'Алгоритм ключа', public_key_bits: 'Размер ключа, бит',
  extended_key_usage: 'Назначения ключа', tls_version: 'Версия TLS', cipher_suite: 'Шифр', cipher_bits: 'Размер шифра, бит',
  certificate_error: 'Ошибка сертификата', skip_reason: 'Причина пропуска', errors: 'Ошибки', unknown_components: 'Не определены',
  started_at: 'Начало', finished_at: 'Завершение', http_requests: 'HTTP-запросов', bytes_downloaded: 'Загружено, байт',
  duration_ms: 'Длительность, мс', browser_used: 'Использован браузер',
}
function Properties({ data }: { data: unknown }) {
  if (!data || typeof data !== 'object' || Array.isArray(data)) return <p>{text(data)}</p>
  return <dl className="grid grid-cols-[minmax(100px,1fr)_3fr] gap-x-4 gap-y-1">{Object.entries(data).map(([key, value]) => <div key={key} className="contents"><dt className="break-words text-text-secondary">{LABELS[key] ?? key}</dt><dd className="min-w-0 break-words whitespace-pre-wrap">{value && typeof value === 'object' && !Array.isArray(value) ? <Properties data={value} /> : text(value)}</dd></div>)}</dl>
}
const object = (value: unknown): Data => value && typeof value === 'object' && !Array.isArray(value) ? value as Data : {}
const redirectsOf = (value: unknown): Data[] => Array.isArray(value) ? value.filter(item => typeof object(item).to_url === 'string').map(object) : []
const REASONS: Record<string, string> = {
  redirect_out_of_scope: 'Перенаправление на другой адрес; целевой сайт не проверялся в этой записи.',
  redirect_loop: 'Обнаружена циклическая переадресация.', redirect_limit: 'Достигнут предел переходов по редиректам.',
  redirect_invalid_url: 'Сайт вернул некорректный адрес перенаправления.', redirect_location_missing: 'Сайт не указал адрес перенаправления.',
}
function Redirects({ value, links = {}, reason }: { value: unknown; links?: Record<string, string>; reason?: unknown }) {
  const redirects = redirectsOf(value)
  if (!redirects.length) return reason === 'redirect_out_of_scope' ? <p className="text-kind-2">Сайт перенаправляет на другой адрес, но старый отчёт не сохранил назначение. Повторите сбор новым комплектом.</p> : null
  return <div aria-label="Перенаправления" className="my-2 space-y-2">{redirects.map((redirect, index) => {
    const url = String(redirect.to_url), domain = links[url]
    return <div key={index} className="break-words rounded border border-grid p-2">
      <p>Перенаправляет на {domain ? <Link className="text-primary underline" title="Открыть домен в активах" to={`/assets/external-domains?domain=${encodeURIComponent(domain)}`}>{url}</Link> : <span className="font-medium">{url}</span>}{typeof redirect.status_code === 'number' && <span className="text-text-secondary"> · HTTP {redirect.status_code}</span>}</p>
      <p className={domain ? 'text-text-secondary' : 'text-kind-2'}>{domain ? 'Домен в активах' : 'Домен отсутствует в реестре активов'}</p>
      {redirect.followed === false && <p className="text-text-secondary">Целевой адрес не проверялся в этой записи.</p>}
    </div>
  })}</div>
}
function Certificate({ value }: { value: unknown }) {
  const tls = object(value), nested = tls.certificate && typeof tls.certificate === 'object'
  const cert = nested ? object(tls.certificate) : tls
  const { subject_alt_names: rawNames, subject_alt_names_truncated: truncated, ...rest } = cert
  const names = Array.isArray(rawNames) ? rawNames.filter((name): name is string => typeof name === 'string') : []
  return <>
    {names.length > 0 && <div className="mb-3 rounded border border-primary/30 bg-primary/5 p-3">
      <p className="mb-2 font-semibold text-primary">Имена в сертификате (SAN): {names.length}{truncated === true ? '+' : ''}</p>
      <ul aria-label="Имена в сертификате" className="flex flex-wrap gap-2">{names.map((name, index) => <li key={index} className="max-w-full break-all rounded border border-grid bg-app-bg px-2 py-1 font-mono">{name}</li>)}</ul>
    </div>}
    {truncated === true && <p className="mb-3 text-kind-2">В старом отчёте список имён обрезан. Для полного списка повторите сбор новым комплектом.</p>}
    <Properties data={nested ? { ...tls, certificate: rest } : Object.keys(rest).length ? rest : null} />
  </>
}
function ReportDetails({ report, links }: { report: Report; links: Record<string, string> }) {
  const [open, setOpen] = useState(false)
  const data = report.data
  const { redirects, ...http } = object(data.http)
  const techs = Array.isArray(data.technologies) ? data.technologies as Data[] : []
  return <details className="rounded border border-grid p-3" onToggle={event => setOpen(event.currentTarget.open)}>
    <summary className="cursor-pointer text-primary">{text(data.target)} · {when(data.started_at)} · {data.skip_reason === 'redirect_out_of_scope' ? 'Перенаправление' : STATUS[text(data.scan_status)] ?? text(data.scan_status)}</summary>
    {open && <div className="mt-3 space-y-4 text-xs">
      <p className="break-words text-text-secondary">Загружено {when(report.imported_at)} · {report.imported_by} · {report.filename}</p>
      <div><h4 className="mb-2 font-semibold">HTTP</h4><p className="mb-2 break-words">Последний проверенный URL: {text(data.final_url)}</p><Redirects value={redirects} links={links} reason={data.skip_reason} /><Properties data={http} /></div>
      <div><h4 className="mb-2 font-semibold">Технологии и версии</h4>{techs.length ? <div className="overflow-x-auto"><table className="w-full text-left">
        <thead><tr>{['Технология', 'Категория', 'Версия', 'Уверенность', 'Источники'].map(v => <th className="p-2" key={v}>{v}</th>)}</tr></thead>
        <tbody>{techs.map((t, i) => <tr key={i} className="border-t border-grid align-top"><td className="p-2">{text(t.name)}</td><td className="p-2">{text(t.category)}</td><td className="p-2">{text(t.version)}</td><td className="p-2">{text(t.confidence_level)} · {text(t.confidence_score)}<p>версия: {text(t.version_confidence)}</p></td><td className="p-2">{text(t.sources)}<JsonDetails title="Признаки и конфликты" data={t} /></td></tr>)}</tbody>
      </table></div> : <p className="text-text-secondary">Не обнаружены. Это не подтверждает отсутствие технологий.</p>}</div>
      <div><h4 className="mb-2 font-semibold">TLS и сертификат</h4><Certificate value={data.tls} /></div>
      <div><h4 className="mb-2 font-semibold">Ошибки и ограничения</h4><Properties data={{ skip_reason: REASONS[text(data.skip_reason)] ?? data.skip_reason, errors: data.errors, unknown_components: data.unknown_components }} /></div>
      <div><h4 className="mb-2 font-semibold">Параметры сбора</h4><Properties data={{ started_at: data.started_at, finished_at: data.finished_at, ...data.scan_metrics as Data }} /></div>
      <JsonDetails title="Результаты инструментов и запросы ресурсов" data={{ tools: data.tools, resource_requests: data.resource_requests }} />
      <JsonDetails title="Полный отчёт и данные задания" data={report} />
    </div>}
  </details>
}
export function ExternalDomainReports({ name, scans }: { name: string; scans: ScanSummary[] }) {
  const [open, setOpen] = useState(false), [offset, setOffset] = useState(0)
  const query = useQuery({ queryKey: ['external-domain-reports', name, offset], enabled: open,
    queryFn: () => api.get<{ items: Report[]; total: number; redirect_links?: Record<string, string> }>(`/api/assets/external-domains/${encodeURIComponent(name)}/reports?offset=${offset}`) })
  return <div className="mt-2 text-xs">
    {scans.map(scan => <div key={scan.id} className="mb-1"><span className="font-semibold">{scan.target.startsWith('https:') ? 'HTTPS' : 'HTTP'}</span> · {scan.skip_reason === 'redirect_out_of_scope' ? 'Перенаправление' : STATUS[scan.status] ?? scan.status}{scan.http_status != null && ` · ${scan.http_status}`} · {when(scan.scanned_at)}
      <Redirects value={scan.redirects} links={scan.redirect_links} reason={scan.skip_reason} />
      {!!scan.certificate_names_count && <p className="text-primary">Имена в сертификате: {scan.certificate_names_count}{scan.certificate_names_truncated === true ? '+' : ''}</p>}
      <p className="text-text-secondary">{scan.technologies.map(t => [text(t.name), t.version ? text(t.version) : ''].filter(Boolean).join(' ')).join(', ') || 'Технологии не обнаружены'}</p></div>)}
    {scans.length ? <Button aria-expanded={open} onClick={() => setOpen(v => !v)}>{open ? 'Скрыть отчёты' : 'Отчёты и история'}</Button> : <span className="text-text-secondary">Сбор ещё не загружен</span>}
    {open && <div className="mt-3 space-y-2">
      {query.isPending && <p role="status">Загрузка отчётов…</p>}
      {query.error && <p role="alert" className="text-danger">{query.error.message}</p>}
      {query.data?.items.map(report => <ReportDetails key={report.id} report={report} links={query.data?.redirect_links ?? {}} />)}
      {query.data && (offset > 0 || query.data.total > 10) && <div className="flex gap-2"><Button disabled={!offset} onClick={() => setOffset(v => v - 10)}>Назад</Button><span>{offset + 1}–{offset + query.data.items.length} из {query.data.total}</span><Button disabled={offset + 10 >= query.data.total} onClick={() => setOffset(v => v + 10)}>Далее</Button></div>}
    </div>}
  </div>
}
