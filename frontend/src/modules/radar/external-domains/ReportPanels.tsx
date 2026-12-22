import { useEffect, useRef, useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { api } from '@/api/client'
import { Button } from '@/components/ui/Button'
import { Link, useRouter } from '@/lib/router'
import { isDiagnosticRadar } from '@/lib/radarScope'
import { SCAN, object, objects, text, when, safeUrl, reportReasons, domainHref, isHsts, reportVersions, technologyHref } from './model'
import type { Data, Domain, Report, Reports } from './types'

const LINK = 'text-primary underline underline-offset-2 focus-visible:ring-2 focus-visible:ring-focus-ring'
const LABELS: Record<string, string> = { resource: 'Ресурс', page: 'Страница', kind: 'Способ определения', map: 'Карта исходного кода', verification_status: 'Проверка', subject: 'Владелец', issuer: 'Издатель', not_before_utc: 'Действует с', not_after_utc: 'Действует до', signature_algorithm: 'Подпись', public_key_algorithm: 'Ключ', public_key_bits: 'Размер ключа, бит', extended_key_usage: 'Назначения ключа', tls_version: 'Версия TLS', cipher_suite: 'Шифр', cipher_bits: 'Размер шифра, бит', certificate_error: 'Ошибка сертификата', source: 'Источник', type: 'Признак', signal: 'Сигнал', pattern: 'Правило', value: 'Значение', transport_verified: 'TLS подтверждён', url: 'Адрес', version: 'Версия', confidence: 'Уверенность', confidence_level: 'Уверенность', name: 'Название', matched: 'Совпадение', error: 'Ошибка', reason: 'Причина', message: 'Сообщение', status: 'Статус' }
export function Properties({ data }: { data: Data }) {
  return <dl className="grid grid-cols-[minmax(100px,1fr)_3fr] gap-x-4 gap-y-2 text-xs">{Object.entries(data).filter(([, v]) => v != null && v !== '').map(([key, value]) => <div key={key} className="contents"><dt className="break-words text-text-secondary">{LABELS[key] ?? key}</dt><dd className="min-w-0 break-words whitespace-pre-wrap">{text(value)}</dd></div>)}</dl>
}
function Diagnostic({ title, data }: { title: string; data: unknown }) {
  const [open, setOpen] = useState(false)
  return <details onToggle={e => setOpen(e.currentTarget.open)}><summary className="cursor-pointer text-text-secondary">{title}</summary>{open && <pre className="mt-2 max-h-80 overflow-auto whitespace-pre-wrap break-words rounded bg-app-bg p-3 text-xs">{JSON.stringify(data, null, 2)}</pre>}</details>
}
function ReportOrigin({ report }: { report: Report }) {
  return <div className="mb-3 space-y-1 text-xs text-text-secondary"><p className="break-all"><strong className="text-text">{text(report.data.target)}</strong> · {when(report.scanned_at ?? report.data.finished_at ?? report.data.started_at)}</p><p className="break-all">Проверенная страница: <span className="text-text">{report.data.final_url ? text(report.data.final_url) : 'не определена'}</span></p>{report.source_target && report.source_target !== report.data.target && <p className="break-all">В рамках проверки: {report.source_target}</p>}</div>
}
const VERSION_KINDS: Record<string, string> = { runtime: 'Работающая библиотека в браузере', file: 'JavaScript-файл', source_map: 'Публичная карта исходного кода', page_signature: 'Признак страницы', dom: 'Элемент страницы' }
function VersionEvidence({ tech }: { tech: Data }) {
  return <div className="mt-2 space-y-2">{objects(tech.version_observations).map((v, i) => <div key={i} className="border-l-2 border-grid pl-2 text-xs"><strong>{text(v.version)}</strong> · {VERSION_KINDS[text(v.kind)] ?? 'Признак версии'}<p className="break-all text-text-secondary">{text(v.resource)}</p>{v.map != null && <p className="break-all text-text-secondary">Карта: {text(v.map)}</p>}</div>)}</div>
}
export function TechnologyReports({ reports, current = false }: { reports: Report[]; current?: boolean }) {
  return <div className="space-y-5"><p className="text-xs text-text-secondary">Технологии относятся к проверенной странице. После перехода на другой сайт его стек не подтверждает стек исходного домена.</p>{reports.map(report => {
    const techs = objects(report.data.technologies).filter(t => !isHsts(t))
    const page = current && safeUrl(report.data.final_url)
    const domain = page && new URL(page).hostname.toLowerCase().replace(/\.$/, '')
    return <section key={report.id} className="rounded border border-grid p-3"><ReportOrigin report={report} />{reportReasons(report.data).map(reason => <p key={reason} className="mb-3 text-xs text-kind-2">{reason}</p>)}
      {techs.length ? <div className="overflow-x-auto"><table className="w-full text-left text-xs"><thead className="text-text-secondary"><tr>{['Технология / категория', 'Версия', 'Источники и признаки'].map(t => <th className="p-2" key={t}>{t}</th>)}</tr></thead><tbody>{techs.map((t, i) => <tr className="border-t border-grid align-top" key={i}>
        <td className="p-2"><strong>{domain && typeof t.name === 'string'
          ? <Link className={LINK} to={technologyHref(domain, t.name)}>{t.name}</Link>
          : text(t.name)}</strong><p className="text-text-secondary">{text(t.categories ?? t.category)}</p></td>
        <td className="p-2"><span className="font-mono">{reportVersions(t).join(' / ') || 'Не определена'}</span>{Array.isArray(t.version_conflicts) && t.version_conflicts.length > 0 && <p className="text-kind-2">Несовпадение признаков одного ресурса: {text(t.version_conflicts)}</p>}<VersionEvidence tech={t} /></td>
        <td className="max-w-sm p-2"><p>{text(t.sources)}</p><details className="mt-1"><summary className="cursor-pointer text-primary">Признаки детекта ({objects(t.evidence).length})</summary><div className="mt-2 space-y-3">{objects(t.evidence).map((e, j) => <div className="border-t border-grid pt-2" key={j}><Properties data={e} /></div>)}{!objects(t.evidence).length && <p className="text-text-secondary">Инструмент не сохранил подробные признаки.</p>}</div></details></td>
      </tr>)}</tbody></table></div> : <p className="text-xs text-text-secondary">{report.data.scan_status === 'completed' ? 'Технологии не обнаружены. Это не подтверждает их отсутствие.' : 'Сбор неполный: технологий может не быть в отчёте.'}</p>}
    </section>
  })}</div>
}
function Certificate({ value }: { value: unknown }) {
  const tls = object(value), cert = Object.keys(object(tls.certificate)).length ? object(tls.certificate) : tls
  const names = Array.isArray(cert.subject_alt_names) ? cert.subject_alt_names.filter((v): v is string => typeof v === 'string') : []
  const fields: Data = {}
  for (const key of Object.keys(LABELS)) if (cert[key] != null || tls[key] != null) fields[key] = cert[key] ?? tls[key]
  return <div className="space-y-3"><Properties data={fields} />
    <h4 className="font-medium">{Array.isArray(cert.subject_alt_names) ? `Имена в сертификате · ${names.length}${cert.subject_alt_names_truncated ? '+' : ''}` : 'Имена сертификата не получены'}</h4>
    {names.length ? <ul aria-label="Полный список имён сертификата" className="flex flex-wrap gap-2">{names.map((name, i) => <li className="max-w-full break-all rounded border border-grid px-2 py-1 font-mono text-xs" key={i}>{name}</li>)}</ul> : <p className="text-xs text-text-secondary">Имена не сохранены в отчёте.</p>}
    {cert.subject_alt_names_truncated === true && <p className="text-xs text-kind-2">Старый отчёт содержит сокращённый список. Для полного списка нужен новый сбор.</p>}
  </div>
}
export function TlsReports({ reports }: { reports: Report[] }) {
  const tlsReports = reports.filter(r => Object.keys(object(r.data.tls)).length)
  return <div className="space-y-4">{reports.filter(r => objects(r.data.technologies).some(isHsts)).map(r => <p key={`hsts-${r.id}`} className="break-all rounded border border-grid p-3 text-xs">Заголовок HSTS обнаружен в ответе: {text(r.data.final_url ?? r.data.target)} · {when(r.scanned_at ?? r.data.started_at)}</p>)}{tlsReports.length ? tlsReports.map(r => <section key={r.id} className="rounded border border-grid p-3"><ReportOrigin report={r} /><Certificate value={r.data.tls} /></section>) : <p>Данные сертификата отсутствуют. Это не означает, что HTTPS отключён.</p>}</div>
}
export function DnsPanel({ item }: { item: Domain }) {
  return <div className="space-y-3 text-sm"><p className="text-xs text-text-secondary">Проверка DNS: {when(item.checked_at)} · Публичный адрес подтверждён: {when(item.verified_at)}</p>
    {(item.dns.errors ?? []).length > 0 && <p className="text-kind-2">Ошибки DNS: {(item.dns.errors ?? []).join(', ')}</p>}
    {Object.values(item.dns.records ?? {}).map((r, i) => <section key={i} className="rounded border border-grid p-3"><h4 className="mb-2 break-all font-medium">{r.type} · {r.owner}</h4><p className="break-words font-mono text-xs">{r.values.map(v => typeof v === 'string' ? v : text(v)).join(', ') || (r.status === 'error' ? 'Ошибка DNS' : 'Запись отсутствует')}</p><p className="mt-1 text-xs text-text-secondary">{r.ttl != null && `TTL ${r.ttl} с`}{r.canonical && r.canonical !== r.owner && ` · Каноническое имя: ${r.canonical}`}</p></section>)}
    {!!item.sources.length && <div><h4 className="mb-2 font-medium">Источники nginx</h4>{item.sources.map(s => <Link className={`mr-3 ${LINK}`} key={s.snapshot_id} to={`/radar/nginx/${s.snapshot_id}`}>{s.hostname}</Link>)}</div>}
  </div>
}
export function HttpReports({ reports, links = {} }: { reports: Report[]; links?: Record<string, string> }) {
  const { search } = useRouter()
  return <div className="space-y-3">{reports.map(r => <section key={r.id} className="rounded border border-grid p-3 text-xs"><ReportOrigin report={r} />
    <p>Ответ HTTP: {text(object(r.data.http).status_code)} · {SCAN[text(r.data.scan_status)] ?? text(r.data.scan_status)}</p>
    <p className="mt-1 break-words">{text(object(r.data.http).title)}</p>
    {!!objects(object(r.data.http).redirects).length && <ol className="mt-3 space-y-2" aria-label="Цепочка перенаправлений">{objects(object(r.data.http).redirects).map((hop, i) => {
      const url = text(hop.to_url), domain = links[url]
      return <li key={i} className="break-words border-l-2 border-grid pl-3"><span className="text-text-secondary">{text(hop.from_url)} → </span>{domain ? <Link className={LINK} to={domainHref(search, domain)}>{url}</Link> : <span>{url}</span>} · {text(hop.status_code)}<p className={domain ? 'text-text-secondary' : 'text-kind-2'}>{domain ? 'В реестре' : 'Вне реестра'}{hop.followed === false && ' · целевой адрес не проверялся'}</p></li>
    })}</ol>}
    {reportReasons(r.data).map(reason => <p key={reason} className="mt-2 text-kind-2">{reason}</p>)}
  </section>)}</div>
}
function HistoryEntry({ report: r, links, selected }: { report: Report; links?: Record<string, string>; selected: boolean }) {
  const [open, setOpen] = useState(selected)
  const entry = useRef<HTMLDetailsElement>(null)
  useEffect(() => {
    if (selected) entry.current?.scrollIntoView({ block: 'start' })
  }, [selected])
  const observations = [r, ...objects(r.data.pages).map((data, i) => ({ ...r, id: `${r.id}:page:${i}`, data, source_target: text(r.data.target), scanned_at: text(data.started_at) }))]
  return <details ref={entry} open={open} onToggle={e => setOpen(e.currentTarget.open)}
    className={`scroll-mt-44 rounded border p-3 text-xs ${selected ? 'border-primary' : 'border-grid'}`}><summary className="cursor-pointer"><span className="font-medium">{text(r.data.target)}</span> · {when(r.scanned_at ?? r.data.finished_at ?? r.data.started_at)} · {SCAN[text(r.data.scan_status)] ?? text(r.data.scan_status)}</summary>{open && <div className="mt-3 space-y-4">
      <p className="break-words text-text-secondary">Загружен {when(r.imported_at)} · {r.imported_by} · {r.filename}</p>
      <HttpReports reports={observations} links={links} /><TechnologyReports reports={observations} /><TlsReports reports={observations} />
      {Array.isArray(r.data.errors) && r.data.errors.length > 0 && <div><h4 className="mb-2 font-medium">Ошибки и ограничения</h4><p className="break-words">{reportReasons({ errors: r.data.errors }).join(' ')}</p></div>}
      <Diagnostic title="Диагностика: полный отчёт и данные задания" data={r} />
    </div>}</details>
}
export function HistoryPanel({ name }: { name: string }) {
  const { search } = useRouter()
  const [page, setPage] = useState<number | null>(null)
  const report = page == null ? new URLSearchParams(search).get('report') : null
  const filter = report ? 'report_id=' + encodeURIComponent(report) : 'offset=' + (page ?? 0)
  const query = useQuery({
    queryKey: ['radar-domain-reports', name, filter],
    queryFn: () => api.get<Reports>(`/api/radar/external-domains/${encodeURIComponent(name)}/reports?${filter}`),
  })
  const offset = query.data?.offset ?? page ?? 0
  return <div className="space-y-3">
    {query.isPending && <p role="status">Загрузка истории…</p>}
    {query.error && <p role="alert">{query.error.message} <Button onClick={() => query.refetch()}>Повторить</Button>
      {report && <Button onClick={() => setPage(0)}>Вся история</Button>}
    </p>}
    {query.data?.items.map(r => <HistoryEntry key={r.id} report={r} selected={String(r.id) === report} links={query.data?.redirect_links} />)}
    {query.data?.items.length === 0 && <p className="text-text-secondary">История сбора отсутствует.</p>}
    {query.data && (offset > 0 || (query.data.total ?? 0) > 10) && <div className="flex items-center gap-2">
      <Button disabled={!offset} onClick={() => setPage(Math.max(0, offset - 10))}>Назад</Button>
      <span className="text-xs">{offset + 1}–{offset + query.data.items.length} из {query.data.total}</span>
      <Button disabled={offset + 10 >= (query.data.total ?? 0)} onClick={() => setPage(offset + 10)}>Далее</Button>
    </div>}
  </div>
}
export function WebsiteLink({ url }: { url: string }) {
  const { search } = useRouter()
  if (isDiagnosticRadar(search)) return null
  const href = safeUrl(url)
  return href ? <a href={href} target="_blank" rel="noopener noreferrer" className={LINK}>Открыть сайт ↗</a> : null
}
