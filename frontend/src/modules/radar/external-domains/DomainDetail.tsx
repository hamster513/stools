import { useEffect, useRef } from 'react'
import { createPortal } from 'react-dom'
import { useQuery } from '@tanstack/react-query'
import { X } from 'lucide-react'
import { api } from '@/api/client'
import { Button } from '@/components/ui/Button'
import { Link, useRouter } from '@/lib/router'
import { DossierGraphLink } from '../DossierGraphLink'
import { DomainApplications } from '../applications/common'
import { isDiagnosticRadar } from '@/lib/radarScope'
import { useCan } from '@/lib/can'
import { ApplicationPaths } from '../ApplicationPaths'
import { LastSuccess, ScanStatus } from './ScanStatus'
import { day, when, TABS, TLS, SCAN, ISSUES, techEmpty, domainHref, reportReasons, technologyHref, type Tab } from './model'
import { DnsPanel, TechnologyReports, TlsReports, HistoryPanel, HttpReports, WebsiteLink } from './ReportPanels'
import type { Domain, Registry, Reports } from './types'

const LINK = 'text-primary hover:underline focus-visible:ring-2 focus-visible:ring-focus-ring'
function Overview({ item, onTab }: { item: Domain; onTab: (tab: Tab) => void }) {
  const { search } = useRouter()
  return <div className="space-y-5">
    {!!item.issues.length && <div className="flex flex-wrap gap-2">{item.issues.map(issue => <span className="rounded border border-grid px-2 py-1 text-xs text-kind-2" key={issue}>{ISSUES[issue] ?? issue}</span>)}</div>}
    <section><h3 className="mb-2 font-semibold">Технологии и версии</h3>{item.technologies.length ? <div className="flex flex-wrap gap-2">{item.technologies.slice(0, 12).map(t => <button key={t.name} className="max-w-full rounded border border-grid bg-app-bg px-2 py-1 text-left text-sm hover:border-primary focus-visible:ring-2 focus-visible:ring-focus-ring" onClick={() => onTab('technologies')}><strong>{t.name}</strong> {t.versions.join(' / ') || <span className="text-text-secondary">версия не определена</span>}{t.conflict && <span className="ml-1 text-kind-2">· разные версии</span>}</button>)}</div> : <p className="text-sm text-text-secondary">{techEmpty(item)}</p>}
      {!!item.related_observations?.length && <p className="mt-2 text-xs text-text-secondary">Есть результаты переходов с других доменов. Источник и время указаны во вкладке «Технологии».</p>}
      {!!item.technologies.length && <p className="mt-2 text-xs text-text-secondary">Стек проверенных страниц · точные адреса и признаки во вкладке «Технологии».</p>}
      {item.technologies.length > 12 && <button className={`mt-2 text-sm ${LINK}`} onClick={() => onTab('technologies')}>Все технологии ({item.technologies.length})</button>}
    </section>
    <section><h3 className="mb-2 font-semibold">HTTP и перенаправления</h3><div className="space-y-2">{item.http.map(h => <div key={`${h.report_id ?? ""}:${h.source_target ?? ""}:${h.target}`} className="rounded border border-grid p-2 text-xs"><p className="break-all font-medium">{h.target} <span className="text-text-secondary">· HTTP {h.http_status ?? '—'}</span></p><p className="mt-1 break-all">Проверенная страница: {h.final_url || 'не определена'}</p><p className="mt-1 text-text-secondary">{h.skip_reason === 'redirect_out_of_scope' ? 'Целевой адрес не проверялся' : SCAN[h.status] ?? h.status} · {when(h.scanned_at)}</p>{reportReasons(h).map(reason => <p key={reason} className="mt-2 text-kind-2">{reason}</p>)}</div>)}
      {!!item.related_observations?.length && <div className="rounded border border-grid p-3"><h4 className="mb-2 font-medium">Результаты переходов на этот домен</h4>{item.related_observations.map(h => <p key={`${h.report_id ?? ""}:${h.source_target ?? ""}:${h.target}`} className="mt-2 break-all text-xs">Через <Link className={LINK} to={domainHref(search, new URL(h.source_target ?? h.target).hostname)}>{h.target}</Link> → {h.final_url} · HTTP {h.http_status ?? '—'} · {when(h.scanned_at)}</p>)}</div>}
      {!item.http.length && <p className="text-sm text-text-secondary">Результаты HTTP ещё не загружены.</p>}
      {item.redirects.map((r, i) => <div key={i} className="border-l-2 border-grid pl-3 text-xs"><p className="break-all">→ {r.in_registry ? <Link className={LINK} to={domainHref(search, r.domain)}>{r.to}</Link> : <span>{r.to}</span>} · HTTP {r.status_code ?? '—'}</p><p className="mt-1 text-text-secondary">{r.in_registry ? 'Домен в реестре' : 'Домен вне реестра'} · {r.targets.map(v => v.startsWith('https:') ? 'HTTPS' : 'HTTP').filter((v, j, all) => all.indexOf(v) === j).join(' + ')}</p></div>)}
    </div></section>
    <section className="rounded border border-grid p-3"><h3 className="mb-2 font-semibold">HTTPS / TLS</h3><p className="text-sm">{TLS[item.tls.state] ?? item.tls.state}{item.tls.not_after && ` · до ${day(item.tls.not_after)}`}</p>{item.tls.url && <p className="mt-1 break-all text-xs text-text-secondary">Сертификат: {item.tls.url}</p>}<button className={`mt-2 text-sm ${LINK}`} onClick={() => onTab('tls')}>{item.tls.san_count == null ? 'Данные имён сертификата отсутствуют' : `Имена в сертификате: ${item.tls.san_count}`} · открыть</button></section>
    <section className="text-xs"><h3 className="mb-2 text-sm font-semibold">Данные домена</h3><p className="break-all font-mono">{item.addresses.join(', ') || 'Нет публичных IP'}</p><p className="mt-1 text-text-secondary">DNS: {when(item.checked_at)}</p><button className={`mt-2 ${LINK}`} onClick={() => onTab('dns')}>Записи DNS, NS и MX</button></section>
  </div>
}
export function DomainDetail({ name, initial, tab, onTab, onClose }: { name: string; initial?: Domain; tab: Tab; onTab: (tab: Tab) => void; onClose: () => void }) {
  const { read: assets } = useCan('assets')
  const { search } = useRouter()
  const offline = isDiagnosticRadar(search)
  const query = useQuery({ queryKey: ['radar-domain-summary', name], queryFn: () => api.get<Registry>(`/api/radar/external-domains?domain=${encodeURIComponent(name)}`), enabled: !initial })
  const item = initial ?? query.data?.items[0]
  const reports = useQuery({ queryKey: ['radar-domain-latest', name], queryFn: () => api.get<Reports>(`/api/radar/external-domains/${encodeURIComponent(name)}/latest`), enabled: ['technologies', 'tls'].includes(tab) })
  return <article className="min-w-0 bg-surface" aria-label={`Домен ${name}`}>
    <header className="sticky top-0 z-10 border-b border-grid bg-surface px-4 pt-4"><div className="flex items-start gap-3"><div className="min-w-0 flex-1"><h2 className="break-all text-lg font-semibold">{name}</h2><p className="mt-1 text-xs text-text-secondary">{item ? `${SCAN[item.scan_state] ?? item.scan_state} · ${when(item.last_scanned_at)}` : 'Загрузка…'}</p></div><button aria-label="Закрыть карточку домена" className="rounded p-1 text-text-secondary hover:bg-row-hover focus-visible:ring-2 focus-visible:ring-focus-ring" onClick={onClose}><X size={20} /></button></div>
      <div className="my-3 flex flex-wrap gap-4 text-xs"><DossierGraphLink value={name} domain />
        {!offline && <Link className={LINK} to={`/changes?source=external_domains&domain=${encodeURIComponent(name)}`}>Изменения</Link>}<WebsiteLink url={`https://${name}`} />{assets && !offline && item?.dns_current && <Link className={LINK} to={`/assets/external-domains?domain=${encodeURIComponent(name)}`}>Домен в активах</Link>}</div>
      <div role="tablist" aria-label="Данные домена" className="flex gap-4 overflow-x-auto">{Object.entries(TABS).map(([key, title]) => <button key={key} role="tab" id={`domain-tab-${key}`} aria-selected={tab === key} aria-controls={`domain-panel-${key}`} tabIndex={tab === key ? 0 : -1} className={`whitespace-nowrap border-b-2 pb-3 text-sm focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-focus-ring ${tab === key ? 'border-primary font-semibold text-text' : 'border-transparent text-text-secondary hover:text-text'}`} onClick={() => onTab(key as Tab)} onKeyDown={e => {
        const keys = Object.keys(TABS) as Tab[], index = keys.indexOf(tab)
        const next = e.key === 'ArrowRight' ? keys[(index + 1) % keys.length] : e.key === 'ArrowLeft' ? keys[(index + keys.length - 1) % keys.length] : e.key === 'Home' ? keys[0] : e.key === 'End' ? keys[keys.length - 1] : null
        if (next) { e.preventDefault(); onTab(next); document.getElementById(`domain-tab-${next}`)?.focus() }
      }}>{title}</button>)}</div>
    </header>
    <div role="tabpanel" id={`domain-panel-${tab}`} aria-labelledby={`domain-tab-${tab}`} className="space-y-4 p-4 text-sm">
      {!item && query.isPending && <p role="status">Загрузка домена…</p>}
      {!item && query.error && <p role="alert">{query.error.message} <Button onClick={() => query.refetch()}>Повторить</Button></p>}
      {!item && query.isSuccess && <p>Домен не найден в реестре и истории сбора.</p>}
      {item?.dns_current === false && <p className="text-xs text-kind-2">Домен отсутствует в текущем DNS-реестре. Здесь сохранена история сбора.</p>}
      {item && tab === 'overview' && <ScanStatus item={item} name={name} />}
      {item && tab === 'technologies' && <LastSuccess item={item} name={name} />}
      {item && !offline && tab === 'overview' && <DomainApplications name={name} />}
      {item && tab === 'overview' && <Overview item={item} onTab={onTab} />}
      {item && tab === 'dns' && <DnsPanel item={item} />}
      {tab === 'routes' && <ApplicationPaths name={name} />}
      {tab === 'history' && <HistoryPanel name={name} />}
      {tab === 'technologies' && <Link className={LINK} to={technologyHref(name)}>Открыть реестр технологий этого домена →</Link>}
      {['technologies', 'tls'].includes(tab) && <>
        {reports.isPending && <p role="status">Загрузка результатов сбора…</p>}
        {reports.error && <p role="alert">{reports.error.message} <Button onClick={() => reports.refetch()}>Повторить</Button></p>}
        {reports.data?.items.length === 0 && !reports.data.related_items?.length && <p className="text-text-secondary">Для домена пока нет отчётов.</p>}
        {reports.data && tab === 'technologies' && <>{!!reports.data.related_items?.length && <section><h3 className="mb-3 font-semibold">Найдено при переходах на этот домен</h3><TechnologyReports current reports={reports.data.related_items} /></section>}{!!reports.data.items.length && <section>{!!reports.data.related_items?.length && <h3 className="mb-3 font-semibold">Проверки домена и его страниц</h3>}<TechnologyReports current reports={reports.data.items} /></section>}</>}
        {reports.data && tab === 'tls' && <><TlsReports reports={[...reports.data.items, ...(reports.data.related_items ?? [])]} /><details><summary className="cursor-pointer text-primary">Ответы HTTP и полные цепочки переходов</summary><div className="mt-3"><HttpReports reports={[...reports.data.items, ...(reports.data.related_items ?? [])]} links={reports.data.redirect_links} /></div></details></>}
      </>}
    </div>
  </article>
}
export function DomainDrawer({ children, onClose, label = 'Карточка External domains' }: {
  children: React.ReactNode
  onClose: () => void
  label?: string
}) {
  const dialog = useRef<HTMLDialogElement>(null)
  useEffect(() => {
    const previous = document.activeElement instanceof HTMLElement ? document.activeElement : null
    const node = dialog.current; node?.showModal()
    return () => { node?.close(); if (previous?.isConnected) previous.focus() }
  }, [])
  return createPortal(<dialog ref={dialog} aria-label={label} className="fixed inset-y-0 left-auto right-0 m-0 h-dvh max-h-none w-full max-w-[960px] overflow-y-auto border-l border-grid bg-surface p-0 text-text shadow-xl backdrop:bg-black/40" onCancel={e => { e.preventDefault(); onClose() }} onClick={e => { if (e.target === e.currentTarget && e.clientX < e.currentTarget.getBoundingClientRect().left) onClose() }}>{children}</dialog>, document.body)
}
