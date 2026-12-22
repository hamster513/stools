import { Link } from '@/lib/router'
import { ACCESS_STATES, ANALYSIS, DNS_STATES, SCAN, day, reportReason, when } from './model'
import type { Probe, ScanEvidence } from './types'

function tone(state?: string) {
  if (state === 'complete' || state === 'resolved' || state === 'responded') return 'text-kind-4'
  if (['error', 'failed', 'server_error', 'tls_error', 'timeout', 'no_response'].includes(state ?? '')) return 'text-danger'
  if (!state || ['none', 'unknown', 'unchecked'].includes(state)) return 'text-text-secondary'
  return 'text-kind-2'
}

export function DnsLabel({ item }: { item: ScanEvidence }) {
  return <span className={tone(item.dns_state)}>DNS · {DNS_STATES[item.dns_state ?? 'unknown']}</span>
}

export function AccessLabel({ item }: { item: ScanEvidence }) {
  return <span className={tone(item.availability)}>{ACCESS_STATES[item.availability ?? 'unchecked']}</span>
}

function ProbeLine({ check }: { check: Probe }) {
  return <div className="space-y-1 break-words">
    <p><strong>{check.protocol.toUpperCase()}</strong> · {ACCESS_STATES[check.access]}
      {check.first_code && check.first_code !== check.code && <> · {check.first_code}{check.code && ' →'}</>}
      {check.code && <> {check.code}</>}
      {check.destination && <> · <span className="break-all">{check.destination}</span></>}
    </p>
    <p className="text-text-secondary">Анализ · {SCAN[check.status]} · {when(check.at)}</p>
    {check.reasons.map(reason => <p key={reason} className="text-kind-2">{reportReason(reason)}</p>)}
  </div>
}

export function LastSuccess({ item, name }: { item: ScanEvidence; name: string }) {
  if (!item.last_success?.length) return null
  return <section className="space-y-2 border-l-2 border-grid pl-2">
    <h4 className="font-medium">Последний успешный анализ</h4>
    <p className="text-text-secondary">История. Версии не подтверждены последней проверкой.</p>
    {item.last_success.map(r => <div key={r.report_id} className="space-y-1">
      <Link className="text-primary underline" to={'/radar/domains?' + new URLSearchParams({
        domain: name, tab: 'history', report: String(r.report_id),
      })}>{r.protocol.toUpperCase()} · {when(r.at)} · отчёт №{r.report_id}</Link>
      <p className="break-words">{r.technologies.join(' · ') || 'Технологии не обнаружены'}</p>
    </div>)}
  </section>
}

export function ScanStatus({ item, name, compact = false, table = false }: {
  item: ScanEvidence; name: string; compact?: boolean; table?: boolean
}) {
  const checks = item.checks ?? []
  const latest = item.last_success?.map(r => r.at).sort().at(-1)
  const result = <span className={tone(item.scan_state)}>{ANALYSIS[item.scan_state ?? 'none']}</span>
  const summary = !table && <div className="flex flex-wrap gap-x-4 gap-y-1 text-xs">
    <span><DnsLabel item={item} />{item.dns_at && <> · {day(item.dns_at)}</>}</span><span>Доступность · <AccessLabel item={item} /></span>
    <span>Анализ · {result}</span>
  </div>
  const body = <div className="space-y-3 break-words text-xs">
    <p>Проверка стенда · <DnsLabel item={item} />{item.dns_at && <> · {when(item.dns_at)}</>}</p>
    {item.dns_state === 'error' && <p>Проверка A/AAAA завершилась ошибкой. Ранее известные адреса могут быть устаревшими.</p>}
    {checks.map(c => <ProbeLine key={c.protocol} check={c} />)}
    {checks.length === 1 && <p className="text-text-secondary">Для {checks[0].protocol === 'https' ? 'HTTP' : 'HTTPS'} нет отчёта.</p>}
    {!checks.length && <p className="text-text-secondary">Нет отчётов прямой проверки.</p>}
    {item.inbound && <p>Есть данные переходов с других доменов.</p>}
    <LastSuccess item={item} name={name} />
  </div>
  if (!compact) return <section className="space-y-3 rounded border border-grid p-3">
    <h3 className="font-semibold">Результаты проверки</h3>
    <p className="text-xs">Доступность · <AccessLabel item={item} /> · Анализ технологий · {result}</p>
    {body}
  </section>
  return <div className="space-y-1 text-xs">
    {summary}
    <details>
      <summary className="cursor-pointer rounded py-1 text-primary focus-visible:ring-2 focus-visible:ring-focus-ring">
        {table ? result : 'Подробности проверки'}
        {table && item.scan_state !== 'complete' && item.scan_state !== 'none' && <span> · причины</span>}
      </summary>
      <div className="py-2">{body}</div>
    </details>
    {latest && <p className="text-text-secondary">Успешный анализ · {when(latest)}</p>}
  </div>
}
