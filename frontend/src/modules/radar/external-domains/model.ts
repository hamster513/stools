import type { Data, Domain } from './types'
export const VIEWS = { registry: 'Реестр', review: 'Разбор', issues: 'Требуют проверки' } as const
export type View = keyof typeof VIEWS
export const TABS = { overview: 'Обзор', technologies: 'Технологии', tls: 'HTTPS / TLS', dns: 'DNS', routes: 'Маршруты', history: 'История' } as const
export type Tab = keyof typeof TABS
export const ISSUES: Record<string, string> = { tls_expired: 'Сертификат истёк', tls_expiring: 'Скоро истекает TLS', tls_error: 'Ошибка TLS', redirect_external: 'Редирект вне реестра', version_conflict: 'Разные версии', scan_missing: 'Нет сбора', scan_partial: 'Неполный сбор', scan_failed: 'Ошибка анализа', scan_skipped: 'Анализ пропущен' }
export const TLS: Record<string, string> = { unknown: 'TLS не определён', none: 'Нет данных TLS', valid: 'Сертификат действует', expiring: 'Скоро истекает', expired: 'Сертификат истёк', error: 'Ошибка проверки TLS' }
export const SCAN: Record<string, string> = { none: 'Нет сбора', complete: 'Завершён', partial: 'Частичный', failed: 'Ошибка анализа', completed: 'Завершено', skipped: 'Пропущено', aborted: 'Прервано' }
export const DNS_STATES: Record<string, string> = {
  resolved: 'Есть A/AAAA', partial: 'Частичный ответ', nxdomain: 'Имя не существует (NXDOMAIN)',
  error: 'Ошибка DNS', empty: 'Нет публичных A/AAAA', unknown: 'Нет данных',
}
export const ACCESS_STATES: Record<string, string> = {
  responded: 'Есть ответ', denied: 'Доступ ограничен', redirect: 'Перенаправление', server_error: 'Ошибка сервера',
  timeout: 'Тайм-аут', tls_error: 'Ошибка TLS', no_response: 'Нет ответа', unchecked: 'Не проверено', mixed: 'Разные результаты',
}
export const ANALYSIS: Record<string, string> = {
  none: SCAN.none, complete: SCAN.complete, partial: SCAN.partial, skipped: 'Пропущен', failed: SCAN.failed,
}
export const FILTERS = { ip: 'Публичный IP', dns_state: 'DNS', availability: 'Доступность', scan_state: 'Анализ технологий',
  technology: 'Технология', issue: 'Причина проверки', tls: 'TLS' } as const
export const OPTIONS: Record<string, Record<string, string>> = {
  issue: ISSUES, tls: TLS, dns_state: DNS_STATES, availability: ACCESS_STATES, scan_state: ANALYSIS,
}
export const when = (v: unknown) => typeof v === 'string' && Number.isFinite(Date.parse(v)) ? new Date(v).toLocaleString('ru-RU') : '—'
export const day = (v: unknown) => typeof v === 'string' && Number.isFinite(Date.parse(v)) ? new Date(v).toLocaleDateString('ru-RU') : '—'
export const object = (v: unknown): Data => v && typeof v === 'object' && !Array.isArray(v) ? v as Data : {}
export const objects = (v: unknown): Data[] => Array.isArray(v) ? v.filter(x => x && typeof x === 'object' && !Array.isArray(x)).map(object) : []
export const text = (v: unknown): string => v == null ? '—' : Array.isArray(v) ? v.map(text).join(', ') || '—' : typeof v === 'boolean' ? v ? 'Да' : 'Нет' : typeof v === 'object' ? Object.entries(v).map(([k, x]) => `${k}: ${text(x)}`).join('; ') : String(v)
export function safeUrl(value: unknown): string | undefined {
  if (typeof value !== 'string') return
  try { const u = new URL(value); if (['http:', 'https:'].includes(u.protocol) && !u.username && !u.password) return u.href } catch { /* malformed report URL */ }
}
export function viewOf(v: string | null): View { return v && Object.hasOwn(VIEWS, v) ? v as View : 'registry' }
export function tabOf(v: string | null): Tab { return v && Object.hasOwn(TABS, v) ? v as Tab : 'overview' }
export function listParams(search: string): URLSearchParams {
  const p = new URLSearchParams(search), out = new URLSearchParams()
  for (const key of ['q', ...Object.keys(FILTERS)]) if (p.get(key)?.trim()) out.set(key, p.get(key)!.trim())
  out.set('sort', ['name', 'last_scan', 'tls_expiry'].includes(p.get('sort') ?? '') ? p.get('sort')! : 'name')
  out.set('direction', p.get('direction') === 'desc' ? 'desc' : 'asc')
  const offset = Number(p.get('offset'))
  out.set('offset', Number.isSafeInteger(offset) && offset > 0 ? String(Math.floor(offset / 50) * 50) : '0')
  out.set('limit', '50')
  return out
}
export function technologyText(item: Domain) {
  return item.technologies.map(t => [t.name, t.versions.join(' / ')].filter(Boolean).join(' '))
}
export function techEmpty(item: Domain) { return item.scan_state === 'none' ? 'Нет данных сбора' : item.scan_state === 'complete' ? 'Технологии не обнаружены' : 'Недостаточно данных' }
export function reportReason(v: unknown) {
  const reasons: Record<string, string> = {
    page_collection_limit: 'Не хватило времени, запросов или объёма загрузки для следующих страниц. Уже проверенные страницы сохранены.',
    page_collection_partial: 'Часть дополнительных страниц не удалось проверить полностью. Причины указаны в их отчётах.',
    resource_non_200: 'Сайт не отдал один из необходимых ресурсов. Динамические компоненты могут быть определены не полностью.',
    browser_resource_limit: 'Страница запросила слишком много ресурсов. Динамическая загрузка остановлена.',
    browser_broker_timeout: 'Истекло время загрузки динамических ресурсов страницы.',
    total_byte_limit: 'В старом комплекте исчерпан общий лимит загрузки на всю партию. Скачайте новый комплект и повторите сбор.',
    site_byte_limit: 'Достигнут лимит объёма загрузки для этого сайта. Сбор следующих сайтов продолжится.',
    body_limit_exceeded: 'Страница превышает допустимый размер загрузки и не обработана.',
    script_body_limit_exceeded: 'Один из JavaScript-файлов превышает допустимый размер. Часть технологий может отсутствовать.',
    request_budget_exhausted: 'Достигнут лимит запросов. Часть страниц или ресурсов не проверена.',
    duration_limit: 'Истекло время, отведённое на проверку сайта. Повторите сбор позже.',
    interrupted: 'Сбор остановлен пользователем. Уже полученные результаты сохранены.',
    redirect_out_of_scope: 'Переход остановлен ограничением области сбора. В новом комплекте разрешены переходы между доменами из списка задания.',
    redirect_loop: 'Обнаружена циклическая переадресация. Конечная страница не получена.',
    redirect_limit: 'Достигнут предел переходов. Конечная страница не получена.',
    redirect_invalid_url: 'Сайт вернул некорректный адрес перенаправления.',
    redirect_location_missing: 'Сайт не указал адрес перенаправления.',
    invalid_url: 'Некорректный адрес сайта.',
    destination_out_of_scope: 'Адрес назначения вне разрешённых IP-сетей. Запрос не выполнялся.',
    dns_error: 'Сборщик не смог определить IP. Причина ошибки DNS в отчёте не уточнена.',
    other_domain: 'Переход завершился на другом домене. Результат относится к конечной странице.',
    SSLEOFError: 'Сервер закрыл соединение при установке TLS.',
    SSLError: 'Не удалось установить соединение TLS.',
    RemoteDisconnected: 'Сервер закрыл соединение до получения ответа.',
    ConnectionResetError: 'Соединение было сброшено.',
    ConnectionRefusedError: 'В соединении отказано.',
    non_200_response: 'Получен ответ HTTP, отличный от 200. Технологии этой страницы не определялись.',
    non_html_response: 'Получен ресурс, который не является HTML-страницей. Детект страницы не выполнялся.',
    body_unavailable: 'Не удалось получить содержимое страницы.',
    request_failed: 'Не удалось выполнить запрос к сайту.',
    js_budget_or_rate_stop: 'Загрузка скриптов остановлена: достигнут лимит запросов либо сервер ограничил запросы / временно недоступен.',
    tls_unverified: 'Не удалось подтвердить сертификат TLS. Результаты получены без подтверждённого доверия к сертификату.',
    SSLCertVerificationError: 'Не удалось проверить сертификат TLS.',
    TimeoutError: 'Сайт не ответил за отведённое время. Повторите сбор позже.',
    URLError: 'Не удалось подключиться к сайту. Проверьте доступность и повторите сбор.',
    OSError: 'Ошибка соединения с сайтом. Проверьте сеть и повторите сбор.',
    invalid_content_encoding: 'Сайт вернул повреждённое сжатое содержимое.',
    unsupported_content_encoding: 'Сайт использует неподдерживаемый способ сжатия.',
    tool_error: 'Один из инструментов определения технологий завершился с ошибкой. Результаты могут быть неполными.',
    adaptive_tool_error: 'Не удалось полностью выполнить анализ страницы в браузере или её скриптов.',
    replay_timeout: 'Истекло время анализа страницы инструментами детекта.',
    replay_failed: 'Не удалось выполнить анализ сохранённой страницы.',
    invalid_replay_json: 'Инструмент детекта вернул некорректный результат.',
    tool_unavailable: 'Не установлен или недоступен инструмент детекта. Проверьте подготовку комплекта на Kali.',
    network_namespace_unavailable: 'Не удалось запустить изолированный анализ страницы. Проверьте подготовку комплекта на Kali.',
  }
  return Object.hasOwn(reasons, String(v)) ? reasons[String(v)] : 'Сбор не завершён. Подробности сохранены в диагностике отчёта.'
}
export function reportReasons(data: { skip_reason?: unknown; errors?: unknown }): string[] {
  return [...new Set([data.skip_reason, ...(Array.isArray(data.errors) ? data.errors : [])]
    .filter(v => typeof v === 'string' && v).map(reportReason))]
}

export function domainHref(search: string, name: string) {
  const p = new URLSearchParams(search); p.set('domain', name); p.delete('tab'); p.delete('report')
  return `/radar/domains?${p}`
}

export function technologyHref(domain: string, technology?: string) {
  const params = new URLSearchParams({ domain })
  if (technology) params.set('technology', technology)
  return `/radar/technologies?${params}`
}

export function destinationHosts(item: Domain): string[] {
  return [...new Set(item.technologies.flatMap(t => t.destinations ?? []).flatMap(value => {
    const url = safeUrl(value); if (!url) return []
    const host = new URL(url).hostname.toLowerCase().replace(/\.$/, '')
    return host === item.name.toLowerCase().replace(/\.$/, '') ? [] : [host]
  }))]
}

export const isHsts = (item: Data) => typeof item.name === 'string' && item.name.trim().toLowerCase() === 'hsts'

export function reportVersions(tech: Record<string, unknown>): string[] {
  return [...new Set([...(Array.isArray(tech.versions) ? tech.versions : []), tech.version,
    ...(Array.isArray(tech.version_conflicts) ? tech.version_conflicts : [])]
    .filter((v): v is string => typeof v === 'string' && v.length > 0))]
}
