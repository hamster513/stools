import { useState, type ReactNode } from 'react'
import { CircleHelp, Eye, ShieldCheck, ShieldHalf, ShieldOff, type LucideIcon } from 'lucide-react'
import { Button } from '@/components/ui/Button'
import { FIELD } from '@/components/ui/Field'
import { ACTION, streamListen, type Directive, type NginxDocument, type Route, type VirtualServer } from './api'

type ModeStyle = { label: string; icon: LucideIcon; color: string }
const MODES: Record<string, ModeStyle> = {
  monitoring: { label: 'мониторинг атак', icon: Eye, color: 'border-kind-3/70 bg-kind-3/15' },
  safe_blocking: { label: 'блокировка атак с IP из серого списка', icon: ShieldHalf, color: 'border-kind-4/70 bg-kind-4/15' },
  block: { label: 'блокировка атак', icon: ShieldCheck, color: 'border-kind-accepted/70 bg-kind-accepted/15' },
  off: { label: 'анализ выключен', icon: ShieldOff, color: 'border-kind-1/70 bg-kind-1/15' },
}

function ModeBadge({ value }: { value?: string }) {
  const known = value && Object.hasOwn(MODES, value) ? MODES[value] : undefined
  const Icon = known?.icon ?? CircleHelp
  return <span className={`inline-flex max-w-full items-center gap-1.5 rounded-md border border-l-[3px] px-2 py-0.5 align-middle text-sm font-semibold leading-snug text-text ${known?.color ?? 'border-border bg-surface'}`}>
    <Icon size={15} className="shrink-0" aria-hidden="true" />
    <span>{known?.label ?? (value ? 'значение не распознано' : 'не указан')}{known && <span className="font-normal"> ({value})</span>}</span>
  </span>
}

const OVERRIDES: Record<string, string> = {
  on: 'правила Wallarm Console могут изменить режим', strict: 'правила Wallarm Console могут только усилить режим',
  off: 'режим задаёт локальная конфигурация',
}
const source = (item: { file: string; line: number }) => `${item.file}:${item.line}`
const label = (site: VirtualServer) => site.names.join(', ') || `Без server_name · vhost №${site.id + 1}`
const wafField = (s: Directive) => s.name === 'wallarm_mode' || s.name === 'wallarm_mode_allow_override'

function Fold({ title, children }: { title: ReactNode; children: ReactNode }) {
  const [open, setOpen] = useState(false)
  return <details onToggle={e => setOpen(e.currentTarget.open)}>
    <summary className="cursor-pointer break-words py-1">{title}</summary>
    {open && <div className="space-y-2 border-l border-border pl-3">{children}</div>}
  </details>
}

function Policy({ items, incomplete }: { items: Directive[]; incomplete: boolean }) {
  const modes = items.filter(s => s.name === 'wallarm_mode')
  const overrides = items.filter(s => s.name === 'wallarm_mode_allow_override')
  return <div className="space-y-1.5 break-words border-l-2 border-grid pl-3 text-sm">
    <div className="flex flex-wrap items-baseline gap-x-2 gap-y-1">
      <span className="font-medium">Режим Wallarm по конфигу</span>
      {modes.length > 1 && <span className="text-xs text-text-secondary">Несколько объявлений на одном уровне</span>}
      {modes.length ? modes.map((s, i) => <div key={i} className="min-w-0 max-w-full">
        <ModeBadge value={s.value} />
        <p className="mt-0.5 break-all text-xs text-text-secondary">{[s.scope, s.location].filter(Boolean).join(' ')} · {source(s)}</p>
      </div>) : <ModeBadge />}
    </div>
    {!modes.length && <p className="text-xs text-text-secondary">Значение по умолчанию зависит от установки узла.</p>}
    <div className="text-xs text-text-secondary">{overrides.length ? <>
      {overrides.length > 1 && <p>Несколько объявлений приоритета Console на одном уровне</p>}
      {overrides.map((s, i) => <p key={i} className="break-words">{OVERRIDES[s.value] ? `${OVERRIDES[s.value]} (${s.value})` : 'приоритет Console неизвестен'}
        {' · '}{[s.scope, s.location].filter(Boolean).join(' ')} · {source(s)}</p>)}
    </> : incomplete ? 'Приоритет Console не установлен по неполной выгрузке.' : 'Приоритет Wallarm Console по умолчанию (on).'}</div>
  </div>
}

const TITLES: Record<string, string> = {
  proxy_cache_bypass: 'Условие обхода кэша', access_log: 'Журнал обращений', disable_acl: 'Настройка disable_acl',
  stub_status: 'Статистика nginx', wallarm_status: 'Статистика Wallarm',
  ssl_protocols: 'Протоколы TLS', ssl_verify_client: 'Проверка сертификата клиента', ssl_certificate: 'Сертификат сервера',
  auth_request: 'Проверка авторизации', satisfy: 'Условие допуска', allow: 'Разрешённые адреса', deny: 'Запрещённые адреса',
  internal: 'Внутренний маршрут', client_max_body_size: 'Максимальный размер тела запроса',
  proxy_connect_timeout: 'Ожидание соединения с backend', proxy_read_timeout: 'Ожидание чтения от backend',
  root: 'Корень файлов', alias: 'Каталог для пути', try_files: 'Порядок поиска файла', error_page: 'Обработка ошибки',
}
function Directives({ items }: { items: Directive[] }) {
  const other = items.filter(s => !wafField(s))
  if (!other.length) return null
  return <Fold title={`Директивы nginx (${other.length})`}><ul className="space-y-1">
    {other.map((s, i) => <li key={i} className="break-words">{TITLES[s.name] || s.name}{' '}
      <code>{s.value}</code> <span className="text-xs text-text-secondary">{TITLES[s.name] && s.name + ' · '}{s.scope && s.scope + ' · '}{source(s)}</span></li>)}
  </ul></Fold>
}

function action(route: Route) {
  const dest = route.destination
  if (route.action === 'status') return dest === 'wallarm_status' ? 'Показывает статистику Wallarm' : 'Показывает статистику nginx'
  if (route.action === 'proxy') return `Передаёт запросы на ${dest}` + (route.removed_prefix ? ` · путь ${route.removed_prefix}/… → /…` : '')
  if (route.action === 'static') return `Отдаёт файлы из ${dest}`
  if (route.action === 'return') return `Возвращает ${dest}`
  return 'Обработчик в выгрузке не определён'
}
function siteText(site: VirtualServer) {
  return [label(site), ...site.listen, source(site)].join(' ').toLowerCase()
}
function matchesSettings(items: Directive[], q: string) {
  return items.some(s => [s.name, s.value, s.file].some(v => v.toLowerCase().includes(q)))
}
function matchesRoute(r: Route, q: string) {
  return [r.match, ...r.parents, r.destination, ...r.targets.map(t => t.address)].some(v => v.toLowerCase().includes(q)) || matchesSettings(r.settings, q)
}
function AccessDescription({ settings }: { settings: Directive[] }) {
  const find = (name: string) => settings.find(s => s.name === name)?.value
  const protocols = find('ssl_protocols'), verify = find('ssl_verify_client'), auth = find('auth_request')
  const acl = settings.filter(s => s.name === 'allow' || s.name === 'deny')
  const internal = settings.some(s => s.name === 'internal')
  if (!(protocols || verify || auth || internal || acl.length)) return null
  return <div className="space-y-1 text-text-secondary">
    {(protocols || verify) && <p>{protocols && `Протоколы TLS: ${protocols}. `}{verify && `Проверка клиентского сертификата: ${verify}.`}</p>}
    {internal && <p>Маршрут предназначен для внутренних запросов nginx.</p>}
    {auth && <p>{auth === 'off' ? 'Проверка через auth_request выключена.' : 'Для авторизации nginx отправляет подзапрос на ' + auth + '.'}</p>}
    {acl.length > 0 && <Fold title={`Правила доступа по адресу (${acl.length})`}><ol className="list-decimal pl-5">
      {acl.map((s, i) => <li key={i}>{s.name === 'allow' ? 'Разрешить' : 'Запретить'} {s.value} · {source(s)}</li>)}
    </ol></Fold>}
  </div>
}

function SiteDescription({ site, routes, waf, incomplete, showSource }: {
  site: VirtualServer; routes: { route: Route; index: number }[]; waf: boolean; incomplete: boolean; showSource: (file: string) => void
}) {
  const base = site.routes.find(r => r.match === '(server)')
  const locations = site.routes.filter(r => r.match !== '(server)')
  const actions = Object.entries(ACTION).map(([key, title]) => {
    const count = locations.filter(r => r.action === key).length
    return count ? `${title} — ${count}` : ''
  }).filter(Boolean)
  return <article className="space-y-2 rounded border border-border bg-panel p-4 text-sm">
    <h3 className="break-words text-base font-semibold">{label(site)}</h3>
    <p>{site.listen.length ? 'Слушает ' + site.listen.join(', ') + '.' : 'Директива listen не указана.'}{' '}
      {base && base.action !== 'unknown' && 'На уровне сервера: ' + action(base) + '.'}</p>
    {actions.length > 0 && <p className="text-text-secondary">Маршруты ({locations.length}): {actions.join(' · ')}.</p>}
    {waf && <Policy items={site.settings} incomplete={incomplete} />}
    <AccessDescription settings={site.settings} />
    <Directives items={site.settings} />
    {routes.map(({ route: r, index }) => {
      const title = [...r.parents, r.match].join(' → ')
      const localWaf = r.settings.filter(wafField).filter(s => !site.settings.some(parent =>
        parent.name === s.name && parent.value === s.value && parent.line === s.line && parent.file === s.file && parent.scope === s.scope && parent.location === s.location))
      return <Fold key={index} title={<><code>{title}</code> · {action(r)}
        {localWaf.map((s, i) => s.name === 'wallarm_mode'
          ? <span key={i} className="ml-2 inline-block max-w-full align-middle"><span className="sr-only">Wallarm </span><ModeBadge value={s.value} /></span>
          : <span key={i} className="text-text-secondary"> · {OVERRIDES[s.value] || 'приоритет Console неизвестен'}</span>)}</>}>
        {waf && <Policy items={r.settings} incomplete={incomplete} />}
        {r.targets.length > 0 && <ul>{r.targets.map((t, i) => <li key={i} className="break-all">{t.dynamic ? 'Динамическое назначение' : t.local ? 'На этом сервере' : 'Backend'} · {t.address} {t.parameters} <span className="text-xs text-text-secondary">{source(t)}</span></li>)}</ul>}
        <AccessDescription settings={r.settings} /><Directives items={r.settings} /><Button onClick={() => showSource(r.file)}>Источник · {source(r)}</Button>
      </Fold>
    })}
    <Button onClick={() => showSource(site.file)}>Источник vhost · {source(site)}</Button>
  </article>
}

export function NginxDescription({ doc, showSource }: { doc: NginxDocument; showSource: (file: string) => void }) {
  const [selected, setSelected] = useState<number[] | null>(null)
  const [q, setQ] = useState('')
  const needle = q.trim().toLowerCase()
  const waf = doc.wallarm
  const modules = waf?.modules || []
  const hasPolicy = (doc.http_contexts || []).some(c => c.settings.some(wafField)) ||
    doc.servers.some(s => s.settings.some(wafField) || s.routes.some(r => r.settings.some(wafField)))
  const streams = (doc.streams ?? []).filter(s =>
    [streamListen(s), s.destination, source(s), ...s.targets.map(t => t.address)].some(v => v.toLowerCase().includes(needle)))
  const visible = doc.servers.filter(s => selected === null || selected.includes(s.id)).map(site => {
    const showAll = !needle || siteText(site).includes(needle) || matchesSettings(site.settings, needle)
    const routes = site.routes.flatMap((route, index) => route.match !== '(server)' && (showAll || matchesRoute(route, needle)) ? [{ route, index }] : [])
    return { site, routes, show: showAll || routes.length > 0 }
  }).filter(entry => entry.show)
  return <section className="space-y-4">
    <div className="space-y-2 rounded border border-border p-4 text-sm">
      <h3 className="font-semibold">Конфигурация HTTP</h3>
      <p>Виртуальных серверов: {doc.servers.length}. Блоков location: {doc.servers.reduce((n, s) => n + s.routes.filter(r => r.match !== '(server)').length, 0)}. Файлов в выгрузке: {doc.sources.length}.</p>
      {doc.streams === undefined && <p>Для разбора stream и преобразований URI повторно загрузите исходную выгрузку.</p>}
      {!waf ? <p>В этом снимке нет сведений нового разбора Wallarm. Загрузите оригинальный конфиг повторно.</p>
        : modules.length ? <p>Настроена загрузка WAF Wallarm через <code>ngx_http_wnode_module.so</code>. {modules.map(source).join(', ')}</p>
        : <p>{hasPolicy ? 'Директивы Wallarm найдены. ' : ''}Явная загрузка модуля Wallarm в выгрузке не найдена.</p>}
      {waf && !waf.includes_complete && <p className="text-kind-2">Часть include отсутствует. Режимы и список vhost показаны по доступным файлам.</p>}
      {doc.http_contexts?.map((ctx, i) => <div key={i} className="space-y-2">
        {(modules.length > 0 || hasPolicy) && <><p className="font-medium">Общие настройки http</p><Policy items={ctx.settings} incomplete={!waf?.includes_complete} /></>}
        <Directives items={ctx.settings} />
      </div>)}
    </div>
    <div className="flex flex-wrap items-center gap-2">
      <Button aria-pressed={selected === null} variant={selected === null ? 'primary' : 'secondary'} onClick={() => setSelected(null)}>Все vhost ({doc.servers.length})</Button>
      <Button aria-pressed={selected !== null} variant={selected !== null ? 'primary' : 'secondary'} onClick={() => setSelected(selected ?? [])}>Выбрать vhost</Button>
    </div>
    {selected !== null && <fieldset className="max-h-56 overflow-auto rounded border border-border p-3">
      <legend className="px-1 text-sm">Выбрано: {selected.length} из {doc.servers.length}</legend>
      {doc.servers.map(s => <label key={s.id} className="flex items-baseline gap-2 py-1 text-sm">
        <input type="checkbox" checked={selected.includes(s.id)} onChange={e => setSelected(e.target.checked ? [...selected, s.id] : selected.filter(v => v !== s.id))} />
        <span className="break-words">{label(s)} · {s.listen.join(', ') || source(s)}</span>
      </label>)}
    </fieldset>}
    <input className={FIELD + ' w-full'} aria-label="Поиск в конфигурации" placeholder="Найти домен, listen, маршрут, backend или директиву" value={q} onChange={e => setQ(e.target.value)} />
    {visible.map(({ site, routes }) => <SiteDescription key={site.id} site={site} routes={routes} waf={!!waf && (modules.length > 0 || hasPolicy)} incomplete={!waf?.includes_complete} showSource={showSource} />)}
    {streams.length > 0 && <section className="space-y-2">
      <h3 className="font-semibold">Проксирование TCP и UDP</h3>
      {streams.map(s => <article key={source(s)} className="space-y-1 rounded border border-border p-3 text-sm">
        <p className="break-words"><strong>{streamListen(s) || 'Адрес входа не определён'}</strong> → {s.destination || 'Назначение не определено'}</p>
        {s.targets.map((t, i) => <p key={i} className="break-words">{t.dynamic ? 'Динамическое назначение' : t.local ? 'На этом сервере' : 'Backend'} · {t.address} {t.parameters}</p>)}
        <Button onClick={() => showSource(s.file)}>{source(s)}</Button>
      </article>)}
    </section>}
    {!visible.length && !streams.length && <p className="text-sm text-text-secondary">{selected?.length === 0 ? 'Отметьте один или несколько vhost.' : 'По выбранным условиям ничего не найдено.'}</p>}
  </section>
}
