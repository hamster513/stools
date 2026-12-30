import { FirewallAccessCell, IngressEvidence, NetworkPathCell } from './FirewallAccess'
import { ScanFactoryPorts } from './PublicationPorts'
import { useState } from 'react'
import { OverviewFilters } from './OverviewFilters'
import { DestinationServers, OverviewGroupRows, PublicationHost } from './OverviewGroups'
import { NatGraphLink } from './DossierGraphLink'
import { EolNotice } from './EolNotice'
import { useQuery } from '@tanstack/react-query'
import { ArrowDown, ArrowRight, ArrowUp, ArrowUpDown, Globe, Server, Shield, AppWindow } from 'lucide-react'
import { api } from '@/api/client'
import { Button } from '@/components/ui/Button'
import { FIELD } from '@/components/ui/Field'
import { useCan } from '@/lib/can'
import { Link, useRouter, useSearchParams } from '@/lib/router'
import { LEVEL_LABELS } from '@/modules/vm/api/types'
import { LEVEL_TEXT } from '@/modules/vm/components/RiskBadge'
import { ACTION, dateText } from './api'
import { ScanFactoryObservation } from './ScanFactory'
import { display, offlineNotice, verdicts } from './nettraceApi'
import { PATHS, overviewFields, evidence, candidateKey, type Candidate, type NginxPath, type PathTarget, type PublicationList, type PublicationPath, type PublicationServer } from './pathApi'

const BOX = 'w-80 shrink-0 space-y-2 rounded border border-border bg-panel p-3 text-sm'
const Arrow = () => <ArrowRight className="mt-7 shrink-0 text-primary" aria-hidden />
function WarningList({ items }: { items: string[] }) {
  return items.length ? <details className="text-xs text-kind-2"><summary className="cursor-pointer">Ограничения и происхождение данных: {items.length}</summary><ul className="mt-2 list-disc space-y-1 pl-4">{items.map((w, i) => <li key={i}>{w}</li>)}</ul></details> : null
}
function CandidatePath({ candidates, total, trail }: { candidates: Candidate[]; total: number; trail: string[] }) {
  const [selected, setSelected] = useState(candidates.length === 1 && total === 1 && candidates[0].evidence !== 'server_addr_map' ? 0 : -1)
  const candidate = candidates[selected]
  return <div className="flex items-start gap-3">
    {(!candidate || candidates.length > 1 || total > candidates.length) && <div className={BOX}><h3 className="font-semibold">Выбор nginx</h3><p className="text-xs text-text-secondary">Кандидатов: {total}. Host/SNI и преобразование URI не вычисляются — выберите нужный вариант.</p>{total > candidates.length && <p className="text-xs text-kind-2">Показаны первые {candidates.length}; список неполный.</p>}<select aria-label={`Выбор nginx, уровень ${trail.length + 1}`} className={`${FIELD} w-full`} value={selected} onChange={e => setSelected(Number(e.target.value))}><option value={-1}>Выберите виртуальный сервер</option>{candidates.map((c, i) => <option value={i} key={`${c.snapshot_id}-${c.site}-${c.port}`}>{c.hostname}:{c.port} — {c.domains.join(', ') || 'без server_name'}{c.evidence === 'server_addr_map' && ' · возможное совпадение по map'}</option>)}</select></div>}
    {candidate && <NginxHop key={`${candidate.snapshot_id}-${candidate.site}-${candidate.port}`} candidate={candidate} trail={trail} />}
  </div>
}
function Backend({ target, trail }: { target: PathTarget; trail: string[] }) {
  const { navigate } = useRouter()
  const { write } = useCan('radar')
  return <><Arrow /><div className={BOX}><Server size={17} className="text-primary" /><h3 className="font-semibold">{target.local ? 'Сервис на том же сервере' : 'Внутренний сервер / сервис'}</h3><p className="break-all">{target.dynamic ? 'Динамическое назначение' : `${target.host}${target.port != null ? ':' + target.port : ''}`}</p><p className="break-all font-mono text-xs">{target.address}</p>{target.parameters && <p className="break-all text-xs">{target.parameters}</p>}{target.disabled && <p className="text-kind-2">Продолжение не строится: узел down или динамический адрес.</p>}{target.asset && <Button onClick={() => navigate(`/assets/list?asset=${target.asset!.id}`)}>Актив: {target.asset.name}</Button>}<EolNotice host={target.asset} />{target.asset_ambiguous && <p className="text-xs text-kind-2">В Assets несколько совпадений; актив не выбран.</p>}<p className="text-xs text-text-secondary">Доступность соединения и программный продукт по адресу и порту не определяются.</p>{write && !target.disabled && target.port != null && /^\d+\.\d+\.\d+\.\d+$/.test(target.host) && <Button onClick={() => navigate(`/radar/nettrace?destination=${encodeURIComponent(target.host)}&port=${target.port}`)}>Проверить сетевой участок</Button>}</div>
    {!target.disabled && target.candidates.length > 0 && <><Arrow /><CandidatePath key={candidateKey(target.candidates, target.candidate_total)} candidates={target.candidates} total={target.candidate_total} trail={trail} /></>}
    {!target.disabled && !target.candidates.length && <><Arrow /><div className={BOX}><AppWindow size={17} className="text-primary" /><h3 className="font-semibold">Приложение / конечная точка</h3><p className="break-all">{target.address || 'Адрес не определён'}</p><p className="text-xs text-text-secondary">Достигнута граница известных конфигураций. Если здесь ещё один reverse proxy, импортируйте его конфигурацию. Название и версия приложения не подтверждены.</p></div></>}
  </>
}
function NginxHop({ candidate, trail }: { candidate: Candidate; trail: string[] }) {
  const { navigate } = useRouter()
  const [route, setRoute] = useState<number | null>(null)
  const [targetIndex, setTargetIndex] = useState(0)
  const { read: assets } = useCan('assets'), { read: vm } = useCan('vm')
  const key = `${candidate.snapshot_id}:${candidate.site}`
  const cycle = trail.includes(key), depthLimit = trail.length >= 8
  const query = useQuery({ queryKey: ['radar', 'path-nginx', candidate.snapshot_id, candidate.site, route, assets, vm], queryFn: () => api.get<NginxPath>(`${PATHS}/nginx/${candidate.snapshot_id}/${candidate.site}${route == null ? '' : '?route_index=' + route}`), enabled: !cycle && !depthLimit })
  if (cycle || depthLimit) return <div className={BOX}><p className="text-kind-2">{cycle ? 'Повторный переход к тому же nginx: возможен цикл.' : 'Достигнут предел 8 nginx-узлов.'}</p><p>Продолжение не раскрыто.</p></div>
  if (query.isPending) return <div className={BOX} role="status">Загрузка маршрута nginx…</div>
  if (query.error) return <div className={BOX} role="alert">{query.error.message}<Button onClick={() => query.refetch()}>Повторить</Button></div>
  const data = query.data, target = data.targets[targetIndex]
  return <div className="flex items-start gap-3"><div className={BOX}><Server size={17} className="text-primary" /><h3 className="break-all font-semibold">nginx · {data.hostname}</h3><EolNotice host={candidate.asset} /><p className="break-all">{data.site.names.join(', ') || 'Без server_name'}</p><p className="break-all font-mono text-xs">listen {candidate.listen}</p><p className="text-xs text-text-secondary">{evidence[candidate.evidence] ?? candidate.evidence} · импорт {dateText(data.imported_at)}</p><Button onClick={() => navigate(`/radar/nginx/${data.snapshot_id}`)}>Конфигурация nginx</Button>
    <label className="block space-y-1"><span>Маршрут (выбранный вариант)</span><select aria-label={`Маршрут ${data.hostname}`} className={`${FIELD} w-full`} value={data.route_index} onChange={e => { setRoute(Number(e.target.value)); setTargetIndex(0) }}>{data.routes.map((r, i) => <option key={i} value={i}>{r.match} → {r.destination || ACTION[r.action]}</option>)}</select></label>
    <p className="break-all font-mono text-xs">{data.route.destination || ACTION[data.route.action]}</p>{(data.route.settings.some(s => s.name === 'internal') || data.route.match.startsWith('@')) && <p className="text-xs text-kind-2">Внутренний маршрут nginx: прямой внешний HTTP-запрос не допускается.</p>}<p className="break-all text-xs text-text-secondary">{data.route.file}:{data.route.line}</p><p className="text-xs text-text-secondary">Конфигурационный вариант; выбор location, Host/SNI, авторизация и rewrite для реального запроса не проверены.</p>
    <details><summary className="cursor-pointer text-xs">Настройки маршрута</summary><dl className="mt-2 space-y-1 text-xs">{data.route.settings.map((s, i) => <div key={i}><dt className="font-mono">{s.name}</dt><dd className="break-all">{s.value}</dd></div>)}</dl></details>
    {data.targets.length > 0 && <label className="block space-y-1"><span>Backend: {targetIndex + 1} из {data.target_total}</span><select aria-label={`Backend ${data.hostname}`} className={`${FIELD} w-full`} value={targetIndex} onChange={e => setTargetIndex(Number(e.target.value))}>{data.targets.map((t, i) => <option key={i} value={i}>{t.address}{t.disabled ? ' (down / динамический)' : ''}</option>)}</select></label>}<WarningList items={data.warnings} />
    </div>{target ? <Backend key={`${data.route_index}-${targetIndex}`} target={target} trail={[...trail, key]} /> : <><Arrow /><div className={BOX}><AppWindow size={17} className="text-primary" /><h3 className="font-semibold">{ACTION[data.route.action]}</h3><p className="break-all">{data.route.destination || 'Назначение не определено'}</p><p className="text-xs text-text-secondary">{data.route.action === 'return' ? 'Ответ или перенаправление клиента; серверное проксирование не выполняется.' : data.route.action === 'static' ? 'Локальная обработка nginx. Отдельное приложение этим конфигом не установлено.' : 'Для продолжения нужны дополнительные данные.'}</p></div></>}</div>
}
function PublicationDetail({ device, index }: { device: number; index: number }) {
  const { write } = useCan('radar')
  const { navigate } = useRouter()
  const { read: assets } = useCan('assets'), { read: vm } = useCan('vm')
  const query = useQuery({ queryKey: ['radar', 'path-publication', device, index, assets, vm], queryFn: () => api.get<PublicationPath>(`${PATHS}/publications/${device}/${index}`) })
  if (query.isPending) return <p role="status">Сопоставление публикации…</p>
  if (query.error) return <p role="alert">{query.error.message}</p>
  const data = query.data, pub = data.publication
  const singlePort = /^\d+$/.test(display(pub.ports)) ? display(pub.ports) : ''
  return <section className="space-y-3"><h2 className="font-semibold">Путь по конфигурациям</h2><p className="text-sm text-text-secondary">NAT-публикация не доказывает доступность из интернета. Каждый следующий сервер и маршрут — конфигурационный вариант. Снимки источников собраны в разное время.</p>{data.candidates.some(c => c.public_port == null) && <p className="text-sm text-kind-2">Порт после NAT не подтверждён. Ниже показаны кандидаты по адресу, а не подтверждённая связь портов.</p>}<WarningList items={data.warnings} />
    <div className="overflow-x-auto rounded border border-border p-3" aria-label="Полный конфигурационный путь слева направо"><div className="flex min-w-max items-start gap-3">
      <div className={BOX}><Globe size={17} className="text-primary" /><h3 className="font-semibold">Внешний адрес публикации</h3><p className="break-all">{display(pub.external)}</p><NatGraphLink record={pub} />{typeof pub.external === 'string' && /^\d{1,3}(?:\.\d{1,3}){3}$/.test(pub.external) && <ScanFactoryObservation ip={pub.external} />}<p>Протокол: {display(pub.protocol)} · порты: {display(pub.ports)}</p>{write && data.configured && /^\d+\.\d+\.\d+\.\d+$/.test(display(pub.external)) && <Button onClick={() => navigate(`/radar/nettrace?destination=${encodeURIComponent(display(pub.external))}&port=${singlePort}&protocol=${pub.protocol === 'udp' ? 'udp' : 'tcp'}`)}>Проверить сетевой участок</Button>}<p className="text-xs text-text-secondary">Источник пакета задаётся отдельно в расчёте NetTrace.</p></div><Arrow />
      <div className={BOX}><Shield size={17} className="text-primary" /><h3 className="break-all font-semibold">{data.device.name}</h3>{data.device.source_name && data.device.source_name !== data.device.name && <p>Узел: {data.device.source_name}</p>}<p className="break-all">NAT: {display(pub.external)} → {display(pub.internal)}</p><p>Тип: {display(pub.kind)}</p><p className="break-all text-xs">Правило: {display(pub.nat_rule_id)}</p><p className="text-xs text-text-secondary">Сбор: {dateText(data.snapshot.collected_at)} · {data.snapshot.snapshot_set_id}</p><details><summary className="cursor-pointer text-xs">Основание связи</summary><p className="mt-2 break-all font-mono text-xs">{display(data.rule)}</p><p className="break-all text-xs">Снимок политики: {display(data.snapshot.policy)}</p></details></div><Arrow />
      {data.candidates.length ? <CandidatePath key={candidateKey(data.candidates, data.candidate_total)} candidates={data.candidates} total={data.candidate_total} trail={[]} /> : <div className={BOX}><h3 className="font-semibold">Связь с nginx не найдена</h3><p>Для адреса после NAT и параметров этой публикации подходящий слушатель в загруженных конфигурациях не найден.</p><Button onClick={() => navigate('/radar/nginx')}>Серверы nginx</Button></div>}
    </div></div>
  </section>
}
function HostSeverity({ server, vmReadable }: { server?: PublicationServer; vmReadable: boolean }) {
  if (server?.os_eol && server.host_score != null) return <Link to={`/assets/list?asset=${server.id}`} className="font-medium text-risk-critical underline">
    {LEVEL_LABELS.critical} · {vmReadable ? '' : '≥ '}{server.host_score}
  </Link>
  if (server?.vm_score === undefined) return <span className="text-text-secondary">{vmReadable ? 'Нет данных VM' : '—'}</span>
  if (server.vm_score === null || !server.vm_level) return <span className="text-text-secondary">Нет открытых</span>
  return <Link to={`/vm/vulns?asset_id=${server.id}`} className={`font-medium underline ${LEVEL_TEXT[server.vm_level]}`}
    title={`Открыть уязвимости хоста ${server.name} в VM`}>{LEVEL_LABELS[server.vm_level]} · {server.vm_score}</Link>
}

const columns = [
  ['external', 'Внешний адрес'], ['internal', 'Внутренний адрес'], ['server', 'Имя сервера'], ['severity', 'Риск хоста'], ['protocol', 'Протокол'],
  ['ports', 'Порты'], ['firewall', 'Firewall'],
] as const
type SortField = typeof columns[number][0]

export function PathsPage({ section }: { section: string }) {
  const { path, navigate } = useRouter()
  const params = useSearchParams()
  const [localQuery, setQ] = useState(() => params.get('q') ?? ''), [offset, setOffset] = useState(0)
  const [sort, setSort] = useState<{ field: SortField; direction: 'asc' | 'desc' }>({ field: 'external', direction: 'asc' })
  function sortBy(field: SortField) {
    setSort(prev => ({ field, direction: prev.field === field ? (prev.direction === 'asc' ? 'desc' : 'asc') : (field === 'severity' ? 'desc' : 'asc') }))
    setOffset(0)
  }
  const match = /^\/radar\/paths\/(\d+)\/(\d+)$/.exec(path)
  const { read: assetsReadable } = useCan('assets')
  const { read: vmAccess } = useCan('vm')
  const vmReadable = assetsReadable && vmAccess
  const sortField = sort.field === 'severity' && !assetsReadable ? 'external' : sort.field
  const overview = section === '/radar'
  const access = section === '/radar/access'
  const q = overview ? params.get('q') ?? '' : localQuery
  const groupBy = params.get('group_by') === 'server' ? 'server' : 'internal'
  const options = new URLSearchParams()
  if (overview) {
    options.set('group_by', groupBy)
    for (const [key] of overviewFields) {
      const value = params.get(key)
      if (key === 'severity_filter' && (!assetsReadable || !vmReadable && value !== 'critical')) continue
      if (value) options.set(key, value)
    }
  }
  function setParam(key: string, value: string) {
    const next = new URLSearchParams(params)
    if (value) next.set(key, value)
    else next.delete(key)
    setOffset(0)
    navigate(path + (next.size ? '?' + next.toString() : ''), { replace: true })
  }
  const query = useQuery({ queryKey: ['radar', 'publications', q, offset, access, overview, assetsReadable, vmReadable, sortField, sort.direction, options.toString()],
    queryFn: () => api.get<PublicationList>(`${PATHS}/publications?q=${encodeURIComponent(q)}&offset=${offset}&limit=50&with_checks=${access}&overview=${overview}&sort=${sortField}&direction=${sort.direction}&${options}`), enabled: !match, staleTime: access ? 0 : undefined, refetchInterval: access ? 30000 : false })
  function sortButton(field: SortField, label: string) {
    const selected = sortField === field
    const Icon = selected ? (sort.direction === 'asc' ? ArrowUp : ArrowDown) : ArrowUpDown
    return <button key={field} type="button" className="inline-flex items-center gap-1 rounded text-left hover:text-primary focus-visible:ring-2 focus-visible:ring-focus-ring" onClick={() => sortBy(field)}>
      {label}<Icon size={14} aria-hidden className={selected ? 'text-primary' : 'text-text-secondary'} />
    </button>
  }
  if (match) return <><Link className="text-sm text-primary underline" to="/radar/paths">← Публикации</Link>
    <PublicationDetail key={path} device={Number(match[1])} index={Number(match[2])} /></>
  return <div className="space-y-4">
    {access && <p className="text-sm text-text-secondary">Политика показывает решение правил. Для проверки сетевого пути из конкретного источника откройте публикацию и выберите входящий интерфейс.</p>}
    {section === '/radar/paths' && <p className="text-sm text-text-secondary">Выберите публикацию, чтобы проследить путь через nginx до приложения.</p>}
    {overview ? <OverviewFilters params={params} setParam={setParam} assetsReadable={assetsReadable} vmReadable={vmReadable} /> : <label className="block space-y-1 text-sm"><span>Найти публикацию</span>
      <input className={FIELD + ' w-full'} placeholder="IP, имя сервера, HTTPS, TCP/443, UDP или имя firewall" value={q}
        onChange={e => { setQ(e.target.value); setOffset(0) }} /></label>}
    {query.isPending && <p role="status">Загрузка публикаций…</p>}{query.error && <p role="alert">{query.error.message}</p>}
    {query.data && <>
      {!query.data.snapshot ? <p>{query.data.configured ? 'Выгрузки ещё нет. Запустите синхронизацию NetTrace.' : 'Сохранённого снимка NetTrace нет. Для первой выгрузки настройте подключение в настройках Радара.'}</p> : <>
        <p className="text-sm text-text-secondary">{overview && query.data.groups ? 'Групп' : 'Публикаций'}: {query.data.total} · Снимок от {dateText(query.data.snapshot.collected_at)}</p>
        {!query.data.configured && <p className="text-sm text-text-secondary">{offlineNotice}</p>}
        <WarningList items={query.data.snapshot.warnings} />
      </>}
      {!!query.data.incomplete_devices && <p className="text-sm text-kind-2">Firewall с неполными данными о публикациях: {query.data.incomplete_devices}.</p>}
      {query.data.snapshot && !query.data.total && <p>{q || (overview && overviewFields.some(([key]) => options.has(key))) ? 'Публикации по заданным фильтрам не найдены.' : 'В доступных данных публикаций нет.'}</p>}
      {(query.data.items.length > 0 || !!query.data.groups?.length) && <div className="overflow-x-auto"><table className="w-full text-left text-sm">
        <thead><tr>{columns.map(([field, label]) => {
          if (field === 'severity' && !assetsReadable) return null
          if (overview && (field === 'severity' || field === 'protocol' || field === 'ports' || field === 'firewall')) return null
          const secondary: SortField[] = overview && field === 'internal' ? ['protocol', 'ports']
            : overview && field === 'server' && assetsReadable ? ['severity'] : []
          const active = sortField === field || secondary.includes(sortField)
          return <th scope="col" key={field} className="p-2 align-top" aria-sort={active ? (sort.direction === 'asc' ? 'ascending' : 'descending') : undefined}>
            {sortButton(field, label)}
            {secondary.length > 0 && <div className="mt-1 flex gap-2 text-xs font-normal text-text-secondary">
              {secondary.map(f => sortButton(f, f === 'severity' ? 'Критичность' : f === 'protocol' ? 'Протокол' : 'Порты'))}
            </div>}
          </th>
        })}
          {(overview || access) && <>
            <th scope="col" className="min-w-40 p-2 align-top">{overview ? 'Разрешено firewall' : 'Политика firewall'}</th>
            {overview && <th scope="col" className="min-w-40 p-2 align-top">Доступно извне<span className="block text-xs font-normal text-text-secondary">По данным ScanFactory</span></th>}
            <th scope="col" className="min-w-36 p-2 align-top">Сетевой путь</th>
          </>}
          {overview && <th scope="col" className="p-2 align-top">Конечные серверы</th>}
        </tr></thead>
        {overview && query.data.groups && <OverviewGroupRows groups={query.data.groups} vmReadable={vmReadable} />}
        {query.data.items.map(item => {
          const key = `${item.device_row_id}/${item.publication_index}`, pub = item.publication
          const to = section === '/radar/paths' ? '/radar/paths/' + key : '/radar/access/' + key
          const servers = item.servers?.length ? item.servers : [undefined]
          const span = servers.length
          return <tbody key={key} className="border-t border-grid hover:bg-row-hover">{servers.map((server, index) =>
            <tr key={server ? server.source + server.id : 'unknown'}>
              {index === 0 && <>
                <td rowSpan={span} className="p-2"><Link className="text-primary underline" to={to}>{display(pub.external)}</Link><div><NatGraphLink record={pub} server={servers.length === 1 ? server : undefined} /></div></td>
                <td rowSpan={span} className="p-2">{display(pub.internal)}
                  {overview && <div className="text-xs text-text-secondary" title="Протокол и порты публикации NetTrace">{display(pub.protocol).toUpperCase()}/{display(pub.ports)}</div>}
                </td>
              </>}
              <td className="px-2 py-1"><PublicationHost server={server} overview={overview} vmReadable={vmReadable} /></td>
              {!overview && assetsReadable && <td className="whitespace-nowrap px-2 py-1"><HostSeverity server={server} vmReadable={vmReadable} /></td>}
              {overview && index === 0 && <td rowSpan={span} className="p-2"><FirewallAccessCell item={item} overview /></td>}
              {overview && index === 0 && <td rowSpan={span} className="p-2"><ScanFactoryPorts item={item} /></td>}
              {overview && index === 0 && <td rowSpan={span} className="p-2"><NetworkPathCell item={item} /></td>}
              {overview && index === 0 && <td rowSpan={span} className="p-2">
                <DestinationServers item={item} vmReadable={vmReadable} />
              </td>}
              {!overview && index === 0 && <>
                <td rowSpan={span} className="p-2">{display(pub.protocol).toUpperCase()}</td><td rowSpan={span} className="p-2">{display(pub.ports)}</td>
                <td rowSpan={span} className="p-2">{item.device_name}</td>
                {access && <td rowSpan={span} className="p-2"><FirewallAccessCell item={item} /></td>}
                {access && <td rowSpan={span} className="p-2"><IngressEvidence access={item.firewall_access} />{item.latest_check ? <>
                  <Link to={to} className="font-medium text-primary underline">{verdicts[item.latest_check.verdict]}</Link>
                  <p className="text-xs text-text-secondary">{item.latest_check.request.source.address} → {item.latest_check.request.protocol.toUpperCase()}/{item.latest_check.request.destination.port} · {item.latest_check.request.source.entry_interface} · {dateText(item.latest_check.finished_at)}{item.latest_check.zone === 'unknown' && ' · зона входа неизвестна'}</p>
                </> : <Link to={to} className="text-primary underline">{query.data.configured ? 'Проверить поток' : 'Открыть публикацию'}</Link>}</td>}
              </>}
            </tr>)}</tbody>
        })}</table></div>}
      {query.data.total > 50 && <div className="flex items-center gap-2"><Button disabled={!offset} onClick={() => setOffset(offset - 50)}>Назад</Button>
        <span>{offset + 1}–{Math.min(offset + 50, query.data.total)} из {query.data.total}</span>
        <Button disabled={offset + 50 >= query.data.total} onClick={() => setOffset(offset + 50)}>Далее</Button></div>}
    </>}
  </div>
}
