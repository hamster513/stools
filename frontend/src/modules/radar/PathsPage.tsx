import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { ArrowDown, ArrowRight, ArrowUp, ArrowUpDown, Globe, Server, Shield, AppWindow } from 'lucide-react'
import { api } from '@/api/client'
import { Button } from '@/components/ui/Button'
import { FIELD } from '@/components/ui/Field'
import { useCan } from '@/lib/can'
import { Link, useRouter, useSearchParams } from '@/lib/router'
import { ACTION, dateText } from './api'
import { ScanFactoryObservation } from './ScanFactory'
import { display, offlineNotice, verdicts } from './nettraceApi'
import { PATHS, evidence, candidateKey, type Candidate, type NginxPath, type PathTarget, type PublicationList, type PublicationPath } from './pathApi'

const BOX = 'w-80 shrink-0 space-y-2 rounded border border-border bg-panel p-3 text-sm'
const Arrow = () => <ArrowRight className="mt-7 shrink-0 text-primary" aria-hidden />
function WarningList({ items }: { items: string[] }) {
  return items.length ? <details className="text-xs text-kind-2"><summary className="cursor-pointer">Ограничения и происхождение данных: {items.length}</summary><ul className="mt-2 list-disc space-y-1 pl-4">{items.map((w, i) => <li key={i}>{w}</li>)}</ul></details> : null
}
function CandidatePath({ candidates, total, trail }: { candidates: Candidate[]; total: number; trail: string[] }) {
  const [selected, setSelected] = useState(candidates.length === 1 && total === 1 ? 0 : -1)
  const candidate = candidates[selected]
  return <div className="flex items-start gap-3">
    {(!candidate || candidates.length > 1 || total > candidates.length) && <div className={BOX}><h3 className="font-semibold">Выбор nginx</h3><p className="text-xs text-text-secondary">Кандидатов: {total}. Host/SNI и преобразование URI не вычисляются — выберите нужный вариант.</p>{total > candidates.length && <p className="text-xs text-kind-2">Показаны первые {candidates.length}; список неполный.</p>}<select aria-label={`Выбор nginx, уровень ${trail.length + 1}`} className={`${FIELD} w-full`} value={selected} onChange={e => setSelected(Number(e.target.value))}><option value={-1}>Выберите виртуальный сервер</option>{candidates.map((c, i) => <option value={i} key={`${c.snapshot_id}-${c.site}-${c.port}`}>{c.hostname}:{c.port} — {c.domains.join(', ') || 'без server_name'}</option>)}</select></div>}
    {candidate && <NginxHop key={`${candidate.snapshot_id}-${candidate.site}-${candidate.port}`} candidate={candidate} trail={trail} />}
  </div>
}
function Backend({ target, trail }: { target: PathTarget; trail: string[] }) {
  const { navigate } = useRouter()
  const { write } = useCan('radar')
  return <><Arrow /><div className={BOX}><Server size={17} className="text-primary" /><h3 className="font-semibold">{target.local ? 'Сервис на том же сервере' : 'Внутренний сервер / сервис'}</h3><p className="break-all">{target.dynamic ? 'Динамическое назначение' : `${target.host}${target.port != null ? ':' + target.port : ''}`}</p><p className="break-all font-mono text-xs">{target.address}</p>{target.parameters && <p className="break-all text-xs">{target.parameters}</p>}{target.disabled && <p className="text-kind-2">Продолжение не строится: узел down или динамический адрес.</p>}{target.asset && <Button onClick={() => navigate(`/assets/list?asset=${target.asset!.id}`)}>Актив: {target.asset.name}</Button>}{target.asset_ambiguous && <p className="text-xs text-kind-2">В Assets несколько совпадений; актив не выбран.</p>}<p className="text-xs text-text-secondary">Доступность соединения и программный продукт по адресу и порту не определяются.</p>{write && !target.disabled && target.port != null && /^\d+\.\d+\.\d+\.\d+$/.test(target.host) && <Button onClick={() => navigate(`/radar/nettrace?destination=${encodeURIComponent(target.host)}&port=${target.port}`)}>Проверить сетевой участок</Button>}</div>
    {!target.disabled && target.candidates.length > 0 && <><Arrow /><CandidatePath key={candidateKey(target.candidates, target.candidate_total)} candidates={target.candidates} total={target.candidate_total} trail={trail} /></>}
    {!target.disabled && !target.candidates.length && <><Arrow /><div className={BOX}><AppWindow size={17} className="text-primary" /><h3 className="font-semibold">Приложение / конечная точка</h3><p className="break-all">{target.address || 'Адрес не определён'}</p><p className="text-xs text-text-secondary">Достигнута граница известных конфигураций. Если здесь ещё один reverse proxy, импортируйте его конфигурацию. Название и версия приложения не подтверждены.</p></div></>}
  </>
}
function NginxHop({ candidate, trail }: { candidate: Candidate; trail: string[] }) {
  const { navigate } = useRouter()
  const [route, setRoute] = useState<number | null>(null)
  const [targetIndex, setTargetIndex] = useState(0)
  const key = `${candidate.snapshot_id}:${candidate.site}`
  const cycle = trail.includes(key), depthLimit = trail.length >= 8
  const query = useQuery({ queryKey: ['radar', 'path-nginx', candidate.snapshot_id, candidate.site, route], queryFn: () => api.get<NginxPath>(`${PATHS}/nginx/${candidate.snapshot_id}/${candidate.site}${route == null ? '' : '?route_index=' + route}`), enabled: !cycle && !depthLimit })
  if (cycle || depthLimit) return <div className={BOX}><p className="text-kind-2">{cycle ? 'Повторный переход к тому же nginx: возможен цикл.' : 'Достигнут предел 8 nginx-узлов.'}</p><p>Продолжение не раскрыто.</p></div>
  if (query.isPending) return <div className={BOX} role="status">Загрузка маршрута nginx…</div>
  if (query.error) return <div className={BOX} role="alert">{query.error.message}<Button onClick={() => query.refetch()}>Повторить</Button></div>
  const data = query.data, target = data.targets[targetIndex]
  return <div className="flex items-start gap-3"><div className={BOX}><Server size={17} className="text-primary" /><h3 className="break-all font-semibold">nginx · {data.hostname}</h3><p className="break-all">{data.site.names.join(', ') || 'Без server_name'}</p><p className="break-all font-mono text-xs">listen {candidate.listen}</p><p className="text-xs text-text-secondary">{evidence[candidate.evidence] ?? candidate.evidence} · импорт {dateText(data.imported_at)}</p><Button onClick={() => navigate(`/radar/nginx/${data.snapshot_id}`)}>Конфигурация и IP сервера</Button>
    <label className="block space-y-1"><span>Маршрут (выбранный вариант)</span><select aria-label={`Маршрут ${data.hostname}`} className={`${FIELD} w-full`} value={data.route_index} onChange={e => { setRoute(Number(e.target.value)); setTargetIndex(0) }}>{data.routes.map((r, i) => <option key={i} value={i}>{r.match} → {r.destination || ACTION[r.action]}</option>)}</select></label>
    <p className="break-all font-mono text-xs">{data.route.destination || ACTION[data.route.action]}</p>{(data.route.settings.some(s => s.name === 'internal') || data.route.match.startsWith('@')) && <p className="text-xs text-kind-2">Внутренний маршрут nginx: прямой внешний HTTP-запрос не допускается.</p>}<p className="break-all text-xs text-text-secondary">{data.route.file}:{data.route.line}</p><p className="text-xs text-text-secondary">Конфигурационный вариант; выбор location, Host/SNI, авторизация и rewrite для реального запроса не проверены.</p>
    <details><summary className="cursor-pointer text-xs">Настройки маршрута</summary><dl className="mt-2 space-y-1 text-xs">{data.route.settings.map((s, i) => <div key={i}><dt className="font-mono">{s.name}</dt><dd className="break-all">{s.value}</dd></div>)}</dl></details>
    {data.targets.length > 0 && <label className="block space-y-1"><span>Backend: {targetIndex + 1} из {data.target_total}</span><select aria-label={`Backend ${data.hostname}`} className={`${FIELD} w-full`} value={targetIndex} onChange={e => setTargetIndex(Number(e.target.value))}>{data.targets.map((t, i) => <option key={i} value={i}>{t.address}{t.disabled ? ' (down / динамический)' : ''}</option>)}</select></label>}<WarningList items={data.warnings} />
    </div>{target ? <Backend key={`${data.route_index}-${targetIndex}`} target={target} trail={[...trail, key]} /> : <><Arrow /><div className={BOX}><AppWindow size={17} className="text-primary" /><h3 className="font-semibold">{ACTION[data.route.action]}</h3><p className="break-all">{data.route.destination || 'Назначение не определено'}</p><p className="text-xs text-text-secondary">{data.route.action === 'return' ? 'Ответ или перенаправление клиента; серверное проксирование не выполняется.' : data.route.action === 'static' ? 'Локальная обработка nginx. Отдельное приложение этим конфигом не установлено.' : 'Для продолжения нужны дополнительные данные.'}</p></div></>}</div>
}
function PublicationDetail({ device, index }: { device: number; index: number }) {
  const { write } = useCan('radar')
  const { navigate } = useRouter()
  const query = useQuery({ queryKey: ['radar', 'path-publication', device, index], queryFn: () => api.get<PublicationPath>(`${PATHS}/publications/${device}/${index}`) })
  if (query.isPending) return <p role="status">Сопоставление публикации…</p>
  if (query.error) return <p role="alert">{query.error.message}</p>
  const data = query.data, pub = data.publication
  const singlePort = /^\d+$/.test(display(pub.ports)) ? display(pub.ports) : ''
  return <section className="space-y-3"><h2 className="font-semibold">Путь по конфигурациям</h2><p className="text-sm text-text-secondary">NAT-публикация не доказывает доступность из интернета. Каждый следующий сервер и маршрут — конфигурационный вариант. Снимки источников собраны в разное время.</p>{data.candidates.some(c => c.public_port == null) && <p className="text-sm text-kind-2">Порт после NAT не подтверждён. Ниже показаны кандидаты по адресу, а не подтверждённая связь портов.</p>}<WarningList items={data.warnings} />
    <div className="overflow-x-auto rounded border border-border p-3" aria-label="Полный конфигурационный путь слева направо"><div className="flex min-w-max items-start gap-3">
      <div className={BOX}><Globe size={17} className="text-primary" /><h3 className="font-semibold">Внешний адрес публикации</h3><p className="break-all">{display(pub.external)}</p>{typeof pub.external === 'string' && /^\d{1,3}(?:\.\d{1,3}){3}$/.test(pub.external) && <ScanFactoryObservation ip={pub.external} />}<p>Протокол: {display(pub.protocol)} · порты: {display(pub.ports)}</p>{write && data.configured && /^\d+\.\d+\.\d+\.\d+$/.test(display(pub.external)) && <Button onClick={() => navigate(`/radar/nettrace?destination=${encodeURIComponent(display(pub.external))}&port=${singlePort}&protocol=${pub.protocol === 'udp' ? 'udp' : 'tcp'}`)}>Проверить сетевой участок</Button>}<p className="text-xs text-text-secondary">Источник пакета задаётся отдельно в расчёте NetTrace.</p></div><Arrow />
      <div className={BOX}><Shield size={17} className="text-primary" /><h3 className="break-all font-semibold">{data.device.name}</h3><p className="break-all">NAT: {display(pub.external)} → {display(pub.internal)}</p><p>Тип: {display(pub.kind)}</p><p className="break-all text-xs">Правило: {display(pub.nat_rule_id)}</p><p className="text-xs text-text-secondary">Сбор: {dateText(data.snapshot.collected_at)} · {data.snapshot.snapshot_set_id}</p><details><summary className="cursor-pointer text-xs">Основание связи</summary><p className="mt-2 break-all font-mono text-xs">{display(data.rule)}</p><p className="break-all text-xs">Снимок политики: {display(data.snapshot.policy)}</p></details></div><Arrow />
      {data.candidates.length ? <CandidatePath key={candidateKey(data.candidates, data.candidate_total)} candidates={data.candidates} total={data.candidate_total} trail={[]} /> : <div className={BOX}><h3 className="font-semibold">Связь с nginx не найдена</h3><p>Нужны конфигурация и IP сервера после NAT. Откройте nginx и задайте IP в «IP сервера для связи с NetTrace».</p><Button onClick={() => navigate('/radar')}>Серверы nginx</Button></div>}
    </div></div>
  </section>
}
const columns = [
  ['external', 'Внешний адрес'], ['internal', 'Внутренний адрес'], ['protocol', 'Протокол'],
  ['ports', 'Порты'], ['firewall', 'Firewall'],
] as const
type SortField = typeof columns[number][0]

export function PathsPage({ section }: { section: string }) {
  const { path } = useRouter()
  const params = useSearchParams()
  const [q, setQ] = useState(() => params.get('q') ?? ''), [offset, setOffset] = useState(0)
  const [sort, setSort] = useState<{ field: SortField; direction: 'asc' | 'desc' }>({ field: 'external', direction: 'asc' })
  function sortBy(field: SortField) {
    setSort(prev => ({ field, direction: prev.field === field && prev.direction === 'asc' ? 'desc' : 'asc' }))
    setOffset(0)
  }
  const match = /^\/radar\/paths\/(\d+)\/(\d+)$/.exec(path)
  const overview = section === '/radar'
  const access = section === '/radar/access'
  const query = useQuery({ queryKey: ['radar', 'publications', q, offset, access, sort.field, sort.direction],
    queryFn: () => api.get<PublicationList>(`${PATHS}/publications?q=${encodeURIComponent(q)}&offset=${offset}&limit=50&with_checks=${access}&sort=${sort.field}&direction=${sort.direction}`), enabled: !match, staleTime: access ? 0 : undefined, refetchInterval: access ? 30000 : false })
  if (match) return <><Link className="text-sm text-primary underline" to="/radar/paths">← Публикации</Link>
    <PublicationDetail key={path} device={Number(match[1])} index={Number(match[2])} /></>
  return <div className="space-y-4">
    {access && <p className="text-sm text-text-secondary">Выберите публикацию для проверки входящего потока по правилам firewall. NetTrace учитывает порядок фильтрации и NAT на устройстве.</p>}
    {section === '/radar/paths' && <p className="text-sm text-text-secondary">Выберите публикацию, чтобы проследить путь через nginx до приложения.</p>}
    <label className="block space-y-1 text-sm"><span>{overview ? 'Поиск по IP или сервису' : 'Найти публикацию'}</span>
      <input className={FIELD + ' w-full'} placeholder="IP до или после NAT, HTTPS, TCP/443, UDP или имя firewall" value={q}
        onChange={e => { setQ(e.target.value); setOffset(0) }} /></label>
    {query.isPending && <p role="status">Загрузка публикаций…</p>}{query.error && <p role="alert">{query.error.message}</p>}
    {query.data && <>
      {!query.data.snapshot ? <p>{query.data.configured ? 'Выгрузки ещё нет. Запустите синхронизацию NetTrace.' : 'Сохранённого снимка NetTrace нет. Для первой выгрузки настройте подключение в настройках Радара.'}</p> : <>
        <p className="text-sm text-text-secondary">Публикаций: {query.data.total} · Снимок от {dateText(query.data.snapshot.collected_at)}</p>
        {!query.data.configured && <p className="text-sm text-text-secondary">{offlineNotice}</p>}
        <WarningList items={query.data.snapshot.warnings} />
      </>}
      {!!query.data.incomplete_devices && <p className="text-sm text-kind-2">Firewall с неполными данными о публикациях: {query.data.incomplete_devices}.</p>}
      {query.data.snapshot && !query.data.total && <p>{q ? 'Публикации по запросу не найдены.' : 'В доступных данных публикаций нет.'}</p>}
      {query.data.items.length > 0 && <div className="overflow-x-auto"><table className="w-full text-left text-sm">
        <thead><tr>{columns.map(([field, label]) => {
          const selected = sort.field === field
          const Icon = selected ? (sort.direction === 'asc' ? ArrowUp : ArrowDown) : ArrowUpDown
          return <th scope="col" key={field} className="p-2" aria-sort={selected ? (sort.direction === 'asc' ? 'ascending' : 'descending') : undefined}>
            <button type="button" className="inline-flex items-center gap-1.5 rounded text-left hover:text-primary focus-visible:ring-2 focus-visible:ring-focus-ring" onClick={() => sortBy(field)}>
              {label}<Icon size={14} aria-hidden className={selected ? 'text-primary' : 'text-text-secondary'} />
            </button></th>
        })}{access && <th scope="col" className="p-2">Недавняя проверка потока</th>}</tr></thead>
        <tbody>{query.data.items.map(item => {
          const key = `${item.device_row_id}/${item.publication_index}`, pub = item.publication
          const to = section === '/radar/paths' ? '/radar/paths/' + key : '/radar/access/' + key
          return <tr key={key} className="border-t border-grid hover:bg-row-hover">
            <td className="p-2"><Link className="text-primary underline" to={to}>{display(pub.external)}</Link></td>
            <td className="p-2">{display(pub.internal)}</td><td className="p-2">{display(pub.protocol).toUpperCase()}</td><td className="p-2">{display(pub.ports)}</td>
            <td className="p-2">{item.device_name}</td>
            {access && <td className="p-2">{item.latest_check ? <>
              <Link to={to} className="font-medium text-primary underline">{verdicts[item.latest_check.verdict]}</Link>
              <p className="text-xs text-text-secondary">{item.latest_check.request.source.address} → {item.latest_check.request.protocol.toUpperCase()}/{item.latest_check.request.destination.port} · {dateText(item.latest_check.finished_at)}
                {item.latest_check.zone === 'unknown' && ' · зона входа неизвестна'}</p>
            </> : <Link to={to} className="text-primary underline">{query.data.configured ? 'Проверить поток' : 'Открыть публикацию'}</Link>}</td>}</tr>
        })}</tbody></table></div>}
      {query.data.total > 50 && <div className="flex items-center gap-2"><Button disabled={!offset} onClick={() => setOffset(offset - 50)}>Назад</Button>
        <span>{offset + 1}–{Math.min(offset + 50, query.data.total)} из {query.data.total}</span>
        <Button disabled={offset + 50 >= query.data.total} onClick={() => setOffset(offset + 50)}>Далее</Button></div>}
    </>}
  </div>
}
