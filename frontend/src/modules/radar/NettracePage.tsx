import { useState } from 'react'
import { NatGraphLink } from './DossierGraphLink'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { api } from '@/api/client'
import { Button } from '@/components/ui/Button'
import { FIELD } from '@/components/ui/Field'
import { useCan } from '@/lib/can'
import { firewallRulesUrl } from './firewall'
import { FirewallRulesPage } from './FirewallRulesPage'
import { Link, useRouter, useSearchParams } from '@/lib/router'
import { ClusterEditor } from './ClusterEditor'
import { dateText } from './api'
import { NETTRACE, active, display, offlineNotice, object, objects, statuses, verdicts, nettraceSync, type Device, type Evaluation, type Inventory, type PathRequest } from './nettraceApi'

const LIMITATIONS: Record<string, string> = {
  unresolved_rules_skipped: 'Правила с неразрешёнными ячейками пропущены при расчёте',
  single_source_address: 'Один IPv4-адрес источника', source_port_not_evaluated: 'Исходный порт не проверяется',
  return_path_not_evaluated: 'Обратный путь не проверяется', connection_state_not_modelled: 'Состояние соединения не моделируется', translated_port_not_computed: 'Порт после NAT не вычисляется',
}
const publicationStatuses: Record<string, string> = { ok: 'Получены', no_snapshot: 'Нет снимка политик', no_topology: 'Нет топологии', unsupported_platform: 'Платформа не поддерживается' }
function Values({ value, nat = false }: { value: unknown; nat?: boolean }) {
  const record = object(value)
  return <><dl className="space-y-1 text-xs">{Object.entries(record).map(([key, val]) => <div key={key} className="grid grid-cols-[minmax(7rem,1fr)_3fr] gap-2"><dt className="break-all text-text-secondary">{key === 'nodes' ? 'Узлы-источники' : key}</dt><dd className="whitespace-pre-wrap break-all">{key === 'nodes' ? objects(val).map((n, i) => <div key={i}>{display(n.name)}{n.order != null && ' · №' + display(n.order)}{n.id ? ' · ' + display(n.id) : ''}</div>) : display(val)}</dd></div>)}</dl>{nat && <NatGraphLink record={record} />}</>
}
function Entries({ title, value, nat = false }: { title: string; value: unknown; nat?: boolean }) {
  const [page, setPage] = useState(0)
  const rows = objects(value)
  return <details className="rounded border border-border p-3"><summary className="cursor-pointer">{title}: {rows.length}</summary><div className="mt-3 space-y-3">{rows.slice(page * 20, (page + 1) * 20).map((row, i) => <div key={page * 20 + i} className="border-b border-border pb-2"><Values value={row} nat={nat} /></div>)}{rows.length > 20 && <div className="flex gap-2"><Button disabled={!page} onClick={() => setPage(page - 1)}>Назад</Button><span>{page + 1} / {Math.ceil(rows.length / 20)}</span><Button disabled={(page + 1) * 20 >= rows.length} onClick={() => setPage(page + 1)}>Далее</Button></div>}</div></details>
}
function DeviceDetail({ device, ruleId }: { device: Pick<Device, 'id' | 'name'>; ruleId?: string }) {
  const query = useQuery({ queryKey: ['radar', 'nettrace', 'device', device.id, 'grouped'], queryFn: () => api.get<Record<string, unknown>>(`${NETTRACE}/devices/${device.id}?grouped=true`) })
  const requested = ruleId ? objects(query.data?.rules).find(r => r.id === ruleId || objects(r.nodes).some(n => n.id === ruleId)) : undefined
  const doc = query.data
  return <section className="space-y-3 rounded border border-border p-4">
    <h3 className="break-all font-semibold">{String(object(doc?.device).name ?? device.name)}</h3>
    {query.isPending && <p role="status">Загрузка устройства…</p>}{query.error && <p role="alert">{query.error.message}</p>}
    {doc && <>
      {ruleId && <section aria-label="Выбранное правило NAT" className="rounded border border-primary p-3">
        <h4 className="mb-2 font-semibold">Правило NAT · {ruleId}</h4>
        {requested ? <Values value={requested} nat /> : <p role="alert">Правило не найдено в этом снимке. Откройте свежую карточку актива.</p>}
      </section>}
      {!Array.isArray(doc.sources) && <Link className="text-primary underline" to={firewallRulesUrl(device.id)}>Правила firewall</Link>}
      <Entries title="Интерфейсы" value={doc.interfaces} /><Entries title="Правила NAT" value={doc.rules} nat />
      <Entries title="Публикации NAT" value={doc.publications} nat />
      {Array.isArray(doc.sources) ? <Entries title="Снимки участников" value={doc.sources} />
        : <details><summary className="cursor-pointer text-sm">Снимки и статус источника</summary>
          <Values value={{ interfaces: doc.interfaces_meta, rules: doc.rules_meta, publications: doc.publications_meta }} />
        </details>}
    </>}
  </section>
}
function PathForm({ entry, configured, onCreated }: { entry: Device | null; configured: boolean; onCreated: (id: number) => void }) {
  const qc = useQueryClient()
  const params = useSearchParams()
  const [source, setSource] = useState('')
  const [destination, setDestination] = useState(params.get('destination') ?? '')
  const [port, setPort] = useState(params.get('port') ?? '443')
  const [protocol, setProtocol] = useState<'tcp' | 'udp'>(params.get('protocol') === 'udp' ? 'udp' : 'tcp')
  const [deviceId, setDeviceId] = useState(entry?.device_id ?? '')
  const [iface, setIface] = useState('')
  const query = useQuery({ queryKey: ['radar', 'nettrace', 'device', entry?.id], queryFn: () => api.get<Record<string, unknown>>(`${NETTRACE}/devices/${entry!.id}`), enabled: !!entry })
  const interfaces = objects(query.data?.interfaces)
  const submit = useMutation({ mutationFn: (request: PathRequest) => api.post<{ id: number; run_id: number }>(`${NETTRACE}/evaluations`, request), onSuccess: data => { qc.invalidateQueries({ queryKey: ['radar', 'nettrace', 'evaluations'] }); onCreated(data.id) } })
  return <form className="space-y-3 rounded border border-border p-4" onSubmit={e => { e.preventDefault(); submit.mutate({ source: { address: source, ...(deviceId && iface ? { entry_device_id: deviceId, entry_interface: iface } : {}) }, destination: { address: destination, port: Number(port) }, protocol }) }}>
    <h2 className="font-semibold">Рассчитать сетевой участок</h2>
    <p className="text-sm text-text-secondary">Укажите фактический исходящий IP: для nginx → backend это адрес исходящего соединения nginx. Результат описывает прямой путь по модели firewall; он не подтверждает доступность приложения или эксплуатацию уязвимости.</p>
    <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
      <label className="space-y-1 text-sm"><span>IPv4 источника</span><input className={`${FIELD} w-full`} required placeholder="198.51.100.25" value={source} onChange={e => setSource(e.target.value)} /></label>
      <label className="space-y-1 text-sm"><span>IPv4 назначения</span><input className={`${FIELD} w-full`} required placeholder="203.0.113.15" value={destination} onChange={e => setDestination(e.target.value)} /></label>
      <label className="space-y-1 text-sm"><span>Порт назначения</span><input className={`${FIELD} w-full`} type="number" min={1} max={65535} required value={port} onChange={e => setPort(e.target.value)} /></label>
      <label className="space-y-1 text-sm"><span>Протокол</span><select className={`${FIELD} w-full`} value={protocol} onChange={e => setProtocol(e.target.value as 'tcp' | 'udp')}><option value="tcp">TCP</option><option value="udp">UDP</option></select></label>
    </div>
    <div className="grid gap-3 sm:grid-cols-2"><label className="space-y-1 text-sm"><span>Входное устройство (UUID)</span><input className={`${FIELD} w-full`} value={deviceId} onChange={e => setDeviceId(e.target.value)} required={!!iface} placeholder="Автоматическое определение" /></label><label className="space-y-1 text-sm"><span>Входной интерфейс (имя)</span><input className={`${FIELD} w-full`} list="nettrace-interfaces" value={iface} onChange={e => setIface(e.target.value)} required={!!deviceId} placeholder="Например, ethernet1/1" /><datalist id="nettrace-interfaces">{interfaces.slice(0, 200).map((item, i) => <option key={i} value={display(item.name)} />)}</datalist></label></div>
    <p className="text-xs text-text-secondary">Лучше явно выбрать устройство в списке выше и ввести интерфейс. Без них NetTrace определяет вход автоматически. CIDR, IPv6 и доменные имена не поддерживаются.{interfaces.length > 200 && ' В подсказке первые 200 интерфейсов; любое имя можно ввести вручную.'}</p>
    {entry && <p className="text-xs text-text-secondary">Выбрано устройство: {entry.name}. {query.error?.message}</p>}
    {submit.error && <p role="alert" className="text-sm text-kind-1">{submit.error.message}</p>}
    <Button type="submit" variant="primary" loading={submit.isPending} disabled={!configured || submit.isPending}>Поставить расчёт в очередь</Button>
  </form>
}
function Packet({ value }: { value: unknown }) {
  const packet = object(value)
  return <span className="break-all">{display(packet.source)} → {display(packet.destination)} · {display(packet.protocol)}:{packet.destination_port == null ? 'порт неизвестен' : display(packet.destination_port)}</span>
}
function FlowRules({ hop, deviceRow }: { hop: Record<string, unknown>; deviceRow?: number }) {
  const fallback = object(hop.default_policy)
  return <div className="my-2 space-y-2">
    {objects(hop.matched_rules).map((r, i) => {
      const rule = r.rule_id ?? r.id
      const caption = [r.policy, r.number == null ? null : '№' + display(r.number), r.name, r.action]
        .filter(value => typeof value === 'string' && value.length).join(' · ') || display(rule)
      const role = r.role === 'deciding' ? 'Решающее правило' : r.role === 'intermediate' ? 'Промежуточное правило' : 'Правило'
      return <div key={i} className="border-l border-grid pl-2">
        <p>{role}{r.direction === 'egress' ? ' · выход' : r.direction === 'ingress' ? ' · вход' : ''}</p>
        {deviceRow && typeof rule === 'string' && r.kind === 'firewall' && typeof r.policy_id === 'string'
          ? <Link className="break-all text-primary underline" to={firewallRulesUrl(deviceRow,rule)}>{caption}</Link>
          : <p>{caption}</p>}
        {r.stage != null && <p>{r.stage === 'pre_nat' ? 'До NAT' : r.stage === 'post_dnat' ? 'После DNAT' : display(r.stage)}</p>}
        {r.stage_reason != null && <p>Стадия фильтрации неизвестна · {display(r.stage_reason)}</p>}
        {!!r.packet_at_filter && <p>Пакет на фильтре · <Packet value={r.packet_at_filter} /></p>}
        {r.source_port_condition === true && <p>Правило ограничивает исходный порт.</p>}
      </div>
    })}
    {objects(hop.transformations).filter(t => t.type === 'destination_nat').map((t, i) =>
      <p key={i} className="break-all">Трансляция назначения · {display(t.external)}
        {'external_port' in t && ':' + (t.external_port == null ? 'порт неизвестен' : display(t.external_port))}
        {' → '}{display(t.internal)}
        {'internal_port' in t && ':' + (t.internal_port == null ? 'порт неизвестен' : display(t.internal_port))}</p>)}
    {fallback.policy_id != null && <p>По умолчанию в слое {display(fallback.policy_id)} · {display(fallback.default_action)}
      {fallback.default_action_source === 'platform_default' && ' · допущение модели'}</p>}
  </div>
}

export function EvaluationDetail({ id, publication, deviceId }: { id: number; publication?: Record<string, unknown>; deviceId?: string }) {
  const { write } = useCan('radar')
  const qc = useQueryClient()
  const query = useQuery({ queryKey: ['radar', 'nettrace', 'evaluation', id], queryFn: () => api.get<Evaluation>(`${NETTRACE}/evaluations/${id}`), refetchInterval: q => q.state.data && active(q.state.data.status) ? 2500 : false })
  const cancel = useMutation({ mutationFn: (runId: number) => api.post(`/api/settings/sync-runs/${runId}/cancel`), onSuccess: () => qc.invalidateQueries({ queryKey: ['radar', 'nettrace'] }) })
  if (query.isPending) return <p role="status">Загрузка расчёта…</p>
  if (query.error) return <p role="alert">{query.error.message}</p>
  const data = query.data
  const response = data.response
  const paths = objects(response?.paths)
  const matchedPaths = publication && paths.filter(p => objects(p.hops).some(h => object(h.device).id === deviceId &&
    objects(h.transformations).some(t => t.type === 'destination_nat' && t.external === publication.external &&
      t.internal === publication.internal && (!publication.nat_rule_id || t.nat_rule_id === publication.nat_rule_id) &&
      (!('external_port' in t) || t.external_port === data.request.destination.port))))
  return <section className="space-y-3 rounded border border-border bg-panel p-4">
    <div className="flex flex-wrap items-center gap-3"><h2 className="font-semibold">Расчёт №{id}</h2><span role="status">{statuses[data.status] ?? data.status}</span>{write && active(data.status) && data.run_id && <Button loading={cancel.isPending} onClick={() => cancel.mutate(data.run_id!)}>Отменить</Button>}</div>
    <p className="break-all text-sm">{data.request.source.address} → {data.request.destination.address}:{data.request.destination.port} · {data.request.protocol.toUpperCase()}</p>
    {!!data.request.source.entry_device_id && <p className="break-all text-xs text-text-secondary">Вход: {data.request.source.entry_device_id} / {data.request.source.entry_interface}</p>}
    {data.message && <p className="text-sm">{data.message}</p>}
    {cancel.error && <p role="alert">{cancel.error.message}</p>}
    {data.connection_changed && <p className="text-sm text-kind-2">Настройки подключения изменились. Это исторический расчёт предыдущего подключения.</p>}
    {data.status === 'done' && response && <>
      <p className="font-semibold">{verdicts[data.verdict] ?? data.verdict}</p>
      {matchedPaths && publication?.kind !== 'identity' && <p className="text-sm">Совпадение с трансляцией выбранной публикации: {matchedPaths.length} из {paths.length} вариантов пути.</p>}
      <p className="text-sm text-text-secondary">Это оценка прямого пути до сети назначения. Работа сервиса, обратный трафик и применимость CVE не подтверждены.</p>
      {data.warnings.map(w => <p key={w} className="text-sm text-kind-2">{w}</p>)}
      <p className="break-all text-xs text-text-secondary">Оригинальный вердикт NetTrace: {display(response.verdict)} · рассчитан: {display(response.evaluated_at)} · полный: {response.complete === true ? 'да' : 'нет'} · усечён: {response.truncated === true ? 'да' : 'нет'}{data.cached_from != null && ` · повторно использован расчёт №${data.cached_from} (кэш до 15 минут)`}</p>
      <details><summary className="cursor-pointer text-sm">Ограничения и причины</summary><ul className="my-2 list-disc pl-5 text-sm">{(Array.isArray(response.limitations) ? response.limitations : []).map((l, i) => <li key={i}>{LIMITATIONS[display(l)] ?? display(l)}</li>)}</ul><Values value={{ reasons: response.reasons, missing_data: response.missing_data, entry_points: response.entry_points }} /></details>
      {paths.map((path, i) => <details key={i} open={paths.length === 1} className="rounded border border-border p-3"><summary className="cursor-pointer text-sm">Путь {display(path.path_id) === '—' ? i + 1 : display(path.path_id)} · {verdicts[display(path.verdict)] ?? display(path.verdict)} · шагов: {objects(path.hops).length}</summary><div className="mt-3 overflow-x-auto"><div className="flex min-w-max items-start gap-3">{objects(path.hops).map((hop, n) => <div className="flex items-start gap-3" key={n}>{n > 0 && <span className="mt-4 text-primary" aria-hidden>→</span>}<article className="w-80 space-y-2 rounded border border-border p-3 text-xs"><h3 className="break-all font-semibold">{n + 1}. {display(object(hop.device).name)}</h3><p>Решение: {display(hop.decision)}</p><p className="break-all">{display(hop.message)}</p><p className="break-all">Вход: {display(object(hop.ingress).interface)} → выход: {display(object(hop.egress).interface)}</p><p>До: <Packet value={hop.packet_before} /></p><p>После: <Packet value={hop.packet_after} /></p><details><summary className="cursor-pointer">Правила, NAT, маршрут и снимки</summary><FlowRules hop={hop} deviceRow={data.device_rows?.[String(object(hop.device).id)]} /><Values value={{ NAT: hop.transformations, route: hop.route, snapshots: hop.snapshots, reason_code: hop.reason_code }} /></details></article></div>)}</div></div><div className="mt-3"><Values value={{ reasons: path.reasons, missing_data: path.missing_data }} /></div></details>)}
      {!paths.length && <p className="text-sm">NetTrace не вернул шагов пути. Смотрите причины и недостающие данные.</p>}
      <details><summary className="cursor-pointer text-sm">Сохранённые снимки и идентификаторы</summary><Values value={{ snapshot_set_id: data.snapshot_set_id, evaluation_id: response.evaluation_id, snapshots: response.snapshots, requested_set: data.snapshot_set }} /></details>
    </>}
  </section>
}

interface SavedDevice {
  snapshot_id: number
  snapshot_set_id: string
  collected_at: string
  name: string
  device_id: string
  policy_id: string | null
  status: string | null
  total: number | null
  items: Record<string, unknown>[]
}

function SavedDevicePage({ snapshotId, deviceId }: { snapshotId: string; deviceId: string }) {
  const [offset, setOffset] = useState(0)
  const limit = 20
  const query = useQuery({
    queryKey: ['radar', 'nettrace', 'saved-device', snapshotId, deviceId, offset],
    queryFn: () => api.get<SavedDevice>(`${NETTRACE}/snapshots/${snapshotId}/devices/${encodeURIComponent(deviceId)}?offset=${offset}&limit=${limit}`),
  })
  if (query.isPending) return <p role="status">Загрузка снимка NetTrace…</p>
  if (query.error) return <p role="alert">{query.error.message}</p>
  const saved = query.data
  return <section className="space-y-3 rounded border border-border p-4">
    <h2 className="break-all font-semibold">{saved.name} · снимок #{saved.snapshot_id}</h2>
    <p className="break-all text-sm text-text-secondary">Синхронизация {dateText(saved.collected_at)} · набор {saved.snapshot_set_id} · устройство {saved.device_id}{saved.policy_id && <> · снимок политик {saved.policy_id}</>}</p>
    <h3 className="font-semibold">Публикации NAT{saved.total !== null && ` · ${saved.total}`}</h3>
    {saved.status !== 'ok' && <p className="text-sm">{publicationStatuses[saved.status ?? ''] ?? 'Статус публикаций неизвестен'}</p>}
    {saved.total === null ? <p>Секция публикаций отсутствует в снимке.</p> : saved.total === 0 && saved.status === 'ok' && <p>В этом снимке нет публикаций NAT.</p>}
    {saved.items.map((row, i) => <details key={offset + i} className="rounded border border-border p-2">
      <summary className="cursor-pointer break-all text-sm">{display(row.external)} → {display(row.internal)} · {display(row.protocol)} / {display(row.ports)}</summary>
      <div className="mt-2"><Values value={row} /></div>
    </details>)}
    {saved.total !== null && saved.total > limit && <div className="flex items-center gap-3">
      <Button disabled={offset === 0} onClick={() => setOffset(offset - limit)}>Назад</Button>
      <span className="text-sm">{offset + 1}–{Math.min(offset + limit, saved.total)} из {saved.total}</span>
      <Button disabled={offset + limit >= saved.total} onClick={() => setOffset(offset + limit)}>Далее</Button>
    </div>}
  </section>
}

export function NettracePage() {
  const { path } = useRouter()
  const params = useSearchParams()
  const rules = /^\/radar\/nettrace\/firewall\/([1-9]\d*)$/.exec(path)
  if (rules) return <FirewallRulesPage key={path + params.get('rule_id')} device={Number(rules[1])} selected={params.get('rule_id') ?? ''} />
  const saved = /^\/radar\/nettrace\/snapshots\/([1-9]\d*)\/devices\/([\w-]+)$/.exec(path)
  if (saved) return <SavedDevicePage key={path} snapshotId={saved[1]} deviceId={saved[2]} />
  if (path.startsWith('/radar/nettrace/snapshots/')) return <p role="alert">Некорректная ссылка на снимок NetTrace.</p>
  return <CurrentNettracePage />
}

function CurrentNettracePage() {
  const { write } = useCan('radar')
  const { path, search: prefill, navigate } = useRouter()
  const [search, setSearch] = useState('')
  const [offset, setOffset] = useState(0)
  const [historyOffset, setHistoryOffset] = useState(0)
  const [selected, setSelected] = useState<Device | null>(null)
  const [editingClusters, setEditingClusters] = useState(false)
  const params = new URLSearchParams(prefill)
  const deviceParam = params.get('device') ?? ''
  const linkedId = /^\d+$/.test(deviceParam) ? Number(deviceParam) : 0
  const shown = selected ?? (linkedId > 0 ? { id: linkedId, name: 'Устройство NetTrace' } : null)
  const [entry, setEntry] = useState<Device | null>(null)
  const match = /^\/radar\/nettrace\/(\d+)$/.exec(path)
  const inventory = useQuery({ queryKey: ['radar', 'nettrace', 'inventory', search, offset], queryFn: () => api.get<Inventory>(`${NETTRACE}/inventory?q=${encodeURIComponent(search)}&offset=${offset}&limit=50`), refetchInterval: 10000 })
  const history = useQuery({ queryKey: ['radar', 'nettrace', 'evaluations', historyOffset], queryFn: () => api.get<{ items: Evaluation[]; total: number }>(`${NETTRACE}/evaluations?offset=${historyOffset}`), refetchInterval: q => q.state.data?.items.some(item => active(item.status)) ? 2500 : 10000 })
  const sync = useMutation({ mutationFn: nettraceSync })
  return <div className="space-y-4">
    <p className="text-sm text-text-secondary">NetTrace рассчитывает путь через свои firewall с учётом правил, маршрутов и NAT. Связи NAT с nginx и backend-сервисами доступны на вкладке «Пути к приложениям».</p>
    <div className="flex flex-wrap items-center gap-3">{write && <Button disabled={!inventory.data?.configured || sync.isPending} loading={sync.isPending} onClick={() => sync.mutate()}>Синхронизировать NetTrace</Button>}<Button onClick={() => navigate('/settings/schedules')}>Расписание и очередь</Button>{sync.data && <span role="status" className="text-sm">В очереди: №{sync.data.run_id}</span>}</div>
    {write && inventory.data?.snapshot && (editingClusters
      ? <ClusterEditor close={() => { setEditingClusters(false); setSelected(null) }} />
      : <Button onClick={() => setEditingClusters(true)}>Управление кластерами</Button>)}
    {sync.error && <p role="alert">{sync.error.message}</p>}
    {inventory.error && <p role="alert">{inventory.error.message}</p>}
    {inventory.isPending && <p role="status">Загрузка устройств…</p>}
    {inventory.data && <section className="space-y-3">
      {!inventory.data.configured && <p className="rounded border border-border p-4 text-sm">{inventory.data.snapshot ? offlineNotice : 'Для первой выгрузки включите подключение в «Настройки → Радар → NetTrace».'}</p>}
      {inventory.data.snapshot ? <><p className="text-xs text-text-secondary">Проверено: {dateText(inventory.data.snapshot.checked_at)} · импортировано: {dateText(inventory.data.snapshot.collected_at)} · набор: {inventory.data.snapshot.snapshot_set_id}</p><p className="text-xs text-text-secondary">Снимки источника: {inventory.data.snapshot.source.oldest_collected_at ? dateText(inventory.data.snapshot.source.oldest_collected_at) : 'нет даты'} — {inventory.data.snapshot.source.newest_collected_at ? dateText(inventory.data.snapshot.source.newest_collected_at) : 'нет даты'}. Данные устройств могут быть собраны в разное время.</p>{inventory.data.snapshot.warnings.map(w => <p className="text-xs text-kind-2" key={w}>{w}</p>)}</> : inventory.data.configured && <p className="text-sm">Выгрузки ещё нет. Запустите синхронизацию. Ручной расчёт доступен и без локальной выгрузки.</p>}
      <input className={`${FIELD} w-full`} aria-label="Поиск устройств NetTrace" placeholder="Название устройства NetTrace" value={search} onChange={e => { setSearch(e.target.value); setOffset(0) }} />
      <p className="text-sm">Устройств и кластеров: {inventory.data.total}</p>
      {!!inventory.data.items.length && <div className="overflow-x-auto"><table className="w-full text-left text-sm">
        <thead><tr>{['Устройство / кластер', 'Интерфейсы', 'Правила NAT', 'Публикации', ''].map(label => <th key={label} className="p-2">{label}</th>)}</tr></thead>
        <tbody>{inventory.data.items.map(d => <tr className="border-t border-border" key={d.id}>
          <td className="break-all p-2"><button className="text-primary underline" onClick={() => setSelected(d)}>{d.name}</button>
            {d.members && <details className="mt-1"><summary className="cursor-pointer text-xs text-text-secondary">Участники · {d.members.length}</summary>
              <ul>{d.members.map(m => <li key={m.id} className="my-1 flex items-center justify-between gap-2">{m.name} <Link className="text-primary underline" to={firewallRulesUrl(m.id)}>Правила firewall</Link>
                {write && <Button onClick={() => setEntry(m)}>Выбрать вход</Button>}</li>)}</ul></details>}</td>
          <td className="p-2">{d.interfaces_count}</td><td className="p-2">{d.rules_count}</td>
          <td className="p-2">{d.publications_status === 'partial' ? d.publications_count + ' · неполные данные'
            : d.publications_status === 'ok' ? d.publications_count : publicationStatuses[d.publications_status] ?? d.publications_status}</td>
          <td className="space-y-1 p-2">{!d.members && <div><Link className="text-primary underline" to={firewallRulesUrl(d.id)}>Правила firewall</Link></div>}{write && !d.members && <Button onClick={() => setEntry(d)}>Выбрать вход</Button>}</td></tr>)}</tbody>
      </table></div>}
      {inventory.data.total > 50 && <div className="flex gap-3"><Button disabled={!offset} onClick={() => setOffset(offset - 50)}>Назад</Button><span>Страница {offset / 50 + 1}</span><Button disabled={offset + 50 >= inventory.data.total} onClick={() => setOffset(offset + 50)}>Далее</Button></div>}
    </section>}
    {shown && <div className="space-y-2"><Button onClick={() => { setSelected(null); navigate('/radar/nettrace') }}>Закрыть устройство</Button><DeviceDetail key={`${shown.id}:${params.get('rule') ?? ''}`} device={shown} ruleId={selected ? undefined : params.get('rule') ?? undefined} /></div>}
    {write && <PathForm key={`entry-${entry?.id ?? 'auto'}-${prefill}`}  entry={entry} configured={!!inventory.data?.configured} onCreated={id => { setHistoryOffset(0); navigate(`/radar/nettrace/${id}`) }} />}
    {match && <EvaluationDetail key={`evaluation-${match[1]}`} id={Number(match[1])} />}
    <section className="space-y-3"><h2 className="font-semibold">История расчётов</h2>{history.error && <p role="alert">{history.error.message}</p>}{history.isPending && <p role="status">Загрузка истории…</p>}{history.data && <><p className="text-sm text-text-secondary">Всего: {history.data.total}. Результаты сохранены в STools вместе с запросом и снимками; повторить расчёт на историческом снимке NetTrace нельзя.</p><div className="overflow-x-auto"><table className="w-full text-left text-sm"><thead><tr>{['Время', 'Участок', 'Статус / результат'].map(label => <th key={label} className="p-2">{label}</th>)}</tr></thead><tbody>{history.data.items.map(item => <tr key={item.id} className="border-t border-border"><td className="whitespace-nowrap p-2"><button className="text-primary underline" onClick={() => navigate(`/radar/nettrace/${item.id}`)}>{dateText(item.created_at)} · №{item.id}</button></td><td className="p-2">{item.request.source.address} → {item.request.destination.address}:{item.request.destination.port} {item.request.protocol}</td><td className="p-2">{item.status === 'done' ? verdicts[item.verdict] ?? item.verdict : statuses[item.status] ?? item.status}{item.connection_changed && <p className="text-xs text-text-secondary">Предыдущее подключение</p>}</td></tr>)}</tbody></table></div>{history.data.total > 20 && <div className="flex gap-3"><Button disabled={!historyOffset} onClick={() => setHistoryOffset(historyOffset - 20)}>Назад</Button><span>{historyOffset / 20 + 1}</span><Button disabled={historyOffset + 20 >= history.data.total} onClick={() => setHistoryOffset(historyOffset + 20)}>Далее</Button></div>}</>}</section>
  </div>
}
