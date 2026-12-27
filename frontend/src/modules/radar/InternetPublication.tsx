import { useState } from 'react'
import { FirewallEvidence, IngressEvidence } from './FirewallAccess'
import { accessLabels, type FirewallAccess } from './firewall'
import { ScanFactoryObservation } from './ScanFactory'
import { NatGraphLink } from './DossierGraphLink'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { api } from '@/api/client'
import { Button } from '@/components/ui/Button'
import { FIELD } from '@/components/ui/Field'
import { useCan } from '@/lib/can'
import { Link } from '@/lib/router'
import { dateText } from './api'
import { EvaluationDetail } from './NettracePage'
import { NETTRACE, active, display, offlineNotice, statuses, verdicts, type Evaluation } from './nettraceApi'

interface CheckInfo {
  firewall_access?: FirewallAccess
  configured: boolean
  device_id: string
  source_device_name?: string
  device_name: string
  publication: Record<string, unknown>
  interfaces: Record<string, string>
  snapshot_set_id: string
  known_ports: boolean
  recent: Evaluation[]
}

function CheckForm({ data, url, onCreated }: { data: CheckInfo; url: string; onCreated: (id: number) => void }) {
  const pub = data.publication
  const protocols = pub.protocol === 'any' ? ['tcp', 'udp'] : ['tcp', 'udp'].filter(p => p === pub.protocol)
  const interfaces = Object.entries(data.interfaces)
  const [source, setSource] = useState('')
  const entrances = data.firewall_access?.interfaces
  const [iface, setIface] = useState(entrances?.length === 1 && data.interfaces[entrances[0]] === 'internet' ? entrances[0] : '')
  const [protocol, setProtocol] = useState(protocols.length === 1 ? protocols[0] : '')
  const [port, setPort] = useState(/^\d+$/.test(display(pub.ports)) ? display(pub.ports) : '')
  const check = useMutation({ mutationFn: () => api.post<{ id: number }>(url, { source: source.trim(), interface: iface, protocol, port: Number(port) }),
    onSuccess: result => onCreated(result.id) })
  if (!interfaces.length) return <p className="text-sm text-kind-2">В снимке нет подходящего внешнего интерфейса для этой публикации.</p>
  if (!data.known_ports || !protocols.length || !/^\d{1,3}(\.\d{1,3}){3}$/.test(display(pub.external))) {
    return <p className="text-sm text-kind-2">Проверке нужны одиночный IPv4 назначения и распознанные порты TCP или UDP.</p>
  }
  return <form className="space-y-3" onSubmit={e => { e.preventDefault(); if (!check.isPending) check.mutate() }}>
    <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
      <label className="text-sm">Публичный IPv4 источника<input className={FIELD + ' w-full'} required value={source} onChange={e => setSource(e.target.value)} /></label>
      <label className="text-sm">Внешний интерфейс<select required className={FIELD + ' w-full'} value={iface} onChange={e => setIface(e.target.value)}>
        <option value="">Выберите вход из интернета</option>{interfaces.map(([name, zone]) => <option key={name} value={name}>{name}{zone === 'internet' ? ' · интернет' : ' · зона не определена'}</option>)}</select></label>
      <label className="text-sm">Протокол<select required className={FIELD + ' w-full'} value={protocol} onChange={e => setProtocol(e.target.value)}>
        <option value="">Выберите протокол</option>{protocols.map(p => <option key={p} value={p}>{p.toUpperCase()}</option>)}</select></label>
      <label className="text-sm">Внешний порт<input className={FIELD + ' w-full'} type="number" min={1} max={65535} required value={port} onChange={e => setPort(e.target.value)} /></label>
    </div>
    {iface && data.interfaces[iface] === 'unknown' && <p className="text-xs text-kind-2">NetTrace не определил зону. Проверьте, что выбранный интерфейс обращён в интернет.</p>}
    <Button type="submit" variant="primary" loading={check.isPending}>Проверить путь в NetTrace</Button>
    {check.error && <p role="alert">{check.error.message}</p>}
  </form>
}

export function InternetPublication({ device, index }: { device: number; index: number }) {
  const { write } = useCan('radar')
  const qc = useQueryClient()
  const url = `${NETTRACE}/publications/${device}/${index}/internet`
  const query = useQuery({ queryKey: ['radar', 'internet', device, index], queryFn: () => api.get<CheckInfo>(url),
    refetchInterval: q => q.state.data?.recent.some(e => active(e.status)) ? 2500 : false })
  const [chosen, setChosen] = useState<number | null>(null)
  const data = query.data
  return <div className="space-y-4">
    <div className="flex flex-wrap gap-4 text-sm text-primary underline"><Link to="/radar/access">← Публикации</Link>
      <Link to={`/radar/paths/${device}/${index}`}>Путь к приложению</Link></div>
    {query.isPending && <p role="status">Загрузка публикации…</p>}{query.error && <p role="alert">{query.error.message}</p>}
    {data && <>
      <div><h2 className="text-lg font-semibold">{display(data.publication.external)} → {display(data.publication.internal)}</h2>
        <NatGraphLink record={data.publication} />
        <p>{data.device_name}{data.source_device_name && data.source_device_name !== data.device_name && ' · узел ' + data.source_device_name} · {display(data.publication.protocol).toUpperCase()} / {display(data.publication.ports)}</p></div>
      <section aria-label="Политика firewall" className="space-y-1 rounded border border-border p-3 text-sm">
        <h3 className="font-semibold">Политика firewall · {accessLabels[data.firewall_access?.status ?? 'unknown']}</h3>
        <FirewallEvidence device={device} access={data.firewall_access} />
      </section>
      <section aria-label="Сетевой путь" className="space-y-3 rounded border border-border p-3 text-sm">
        <h3 className="font-semibold">Сетевой путь · NetTrace</h3>
        <IngressEvidence access={data.firewall_access} />
        <p className="text-text-secondary">Для подтверждения пути нужен расчёт NetTrace. Результат относится только к выбранному источнику, интерфейсу и сервису в этом снимке.</p>
        {!data.configured && <p className="text-text-secondary">{offlineNotice}</p>}
        {write && data.configured && <CheckForm data={data} url={url} onCreated={id => { setChosen(id); void qc.invalidateQueries({ queryKey: ['radar', 'internet', device, index] }) }} />}
        <h4 className="font-semibold">Недавние проверки входящего потока</h4>
        {!data.recent.length && <p className="text-sm text-text-secondary">Проверок этого адреса и сервиса в текущем снимке не найдено.</p>}
        {data.recent.map(e => <div key={e.id} className="text-sm"><button className="text-left text-primary underline" onClick={() => setChosen(e.id)}>
          {e.request.source.address} → {e.request.destination.address}:{e.request.destination.port} / {e.request.protocol.toUpperCase()} · {e.request.source.entry_interface}</button>
          {' · '}{e.status === 'done' ? verdicts[e.verdict] : statuses[e.status] ?? e.status} · {dateText(e.created_at)}</div>)}
      </section>
      {chosen !== null && <EvaluationDetail key={chosen} id={chosen} publication={data.publication} deviceId={data.device_id} />}
      {typeof data.publication.external === 'string' && <ScanFactoryObservation ip={data.publication.external} />}
    </>}
  </div>
}
