import { useState } from 'react'
import { DossierGraphLink } from './DossierGraphLink'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { api } from '@/api/client'
import { Button } from '@/components/ui/Button'
import { FIELD } from '@/components/ui/Field'
import { useCan } from '@/lib/can'
import { useRouter } from '@/lib/router'
import { QUEUE_ACCEPTED } from '@/platform/syncQueue/client'
import { dateText } from './api'

const BASE = '/api/radar/scanfactory'
const PAGE = 50
interface Connection { url: string; project_id: string; enabled: boolean; api_token_set: boolean; generation: number }
interface Hosts { open_port_count?: number; items: string[]; total: number; hosts: number; project: string | null; imported_at: string | null; complete: boolean | null; exact_match: boolean }

function useHosts(q: string, offset = 0, limit = PAGE) {
  return useQuery({ queryKey: ['radar', 'scanfactory', 'hosts', q, offset, limit],
    queryFn: () => api.get<Hosts>(BASE + '/hosts?' + new URLSearchParams({ q, offset: String(offset), limit: String(limit) })) })
}

function ConnectionForm({ initial }: { initial: Connection }) {
  const qc = useQueryClient()
  const [url, setUrl] = useState(initial.url)
  const [project, setProject] = useState(initial.project_id)
  const [token, setToken] = useState('')
  const [clear, setClear] = useState(false)
  const [enabled, setEnabled] = useState(initial.enabled)
  const dirty = url !== initial.url || project !== initial.project_id || enabled !== initial.enabled || !!token || clear
  const save = useMutation({ mutationFn: () => api.put<Connection>(BASE + '/settings', {
    url, project_id: project.trim() || null, enabled, clear_token: clear, ...(token ? { api_token: token } : {}),
  }), onSuccess: next => {
    setToken(''); setClear(false)
    qc.setQueryData(['radar', 'scanfactory', 'settings'], next)
    void qc.invalidateQueries({ queryKey: ['radar', 'scanfactory', 'hosts'] })
  } })
  const check = useMutation({ mutationFn: () => api.post<{ project: string }>(BASE + '/test') })
  const busy = save.isPending || check.isPending
  return <div className="space-y-3 text-sm">
    <label className="block">HTTPS-адрес кабинета ScanFactory<input className={FIELD + ' w-full'} type="url" value={url} placeholder="https://example.sf-cloud.ru/api/" onChange={e => setUrl(e.target.value)} /></label>
    <label className="block">UUID проекта<input className={FIELD + ' w-full'} value={project} onChange={e => setProject(e.target.value)} /></label>
    <label className="block">Токен API{initial.api_token_set && ' (сохранён)'}<input className={FIELD + ' w-full'} type="password" autoComplete="new-password" value={token} onChange={e => setToken(e.target.value)} /></label>
    {initial.api_token_set && <label className="flex items-center gap-2"><input type="checkbox" checked={clear} onChange={e => setClear(e.target.checked)} />Удалить токен при сохранении</label>}
    <label className="flex items-center gap-2"><input type="checkbox" checked={enabled} onChange={e => setEnabled(e.target.checked)} />Включить подключение</label>
    {dirty && <p className="text-text-secondary">Изменение подключения сбрасывает предыдущую выгрузку.</p>}
    <div className="flex flex-wrap gap-2">
      <Button disabled={!dirty || busy} loading={save.isPending} onClick={() => { check.reset(); save.mutate() }}>Сохранить</Button>
      <Button disabled={dirty || busy || !initial.enabled} loading={check.isPending} onClick={() => check.mutate()}>Проверить подключение</Button>
    </div>
    {(save.error || check.error) && <p role="alert">{(save.error || check.error)?.message}</p>}
    {!dirty && check.data && <p role="status">Доступ к списку хостов проверен. Проект «{check.data.project}».</p>}
  </div>
}

export function ScanFactorySettings() {
  const { admin } = useCan('radar')
  const { navigate } = useRouter()
  const cfg = useQuery({ queryKey: ['radar', 'scanfactory', 'settings'], queryFn: () => api.get<Connection>(BASE + '/settings'), enabled: admin })
  return <section className="space-y-3 rounded border border-border bg-panel p-4"><h2 className="font-semibold">ScanFactory</h2>
    {!admin ? <p>Подключение настраивает администратор Радара.</p> : cfg.error ? <p role="alert">{cfg.error.message}</p> : cfg.data ? <ConnectionForm key={cfg.data.generation} initial={cfg.data} /> : <p>Загрузка настроек…</p>}
    <Button onClick={() => navigate('/radar/scanfactory')}>Открыть хосты ScanFactory</Button>
  </section>
}

export function ScanFactoryObservation({ ip }: { ip: string }) {
  const query = useHosts(ip, 0, 1)
  if (query.error) return <p className="text-xs" role="alert">Наблюдение ScanFactory недоступно.</p>
  const data = query.data
  if (!data?.imported_at) return null
  return <p className="text-xs text-text-secondary">{data.exact_match ? 'ScanFactory наблюдал этот IPv4' : 'Совпадения IPv4 в выгрузке ScanFactory нет'} · {dateText(data.imported_at)} (загрузка){data.complete === false && ' · список неполный'}.</p>
}

export function ScanFactoryPage() {
  const { write, admin } = useCan('radar')
  const { navigate } = useRouter()
  const [q, setQ] = useState('')
  const [offset, setOffset] = useState(0)
  const hosts = useHosts(q, offset)
  const sync = useMutation({ mutationFn: () => api.post<{ run_id: number }>(BASE + '/sync'),
    onSuccess: run => window.dispatchEvent(new CustomEvent(QUEUE_ACCEPTED, { detail: { id: run.run_id, status: 'queued' } })) })
  const data = hosts.data
  return <section className="space-y-3 text-sm">
    <h2 className="font-semibold">Активные хосты ScanFactory</h2>
    <div className="flex flex-wrap gap-2">{write && <Button loading={sync.isPending} onClick={() => sync.mutate()}>Синхронизировать</Button>}
      <Button onClick={() => hosts.refetch()} loading={hosts.isFetching}>Обновить список</Button>{admin && <Button onClick={() => navigate('/settings/radar')}>Настроить подключение</Button>}</div>
    {sync.data && <p role="status">Задача №{sync.data.run_id} в общей очереди. После завершения обновите список.</p>}
    {(sync.error || hosts.error) && <p role="alert">{(sync.error || hosts.error)?.message}</p>}
    {data && (data.imported_at ? <>
      <p>Проект «{data.project}» · загружено {dateText(data.imported_at)} · уникальных IPv4 {data.hosts} · подтверждённых портов {data.open_port_count ?? 0}</p>
      {!data.open_port_count && <p className="text-text-secondary">В выгрузке нет сведений об открытых портах с указанием протокола. Наличие IP не подтверждает доступ к сервисам.</p>}
      {!data.complete && <p className="text-kind-2">Выгрузка неполная. За один сбор запрашивается до 2000 хостов.</p>}
      <input className={FIELD} aria-label="Поиск по IPv4" placeholder="Поиск по IPv4" value={q} onChange={e => { setQ(e.target.value); setOffset(0) }} />
      {data.items.length ? <ul className="divide-y divide-border">{data.items.map(ip => <li className="flex items-center gap-3 py-1" key={ip}><span className="font-mono">{ip}</span><DossierGraphLink value={ip} ipOnly /></li>)}</ul> : <p>{q ? 'Совпадений нет.' : 'В выбранном проекте нет активных нескрытых хостов.'}</p>}
      {(offset > 0 || data.total > PAGE) && <div className="flex items-center gap-3"><Button disabled={!offset} onClick={() => setOffset(offset - PAGE)}>Назад</Button>{offset + 1}–{Math.min(offset + PAGE, data.total)} из {data.total}<Button disabled={offset + PAGE >= data.total} onClick={() => setOffset(offset + PAGE)}>Далее</Button></div>}
    </> : <p className="text-text-secondary">Выгрузки пока нет. Для первого сбора настройте подключение и запустите синхронизацию.</p>)}
  </section>
}
