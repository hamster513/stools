import { useEffect, useRef, useState } from 'react'
import { useMutation, useQueries, useQuery, useQueryClient } from '@tanstack/react-query'
import { api, ApiRequestError, buildQuery } from '@/api/client'
import { Button } from '@/components/ui/Button'
import { FIELD } from '@/components/ui/Field'
import { Link } from '@/lib/router'
import { useDebouncedValue } from '@/hooks/useDebouncedValue'
import type { AssetDetail, AssetsResponse } from '../api/types'

export interface LinkHost { id: number; name: string; fqdn: string; ip: string }
export interface Endpoint {
  kind: 'vip' | 'nat'; address: string; target_ip: string; target_host_id: number | null; record_asset_id?: number | null
  ownership?: { status: 'single' | 'ambiguous' | 'incomplete' | 'not_seen'; presumed_owner_id: number | null
    evidence: { host: LinkHost; present: boolean; seen_at: string | null; fresh: boolean }[] }
}
export interface HostLink {
  id: number; name: string; note: string; revision: number; actor: string; updated_at: string
  members: LinkHost[]; endpoints: Endpoint[]
}
const label = (h: LinkHost) => h.fqdn || h.name || h.ip || `хост #${h.id}`
const stamp = (s: string | null) => s ? new Date(s).toLocaleString('ru-RU') : 'нет данных'

export function HostLinksPanel({ a, write, onOpenAsset }: { a: AssetDetail; write: boolean; onOpenAsset: (id: number) => void }) {
  const link = (h: LinkHost) => <Link key={h.id} to={`/assets/list?asset=${h.id}`} onNavigate={() => onOpenAsset(h.id)} className="break-all text-primary hover:underline">{label(h)}</Link>
  const [editing, setEditing] = useState<HostLink | 'new' | null>(null)
  const groups = a.host_links ?? []
  return <section className="mt-4 border-t border-grid pt-3" aria-label="Связанные хосты и VIP">
    <div className="mb-2 flex items-center justify-between gap-2"><h3 className="text-xs font-semibold">Связанные хосты и VIP</h3>
      {write && <Button onClick={() => setEditing('new')}>Связать хосты</Button>}</div>
    {!groups.length && <p className="text-xs text-text-secondary">Связи не назначены.</p>}
    {groups.map(g => <article key={g.id} className="mb-3 rounded border border-grid p-3 text-xs">
      <div className="flex items-center justify-between gap-2"><strong>{g.name}</strong>{write && <Button onClick={() => setEditing(g)}>Изменить связи</Button>}</div>
      <div className="mt-2 flex flex-wrap gap-x-3 gap-y-1">{g.members.map(link)}</div>
      {g.note && <p className="mt-2 whitespace-pre-wrap text-text-secondary">{g.note}</p>}
      <ul className="mt-2 space-y-3">{g.endpoints.map(e => <li key={e.address}>
        <span className="mr-2 rounded border border-grid px-1">{e.kind.toUpperCase()}</span>
        {e.record_asset_id ? <Link to={`/assets/list?asset=${e.record_asset_id}`} onNavigate={() => onOpenAsset(e.record_asset_id!)} className="font-mono text-primary hover:underline">{e.address}</Link> : <span className="font-mono">{e.address}</span>}
        {e.kind === 'nat' && <span> (ручная запись, не подтверждена NetTrace) → <span className="font-mono">{e.target_ip}</span> · {e.target_host_id ? g.members.filter(h => h.id === e.target_host_id).map(link) : 'общий VIP'}</span>}
        {e.ownership && <div className="mt-1 text-text-secondary">
          <p>{e.ownership.status === 'single' ? <>Предполагаемый владелец по VM: {g.members.filter(h => h.id === e.ownership?.presumed_owner_id).map(link)} · {stamp(e.ownership.evidence.find(ev => ev.present)?.seen_at ?? null)}</> : { ambiguous: 'VIP обнаружен на нескольких хостах; владелец неоднозначен.', incomplete: 'Не хватает свежих данных VM по всем участникам; владелец не определён.', not_seen: 'VIP не обнаружен в последних данных VM участников.' }[e.ownership.status]}</p>
          <details className="mt-1"><summary className="cursor-pointer text-primary">Наблюдения VM</summary>
            <p className="mt-1">Время импорта данных, не проверка доступности в реальном времени.</p>
            {e.ownership.evidence.map(ev => <p key={ev.host.id} className="mt-1">{link(ev.host)} · {ev.present ? 'VIP обнаружен' : ev.seen_at ? 'VIP не обнаружен' : 'VM не собран'} · {stamp(ev.seen_at)}{ev.seen_at && !ev.fresh ? ' · данные устарели' : ''}</p>)}
          </details>
        </div>}
      </li>)}</ul>
      <p className="mt-2 text-[11px] text-text-secondary">Назначено вручную · {g.actor} · {stamp(g.updated_at)}</p>
    </article>)}
    {editing && <HostLinksDialog initialIds={editing === 'new' ? [a.id] : editing.members.map(h => h.id)} group={editing === 'new' ? undefined : editing} onClose={() => setEditing(null)} />}
  </section>
}

export function HostLinksDialog({ initialIds, group, onClose }: { initialIds: number[]; group?: HostLink; onClose: () => void }) {
  const qc = useQueryClient()
  const [ids, setIds] = useState(initialIds)
  const [name, setName] = useState(group?.name ?? '')
  const [note, setNote] = useState(group?.note ?? '')
  const [endpoints, setEndpoints] = useState<Endpoint[]>(group?.endpoints.filter(e => e.kind === 'vip') ?? [])
  const [search, setSearch] = useState('')
  const [confirmDelete, setConfirmDelete] = useState(false)
  const q = useDebouncedValue(search, 250)
  const hosts = useQueries({ queries: ids.map(id => ({ queryKey: ['assets-asset', id], queryFn: () => api.get<AssetDetail>(`/api/assets/assets/${id}`) })) })
  const found = useQuery<AssetsResponse, ApiRequestError>({ queryKey: ['assets-link-search', q], enabled: q.trim().length >= 2,
    queryFn: () => api.get(`/api/assets/assets${buildQuery({ q, limit: 20 })}`) })
  const dialog = useRef<HTMLDialogElement>(null)
  useEffect(() => { const d = dialog.current; d?.showModal(); return () => d?.close() }, [])
  function invalidate() {
    void qc.invalidateQueries({ queryKey: ['assets-asset'] })
    void qc.invalidateQueries({ queryKey: ['assets-nat'] })
    void qc.invalidateQueries({ queryKey: ['assets-list'] })
    void qc.invalidateQueries({ queryKey: ['assets-merge-suggestions'] })
    onClose()
  }
  const save = useMutation<HostLink, ApiRequestError>({ mutationFn: () => {
    const body = { name, note, member_ids: ids, endpoints: endpoints.map(({ kind, address, target_ip, target_host_id }) => ({ kind, address, target_ip, target_host_id })), revision: group?.revision }
    return group ? api.put(`/api/assets/host-links/${group.id}`, body) : api.post('/api/assets/host-links', body)
  }, onSuccess: invalidate })
  const remove = useMutation<void, ApiRequestError>({ mutationFn: () => api.del(`/api/assets/host-links/${group?.id}?revision=${group?.revision}`), onSuccess: invalidate })
  const members = hosts.flatMap(h => h.data ? [h.data] : [])
  const pending = save.isPending || remove.isPending
  function change(index: number, patch: Partial<Endpoint>) { setEndpoints(rows => rows.map((r, i) => i === index ? { ...r, ...patch } : r)) }
  return <dialog ref={dialog} aria-label="Связи хостов и VIP" onCancel={e => { e.preventDefault(); if (!pending) onClose() }} onKeyDown={e => e.stopPropagation()} className="m-auto max-h-[90vh] w-[760px] max-w-[calc(100vw-2rem)] overflow-auto rounded border border-grid bg-surface p-4 text-text backdrop:bg-black/50">
    <h2 className="mb-3 text-sm font-semibold">Связи хостов и VIP</h2>
    <form onSubmit={e => { e.preventDefault(); save.mutate() }}>
      <fieldset disabled={pending} className="space-y-3 text-xs">
        <label className="block">Название связки<input required maxLength={255} aria-label="Название связки" className={`${FIELD} mt-1 w-full`} value={name} onChange={e => setName(e.target.value)} /></label>
        <div><p className="mb-1 font-semibold">Участники</p>
          {ids.map((id, i) => <div key={id} className="mb-1 flex items-center justify-between gap-2 rounded border border-grid p-2"><span className="break-all">{hosts[i]?.data ? label(hosts[i].data!) : hosts[i]?.isError ? `Не удалось загрузить хост #${id}` : 'Загрузка…'}</span><Button aria-label={`Убрать участника ${id}`} onClick={() => setIds(ids.filter(v => v !== id))}>Убрать</Button></div>)}
          <input aria-label="Найти участника" placeholder="Добавить хост: имя или IP (от 2 символов)" className={`${FIELD} mt-1 w-full`} value={search} onChange={e => setSearch(e.target.value)} />
          {q.trim().length >= 2 && <div className="mt-1 max-h-40 overflow-auto">{found.isFetching && <p>Поиск…</p>}{found.error && <p role="alert">{found.error.message}</p>}
            {found.data?.items.filter(h => !ids.includes(h.id)).map(h => <button type="button" key={h.id} className="block w-full px-2 py-1 text-left text-primary hover:bg-row-hover" onClick={() => { setIds([...ids, h.id]); setSearch('') }}>{label(h)} · {h.ip}</button>)}
            {found.data && found.data.items.length === 0 && <p>Хосты не найдены</p>}</div>}
        </div>
        <div><p className="mb-1 font-semibold">Общие VIP</p><p className="mb-2 text-text-secondary">Назначьте VIP этой связки. Правила NAT берутся из NetTrace и показываются в карточках участников отдельно.</p>
          {endpoints.map((e, index) => <div key={index} className="mb-2 flex flex-wrap gap-2 rounded border border-grid p-2">
            <input required aria-label={`Адрес ${index + 1}`} placeholder="Общий VIP" className={`${FIELD} min-w-40 flex-1 font-mono`} value={e.address} onChange={v => change(index, { address: v.target.value })} />
            <Button aria-label={`Убрать адрес ${index + 1}`} onClick={() => setEndpoints(endpoints.filter((_, i) => i !== index))}>Убрать</Button>
          </div>)}
          <Button onClick={() => setEndpoints([...endpoints, { kind: 'vip', address: '', target_ip: '', target_host_id: null }])}>Добавить VIP</Button>
        </div>
        <label className="block">Комментарий<textarea aria-label="Комментарий связки" maxLength={5000} className={`${FIELD} mt-1 w-full`} value={note} onChange={e => setNote(e.target.value)} /></label>
      </fieldset>
      {(save.error || remove.error) && <p role="alert" className="mt-3 text-xs text-kind-1">{save.error?.message || remove.error?.message}</p>}
      {confirmDelete && <p className="mt-3 text-xs">Удалить только связи? Хосты, адреса и данные источников останутся. <Button variant="danger" loading={remove.isPending} onClick={() => remove.mutate()}>Подтвердить удаление связки</Button></p>}
      <div className="mt-4 flex justify-end gap-2">{group && <Button disabled={pending} variant="danger" onClick={() => setConfirmDelete(!confirmDelete)}>Удалить связку</Button>}<Button disabled={pending} onClick={onClose}>Отмена</Button><Button type="submit" variant="primary" loading={save.isPending} disabled={pending || ids.length < 2 || ids.length > 50 || members.length !== ids.length || !name.trim()}>Сохранить связи</Button></div>
    </form>
  </dialog>
}
