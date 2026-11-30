import { useEffect, useRef, useState } from 'react'
import { Merge, X } from 'lucide-react'
import { useAsset, useMergeAssets, useMergeSuggestions } from '@/modules/assets/api/queries'
import { SOURCE_LABELS, num, type AssetDetail, type MergeSuggestionHost } from '@/modules/assets/api/types'
import { Button } from '@/components/ui/Button'
import { ErrorState } from '@/components/ui/ErrorState'
import { FIELD } from '@/components/ui/Field'
import { Spinner } from '@/components/ui/Spinner'
import { useDebouncedValue } from '@/hooks/useDebouncedValue'
import { useCan } from '@/lib/can'
import { isDockerHostIp, isVisibleHostIp } from './hostIpVisibility'

const label = (host: { name: string; fqdn: string; ip: string; id: number }) => host.fqdn || host.name || host.ip || `хост #${host.id}`
const currentSources = (a: AssetDetail) => [...new Set(a.observations.filter(o => !o.gone_at).map(o => o.source))]

export function MergeHostsDialog({ ids, preferredId, onCancel, onMerged }: {
  ids: [number, number]; preferredId?: number; onCancel: () => void; onMerged: (id: number) => void
}) {
  const first = useAsset(ids[0]), second = useAsset(ids[1])
  const [selected, setSelected] = useState<number | null>(preferredId ?? null)
  const [preserve, setPreserve] = useState(true)
  const ref = useRef<HTMLDialogElement>(null)
  useEffect(() => { const dialog = ref.current; dialog?.showModal(); return () => dialog?.close() }, [])
  const hosts = [first.data, second.data].filter((a): a is AssetDetail => !!a)
  const preferred = [...hosts].sort((a, b) => Number(currentSources(b).includes('ad')) - Number(currentSources(a).includes('ad')) || Number(!!b.fqdn) - Number(!!a.fqdn) || a.id - b.id)[0]
  const into = hosts.find(h => h.id === (selected ?? preferred?.id))
  const other = hosts.find(h => h.id !== into?.id)
  const merge = useMergeAssets(into?.id ?? 0)
  const invalid = hosts.some(h => h.merged_into !== null)
  const error = first.error ?? second.error
  return <dialog ref={ref} aria-label="Объединить записи хоста" onCancel={e => { e.preventDefault(); if (!merge.isPending) onCancel() }} onKeyDown={e => e.stopPropagation()} className="m-auto max-h-[90vh] w-[650px] max-w-[calc(100vw-2rem)] overflow-auto rounded border border-grid bg-surface p-4 text-text backdrop:bg-black/50">
    <h2 className="mb-3 text-sm font-semibold">Объединить записи хоста</h2>
    {error ? <ErrorState message={error.message} onRetry={() => { void first.refetch(); void second.refetch() }} /> : hosts.length < 2 ? <Spinner /> : <>
      <p className="mb-3 text-xs text-text-secondary">Выберите основную запись. Данные источников, теги, заметки и связи сохранятся. Доменное имя из AD приоритетно, если поле не закреплено вручную.</p>
      <fieldset disabled={merge.isPending || invalid} className="space-y-2">
        <legend className="mb-2 text-xs font-semibold">Основная запись</legend>
        {hosts.map(h => {
          const ips = [...new Set([h.ip, ...h.preserved_ips, ...h.observations.filter(o => !o.gone_at).flatMap(o => [o.ip, ...o.ips])])].filter(ip => isVisibleHostIp(ip) && !isDockerHostIp(ip, h.docker_networks ?? []))
          return <label key={h.id} className="flex cursor-pointer items-start gap-2 rounded border border-grid p-3 text-xs">
            <input type="radio" name="merge-target" value={h.id} checked={into?.id === h.id} onChange={() => setSelected(h.id)} className="mt-0.5 accent-primary" />
            <span className="min-w-0"><span className="block break-all font-semibold">{label(h)}</span>
              <span className="mt-1 block break-all font-mono text-text-secondary">{ips.join(', ') || 'IP не указан'}</span>
              <span className="mt-1 block text-text-secondary">{currentSources(h).map(s => SOURCE_LABELS[s]).join(' · ')}</span>
            </span>
          </label>
        })}
      </fieldset>
      <label className="mt-4 flex items-center gap-2 text-xs"><input type="checkbox" checked={preserve} disabled={merge.isPending} onChange={e => setPreserve(e.target.checked)} className="accent-primary" />Сохранить IP</label>
      <p className="mt-1 text-xs text-text-secondary">Адреса обеих записей будут подтверждены в основном активе и сохранятся при импорте. Если выключить, адреса останутся в источниках с обычной проверкой расхождений.</p>
      {into && other && <p className="mt-3 text-xs">«{label(other)}» объединится с «{label(into)}». Вторая запись исчезнет из списка.</p>}
      {invalid && <p role="alert" className="mt-3 text-xs text-kind-1">Одна из записей уже объединена. Обновите список и выберите актуальные записи.</p>}
    </>}
    {merge.error && <p role="alert" className="mt-3 text-xs text-kind-1">{merge.error.message}</p>}
    <div className="mt-4 flex justify-end gap-2">
      <Button disabled={merge.isPending} onClick={onCancel}>Отмена</Button>
      <Button variant="primary" loading={merge.isPending} disabled={!into || !other || !!error || invalid} onClick={() => { if (into && other) merge.mutate({ other_id: other.id, preserve_ips: preserve }, { onSuccess: a => onMerged(a.id) }) }}>Объединить</Button>
    </div>
  </dialog>
}

function Candidate({ host, onInspect }: { host: MergeSuggestionHost; onInspect: (id: number) => void }) {
  return <div className="min-w-0 text-xs">
    <button className="break-all text-left text-primary hover:underline focus-visible:ring-2 focus-visible:ring-focus-ring" onClick={() => onInspect(host.id)}>{label(host)}</button>
    <div className="mt-1 break-all font-mono text-text-secondary">{host.ips.slice(0, 6).join(', ')}{host.ips.length > 6 && ` · ещё ${host.ips.length - 6}`}</div>
    <div className="mt-1 text-text-secondary">{host.sources.map(s => SOURCE_LABELS[s]).join(' · ')}{host.last_seen && ` · ${new Date(host.last_seen).toLocaleDateString('ru-RU')}`}</div>
  </div>
}

export function MergeSuggestionsPanel({ initialSearch, onClose, onMerge, onInspect }: {
  initialSearch: string; onClose: () => void; onMerge: (ids: [number, number], preferred: number) => void; onInspect: (id: number) => void
}) {
  const [search, setSearch] = useState(initialSearch)
  const q = useDebouncedValue(search, 250)
  const [offset, setOffset] = useState(0)
  const query = useMergeSuggestions(q, offset)
  const { write } = useCan()
  const closeRef = useRef<HTMLButtonElement>(null)
  useEffect(() => { closeRef.current?.focus() }, [])
  const data = query.data
  return <>
    <div className="fixed inset-0 z-30 bg-black/50" onClick={onClose} aria-hidden />
    <aside role="dialog" aria-label="Предложения к объединению" aria-modal="true" onKeyDown={e => { if (e.key === 'Escape') { e.stopPropagation(); onClose() } }} className="fixed inset-y-0 right-0 z-40 flex w-[1000px] max-w-full flex-col border-l border-grid bg-surface">
      <header className="flex items-center justify-between border-b border-grid px-4 py-3">
        <h2 className="text-sm font-semibold text-text">Предложения к объединению</h2>
        <button ref={closeRef} aria-label="Закрыть предложения" onClick={onClose} className="rounded p-1 text-text-secondary focus-visible:ring-2 focus-visible:ring-focus-ring"><X size={16} /></button>
      </header>
      <div className="space-y-2 border-b border-grid p-4 text-xs">
        <p className="text-text-secondary">Подбор по всему реестру. Совпадения требуют проверки аналитиком; данные не объединяются автоматически. Общие VIP и Docker-адреса не используются для подбора.</p>
        <input aria-label="Поиск предложений" placeholder="Имя, FQDN или IP любой записи" value={search} onChange={e => { setSearch(e.target.value); setOffset(0) }} className={`${FIELD} w-full`} />
        {data && <p className="text-text-secondary">Найдено пар: {num(data.total)}{data.limited && ' · Показана часть совпадений, уточните поиск.'}</p>}
      </div>
      <div className="min-h-0 flex-1 overflow-auto">
        {query.isLoading && <div className="p-4"><Spinner /></div>}
        {query.error && <ErrorState message={query.error.message} onRetry={() => void query.refetch()} />}
        {data?.items.map(pair => <article key={`${pair.left.id}:${pair.right.id}`} className="border-b border-grid p-4">
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2"><Candidate host={pair.left} onInspect={onInspect} /><Candidate host={pair.right} onInspect={onInspect} /></div>
          <div className="mt-3 flex flex-wrap items-start justify-between gap-3">
            <div className="text-xs"><p className="font-semibold text-text">{pair.confidence === 'high' ? 'Сильное совпадение' : 'Нужно проверить'}</p>
              <ul className="mt-1 space-y-1 text-text-secondary">{pair.reasons.map(reason => <li key={reason}>{reason}</li>)}</ul>
              {pair.warnings.map(warning => <p key={warning} className="mt-1 text-kind-1">{warning}</p>)}
            </div>
            {write && <Button onClick={() => onMerge([pair.left.id, pair.right.id], pair.preferred_id)}><Merge size={14} aria-hidden />Объединить</Button>}
          </div>
        </article>)}
        {data && !data.items.length && <p className="p-4 text-xs text-text-secondary">Предложения не найдены. Записи можно объединить вручную, отметив две строки в списке хостов.</p>}
      </div>
      {data && data.total > 50 && <footer className="flex items-center justify-between border-t border-grid p-3 text-xs text-text-secondary">
        <span>{num(Math.min(offset + 1, data.total))}–{num(Math.min(offset + 50, data.total))} из {num(data.total)}</span>
        <div className="flex gap-2"><Button disabled={offset === 0} onClick={() => setOffset(Math.max(0, offset - 50))}>Назад</Button><Button disabled={offset + 50 >= data.total} onClick={() => setOffset(offset + 50)}>Далее</Button></div>
      </footer>}
    </aside>
  </>
}
