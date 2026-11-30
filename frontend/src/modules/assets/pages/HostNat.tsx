import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { api } from '@/api/client'
import { Button } from '@/components/ui/Button'
import { Link } from '@/lib/router'
import type { LinkHost } from './HostLinks'

type AddressSet = { value: string; addresses: string[]; resolved: boolean; truncated: boolean }
type Side = { original: AddressSet; translated: AddressSet }
type Rule = {
  id: string; order: number | null; kind: string; service: string; interface: string | null
  source: Side; destination: Side; device: { id: number; name: string }
  policy: { id?: string; collected_at?: string } | null
  matches: { address: string; side: string; phase: string }[]
  publications: { external: string; internal: string; protocol: string; ports: string }[]
  publications_truncated: boolean; assets: LinkHost[]; assets_truncated: boolean
}
type Nat = {
  state: string; sync_enabled: boolean; snapshot: { collected_at: string; checked_at: string | null } | null
  addresses: string[]; items: Rule[]; total: number; warnings: string[]
}
const kinds: Record<string, string> = { snat: 'SNAT · изменяется источник', dnat: 'DNAT · изменяется назначение', twice: 'Изменяются источник и назначение', identity: 'Без трансляции адресов', unknown: 'Преобразование адресов не определено полностью' }
const stamp = (value: string | null) => value ? new Date(value).toLocaleString('ru-RU') : 'нет даты'
function SetView({ value }: { value: AddressSet }) {
  return <span className="break-all"><span className="font-mono">{value.addresses.length ? value.addresses.join(', ') : value.value === 'Original' ? 'Исходный адрес' : value.value === 'Any' ? 'Любой адрес' : value.value || 'Не определён'}</span>
    {!!value.addresses.length && value.value && !value.addresses.includes(value.value) && <span className="text-text-secondary"> ({value.value})</span>}
    {!value.resolved && value.value !== 'Original' && <span className="text-kind-2"> · объект не раскрыт</span>}{value.truncated && <span className="text-kind-2"> · список неполный</span>}
  </span>
}
export function HostNatPanel({ assetId, onOpenAsset }: { assetId: number; onOpenAsset: (id: number) => void }) {
  const [offset, setOffset] = useState(0)
  const query = useQuery({ queryKey: ['assets-nat', assetId, offset], queryFn: () => api.get<Nat>(`/api/assets/assets/${assetId}/nat?offset=${offset}&limit=25`), staleTime: 15000 })
  const data = query.data
  return <section aria-label="NAT из NetTrace" className="mt-4 border-t border-grid pt-3 text-xs">
    <h3 className="mb-2 font-semibold">NAT · NetTrace</h3>
    {query.isPending && <p>Загрузка правил NAT…</p>}{query.error && <p role="alert">{query.error.message}</p>}
    {data && <>
      {data.snapshot ? <p className="mb-2 text-text-secondary">Импорт снимка: {stamp(data.snapshot.collected_at)} · проверен: {stamp(data.snapshot.checked_at)}{!data.sync_enabled && ' · синхронизация отключена'}</p> : <p>{data.state === 'connection_changed' ? 'Подключение NetTrace изменено. Нужен новый снимок.' : 'Сохранённого снимка NetTrace нет.'}</p>}
      {data.warnings.map((w, i) => <p key={i} className="mb-1 text-kind-2">{w}</p>)}
      {data.snapshot && <>
        <p className="mb-2 text-text-secondary">Совпадения по IP хоста и назначенным общим VIP. Учитываются явно раскрытые адреса, подсети и диапазоны. Условия «Любой адрес» сами по себе не связывают правило с хостом. Порядок правил и остальные условия могут влиять на применение NAT.</p>
        {!data.total && <p>В этом снимке нет правил с явным совпадением адресов. Соответствие NAT не подтверждено.</p>}
        {data.items.map((r, index) => <details key={`${r.device.id}:${r.id}:${index}`} open={r.kind !== 'identity'} className="mb-3 space-y-2 rounded border border-grid p-3">
          <summary className="cursor-pointer"><strong>{kinds[r.kind] ?? r.kind}</strong> · <Link to={`/radar/nettrace?device=${r.device.id}&rule=${encodeURIComponent(r.id)}`} className="text-primary hover:underline">{r.device.name} · правило {r.order ?? r.id}</Link></summary>
          <dl className="grid grid-cols-[7rem_1fr] gap-x-2 gap-y-1">
            <dt className="text-text-secondary">Источник</dt><dd><SetView value={r.source.original} /> → <SetView value={r.source.translated} /></dd>
            <dt className="text-text-secondary">Назначение</dt><dd><SetView value={r.destination.original} /> → <SetView value={r.destination.translated} /></dd>
            <dt className="text-text-secondary">Сервис</dt><dd className="break-all">{r.service || 'не определён'}</dd>
            {r.interface && <><dt className="text-text-secondary">Интерфейс</dt><dd>{r.interface}</dd></>}
          </dl>
          <p className="text-text-secondary">Совпали IP: {[...new Set(r.matches.map(m => m.address))].join(', ')}</p>
          {!!r.publications.length && <details><summary className="cursor-pointer text-primary">Публикации этого правила ({r.publications.length})</summary>{r.publications.map((p, i) => <p key={i} className="mt-1 break-all font-mono">{p.external} → {p.internal} · {p.protocol}:{p.ports}</p>)}<p className="mt-1 text-text-secondary">Порт после трансляции не вычисляется.{r.publications_truncated && ' Показаны первые 20 публикаций.'}</p></details>}
          {!!r.assets.length && <div className="flex flex-wrap gap-x-3 gap-y-1"><span className="text-text-secondary">Активы с точными IP из правила:</span>{r.assets.map(h => <Link key={h.id} to={`/assets/list?asset=${h.id}`} onNavigate={() => onOpenAsset(h.id)} className="break-all text-primary hover:underline">{h.fqdn || h.name || h.ip}</Link>)}{r.assets_truncated && <span>Первые 100 записей</span>}</div>}
          {r.policy && <p className="break-all text-text-secondary">Снимок политики: {r.policy.id ?? 'без ID'}{r.policy.collected_at && ` · ${stamp(r.policy.collected_at)}`}</p>}
        </details>)}
        {data.total > 25 && <div className="flex items-center gap-3"><Button disabled={!offset} onClick={() => setOffset(offset - 25)}>Назад</Button><span>{offset + 1}–{Math.min(offset + 25, data.total)} из {data.total}</span><Button disabled={offset + 25 >= data.total} onClick={() => setOffset(offset + 25)}>Далее</Button></div>}
      </>}
    </>}
  </section>
}
