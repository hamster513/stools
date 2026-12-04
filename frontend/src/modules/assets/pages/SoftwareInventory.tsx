import { useState } from 'react'
import { keepPreviousData, useQuery } from '@tanstack/react-query'
import { api, buildQuery, errorText } from '@/api/client'
import { Button } from '@/components/ui/Button'
import { ErrorState } from '@/components/ui/ErrorState'
import { Spinner } from '@/components/ui/Spinner'
import { FIELD } from '@/components/ui/Field'
import { Link } from '@/lib/router'
import { useCan } from '@/lib/can'
import { useDebouncedValue } from '@/hooks/useDebouncedValue'
import { LEVEL_LABELS, type RiskLevel } from '@/modules/vm/api/types'
import { RiskBadge } from '@/modules/vm/components/RiskBadge'
import { useHostVulnerabilities, type HostSoftwareReport } from '../api/hostReport'

const statuses: Record<string, string> = { complete: 'Собрано', stale: 'Последние сохранённые данные; обновление не удалось', not_collected: 'Не собрано', error: 'Ошибка сбора', partial: 'Неполные данные' }
const date = (value: string | null) => value ? new Date(value).toLocaleString('ru-RU') : 'даты нет'
function Pager({ total, offset, change, label, busy }: { total: number; offset: number; change: (n: number) => void; label: string; busy: boolean }) {
  return <nav aria-label={label} className="flex items-center justify-between gap-2 py-2 text-text-secondary">
    <span>{total ? `${offset + 1}–${Math.min(offset + 50, total)} из ${total}` : '0 записей'}</span>
    {total > 50 && <div className="flex gap-2"><Button disabled={busy || offset === 0} onClick={() => change(Math.max(0, offset - 50))}>Назад</Button><Button disabled={busy || offset + 50 >= total} onClick={() => change(offset + 50)}>Далее</Button></div>}
  </nav>
}
export function SoftwareInventory({ assetId }: { assetId: number }) {
  const { read } = useCan('assets'), vm = useCan('vm')
  const [search, setSearch] = useState(''), [source, setSource] = useState(''), [offset, setOffset] = useState(0)
  const [cve, setCve] = useState(''), [level, setLevel] = useState(''), [vulnOffset, setVulnOffset] = useState(0)
  const q = useDebouncedValue(search, 250), cveQuery = useDebouncedValue(cve, 250)
  const query = useQuery({ queryKey: ['assets-software-report', assetId, q, source, offset], enabled: read, placeholderData: keepPreviousData,
    queryFn: () => api.get<HostSoftwareReport>(`/api/assets/assets/${assetId}/software/report${buildQuery({ q, source: source || undefined, limit: 50, offset })}`) })
  const vulnerabilities = useHostVulnerabilities(assetId, cveQuery, level, vulnOffset)
  if (!read) return null
  const data = query.data, v = vulnerabilities.data
  return <div className="space-y-5">
    <section aria-label="Сводка уязвимостей VM" className="space-y-3">
      <h3 className="font-semibold">Уязвимости · VM</h3>
      {!vm.read ? <p className="text-text-secondary">Для уязвимостей нужен доступ на чтение VM.</p> : <>
        {vulnerabilities.isPending && <Spinner />}
        {vulnerabilities.error && <ErrorState message={errorText(vulnerabilities.error, 'Не удалось загрузить уязвимости') ?? ''} onRetry={() => vulnerabilities.refetch()} />}
        {v && <>
          <div className="rounded border border-grid p-3">
            <div className="mb-2 flex flex-wrap items-center gap-3"><strong>Критичность хоста по уязвимостям</strong>{v.summary.level && v.summary.score !== null ? <RiskBadge score={v.summary.score} level={v.summary.level} /> : <span>{v.state === 'no_data' ? 'Нет данных VM' : 'Нет открытых уязвимостей в VM'}</span>}</div>
            {v.state !== 'no_data' && <div className="flex flex-wrap gap-3"><span>Всего CVE: {v.summary.total}</span>{(['critical', 'high', 'medium', 'low'] as RiskLevel[]).map(l => <span key={l}>{LEVEL_LABELS[l]}: <strong>{v.summary[l]}</strong></span>)}</div>}
            <p className="mt-2 text-text-secondary">Максимум среди открытых уязвимостей по порогам VM, как в Радаре. Одинаковые CVE объединены. Фильтры списка не меняют критичность хоста.</p>
            {v.observed_at && <p className="mt-1 text-text-secondary">Выгрузка CVE MaxPatrol: {date(v.observed_at)}</p>}
          </div>
          <details><summary className="cursor-pointer text-primary">Список уязвимостей ({v.summary.total})</summary><div className="mt-3 space-y-3">
          <div className="flex flex-wrap gap-2"><input aria-label="Поиск CVE хоста" className={`${FIELD} min-w-40 flex-1`} placeholder="Поиск по CVE" value={cve} onChange={e => { setCve(e.target.value); setVulnOffset(0) }} />
            <select aria-label="Критичность уязвимостей" className={FIELD} value={level} onChange={e => { setLevel(e.target.value); setVulnOffset(0) }}><option value="">Все уровни</option>{(['critical', 'high', 'medium', 'low'] as RiskLevel[]).map(l => <option key={l} value={l}>{LEVEL_LABELS[l]}</option>)}</select>
            <Link to={`/vm/vulns?asset_id=${assetId}`} className="self-center text-primary underline">Все находки хоста в VM</Link></div>
          {vulnerabilities.isFetching && <p role="status">Обновление списка уязвимостей…</p>}
          {!!v.items.length && <table className="w-full text-left"><thead><tr className="border-b border-grid text-text-secondary">{['CVE', 'Критичность VM', 'CVSS', 'EPSS', 'KEV'].map(h => <th key={h} className="px-2 py-2">{h}</th>)}</tr></thead><tbody>{v.items.map(row => <tr key={row.cve_id} className="border-b border-grid"><td className="px-2 py-2"><Link to={`/vm/vulns?asset_id=${assetId}&cve=${encodeURIComponent(row.cve_id)}`} className="text-primary underline">{row.cve_id}</Link></td><td className="px-2 py-2"><RiskBadge score={row.risk} level={row.level} /></td><td className="px-2 py-2">{row.cvss ?? '—'}</td><td className="px-2 py-2">{row.epss === null ? '—' : `${(row.epss * 100).toFixed(2)}%`}</td><td className="px-2 py-2">{row.kev ? 'Да' : '—'}</td></tr>)}</tbody></table>}
          {!v.total && <p className="text-text-secondary">{v.state === 'no_data' ? 'Связанных данных VM об уязвимостях нет. Наличие инвентаря ПО не означает, что проверка CVE выполнена.' : v.summary.total ? 'По фильтру ничего не найдено.' : 'Открытых уязвимостей в доступных данных VM нет.'}</p>}
          <Pager busy={vulnerabilities.isFetching} total={v.total} offset={vulnOffset} change={setVulnOffset} label="Страницы уязвимостей хоста" />
          </div></details>
        </>}
      </>}
    </section>
    <section aria-label="Сводное установленное ПО" className="space-y-3">
      <h3 className="font-semibold">Установленное ПО · KSC и VM</h3>
      {query.isPending && <Spinner />}{query.error && <ErrorState message={errorText(query.error, 'Не удалось загрузить ПО') ?? ''} onRetry={() => query.refetch()} />}
      {data && <>
        <p>Уникальных записей ПО: <strong>{data.summary.total}</strong> · KSC: {data.summary.ksc} · VM: {data.summary.vm} · Linux-пакетов: {data.summary.packages}</p>
        <details className="rounded border border-grid p-3"><summary className="cursor-pointer text-primary">Источники и актуальность ({data.sources.length})</summary><div className="mt-2 space-y-2">{data.sources.map(s => <p key={s.id}><strong>{s.label}</strong> · {date(s.collected_at)} · <span className={s.status === 'complete' ? '' : 'text-kind-2'}>{statuses[s.status] ?? s.status}{s.error && `: ${s.error}`}</span></p>)}{!data.sources.length && <p>Нет актуальных источников инвентаря ПО.</p>}</div></details>
        {data.sources.some(s => s.status !== 'complete') && <p className="text-kind-2">Часть источников не собрана или не обновлена. Сводка может быть неполной; подробности — в источниках.</p>}
        <div className="flex flex-wrap gap-2"><input aria-label="Поиск ПО хоста" className={`${FIELD} min-w-40 flex-1`} placeholder="Название, версия или издатель" value={search} onChange={e => { setSearch(e.target.value); setOffset(0) }} /><select aria-label="Источник ПО хоста" className={FIELD} value={source} onChange={e => { setSource(e.target.value); setOffset(0) }}><option value="">Все источники</option><option value="ksc">KSC</option><option value="vm">VM</option></select></div>
        <p className="text-text-secondary">Совпадающие название и версия объединены с учётом издателя. Разные версии сохранены; Linux-пакеты входят в список ПО. Одна запись может присутствовать в обоих источниках.</p>
        {query.isFetching && <p role="status">Обновление списка ПО…</p>}
        {!!data.items.length && <div className="overflow-x-auto"><table className="w-full text-left"><thead><tr className="border-b border-grid text-text-secondary">{['Название', 'Версия', 'Издатель / архитектура', 'Источники'].map(h => <th key={h} className="px-2 py-2">{h}</th>)}</tr></thead><tbody>{data.items.map((row, i) => <tr key={i} className="border-b border-grid align-top"><td className="px-2 py-2 break-words">{row.name || 'Без названия'}{row.kinds.includes('package') && <span className="mt-1 block text-text-secondary">Linux-пакет</span>}</td><td className="px-2 py-2 break-all font-mono">{row.version || 'не указана'}</td><td className="px-2 py-2 break-words">{row.publisher || '—'}{!!row.architectures.length && <span className="block text-text-secondary">{row.architectures.join(', ')}</span>}</td><td className="px-2 py-2">{row.sources.map(id => { const s = data.sources.find(x => x.id === id); return <div key={id} title={s ? `${s.label} · ${date(s.collected_at)}` : id}>{s?.label ?? id}</div> })}</td></tr>)}</tbody></table></div>}
        {!data.total && <p className="text-text-secondary">{q || source ? 'ПО по фильтру не найдено.' : 'В доступных инвентаризациях записи ПО отсутствуют.'}</p>}
        <Pager busy={query.isFetching} total={data.total} offset={offset} change={setOffset} label="Страницы ПО хоста" />
      </>}
    </section>
  </div>
}
