import { Fragment } from 'react'
import { Link } from '@/lib/router'
import type { AssetDetail, Observation } from '@/modules/assets/api/types'

const FIELDS = ['Host name', 'Name', 'CIE build', 'Infrastructure group', 'Status', 'Primary role', 'Description', 'Owner group', 'Criticality', 'Zone', 'Location', 'ESX cluster name', 'OS type', 'HW Type', 'IPs']
const OWNER_STATUS: Record<string, string> = { ambiguous: 'несколько совпадений в AD', unmatched: 'не найден в AD', empty: 'не указан' }
const SUMMARY_FIELDS = ['CIE build', 'Infrastructure group', 'Status', 'Primary role', 'Description', 'Primary owner', 'Secondary owner', 'Criticality', 'Zone']
type InventoryOwner = { raw: string; name: string; user_id: number | null; status: string }

export function InventoryFeedSummary({ asset }: { asset: AssetDetail }) {
  const feeds = asset.observations.filter(o => o.source === 'inventoryfeed' && !o.gone_at)
    .sort((a, b) => (b.seen_at ? Date.parse(b.seen_at) : 0) - (a.seen_at ? Date.parse(a.seen_at) : 0) || b.id - a.id)
    .map(o => {
      const rows = Array.isArray(o.extra.rows) ? o.extra.rows as Record<string, unknown>[] : []
      const sqlValue = (key: string) => [...new Set(rows.map(row => String(row[key] ?? '').trim()).filter(Boolean))].join('; ')
      return { fields: { 'CIE build': sqlValue('CIEbuild'), 'Primary role': sqlValue('PrimaryRole'), ...(o.extra.fields as Record<string, unknown> ?? {}) } as Record<string, unknown>,
        owners: (o.extra.owners ?? {}) as Record<string, InventoryOwner> }
    })
  if (!feeds.length) return null
  return <>{SUMMARY_FIELDS.map(key => {
    const source = feeds.find(feed => feed.fields[key] != null && String(feed.fields[key]).trim() !== '')
    const owner = source?.owners[key]
    const value = key === 'Criticality' ? asset.criticality : source?.fields[key]
    return <Fragment key={key}>
      <dt className="self-start text-text-secondary">{key}</dt>
      <dd className="col-span-2 break-words whitespace-pre-wrap text-text">
        {owner?.user_id ? <Link className="text-primary hover:underline" to={`/assets/users?user=${owner.user_id}`}>{owner.name || owner.raw} (AD)</Link> : String(value ?? '') || '—'}
        {owner && !owner.user_id && owner.status !== 'empty' && <span className="ml-2 text-xs text-text-secondary">{OWNER_STATUS[owner.status]}</span>}
      </dd>
    </Fragment>
  })}</>
}

export function InventoryXlsxDetails({ observation: o }: { observation: Observation }) {
  const fields = (o.extra.fields ?? {}) as Record<string, unknown>
  const owners = (o.extra.owners ?? {}) as Record<string, { raw: string; name: string; user_id: number | null; status: string }>
  const os = o.extra.os_comparison as { inventory: string; current: string; status: string } | undefined
  return <details className="mt-3 rounded border border-grid p-3 text-xs text-text-secondary">
    <summary className="cursor-pointer text-primary">InventoryFeed{ o.gone_at ? ' · отвязано' : '' }</summary>
    <p className="mt-2 break-words">{String(o.extra.filename ?? '')} · лист {String(o.extra.sheet ?? '')} · строка {String(o.extra.row ?? '')} · загружено {o.seen_at ? new Date(o.seen_at).toLocaleString('ru-RU') : '—'}</p>
    <dl className="mt-2 grid gap-x-6 gap-y-1 sm:grid-cols-2">{FIELDS.map(key => <div className="break-words" key={key}><dt className="inline font-semibold">{key}: </dt><dd className="inline">{String(fields[key] ?? '—') || '—'}</dd></div>)}</dl>
    <div className="mt-3">{['Primary owner', 'Secondary owner'].map(role => { const owner = owners[role]; return <p key={role} className="break-words"><strong>{role}: </strong>{owner?.raw || '—'}{owner?.user_id ? <> · <Link className="text-primary" to={`/assets/users?user=${owner.user_id}`}>{owner.name} (AD)</Link></> : <> · {OWNER_STATUS[owner?.status ?? 'empty']}</>}</p> })}</div>
    <p className="mt-2">Критичность хоста: {String(o.extra.criticality_current || 'не задана')} · {o.extra.criticality_source === 'manual' ? 'задана вручную' : o.extra.criticality_source === 'inventoryfeed_xlsx' ? 'заполнена из XLSX' : 'не задана'}</p>
    {os && <p className="mt-2">Сравнение ОС: {os.status === 'matches' ? 'совпадает' : os.status === 'different' ? 'отличается' : 'недостаточно данных'} · XLSX: {os.inventory || '—'} · хост: {os.current || '—'}</p>}
    <p className="mt-1">Zone и Location относятся к этому хосту. ESX cluster name — справочная информация.</p>
  </details>
}
