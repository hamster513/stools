import { Link } from '@/lib/router'
import type { Observation } from '@/modules/assets/api/types'

const FIELDS = ['Host name', 'Name', 'CIE build', 'Infrastructure group', 'Status', 'Primary role', 'Description', 'Owner group', 'Criticality', 'Zone', 'Location', 'ESX cluster name', 'OS type', 'HW Type', 'IPs']
const OWNER_STATUS: Record<string, string> = { ambiguous: 'несколько совпадений в AD', unmatched: 'не найден в AD', empty: 'не указан' }
export function InventoryXlsxDetails({ observation: o }: { observation: Observation }) {
  const fields = (o.extra.fields ?? {}) as Record<string, unknown>
  const owners = (o.extra.owners ?? {}) as Record<string, { raw: string; name: string; user_id: number | null; status: string }>
  const os = o.extra.os_comparison as { inventory: string; current: string; status: string } | undefined
  return <details className="mt-3 rounded border border-grid p-3 text-xs text-text-secondary">
    <summary className="cursor-pointer text-primary">Данные InventoryFeed · XLSX{ o.gone_at ? ' · отвязано' : '' }</summary>
    <p className="mt-2 break-words">{String(o.extra.filename ?? '')} · лист {String(o.extra.sheet ?? '')} · строка {String(o.extra.row ?? '')} · загружено {o.seen_at ? new Date(o.seen_at).toLocaleString('ru-RU') : '—'}</p>
    <dl className="mt-2 grid gap-x-6 gap-y-1 sm:grid-cols-2">{FIELDS.map(key => <div className="break-words" key={key}><dt className="inline font-semibold">{key}: </dt><dd className="inline">{String(fields[key] ?? '—') || '—'}</dd></div>)}</dl>
    <div className="mt-3">{['Primary owner', 'Secondary owner'].map(role => { const owner = owners[role]; return <p key={role} className="break-words"><strong>{role}: </strong>{owner?.raw || '—'}{owner?.user_id ? <> · <Link className="text-primary" to={`/assets/users?user=${owner.user_id}`}>{owner.name} (AD)</Link></> : <> · {OWNER_STATUS[owner?.status ?? 'empty']}</>}</p> })}</div>
    <p className="mt-2">Критичность хоста: {String(o.extra.criticality_current || 'не задана')} · {o.extra.criticality_source === 'manual' ? 'задана вручную' : o.extra.criticality_source === 'inventoryfeed_xlsx' ? 'заполнена из XLSX' : 'не задана'}</p>
    {os && <p className="mt-2">Сравнение ОС: {os.status === 'matches' ? 'совпадает' : os.status === 'different' ? 'отличается' : 'недостаточно данных'} · XLSX: {os.inventory || '—'} · хост: {os.current || '—'}</p>}
    <p className="mt-1">Zone и Location относятся к этому хосту. ESX cluster name — справочная информация.</p>
  </details>
}
