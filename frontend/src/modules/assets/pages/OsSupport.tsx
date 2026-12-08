import { useState } from 'react'
import { Button } from '@/components/ui/Button'
import { useVerifyOsSupport } from '@/modules/assets/api/queries'
import { OS_SUPPORT_LABELS, OS_VERSION_MISSING_LABEL, SOURCE_LABELS, type AssetDetail } from '@/modules/assets/api/types'

const formatDay = (iso: string) => iso.slice(0, 10).split('-').reverse().join('.')

export function OsSupport({ asset, write }: { asset: AssetDetail; write: boolean }) {
  const info = asset.os_lifecycle
  const save = useVerifyOsSupport(asset.id)
  const [edit, setEdit] = useState(false)
  const [decision, setDecision] = useState('')
  const [until, setUntil] = useState('')
  if (!info) return null
  const paid = info.extension === 'entitlement'
  const hasRelease = !!info.cycle && !!info.product
  return <>
    <dt className="self-start text-text-secondary">Поддержка ОС</dt>
    <dd className="col-span-2 space-y-1">
      <p className={info.status === 'eol' ? 'font-semibold text-risk-critical' : info.status === 'ending' || info.status === 'limited' ? 'text-risk-medium' : 'text-text'}>
        {OS_SUPPORT_LABELS[info.status]}
        {info.risk_floor != null && ` · риск хоста ${info.risk_score ?? `≥ ${info.risk_floor}`} (Critical)`}
      </p>
      {info.inventory && ((info.inventory.label !== asset.reported_os?.label) || (info.inventory.source !== asset.reported_os?.source)) &&
        <p>Выпуск для проверки · {info.inventory.label} ({SOURCE_LABELS[info.inventory.source]})</p>}
      {info.standard_until && <p>Обычная поддержка до {formatDay(info.limited_after ?? info.standard_until)}</p>}
      {info.limited_after && info.standard_until && <p>Общедоступные исправления до {formatDay(info.standard_until)}</p>}
      {info.extended_until && <p>{paid ? 'Программа расширенной поддержки' : 'Ограниченная поддержка'} до {formatDay(info.extended_until)}</p>}
      {info.status === 'unknown' && <p className="text-text-secondary">{!hasRelease && !(info.inventory ?? asset.reported_os)
        ? `${OS_VERSION_MISSING_LABEL}. Проверьте сведения в VM, AD или InventoryFeed.`
        : !hasRelease
        ? 'Нужны точный выпуск ОС и соответствующая запись в справочнике.'
        : info.in_current_catalog === false ? 'В последней публикации источника этого выпуска больше нет. Показаны последние известные даты.'
        : info.scope_unverified ? 'Уточните вариант поставки Astra Linux. Опубликованный календарь относится к сертифицированной заводской партии.'
        : paid ? 'Для этого периода требуется действующая подтверждённая подписка.' : 'Источник пока не опубликовал достаточных сведений о сроке поддержки.'}</p>}
      {info.source_note && <p className="text-text-secondary">{info.source_note}</p>}
      {info.source_url && <p><a className="text-primary underline" href={info.source_url} target="_blank" rel="noreferrer">Календарь поддержки</a>
        {info.source_checked_at && <span className="text-text-secondary"> · проверен {formatDay(info.source_checked_at)}</span>}</p>}
      {paid && <>
        <p>Подписка на этот выпуск {info.confirmed === false ? 'отсутствует' : info.confirmed && info.covered_until ? `подтверждена до ${formatDay(info.covered_until)}` : 'не проверена'}</p>
        {write && !edit && <Button variant="ghost" onClick={() => { setDecision(info.confirmed == null ? '' : String(info.confirmed)); setUntil(info.covered_until ?? ''); setEdit(true) }}>Указать подписку</Button>}
        {write && edit && <div className="flex flex-wrap items-end gap-2">
          <label>Подписка <select value={decision} onChange={(e) => setDecision(e.target.value)} className="rounded border border-grid bg-surface px-2 py-1">
            <option value="">Не проверена</option><option value="true">Подтверждена</option><option value="false">Отсутствует</option>
          </select></label>
          {decision === 'true' && <label>Действует по <input type="date" value={until} max={info.extended_until ?? undefined} onChange={(e) => setUntil(e.target.value)} className="rounded border border-grid bg-surface px-2 py-1" /></label>}
          <Button variant="primary" loading={save.isPending} disabled={!hasRelease || decision === 'true' && (!until || !!info.extended_until && until > info.extended_until)} onClick={() => {
            if (info.product && info.cycle) save.mutate({ product: info.product, cycle: info.cycle,
              confirmed: decision === '' ? null : decision === 'true', covered_until: decision === 'true' ? until : null }, { onSuccess: () => setEdit(false) })
          }}>Сохранить</Button>
          <Button variant="ghost" onClick={() => setEdit(false)}>Отмена</Button>
          {save.error && <p role="alert" className="text-risk-high">{save.error.message}</p>}
        </div>}
      </>}
    </dd>
  </>
}
