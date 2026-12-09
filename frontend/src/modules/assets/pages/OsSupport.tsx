import { useState } from 'react'
import { Button } from '@/components/ui/Button'
import { useVerifyOsSupport } from '@/modules/assets/api/queries'
import { OS_SUPPORT_LABELS, SOURCE_LABELS, type AssetDetail } from '@/modules/assets/api/types'

const PROGRAMS: Record<string, string> = { eus: 'EUS', enhanced_eus: 'Enhanced EUS', e4s: 'E4S / SAP', elcp: 'ELCP', els: 'ELS', ll: 'Long-Life (LL)' }

const formatDay = (iso: string) => iso.slice(0, 10).split('-').reverse().join('.')

export function OsSupport({ asset, write }: { asset: AssetDetail; write: boolean }) {
  const info = asset.os_lifecycle
  const save = useVerifyOsSupport(asset.id)
  const [edit, setEdit] = useState(false)
  const [decision, setDecision] = useState('')
  const [until, setUntil] = useState('')
  const [program, setProgram] = useState('')
  if (!info) return null
  const paid = info.extension === 'entitlement'
  const options = info.support_options ?? {}
  const hasOptions = Object.keys(options).length > 0
  const programLimit = hasOptions ? options[program]?.until : info.extended_until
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
      {info.extended_until && !hasOptions && <p>{paid ? 'Программа расширенной поддержки' : 'Ограниченная поддержка'} до {formatDay(info.extended_until)}</p>}
      {info.reason && <p className="text-text-secondary">{info.reason}</p>}
      {info.catalog_error && <p className="text-risk-medium">Последнее обновление справочника: {info.catalog_error} Используются последние успешно полученные данные, если они есть.</p>}
      {hasOptions && <div className="space-y-1" aria-label="Программы поддержки выпуска">
        {Object.entries(options).map(([key, option]) => <p key={key} className="text-text-secondary">
          <a href={option.source_url} target="_blank" rel="noreferrer" className="text-primary underline">{PROGRAMS[key] ?? key}</a>
          {option.until ? ` · до ${formatDay(option.until)}` : ' · срок по договору'}
        </p>)}
      </div>}
      {info.source_note && <p className="text-text-secondary">{info.source_note}</p>}
      {info.source_url && <p><a className="text-primary underline" href={info.source_url} target="_blank" rel="noreferrer">Календарь поддержки</a>
        {info.source_checked_at && <span className="text-text-secondary"> · проверен {formatDay(info.source_checked_at)}</span>}</p>}
      {paid && <>
        <p>Подписка{info.program ? ` ${PROGRAMS[info.program] ?? info.program}` : ' на этот выпуск'} {info.confirmed === false ? 'отсутствует' : info.confirmed && info.covered_until ? `подтверждена до ${formatDay(info.covered_until)}` : 'не проверена'}</p>
        {write && !edit && <Button variant="ghost" onClick={() => { setDecision(info.confirmed == null ? '' : String(info.confirmed)); setUntil(info.covered_until ?? ''); setProgram(info.program ?? ''); setEdit(true) }}>Указать подписку</Button>}
        {write && edit && <div className="flex flex-wrap items-end gap-2">
          <label>Подписка <select aria-label="Подписка" value={decision} onChange={(e) => setDecision(e.target.value)} className="rounded border border-grid bg-surface px-2 py-1">
            <option value="">Не проверена</option><option value="true">Подтверждена</option><option value="false">Отсутствует</option>
          </select></label>
          {decision === 'true' && hasOptions && <label>Программа <select aria-label="Программа" value={program} onChange={(e) => setProgram(e.target.value)} className="rounded border border-grid bg-surface px-2 py-1">
            <option value="">Выберите программу</option>
            {Object.keys(options).map((key) => <option key={key} value={key}>{PROGRAMS[key] ?? key}</option>)}
          </select></label>}
          {decision === 'true' && <label>Действует по <input type="date" value={until} max={programLimit ?? undefined} onChange={(e) => setUntil(e.target.value)} className="rounded border border-grid bg-surface px-2 py-1" /></label>}
          <Button variant="primary" loading={save.isPending} disabled={!hasRelease || decision === 'true' && (!until || hasOptions && !options[program] || !!programLimit && until > programLimit)} onClick={() => {
            if (info.product && info.cycle) save.mutate({ product: info.product, cycle: info.cycle,
              confirmed: decision === '' ? null : decision === 'true', covered_until: decision === 'true' ? until : null, program: decision === 'true' && hasOptions ? program : null }, { onSuccess: () => setEdit(false) })
          }}>Сохранить</Button>
          <Button variant="ghost" onClick={() => setEdit(false)}>Отмена</Button>
          {save.error && <p role="alert" className="text-risk-high">{save.error.message}</p>}
        </div>}
      </>}
    </dd>
  </>
}
