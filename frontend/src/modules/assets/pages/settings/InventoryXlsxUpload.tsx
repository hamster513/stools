import { useEffect, useState } from 'react'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import { api } from '@/api/client'
import { Button } from '@/components/ui/Button'
import { Link } from '@/lib/router'
import { FIELD } from '@/platform/collector/ui'
import { useCancelJob, useJob } from '@/modules/assets/api/queries'

const ACTIONS: Record<string, string> = { matched: 'Обновить', new: 'Создать', skipped: 'Пропустить: Status не on', ambiguous: 'Неоднозначный хост', error: 'Ошибка строки', duplicate: 'Повтор строки' }
const OWNERS: Record<string, string> = { matched: 'найден в AD', ambiguous: 'несколько пользователей AD', unmatched: 'не найден в AD', empty: 'не указан' }
type Owner = { raw: string; user_id: number | null; name: string; status: string }
type Preview = { digest: string; sheet: string; total: number; filtered: number; offset: number; warnings: string[]; counts: Record<string, number>; owner_counts: Record<string, number>; rows: { row: number; host: string; status: string; action: string; asset_id: number | null; error: string; owners: Record<string, Owner>; criticality: string }[] }

export function InventoryXlsxUpload() {
  const [file, setFile] = useState<File | null>(null)
  const [localError, setLocalError] = useState('')
  const [filter, setFilter] = useState('')
  const [jobId, setJobId] = useState<number | null>(null)
  const qc = useQueryClient(), job = useJob(jobId), cancel = useCancelJob()
  const preview = useMutation({ mutationFn: ({ offset = 0, state = '' }: { offset?: number; state?: string }) => {
    const form = new FormData(); form.append('file', file!)
    return api.postForm<Preview>(`/api/assets/inventory-xlsx/preview?offset=${offset}&state=${state}`, form)
  } })
  const upload = useMutation({ mutationFn: () => {
    const form = new FormData(); form.append('file', file!); form.append('digest', preview.data!.digest)
    return api.postForm<{ job_id: number }>('/api/assets/inventory-xlsx/import', form)
  }, onSuccess: value => setJobId(value.job_id) })
  const state = job.data?.status
  useEffect(() => {
    if (state && state !== 'running') {
      for (const key of ['assets-list', 'assets-asset', 'assets-overview', 'assets-jobs']) qc.invalidateQueries({ queryKey: [key] })
    }
  }, [state, qc])
  const busy = preview.isPending || upload.isPending || (jobId !== null && (!job.data || state === 'running'))
  const data = preview.data
  const error = localError || preview.error?.message || upload.error?.message || job.error?.message || cancel.error?.message
  return <div className="mt-5 border-t border-grid pt-4">
    <h3 className="mb-2 text-sm font-semibold text-text">Офлайн-загрузка из XLSX</h3>
    <p className="mb-3 text-xs text-text-secondary">Обогащает найденные хосты при любом Status. Новые создаются только при Status = on. Ручная критичность сохраняется, пустая заполняется из XLSX. Пустые ячейки и отсутствующие в файле хосты не удаляют сохранённые данные. SQL-подключение и его фильтры здесь не используются.</p>
    <label className="block text-xs text-text-secondary">Файл инвентаря (.xlsx, до 10 МБ, 20 000 строк)
      <input type="file" accept=".xlsx" disabled={busy} className={`${FIELD} mt-1`} aria-label="Файл инвентаря XLSX" onChange={event => {
        const value = event.target.files?.[0] ?? null
        setLocalError(''); setFile(null); preview.reset(); upload.reset(); setJobId(null); setFilter('')
        if (value && (!value.name.toLowerCase().endsWith('.xlsx') || value.size > 10 * 1024 * 1024)) setLocalError('Выберите XLSX размером до 10 МБ')
        else setFile(value)
      }} />
    </label>
    <div className="my-3 flex flex-wrap gap-2">
      <Button disabled={!file || busy} loading={preview.isPending} onClick={() => preview.mutate({ state: filter })}>Предпросмотр XLSX</Button>
      {data && <Button disabled={busy || !!jobId || !(data.counts.new || data.counts.matched)} loading={upload.isPending} onClick={() => upload.mutate()}>Импортировать { (data.counts.new ?? 0) + (data.counts.matched ?? 0) } хостов</Button>}
    </div>
    {error && <p role="alert" className="my-2 text-xs text-danger">{error}</p>}
    {data && <div className="rounded border border-grid p-3 text-xs text-text-secondary">
      <p className="mb-2 text-text">Лист {data.sheet}: {data.total} строк. При импорте совпадения будут проверены повторно.</p>
      <div className="mb-2 flex flex-wrap gap-x-4 gap-y-1">{Object.entries(ACTIONS).map(([key, title]) => <span key={key}>{title}: <strong>{data.counts[key] ?? 0}</strong></span>)}</div>
      <p className="mb-2">Владельцы: найдено в AD {data.owner_counts.matched ?? 0}; не найдено {data.owner_counts.unmatched ?? 0}; неоднозначно {data.owner_counts.ambiguous ?? 0}.</p>
      {data.warnings.map(value => <p key={value} className="mb-1">{value}</p>)}
      <label className="mt-2 flex items-center gap-2">Строки
        <select aria-label="Результат сопоставления XLSX" className={FIELD} value={filter} disabled={busy} onChange={event => { setFilter(event.target.value); preview.mutate({ state: event.target.value }) }}>
          <option value="">Все</option>{Object.entries(ACTIONS).map(([key, title]) => <option key={key} value={key}>{title}</option>)}
        </select>
      </label>
      <div className="my-3 max-h-80 overflow-auto"><table className="w-full min-w-[700px] text-left"><thead><tr>{['Строка', 'Хост', 'Status', 'Действие', 'Владельцы AD'].map(title => <th key={title} className="px-2 py-1">{title}</th>)}</tr></thead>
        <tbody>{data.rows.map(row => <tr key={row.row} className="border-t border-grid align-top">
          <td className="px-2 py-2">{row.row}</td><td className="px-2 py-2 break-words">{row.asset_id ? <Link className="text-primary" to={`/assets/list?asset=${row.asset_id}`}>{row.host}</Link> : row.host}</td>
          <td className="px-2 py-2">{row.status || '—'}</td><td className="px-2 py-2">{ACTIONS[row.action]}{row.error && <div className="text-danger">{row.error}</div>}</td>
          <td className="px-2 py-2">{Object.entries(row.owners).map(([role, owner]) => <div key={role}>{role === 'Primary owner' ? 'Основной' : 'Резервный'}: {owner.user_id ? <Link className="text-primary" to={`/assets/users?user=${owner.user_id}`}>{owner.name}</Link> : owner.raw || '—'} · {OWNERS[owner.status]}</div>)}</td>
        </tr>)}</tbody>
      </table></div>
      <div className="flex items-center gap-3"><Button variant="ghost" disabled={busy || !data.offset} onClick={() => preview.mutate({ offset: data.offset - 100, state: filter })}>Назад</Button><span>{data.filtered ? data.offset + 1 : 0}–{Math.min(data.offset + 100, data.filtered)} из {data.filtered}</span><Button variant="ghost" disabled={busy || data.offset + 100 >= data.filtered} onClick={() => preview.mutate({ offset: data.offset + 100, state: filter })}>Далее</Button></div>
    </div>}
    {job.data && <div className="mt-3 text-xs" role="status"><Link className="text-primary" to="/assets/jobs">Задача #{job.data.id}: {job.data.message || state}</Link>
      {state === 'running' && <><progress aria-label="Прогресс импорта XLSX" className="mx-3" max={100} value={job.data.progress ?? 0} /><Button variant="ghost" loading={cancel.isPending} onClick={() => cancel.mutate(jobId!)}>Отменить импорт</Button></>}
      {state === 'cancelled' && <p>Импорт отменён. Изменения не сохранены.</p>}{job.data.error && <p className="text-danger">{job.data.error}</p>}
    </div>}
  </div>
}
