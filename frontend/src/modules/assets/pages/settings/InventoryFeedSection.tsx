import { InventoryXlsxUpload } from './InventoryXlsxUpload'
import { Fragment, useEffect, useState } from 'react'
import { useQueryClient } from '@tanstack/react-query'
import { Plus } from 'lucide-react'
import { Button } from '@/components/ui/Button'
import { ErrorState } from '@/components/ui/ErrorState'
import { Spinner } from '@/components/ui/Spinner'
import { useCan } from '@/lib/can'
import { Link } from '@/lib/router'
import { Field, FIELD, Section } from '@/platform/collector/ui'
import { scheduleText } from '@/platform/settings/scheduleText'
import { ColGroup, ResizableHeader } from '@/platform/table/ResizableHeader'
import { useColumnWidths, type ColumnDef } from '@/platform/table/useColumnWidths'
import { useJob } from '@/modules/assets/api/queries'
import { FEED_COLUMNS, useCheckInventoryFeed, useDeleteInventoryFeed, useInventoryFeeds, usePreviewInventoryFeed,
  useRunInventoryFeed, useSaveInventoryFeed, type Feed, type FeedIn, type FeedRow } from '@/modules/assets/api/inventoryfeed'

const EMPTY: FeedIn = { title: 'InventoryFeed', host: '', port: 10400, database: 'InventoryFeed', realm: '', username: '', password: '', kdc: '', verify_tls: true, enabled: true, host_prefixes: [] }
const COLUMNS: ColumnDef[] = [
  { key: 'name', label: 'Подключение', width: 230, flex: true },
  { key: 'seen', label: 'Последний импорт', width: 150 },
  { key: 'schedule', label: 'Расписание', width: 180 },
  { key: 'actions', label: 'Действия', width: 260, resizable: false },
]
const when = (value: string | null) => value ? new Date(value).toLocaleString('ru-RU') : '—'

function FeedForm({ feed, onDone }: { feed: Feed | null; onDone: (saved?: boolean) => void }) {
  const [form, setForm] = useState<FeedIn>(feed ? { ...feed, password: '' } : EMPTY)
  const save = useSaveInventoryFeed()
  const [prefixText, setPrefixText] = useState(feed?.host_prefixes.join(', ') ?? '')
  const [prefixError, setPrefixError] = useState('')
  const submit = () => {
    const host_prefixes = [...new Set(prefixText.split(/[,\r\n]+/).map(value => value.trim()).filter(Boolean))]
    if (!host_prefixes.length || host_prefixes.length > 128 || host_prefixes.some(value => !/^[A-Za-z0-9][A-Za-z0-9-]{0,62}$/.test(value))) {
      setPrefixError('Укажите от 1 до 128 префиксов: латинские буквы, цифры и дефис, до 63 символов. Первый символ — буква или цифра. Без % и _.')
      return
    }
    setPrefixError('')
    save.mutate({ id: feed?.id, body: { ...form, host_prefixes } }, { onSuccess: () => onDone(true) })
  }
  const text = (key: 'title' | 'host' | 'database' | 'realm' | 'username' | 'password' | 'kdc', label: string, hint?: string) => (
    <Field label={label} hint={hint}><input aria-label={label} className={FIELD} value={form[key]} spellCheck={false}
      type={key === 'password' ? 'password' : 'text'} autoComplete={key === 'password' ? 'new-password' : 'off'}
      onChange={e => setForm(f => ({ ...f, [key]: e.target.value }))} /></Field>
  )
  return <form className="mb-3 rounded border border-grid p-4" onSubmit={e => { e.preventDefault(); submit() }}>
    <div className="mb-3 text-sm font-semibold text-text">{feed ? 'Настройки InventoryFeed' : 'Новое подключение InventoryFeed'}</div>
    <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
      {text('title', 'Название')}{text('host', 'SQL-сервер (FQDN)', 'Полное имя сервера в DNS, например inventoryfeeddb.example.local')}
      <Field label="Порт"><input aria-label="Порт" className={FIELD} type="number" min={1} max={65535} value={Number.isNaN(form.port) ? '' : form.port} onChange={e => setForm(f => ({ ...f, port: e.target.value ? Number(e.target.value) : NaN }))} /></Field>
      {text('database', 'База данных')}{text('realm', 'Домен Kerberos (realm)', 'Например EXAMPLE.LOCAL')}
      {text('username', 'Доменная учётная запись', 'user@example.local с правом SELECT на представление')}
      {text('password', 'Пароль', feed?.password_set ? 'Сохранён; пусто — оставить. При смене адреса или учётки введите заново.' : 'Хранится зашифрованным')}
      {text('kdc', 'Контроллер домена (KDC)', 'Необязательно: по умолчанию поиск через DNS')}
      <div className="sm:col-span-2 lg:col-span-3">
        <Field label="Префиксы хостов" hint="Обязательно: от 1 до 128 префиксов HostName или Name, через запятую или с новой строки. Например srv-, app-. Без % и _. Регистр сохраняется.">
          <textarea aria-label="Префиксы хостов" aria-required="true" aria-invalid={!!prefixError} aria-describedby={prefixError ? 'inventoryfeed-prefix-error' : undefined}
            className={FIELD} rows={2} value={prefixText} spellCheck={false}
            onChange={e => { setPrefixText(e.target.value); setPrefixError(''); save.reset() }} />
        </Field>
        {prefixError && <p id="inventoryfeed-prefix-error" role="alert" className="mt-1 text-xs text-danger">{prefixError}</p>}
      </div>
    </div>
    <div className="my-3 flex flex-wrap gap-4 text-xs text-text">
      <label className="flex items-center gap-2"><input type="checkbox" checked={form.verify_tls} onChange={e => setForm(f => ({ ...f, verify_tls: e.target.checked }))} />Проверять TLS-сертификат SQL-сервера</label>
      <label className="flex items-center gap-2"><input type="checkbox" checked={form.enabled} onChange={e => setForm(f => ({ ...f, enabled: e.target.checked }))} />Подключение включено</label>
    </div>
    {save.isError && <p role="alert" className="my-2 text-xs text-danger">{save.error.message}</p>}
    <div className="flex gap-2"><Button type="submit" loading={save.isPending}>Сохранить</Button><Button type="button" variant="ghost" onClick={() => onDone()}>Отмена</Button></div>
  </form>
}

function FeedActions({ feed, admin, onEdit, onPreview }: { feed: Feed; admin: boolean; onEdit: () => void; onPreview: (value: { rows: FeedRow[]; truncated: boolean }) => void }) {
  const qc = useQueryClient(), check = useCheckInventoryFeed(feed.id), preview = usePreviewInventoryFeed(feed.id)
  const run = useRunInventoryFeed(feed.id), remove = useDeleteInventoryFeed()
  const [jobId, setJobId] = useState<number | null>(null)
  const job = useJob(jobId), state = job.data?.status
  useEffect(() => {
    if (state && state !== 'running') {
      for (const key of ['assets-inventoryfeed', 'assets-list', 'assets-asset', 'assets-overview', 'assets-jobs']) qc.invalidateQueries({ queryKey: [key] })
    }
  }, [state, qc])
  const running = run.isPending || state === 'running' || (jobId !== null && !job.data)
  const error = check.error || preview.error || run.error || remove.error
  return <div className="flex flex-col items-end gap-1">
    <div className="flex flex-wrap justify-end gap-1">
      {admin && <><Button variant="ghost" onClick={onEdit}>Изменить</Button>
        <Button variant="ghost" loading={check.isPending} onClick={() => check.mutate()}>Проверить</Button>
        <Button variant="ghost" loading={preview.isPending} onClick={() => preview.mutate(undefined, { onSuccess: onPreview })}>Предпросмотр</Button></>}
      <Button variant="ghost" loading={running} disabled={running || !feed.enabled} onClick={() => run.mutate(undefined, { onSuccess: value => setJobId(value.job_id) })}>Импортировать</Button>
      {admin && <Button variant="ghost" loading={remove.isPending} onClick={() => { if (window.confirm('Удалить подключение InventoryFeed? Уже импортированные данные останутся в активах.')) remove.mutate(feed.id) }}>Удалить</Button>}
    </div>
    {check.data && <p role="status" className="text-xs text-text-secondary">Kerberos и SELECT: успешно{!check.data.has_rows && ' · выборка пуста'}</p>}
    {error && <p role="alert" className="text-xs text-danger">{error.message}</p>}
    {job.data && <Link className="text-xs text-primary" to="/assets/jobs">Задача #{job.data.id}: {job.data.error || job.data.message || state}</Link>}
  </div>
}

export function InventoryFeedSection() {
  const { admin, write } = useCan(), feeds = useInventoryFeeds()
  const [editing, setEditing] = useState<Feed | null | undefined>()
  const [revision, setRevision] = useState(0)
  const [previewed, setPreviewed] = useState<{ id: number; rows: FeedRow[]; truncated: boolean } | null>(null)
  const cols = useColumnWidths('assets-inventoryfeed-columns', write ? COLUMNS : COLUMNS.slice(0, -1))
  return <Section id="inventoryfeed" title="InventoryFeed (MSSQL и XLSX)" about="Доменная авторизация Kerberos. Читаем dbo.vi_ServersForITSecFeed: роли PROD, DR, DEV, Test, UAT, CIEbuild кроме N/A и согласованные префиксы HostName/Name. Сопоставляем хосты по HostName; остальные поля сохраняем в карточке источника.">
    <p className="mb-3 text-xs text-text-secondary">Для подключения нужны DNS и доступ к контроллеру домена, точное время, SPN MSSQLSvc/полное-имя-сервера:порт и право SELECT. Учётные данные вводятся здесь; проверка и предпросмотр активы не изменяют.</p>
    {feeds.isLoading && <Spinner />}{feeds.isError && <ErrorState message={feeds.error.message} onRetry={() => feeds.refetch()} />}
    {admin && editing !== undefined && <FeedForm key={editing?.id ?? 'new'} feed={editing} onDone={saved => { setEditing(undefined); if (saved) { setRevision(n => n + 1); setPreviewed(null) } }} />}
    {!!feeds.data?.length && <div className="mb-3 overflow-x-auto"><table className="w-full text-xs" style={cols.tableStyle}><ColGroup cols={cols} />
      <thead className="text-text-secondary"><tr><ResizableHeader cols={cols} className="py-1.5 pr-3" /></tr></thead>
      <tbody>{feeds.data.map(feed => <Fragment key={feed.id}><tr className="border-t border-grid align-top">
        <td className="py-2 pr-3 text-text">{feed.title || feed.host}{!feed.enabled && ' · выключено'}<div className="break-all text-text-secondary">{feed.host}:{feed.port} / {feed.database}<br />{feed.username}</div></td>
        <td className="py-2 pr-3 text-text-secondary">{when(feed.last_run_at)}</td>
        <td className="py-2 pr-3"><Link className="text-primary" to="/settings/schedules?module=assets">{scheduleText(feed.schedule)}</Link></td>
        {write && <td className="py-2"><FeedActions key={revision} feed={feed} admin={admin} onEdit={() => setEditing(feed)} onPreview={value => setPreviewed({ id: feed.id, ...value })} /></td>}
      </tr>
      {previewed?.id === feed.id && <tr><td colSpan={COLUMNS.length} className="pb-3">
        <details open className="rounded border border-grid p-3 text-xs text-text-secondary"><summary className="cursor-pointer">Предпросмотр: {previewed.rows.length}{previewed.truncated ? '+' : ''} строк</summary>
          <div className="mt-2 max-h-64 overflow-auto"><table className="w-full min-w-[700px] text-left"><thead><tr>{FEED_COLUMNS.map(key => <th className="px-2 py-1" key={key}>{key}</th>)}</tr></thead>
            <tbody>{previewed.rows.map((row, i) => <tr className="border-t border-grid" key={i}>{FEED_COLUMNS.map(key => <td className="px-2 py-1 break-words" key={key}>{row[key] || '—'}</td>)}</tr>)}</tbody></table></div>
          {!previewed.rows.length && <p>Под фильтры запроса не попало ни одной строки.</p>}
        </details>
      </td></tr>}
      </Fragment>)}</tbody></table></div>}
    {feeds.data?.length === 0 && <p className="mb-3 text-xs text-text-secondary">Подключения ещё не настроены.</p>}
    {admin && <Button variant="ghost" onClick={() => setEditing(null)}><Plus className="size-3.5" />Добавить подключение</Button>}
    {write && <InventoryXlsxUpload />}
  </Section>
}
