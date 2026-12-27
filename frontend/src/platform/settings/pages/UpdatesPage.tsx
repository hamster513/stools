import { useState } from 'react'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { CloudDownload, Save } from 'lucide-react'
import { api } from '@/api/client'
import { Button } from '@/components/ui/Button'
import { ErrorState } from '@/components/ui/ErrorState'
import { Field, FIELD } from '@/components/ui/Field'
import { FullPageSpinner } from '@/components/ui/Spinner'
import { Link } from '@/lib/router'

type Mode = 'direct' | 'server' | 'files'
type Form = { mode: Mode; url: string; ca_pem: string; public_key: string; use_proxy: boolean }
type Version = { sha256?: string; created_at?: string; size?: number }
type Check = {
  version: number; sequence: number; created_at: string; key_expires_at: string | null
  datasets: Record<string, Version & { state: string }>
}
type View = Form & {
  token_set: boolean; applied: Record<string, Version & { applied_at: string }>
  info?: Check | null
}
const labels: Record<string, string> = {
  nvd: 'NVD / CVE', ghsa: 'GitHub Advisory Database', epss: 'EPSS', kev: 'CISA KEV', exploitdb: 'ExploitDB',
  msf: 'Metasploit', attack: 'CVE ↔ ATT&CK', mitre: 'MITRE ATT&CK', trivy: 'Trivy', oval: 'OVAL',
  'os-lifecycle': 'Поддержка ОС', news: 'Новости ИБ', trends: 'Трендовые уязвимости', sigma: 'Sigma', elastic: 'Elastic',
}
const path = '/api/settings/updates'
const queryKey = ['settings-updates']
const date = (value?: string | null) => value ? new Date(value).toLocaleString('ru-RU') : '—'
const size = (n?: number) => n ? (n / 1048576).toLocaleString('ru-RU', { maximumFractionDigits: 2 }) + ' МБ' : '—'

export function UpdatesPage() {
  const view = useQuery({ queryKey, queryFn: () => api.get<View>(path) })
  if (view.isError) return <div className="p-6"><ErrorState message={view.error.message} onRetry={() => view.refetch()} /></div>
  if (!view.data) return <FullPageSpinner />
  return <Editor saved={view.data} />
}

function Editor({ saved }: { saved: View }) {
  const cache = useQueryClient()
  const [form, set] = useState<Form>(saved)
  const [token, setToken] = useState('')
  const [check, setCheck] = useState<Check | null>(saved.info ?? null)
  const [busy, setBusy] = useState<'test' | 'save' | null>(null)
  const [status, setStatus] = useState('')
  const [error, setError] = useState('')
  const server = form.mode === 'server'
  const reuse = saved.token_set && form.url.trim() === saved.url && form.ca_pem.trim() === saved.ca_pem
  function patch(change: Partial<Form>) {
    set(prev => ({ ...prev, ...change }))
    setError('')
    setStatus('')
    setCheck(null)
  }
  async function submit(test: boolean) {
    setBusy(test ? 'test' : 'save')
    setStatus('')
    setError('')
    setCheck(null)
    const { mode, url, ca_pem, public_key, use_proxy } = form
    const body = server ? { mode, url: url.trim(), ca_pem, public_key, use_proxy, token: token.trim() } : { mode }
    try {
      if (test) {
        setCheck(await api.post<Check>(path + '/test', body))
        setStatus('Соединение установлено. Подпись каталога проверена. Настройки не изменены.')
      } else {
        const next = await api.put<View>(path, body)
        cache.setQueryData(queryKey, next)
        set(next)
        setToken('')
        setCheck(next.info ?? null)
        setStatus('Настройки сохранены. Выбранный режим действует для следующих загрузок.')
        for (const key of ['vm-refs', 'vm-trends', 'sync-tasks', 'sync-schedules', 'attack-bundle']) {
          void cache.invalidateQueries({ queryKey: [key] })
        }
      }
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Не удалось проверить настройки.')
    } finally { setBusy(null) }
  }
  return <div className="h-full overflow-y-auto p-5">
    <div className="max-w-5xl space-y-5">
      <div>
        <h1 className="flex items-center gap-2 text-base font-semibold"><CloudDownload size={18} />Обновления</h1>
        <p className="mt-1 text-sm text-text-secondary">Базы уязвимостей, новости, правила и справочники. Версия STools и внутренние интеграции остаются без изменений.</p>
      </div>
      <fieldset disabled={!!busy} className="space-y-4 rounded border border-grid bg-surface p-4">
        <div className="max-w-md"><Field label="Получение данных">
          <select className={FIELD} value={form.mode} onChange={e => { patch({ mode: e.target.value as Mode }); setToken('') }}>
            <option value="direct">Напрямую</option>
            <option value="server">Через сервер обновлений</option>
            <option value="files">Только файлы</option>
          </select>
        </Field></div>
        <p className="text-sm text-text-secondary">{server
          ? 'STools будет получать подписанные пакеты только с указанного сервера. При сбое можно вручную загрузить архив.'
          : form.mode === 'files' ? 'Загрузка по сети отключена. Импортируйте файлы вручную. Параметры подключения сохранятся.'
            : 'Обновления поступают от поставщиков и настроенного сборщика. Режим офлайн для трендов сохраняется.'}</p>
        {server && <>
          <div className="grid gap-3 md:grid-cols-2">
            <Field label="HTTPS-адрес сервера"><input className={FIELD} placeholder="https://updates.example.org:8443" autoComplete="off" value={form.url} onChange={e => { patch({ url: e.target.value }); setToken('') }} /></Field>
            <Field label="Ключ этой установки" hint={reuse ? 'Ключ сохранён. Оставьте поле пустым, чтобы использовать его.' : 'Получите отдельный ключ у администратора сервера.'}>
              <input className={FIELD} type="password" autoComplete="new-password" value={token} onChange={e => { setToken(e.target.value); patch({}) }} />
            </Field>
            <Field label="Доверенный CA сервера (PEM)" hint="delivery-ca.pem. Для общедоступного центра сертификации можно оставить пустым.">
              <textarea className={FIELD + ' font-mono'} spellCheck={false} rows={4} value={form.ca_pem} onChange={e => { patch({ ca_pem: e.target.value }); setToken('') }} />
            </Field>
            <Field label="Открытый ключ подписи Ed25519 (PEM)" hint="Вставьте содержимое signing.pem, полученного от администратора.">
              <textarea className={FIELD + ' font-mono'} spellCheck={false} rows={4} value={form.public_key} onChange={e => patch({ public_key: e.target.value })} />
            </Field>
          </div>
          <div className="flex flex-wrap items-center gap-x-4 gap-y-2">
            <label className="flex items-center gap-2 text-sm"><input type="checkbox" checked={form.use_proxy} onChange={e => patch({ use_proxy: e.target.checked })} />Через прокси из общих настроек</label>
            <Link className="text-sm underline" to="/settings/proxy">Настроить прокси</Link>
          </div>
        </>}
        <div className="flex flex-wrap items-center gap-3">
          <Button variant="primary" loading={busy === 'save'} onClick={() => submit(false)}><Save size={14} />{server ? 'Проверить и сохранить' : 'Сохранить'}</Button>
          {server && <Button loading={busy === 'test'} onClick={() => submit(true)}>Проверить подключение</Button>}
          <Link className="text-sm underline" to="/settings/schedules">Запуск и расписание</Link>
        </div>
        {error && <p role="alert" className="text-sm text-danger">{error}</p>}
        {status && <p role="status" className="text-sm text-success">{status}</p>}
      </fieldset>
      {server && <Versions check={check} applied={saved.applied} />}
    </div>
  </div>
}

function Versions({ check, applied }: { check: Check | null; applied: View['applied'] }) {
  const expires = check?.key_expires_at
  const warning = expires && Date.parse(expires) - Date.now() <= 7 * 86400000
  const names = Object.keys({ ...applied, ...check?.datasets }).sort()
  return <section className="space-y-2">
    <h2 className="text-sm font-semibold">Версии наборов</h2>
    {check ? <div className="flex flex-wrap justify-between gap-2 text-xs">
      <span>API v{check.version} · Каталог №{check.sequence} от {date(check.created_at)}</span>
      <span className={warning ? 'font-medium text-risk-medium' : ''}>Ключ действует до {date(expires)}{warning && ' · пора заменить ключ'}</span>
    </div> : <p className="text-xs text-text-secondary">Проверьте подключение, чтобы увидеть доступные версии и срок действия ключа.</p>}
    {!!names.length && <div className="overflow-x-auto rounded border border-grid">
      <table className="w-full whitespace-nowrap text-left text-xs">
        <thead className="bg-surface text-text-secondary"><tr>{['Набор', 'Полученная версия', 'Применено', 'На сервере', 'Размер пакета', 'Состояние'].map(label => <th className="p-2" key={label}>{label}</th>)}</tr></thead>
        <tbody>{names.map(name => {
          const local = applied[name], remote = check?.datasets[name]
          const state = remote?.state
          const current = remote?.sha256 && local?.sha256 === remote.sha256
          return <tr key={name} className="border-t border-grid">
            <td className="p-2 font-medium">{labels[name] ?? name}</td>
            <td className="p-2" title={local?.sha256}>{date(local?.created_at)}</td>
            <td className="p-2">{date(local?.applied_at)}</td>
            <td className="p-2" title={remote?.sha256}>{date(remote?.created_at)}</td>
            <td className="p-2">{size(remote?.size ?? local?.size)}</td>
            <td className={'p-2 ' + (state === 'error' ? 'text-danger' : state === 'partial' ? 'text-risk-medium' : current ? 'text-success' : '')}>
              {!remote ? '—' : state === 'error' ? 'Ошибка источника' : state === 'partial' ? 'Часть источников недоступна' : current ? 'Актуально' : remote.sha256 ? 'Доступно' : 'Ожидает публикации'}
            </td>
          </tr>
        })}</tbody>
      </table>
    </div>}
  </section>
}
