import { useState } from 'react'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { Network, Save } from 'lucide-react'
import { api } from '@/api/client'
import { Button } from '@/components/ui/Button'
import { ErrorState } from '@/components/ui/ErrorState'
import { Field, FIELD } from '@/components/ui/Field'
import { FullPageSpinner } from '@/components/ui/Spinner'

type Config = {
  enabled: boolean
  address: string
  auth: 'none' | 'basic'
  username: string
  updates: boolean
  scanfactory: boolean
  llm: boolean
}
type View = Config & { has_password: boolean }
const path = '/api/settings/proxy'
const queryKey = ['settings-proxy']
const scopes = [
  ['updates', 'Обновления справочников VM и базы MITRE ATT&CK'],
  ['scanfactory', 'Подключение ScanFactory'],
  ['llm', 'Внешние модели OpenRouter и DeepSeek'],
] as const

export function ProxyPage() {
  const query = useQuery({ queryKey, queryFn: () => api.get<View>(path) })
  if (query.isError) return <div className="p-6"><ErrorState message={query.error.message} onRetry={() => query.refetch()} /></div>
  if (!query.data) return <FullPageSpinner />
  return <ProxyEditor saved={query.data} />
}

function ProxyEditor({ saved }: { saved: View }) {
  const cache = useQueryClient()
  const [form, setForm] = useState<Config>(saved)
  const [password, setPassword] = useState('')
  const [busy, setBusy] = useState<'save' | 'test' | null>(null)
  const [message, setMessage] = useState('')
  const [error, setError] = useState('')
  const dirty = !!password || (Object.keys(form) as (keyof Config)[]).some(k => form[k] !== saved[k])
  const reuse = saved.has_password && form.address === saved.address && form.username === saved.username
  function patch(change: Partial<Config>) {
    setForm(prev => ({ ...prev, ...change }))
    setMessage('')
    setError('')
  }
  async function submit(test: boolean) {
    setBusy(test ? 'test' : 'save')
    setMessage('')
    setError('')
    try {
      if (test) {
        await api.post(path + '/test')
        setMessage('GitHub доступен через сохранённый прокси.')
      } else {
        const { enabled, address, auth, username, updates, scanfactory, llm } = form
        const next = await api.put<View>(path, {
          enabled, address: address.trim(), auth, username, updates, scanfactory, llm,
          password: auth === 'basic' && password ? password : undefined,
        })
        cache.setQueryData(queryKey, next)
        setForm(next)
        setPassword('')
        setMessage('Настройки сохранены.')
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Не удалось выполнить запрос')
    } finally {
      setBusy(null)
    }
  }
  return <div className="h-full overflow-y-auto p-6">
    <h1 className="text-base font-semibold text-text">Прокси</h1>
    <form className="mt-5 max-w-2xl" onSubmit={event => { event.preventDefault(); void submit(false) }}>
      <fieldset disabled={busy !== null} className="space-y-4">
        <label className="flex items-center gap-2 text-sm">
          <input type="checkbox" checked={form.enabled} onChange={e => patch({ enabled: e.target.checked })} />
          Использовать прокси для исходящих запросов
        </label>
        <Field label="Адрес прокси" hint="Например, http://proxy.example.org:3128. Для защищённого соединения с самим прокси укажите https://.">
          <input className={FIELD} type="url" value={form.address} required={form.enabled || form.auth === 'basic'}
            maxLength={1024} onChange={e => patch({ address: e.target.value })} />
        </Field>
        <Field label="Авторизация">
          <select className={FIELD} value={form.auth} onChange={e => {
            setPassword('')
            patch({ auth: e.target.value as Config['auth'] })
          }}>
            <option value="none">Без авторизации</option><option value="basic">HTTP Basic — логин и пароль</option>
          </select>
        </Field>
        {form.auth === 'basic' && <div className="grid gap-4 sm:grid-cols-2">
          <Field label="Логин"><input className={FIELD} value={form.username} autoComplete="off"
            required maxLength={256} onChange={e => patch({ username: e.target.value })} /></Field>
          <Field label="Пароль" hint={reuse ? 'Оставьте пустым, чтобы сохранить текущий пароль.' : undefined}>
            <input className={FIELD} type="password" autoComplete="new-password" value={password} required={!reuse}
              onChange={e => { setPassword(e.target.value); setMessage(''); setError('') }} maxLength={4096} />
          </Field>
        </div>}
        {form.auth === 'none' && saved.has_password && <p className="text-xs text-text-secondary">При сохранении логин и пароль будут удалены.</p>}
        <fieldset className="space-y-2">
          <legend className="mb-1 text-sm font-medium text-text">Направлять через прокси</legend>
          {scopes.map(([key, label]) => <label key={key} className="flex items-center gap-2 text-sm">
            <input type="checkbox" checked={form[key]} onChange={e => patch({ [key]: e.target.checked })} />{label}
          </label>)}
        </fieldset>
        <div className="flex flex-wrap gap-2">
          <Button type="submit" loading={busy === 'save'} disabled={!dirty}><Save size={14} />Сохранить</Button>
          <Button type="button" loading={busy === 'test'} disabled={!saved.enabled || dirty}
            onClick={() => void submit(true)}><Network size={14} />Проверить доступ к GitHub</Button>
        </div>
      </fieldset>
      {error && <p role="alert" className="mt-3 text-sm text-kind-1">{error}</p>}
      {message && <p role="status" className="mt-3 text-sm text-text-secondary">{message}</p>}
    </form>
  </div>
}
