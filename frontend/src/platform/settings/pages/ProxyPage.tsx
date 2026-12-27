import { useState, type FormEvent } from 'react'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { Eye, EyeOff, Network, PlugZap, Save } from 'lucide-react'
import { api } from '@/api/client'
import { Button } from '@/components/ui/Button'
import { ErrorState } from '@/components/ui/ErrorState'
import { Field, FIELD } from '@/components/ui/Field'
import { FullPageSpinner } from '@/components/ui/Spinner'
import { Link } from '@/lib/router'
import { proxyAddress, proxyHost, splitProxyAddress, validPort, type Endpoint } from './proxyAddress'

type Config = {
  enabled: boolean
  auth: 'none' | 'basic'
  username: string
  updates: boolean
  scanfactory: boolean
  llm: boolean
}
type View = Config & { address: string; has_password: boolean }
type Form = Config & Endpoint
type FieldName = 'server' | 'port' | 'username' | 'password'
const path = '/api/settings/proxy'
const queryKey = ['settings-proxy']
const scopes = [
  ['updates', 'Обновления данных', 'Базы уязвимостей, новости, правила и справочники'],
  ['scanfactory', 'ScanFactory', 'Синхронизация результатов сканирования'],
  ['llm', 'Внешние модели ИИ', 'OpenRouter и DeepSeek'],
] as const

function formFrom(view: View): Form {
  const { enabled, auth, username, updates, scanfactory, llm } = view
  return { enabled, auth, username, updates, scanfactory, llm, ...splitProxyAddress(view.address) }
}

export function ProxyPage() {
  const query = useQuery({ queryKey, queryFn: () => api.get<View>(path) })
  if (query.isError) return <div className="p-6"><ErrorState message={query.error.message} onRetry={() => query.refetch()} /></div>
  if (!query.data) return <FullPageSpinner />
  return <ProxyEditor saved={query.data} />
}

function ProxyEditor({ saved }: { saved: View }) {
  const cache = useQueryClient()
  const { data: route } = useQuery({
    queryKey: ['settings-updates'],
    queryFn: () => api.get<{ mode: 'server' | 'direct' | 'files'; use_proxy: boolean }>('/api/settings/updates'),
  })
  const initial = formFrom(saved)
  const [form, setForm] = useState<Form>(() => initial)
  const [password, setPassword] = useState('')
  const [visible, setVisible] = useState(false)
  const [touched, setTouched] = useState<Partial<Record<FieldName, boolean>>>({})
  const [busy, setBusy] = useState<'save' | 'test' | null>(null)
  const [message, setMessage] = useState('')
  const [error, setError] = useState('')
  const dirty = !!password || (Object.keys(initial) as (keyof Form)[]).some(k => form[k] !== initial[k])
  const address = proxyAddress(form)
  const basic = form.auth === 'basic'
  const reuse = saved.has_password && basic && address === saved.address && form.username === saved.username
  const required = form.enabled || basic || !!form.server.trim() || !!form.port
  const errors: Partial<Record<FieldName, string>> = {}
  if (required && !proxyHost(form.server)) errors.server = 'Введите имя или IP без протокола, порта и пути.'
  if (required && !validPort(form.port)) errors.port = 'Порт от 1 до 65535.'
  if (basic && (!form.username.trim() || form.username.includes(':'))) errors.username = 'Нужен логин без двоеточия.'
  if (basic && !reuse && !password) errors.password = 'Введите пароль для этого прокси и логина.'

  function field(name: FieldName) {
    return {
      name,
      'aria-invalid': !!touched[name] && !!errors[name],
      'aria-describedby': touched[name] && errors[name] ? name + '-error' : undefined,
      onBlur: () => setTouched(prev => ({ ...prev, [name]: true })),
    }
  }
  function feedback(name: FieldName) {
    return touched[name] && errors[name] && <span id={name + '-error'} className="mt-1 block text-xs text-danger">{errors[name]}</span>
  }
  function patch(change: Partial<Form>) {
    setForm(prev => ({ ...prev, ...change }))
    setMessage('')
    setError('')
  }
  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const test = (event.nativeEvent as SubmitEvent).submitter?.getAttribute('value') === 'test'
    if (busy || (test && (!form.enabled || route?.mode === 'files'))) return
    const invalid = Object.keys(errors)
    if (invalid.length || address === null) {
      setTouched({ server: true, port: true, username: true, password: true })
      event.currentTarget.querySelector<HTMLInputElement>('[name="' + invalid[0] + '"]')?.focus()
      return
    }
    const { enabled, auth, username, updates, scanfactory, llm } = form
    const body = { enabled, address, auth, username: basic ? username : '', updates, scanfactory, llm,
      password: basic && password ? password : undefined }
    setBusy(test ? 'test' : 'save')
    setMessage('')
    setError('')
    try {
      if (test) {
        const result = await api.post<{ target: string }>(path + '/test', body)
        const target = result.target === 'server' ? 'Сервер обновлений' : 'GitHub'
        setMessage(target + ' доступен через прокси.' + (dirty ? ' Настройки ещё не сохранены.' : ''))
      } else {
        const next = await api.put<View>(path, body)
        cache.setQueryData(queryKey, next)
        setForm(formFrom(next))
        setPassword('')
        setVisible(false)
        setTouched({})
        setMessage('Настройки сохранены.')
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Не удалось выполнить запрос')
    } finally {
      setBusy(null)
    }
  }

  return <div className="h-full overflow-y-auto p-5">
    <form className="max-w-3xl space-y-5" onSubmit={submit} noValidate>
      <div>
        <h1 className="flex items-center gap-2 text-base font-semibold"><Network size={18} />Прокси</h1>
        <p className="mt-1 text-sm text-text-secondary">Подключение STools к внешним сервисам через HTTP- или HTTPS-прокси.</p>
      </div>
      <fieldset disabled={!!busy} className="space-y-4 rounded border border-grid bg-surface p-4">
        <label className="flex items-center gap-2 text-sm font-medium">
          <input type="checkbox" checked={form.enabled} onChange={e => patch({ enabled: e.target.checked })} />
          Использовать прокси
        </label>
        <div className="grid items-start gap-3 sm:grid-cols-[7rem_minmax(0,1fr)_7rem]">
          <Field label="Протокол">
            <select className={FIELD} value={form.scheme} onChange={e => patch({ scheme: e.target.value as Endpoint['scheme'] })}>
              <option value="http">HTTP</option><option value="https">HTTPS</option>
            </select>
          </Field>
          <Field label="Сервер" hint="DNS-имя, IPv4 или IPv6">
            <input {...field('server')} className={FIELD} autoComplete="off" spellCheck={false} required={required}
              value={form.server} maxLength={254} placeholder="proxy.example.org" onChange={e => patch({ server: e.target.value })} />
            {feedback('server')}
          </Field>
          <Field label="Порт">
            <input {...field('port')} className={FIELD} inputMode="numeric" required={required}
              value={form.port} placeholder="3128" onChange={e => patch({ port: e.target.value })} />
            {feedback('port')}
          </Field>
        </div>
        <div className="max-w-sm">
          <Field label="Авторизация">
            <select className={FIELD} value={form.auth} onChange={e => {
              setPassword('')
              setVisible(false)
              setTouched(prev => ({ server: prev.server, port: prev.port }))
              patch({ auth: e.target.value as Config['auth'] })
            }}>
              <option value="none">Без авторизации</option>
              <option value="basic">Логин и пароль (HTTP Basic)</option>
            </select>
          </Field>
        </div>
        {basic && <div className="grid items-start gap-3 sm:grid-cols-2">
          <Field label="Логин">
            <input {...field('username')} className={FIELD} value={form.username} autoComplete="off" spellCheck={false}
              required maxLength={256} onChange={e => patch({ username: e.target.value })} />
            {feedback('username')}
          </Field>
          <div>
            <label htmlFor="proxy-password" className="mb-1 block text-xs font-medium text-text">Пароль</label>
            <div className="relative">
              <input {...field('password')} id="proxy-password" type={visible ? 'text' : 'password'} className={FIELD + ' pr-10'}
                autoComplete="new-password" value={password} required={!reuse} maxLength={4096}
                placeholder={reuse ? 'Пароль сохранён' : undefined}
                onChange={e => { setPassword(e.target.value); setMessage(''); setError('') }} />
              <button type="button" aria-label={visible ? 'Скрыть пароль' : 'Показать пароль'}
                className="absolute inset-y-0 right-0 grid w-10 place-items-center rounded text-text-secondary hover:text-text focus-visible:ring-2 focus-visible:ring-focus-ring"
                onClick={() => setVisible(!visible)}>{visible ? <EyeOff size={16} /> : <Eye size={16} />}</button>
            </div>
            {feedback('password')}
            {reuse && <p className="mt-1 text-xs text-text-secondary">Оставьте пустым, чтобы сохранить пароль.</p>}
          </div>
        </div>}
        {basic && form.scheme === 'http' && <p className="text-xs text-text-secondary">При HTTP логин и пароль передаются прокси без шифрования. Если прокси поддерживает HTTPS, выберите его.</p>}
        {!basic && saved.has_password && <p className="text-xs text-text-secondary">При сохранении логин и пароль будут удалены.</p>}
        <fieldset className="space-y-2">
          <legend className="mb-2 w-full border-t border-grid pt-3 text-sm font-medium">Направлять через прокси</legend>
          {scopes.map(([key, label, detail]) => <label key={key} className="flex items-start gap-2 text-sm">
            <input type="checkbox" className="mt-1" checked={form[key]} onChange={e => patch({ [key]: e.target.checked })} />
            <span>{label}<span className="block text-xs text-text-secondary">{detail}</span></span>
          </label>)}
        </fieldset>
        {route?.mode === 'server' && <p className="text-sm text-text-secondary">
          {route.use_proxy
            ? form.enabled && form.updates ? 'Для сервера обновлений выбран прокси.' : 'Сервер обновлений требует прокси. Включите его для обновлений данных.'
            : 'Сервер обновлений подключён напрямую.'}
          {' '}<Link to="/settings/updates" className="underline">Настроить подключение</Link>
        </p>}
        <div className="flex flex-wrap items-center gap-3">
          <Button type="submit" variant="primary" loading={busy === 'save'} disabled={!dirty}><Save size={14} />Сохранить</Button>
          <Button type="submit" value="test" loading={busy === 'test'} disabled={!form.enabled || route?.mode === 'files'}>
            <PlugZap size={14} />Проверить подключение
          </Button>
        </div>
        <p className="text-xs text-text-secondary">{route?.mode === 'files'
          ? 'В режиме «Только файлы» проверка по сети отключена.'
          : 'Проверка использует введённые параметры без сохранения.'}</p>
        {error && <p role="alert" className="text-sm text-danger">{error}</p>}
        {message && <p role="status" className="text-sm text-text">{message}</p>}
      </fieldset>
    </form>
  </div>
}
