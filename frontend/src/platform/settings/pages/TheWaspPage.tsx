import { useEffect, useRef, useState, type ReactNode } from 'react'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { Check, Copy, KeyRound, Save } from 'lucide-react'
import { api, ApiRequestError } from '@/api/client'
import { Button } from '@/components/ui/Button'
import { ErrorState } from '@/components/ui/ErrorState'
import { Field, FIELD } from '@/components/ui/Field'
import { FullPageSpinner } from '@/components/ui/Spinner'
import { scopeLabels, thewaspPath, type AccessView, type Scope } from '../api/thewasp'

const queryKey = ['settings-thewasp']
type Action = 'generate' | 'replace'

function Dialog({ title, children, close }: { title: string; children: ReactNode; close: () => void }) {
  const ref = useRef<HTMLDialogElement>(null)
  useEffect(() => { if (!ref.current?.open) ref.current?.showModal() }, [])
  return <dialog ref={ref} aria-labelledby="thewasp-dialog" onClose={close}
    className="fixed inset-0 m-auto max-h-[90dvh] w-[min(31rem,94vw)] space-y-4 overflow-auto rounded-lg border border-grid bg-surface p-5 text-sm text-text shadow-xl backdrop:bg-black/60">
    <h2 className="text-base font-semibold" id="thewasp-dialog">{title}</h2>
    {children}
  </dialog>
}

function OneTimeToken({ token, close }: { token: string; close: () => void }) {
  const field = useRef<HTMLTextAreaElement>(null)
  const [notice, setNotice] = useState('')
  async function copy() {
    try {
      await navigator.clipboard.writeText(token)
      setNotice('Токен скопирован.')
    } catch {
      field.current?.select()
      setNotice('Скопируйте выделенный токен вручную.')
    }
  }
  return <Dialog title="Скопируйте токен для TheWASP" close={close}>
    <p>Токен уже действует. Перенесите его в настройки подключения к STools в TheWASP. После закрытия окна получить значение повторно нельзя.</p>
    <textarea ref={field} aria-label="Новый служебный токен" readOnly rows={2} spellCheck={false}
      className={FIELD + ' resize-none break-all font-mono'} value={token} onFocus={e => e.currentTarget.select()} />
    <p role="status" className="text-xs text-text-secondary">{notice}</p>
    <div className="flex flex-wrap justify-end gap-2">
      <Button onClick={e => e.currentTarget.closest('dialog')?.close()}>Закрыть</Button>
      <Button variant="primary" onClick={() => void copy()}><Copy size={15}/>Скопировать</Button>
    </div>
  </Dialog>
}

export function TheWaspPage() {
  const cache = useQueryClient()
  const [issued, setIssued] = useState('')
  const [message, setMessage] = useState('')
  const query = useQuery({
    queryKey, queryFn: () => api.get<AccessView>(thewaspPath, { cache: 'no-store' }),
    retry: false, gcTime: 0, refetchOnWindowFocus: false, refetchOnReconnect: false,
  })
  if (query.isError) return <div className="p-6"><ErrorState message={query.error.message} onRetry={() => query.refetch()} /></div>
  if (!query.data) return <FullPageSpinner />
  return <div className="h-full overflow-y-auto p-4 text-text sm:p-6">
    <div className="max-w-3xl space-y-5">
      <header>
        <h1 className="text-base font-semibold">TheWASP</h1>
        <p className="mt-1 text-sm text-text-secondary">Служебный доступ к данным STools. На вход пользователей эти настройки не влияют.</p>
      </header>
      <Editor key={query.data.revision} saved={query.data} clear={() => setMessage('')}
        reload={() => void query.refetch()} message={issued ? '' : message} onSaved={(view, secret) => {
          cache.setQueryData(queryKey, view)
          setMessage('Настройки сохранены и уже действуют.')
          if (secret) setIssued(secret)
        }} />
      {issued && <OneTimeToken token={issued} close={() => setIssued('')} />}
    </div>
  </div>
}

function Editor({ saved, message, clear, reload, onSaved }: {
  saved: AccessView; message: string; clear: () => void; reload: () => void
  onSaved: (view: AccessView, secret?: string) => void
}) {
  const [scopes, setScopes] = useState(saved.scopes)
  const [token, setToken] = useState('')
  const [confirm, setConfirm] = useState<Action | null>(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [stale, setStale] = useState(false)
  const sending = useRef(false)
  const savedNotice = useRef<HTMLSpanElement>(null)
  // A new revision remounts the form and removes the button that held focus.
  useEffect(() => { if (message) savedNotice.current?.focus() }, [message])
  const fromEnv = saved.source === 'environment'
  const dirty = saved.available_scopes.some(key => saved.scopes.includes(key) !== scopes.includes(key))
  const invalid = !!token && /[^!-~]/.test(token)
  function change() { clear(); setError('') }
  function toggle(key: Scope) {
    change()
    setScopes(old => old.includes(key) ? old.filter(k => k !== key) : [...old, key])
  }
  async function save(generate: boolean) {
    if (sending.current || stale) return
    sending.current = true
    setBusy(true)
    setConfirm(null)
    change()
    const body = { revision: saved.revision, scopes }
    try {
      if (generate) {
        // Keep the one-time value out of the query cache and mutation history.
        const { token: secret, ...view } = await api.post<AccessView & { token: string }>(thewaspPath + '/generate', body)
        onSaved(view, secret)
      } else {
        const view = await api.put<AccessView>(thewaspPath, { ...body, token })
        onSaved(view)
      }
    } catch (e) {
      if (e instanceof ApiRequestError && e.status === 409) setStale(true)
      setError(e instanceof ApiRequestError ? e.message : 'Не удалось получить ответ. Обновите страницу и проверьте состояние подключения.')
    } finally {
      sending.current = false
      setBusy(false)
    }
  }
  return <form className="space-y-5" onSubmit={event => {
    event.preventDefault()
    if (invalid || busy || stale) return
    if (token) setConfirm('replace')
    else void save(false)
  }}>
    <fieldset disabled={busy || stale} className="min-w-0 space-y-5">
      <section className="space-y-4 rounded-lg border border-grid bg-surface p-4">
        <h2 className="flex items-center gap-2 text-sm font-semibold"><KeyRound size={16}/>Служебный токен</h2>
        <dl className="grid gap-3 text-sm sm:grid-cols-3">
          <div><dt className="text-xs text-text-secondary">Состояние</dt><dd className="mt-1">{saved.has_token ? 'Токен задан' : 'Токен не задан'}</dd></div>
          <div><dt className="text-xs text-text-secondary">Источник настроек</dt><dd className="mt-1">{fromEnv ? 'Переменные окружения' : 'Настройки STools'}</dd></div>
          <div><dt className="text-xs text-text-secondary">Изменение токена</dt><dd className="mt-1">{saved.token_changed_at
            ? new Date(saved.token_changed_at).toLocaleString('ru-RU') : saved.has_token ? 'Дата неизвестна' : '—'}</dd></div>
        </dl>
        {fromEnv && <p className="text-xs text-text-secondary">После первого сохранения STools будет брать токен и права из этих настроек. Изменения в .env больше не повлияют на подключение.</p>}
        <div className="grid items-end gap-2 sm:grid-cols-[1fr_auto]">
          <Field label={saved.has_token ? 'Новый токен' : 'Токен TheWASP'}>
            <input type="password" className={FIELD} value={token} autoComplete="new-password" maxLength={2048}
              aria-describedby="token-note" aria-invalid={invalid} onChange={event => { change(); setToken(event.target.value) }} />
          </Field>
          <Button type="button" disabled={!!token} onClick={() => setConfirm('generate')}>Сгенерировать токен</Button>
        </div>
        <p id="token-note" className="text-xs text-text-secondary">{invalid
          ? 'Используйте печатные символы ASCII без пробелов.'
          : saved.has_token ? 'Оставьте поле пустым, чтобы сохранить действующий токен.' : 'Введите общий токен или сгенерируйте его. Без токена служебный доступ закрыт.'}</p>
      </section>
      <fieldset className="min-w-0">
        <legend className="mb-1 text-sm font-semibold">Разрешённые данные</legend>
        <p className="mb-3 text-xs text-text-secondary">Выбрано {scopes.length} из {saved.available_scopes.length}. Если снять все флажки, TheWASP не получит данных.</p>
        <div className="grid gap-x-5 gap-y-1 sm:grid-cols-2">
          {saved.available_scopes.map(key => {
            const [title, description] = scopeLabels[key]
            return <label key={key} className={'flex cursor-pointer items-start gap-3 rounded p-2 hover:bg-row-hover focus-within:ring-2 focus-within:ring-focus-ring ' +
              (key === 'vm_findings' ? 'mt-2 border border-grid sm:col-span-2' : '')}>
              <input type="checkbox" className="mt-1 size-4 shrink-0 accent-primary" checked={scopes.includes(key)} onChange={() => toggle(key)} />
              <span><span className="text-sm font-medium">{title}</span> <code className="text-xs text-text-secondary">{key}</code>
                <span className="mt-0.5 block text-xs text-text-secondary">{description}</span></span>
            </label>
          })}
        </div>
      </fieldset>
    </fieldset>
    <footer className="flex flex-wrap items-center gap-3 border-t border-grid pt-4">
      <Button type="submit" variant="primary" loading={busy} disabled={invalid || stale || (!token && !dirty && !fromEnv)}>
        <Save size={15}/>Сохранить
      </Button>
      {stale && <Button type="button" onClick={reload}>Обновить форму</Button>}
      {message && <span ref={savedNotice} role="status" tabIndex={-1} className="flex items-center gap-1 rounded text-sm focus-visible:ring-2 focus-visible:ring-focus-ring"><Check size={16}/>{message}</span>}
      {error && <span role="alert" className="text-sm text-kind-1">{error}</span>}
    </footer>
    {confirm && <Dialog title={confirm === 'generate' ? 'Сгенерировать токен?' : 'Сохранить новый токен?'} close={() => setConfirm(null)}>
      <p>Выбранные права и новый токен вступят в силу сразу.{saved.has_token && ' Прежний токен перестанет работать. До переноса нового токена в TheWASP обогащение будет недоступно.'}</p>
      {confirm === 'generate' && <p>STools покажет новый токен только один раз.</p>}
      <div className="flex flex-wrap justify-end gap-2">
        <Button type="button" onClick={e => e.currentTarget.closest('dialog')?.close()}>Отмена</Button>
        <Button type="button" variant="primary" onClick={() => void save(confirm === 'generate')}>
          {confirm === 'generate' ? 'Сгенерировать и сохранить' : 'Сохранить токен'}
        </Button>
      </div>
    </Dialog>}
  </form>
}
