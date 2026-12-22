import { useId, useState, type FormEvent } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Plus, X } from 'lucide-react'
import { api } from '@/api/client'
import { Button } from '@/components/ui/Button'
import { FIELD, Field } from '@/components/ui/Field'
import { useDebouncedValue } from '@/hooks/useDebouncedValue'
import type { Registry } from '../external-domains/types'
import { afterWrite } from './api'
import { API, CRITICALITY, bindingError, type App, type Binding, type Draft } from './model'

const fields = {
  owner: 'Владелец приложения',
  infrastructure_owner: 'Владелец инфраструктуры',
  department: 'Подразделение',
} as const

function emptyBinding(domain = ''): Binding {
  return { domain, port: null, path: '/' }
}

function initialData(app?: App, bind?: string): Draft {
  const { name = '', owner = '', infrastructure_owner = '', department = '', criticality = 'unknown', bindings = [] } = app ?? {}
  return { name, owner, infrastructure_owner, department, criticality, bindings: bind ? [...bindings, emptyBinding(bind)] : bindings }
}

export function ApplicationForm({ app, bind, saved, cancel }: {
  app?: App; bind?: string; saved: (id: number) => void; cancel: () => void
}) {
  const [form, set] = useState(() => initialData(app, bind))
  // Background refetches must not upgrade the revision of an unsaved draft.
  const [revision] = useState(app?.revision)
  const [error, setError] = useState('')
  const [domain, setDomain] = useState<string | null>(null)
  const search = useDebouncedValue(domain, 250)
  const list = useId()
  const client = useQueryClient()
  const matches = useQuery({
    queryKey: ['radar-domain-options', search], enabled: search != null,
    queryFn: ({ signal }) => api.get<Registry>('/api/radar/external-domains?q=' + encodeURIComponent(search || '') + '&limit=50', { signal }),
  })
  const save = useMutation({
    mutationFn: (data: Draft) => app
      ? api.put<App>(API + '/' + app.id, { ...data, revision })
      : api.post<App>(API, data),
    onSuccess: result => {
      afterWrite(client)
      saved(result.id)
    },
  })
  function update(patch: Partial<Draft>) {
    setError('')
    if (save.isError) save.reset()
    set({ ...form, ...patch })
  }
  function changeBinding(index: number, patch: Partial<Binding>) {
    update({ bindings: form.bindings.map((row, i) => index === i ? { ...row, ...patch } : row) })
  }
  function submit(e: FormEvent) {
    e.preventDefault()
    const issue = bindingError(form.bindings)
    if (!form.name.trim() || issue) {
      setError(!form.name.trim() ? 'Укажите название приложения.' : issue!)
      return
    }
    save.mutate({ ...form, name: form.name.trim(), bindings: form.bindings.map(b => ({
      domain: b.domain.trim().toLowerCase().replace(/\.$/, ''), port: b.port, path: b.path.trim() || '/',
    })) })
  }
  return <form className="space-y-4 p-4 text-sm" onSubmit={submit}>
    <fieldset className="space-y-4" disabled={save.isPending}>
      <Field label="Название приложения">
        <input autoFocus required maxLength={200} className={FIELD} value={form.name} onChange={e => update({ name: e.target.value })} />
      </Field>
      <div className="grid gap-3 sm:grid-cols-2">
        {(Object.keys(fields) as (keyof typeof fields)[]).map(key => <Field label={fields[key]} key={key}>
          <input className={FIELD} value={form[key]} maxLength={200} onChange={e => update({ [key]: e.target.value })} />
        </Field>)}
        <Field label="Критичность системы">
          <select className={FIELD} value={form.criticality} onChange={e => update({ criticality: e.target.value as Draft['criticality'] })}>
            {Object.entries(CRITICALITY).map(([v, label]) => <option key={v} value={v}>{label}</option>)}
          </select>
        </Field>
      </div>
      <h3 className="font-semibold">Привязки доменов · {form.bindings.length}</h3>
      <p className="text-xs text-text-secondary">Выберите домен из External domains. Пустой порт означает все порты, путь / охватывает весь домен. Для отдельного сервиса укажите начало пути. При пересечении путей имеет приоритет более точная привязка.</p>
      <datalist id={list}>{matches.data?.items.map(r => <option key={r.name} value={r.name} />)}</datalist>
      {form.bindings.map((b, i) => <div key={i} className="grid grid-cols-[minmax(0,1fr)_5rem_auto] items-end gap-2 sm:grid-cols-[minmax(0,1fr)_6rem_minmax(0,1fr)_auto]">
        <label className="col-span-3 space-y-1 text-xs text-text-secondary sm:col-span-1">
          <span>Домен {i + 1}</span>
          <input className={FIELD} autoComplete="off" maxLength={253} required list={list} placeholder="portal.example.org" value={b.domain}
            onFocus={() => setDomain(b.domain)} onChange={e => { setDomain(e.target.value); changeBinding(i, { domain: e.target.value }) }} />
        </label>
        <Field label="Порт">
          <input className={FIELD} type="number" min="1" max="65535" step="1" placeholder="Все" value={b.port ?? ''}
            onChange={e => changeBinding(i, { port: e.target.value ? Number(e.target.value) : null })} />
        </Field>
        <Field label="Путь">
          <input className={FIELD} value={b.path} maxLength={512} placeholder="/" onChange={e => changeBinding(i, { path: e.target.value })} />
        </Field>
        <Button variant="ghost" aria-label={'Снять привязку ' + (i + 1)} onClick={() => update({ bindings: form.bindings.filter((_, n) => n !== i) })}>
          <X size={15} aria-hidden />
        </Button>
      </div>)}
      <Button disabled={form.bindings.length >= 500} onClick={() => update({ bindings: [...form.bindings, emptyBinding()] })}>
        <Plus size={14} aria-hidden /> Добавить домен
      </Button>
      {matches.error && <p className="text-xs text-kind-2">Подсказки недоступны. Укажите домен вручную.</p>}
    </fieldset>
    <div className="sticky bottom-0 space-y-2 border-t border-grid bg-surface py-3">
      {app?.revision !== revision && <p role="alert" className="text-kind-2">Карточка изменилась во время редактирования. Отмените правки и откройте форму заново.</p>}
      {(error || save.error) && <p role="alert" className="text-danger">{error || save.error?.message}</p>}
      <div className="flex flex-wrap gap-2">
        <Button variant="primary" type="submit" disabled={app?.revision !== revision} loading={save.isPending}>Сохранить</Button>
        <Button disabled={save.isPending} onClick={cancel}>Отмена</Button>
      </div>
    </div>
  </form>
}
