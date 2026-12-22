import { useId, useState } from 'react'
import { ChevronDown, Search } from 'lucide-react'
import { Button } from '@/components/ui/Button'
import { FIELD } from '@/components/ui/Field'
import { templates, type Query } from '../lib/pdql'
import { importPdql } from '../lib/queryTools'
import { CopyButton } from './CopyButton'

const categories = ['Уязвимости', 'Узлы и ОС', 'Аудит', 'Установленное ПО']
const choices = templates.map((t, i) => ({ ...t, i })).slice(1)

export function PdqlTemplates({ current, choose }: { current: number; choose: (i: number) => void }) {
  const [search, setSearch] = useState('')
  const [open, setOpen] = useState(true)
  const id = useId()
  const visible = choices.filter((t) =>
    (t.category + ' ' + t.title).toLowerCase().includes(search.trim().toLowerCase()),
  )
  function select(i: number) {
    choose(i)
    setSearch('')
    setOpen(false)
  }
  return (
    <section className="space-y-3 rounded border border-grid bg-surface p-3" aria-label="Шаблоны PDQL">
      <div className="flex flex-wrap items-center gap-2">
        <button
          className="flex items-center gap-2 rounded text-left font-semibold hover:text-primary focus-visible:outline-focus-ring"
          type="button"
          aria-expanded={open}
          aria-controls={id}
          onClick={() => setOpen(!open)}
        >
          <ChevronDown size={16} className={open ? '' : '-rotate-90'} />
          Шаблоны · {choices.length}
        </button>
        <span className="mr-auto text-text-secondary">{templates[current].title}</span>
        {open && (
          <label className="flex min-w-0 items-center gap-2 text-text-secondary">
            <Search size={16} aria-hidden />
            <input
              type="search"
              value={search}
              aria-label="Поиск шаблонов"
              placeholder="Поиск шаблонов"
              className={FIELD + ' min-w-0'}
              onChange={(e) => setSearch(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === 'Enter' && visible.length === 1) select(visible[0].i)
              }}
            />
          </label>
        )}
        <Button onClick={() => select(0)}>Сбросить</Button>
      </div>
      <div hidden={!open} id={id}>
        <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
          {categories.map((category) => {
            const matches = visible.filter((t) => t.category === category)
            return (
              matches.length > 0 && (
                <div key={category}>
                  <h2 className="mb-1 px-2 text-xs font-semibold text-text-secondary">{category}</h2>
                  {matches.map((t) => (
                    <button
                      type="button"
                      key={t.i}
                      aria-pressed={t.i === current}
                      className="block w-full rounded px-2 py-1 text-left hover:bg-row-hover focus-visible:outline-focus-ring aria-pressed:bg-primary aria-pressed:text-white"
                      onClick={() => select(t.i)}
                    >
                      {t.title}
                    </button>
                  ))}
                </div>
              )
            )
          })}
        </div>
        {!visible.length && (
          <p role="status" className="text-text-secondary">
            Шаблонов по этому запросу нет. Попробуйте «CVE» или «ОС».
          </p>
        )}
        <p className="mt-2 text-xs text-text-secondary">
          Выбранный шаблон заменит текущие условия и колонки.
        </p>
      </div>
    </section>
  )
}

interface Personal { name: string; text: string }

function readTemplates(key: string) {
  try {
    const data: unknown = JSON.parse(localStorage.getItem(key) ?? '[]')
    if (!Array.isArray(data) || data.length > 30 || !data.every((item) =>
      typeof item?.name === 'string' && item.name.length <= 80 && typeof item?.text === 'string' && item.text.length <= 262144))
      return null
    return data as Personal[]
  } catch {
    return null
  }
}

export function PersonalPdql({ login, text, load }: { login?: string; text?: string; load: (query: Query) => void }) {
  const storage = login ? 'toolbox.pdql.templates.v1.' + encodeURIComponent(login) : ''
  const [saved, setSaved] = useState(() => storage ? readTemplates(storage) : [])
  const [name, setName] = useState('')
  const [raw, setRaw] = useState('')
  const [message, setMessage] = useState('')
  const [error, setError] = useState('')
  function persist(next: Personal[]) {
    if (!storage || !saved) return false
    try {
      localStorage.setItem(storage, JSON.stringify(next))
      setSaved(next)
      setMessage('')
      setError('')
      return true
    } catch {
      setError('Браузер не смог записать шаблоны. Проверьте свободное место и доступ к хранилищу.')
      return false
    }
  }
  function save() {
    const title = name.trim()
    if (!text || !title || !saved) return
    if (saved.length >= 30) return setError('Уже сохранено 30 шаблонов. Удалите ненужный шаблон.')
    if (saved.some((t) => t.name === title)) return setError('Шаблон с этим именем уже есть.')
    try {
      importPdql(text)
    } catch {
      setError('Текущий запрос превышает возможности импорта. Сократите его перед сохранением.')
      return
    }
    if (persist([...saved, { name: title, text }])) {
      setName('')
      setMessage('Шаблон сохранён в этом браузере.')
    }
  }
  function restore(value: string) {
    try {
      load(importPdql(value))
      setMessage('Блоки обновлены. Исходный текст сохранён в поле импорта.')
      setError('')
    } catch (e) {
      setMessage('')
      setError((e instanceof Error ? e.message : 'Ошибка импорта.') + ' Текущие блоки не изменены.')
    }
  }
  return (
    <details className="space-y-3 rounded border border-grid bg-surface p-3">
      <summary className="cursor-pointer font-semibold">Импорт PDQL и личные шаблоны · {saved?.length ?? 0}</summary>
      <div className="grid min-w-0 items-start gap-4 lg:grid-cols-2">
        <div className="space-y-2">
          <p className="text-xs text-text-secondary">Вставьте запрос MP VM от select до limit. Успешный импорт заменит блоки.</p>
          <textarea aria-label="Исходный PDQL" spellCheck={false} rows={5} value={raw}
            onChange={(e) => { setRaw(e.target.value); setError(''); setMessage('') }}
            className={FIELD + ' w-full font-mono text-xs'} />
          <div className="flex flex-wrap gap-2">
            <Button disabled={!raw.trim()} onClick={() => restore(raw)}>Разобрать в блоки</Button>
            {raw && <CopyButton text={raw} label="Скопировать исходник" />}
          </div>
        </div>
        <div className="space-y-2">
          <p className="text-xs text-text-secondary">Сохраняется запрос из блоков вместе со значениями. Шаблоны доступны этому пользователю в текущем браузере. Не сохраняйте секреты.</p>
          {!saved && <p role="alert">Хранилище недоступно или повреждено. Запись отключена.</p>}
          <div className="flex flex-wrap gap-2">
            <input className={FIELD + ' min-w-0 flex-1'} placeholder="Имя шаблона" aria-label="Имя шаблона" maxLength={80}
              value={name} onChange={(e) => setName(e.target.value)} />
            <Button disabled={!storage || !saved || !text || !name.trim()} onClick={save}>Сохранить блоки</Button>
          </div>
          {saved?.map((t, i) => (
            <div className="flex items-center justify-between gap-2" key={t.name}>
              <button type="button" className="break-all text-left text-primary hover:underline"
                onClick={() => {
                  if (raw && raw !== t.text && !window.confirm('Заменить текст импорта и блоки сохранённым запросом?')) return
                  setRaw(t.text)
                  restore(t.text)
                }}>{t.name}</button>
              <Button variant="ghost" onClick={() => {
                if (window.confirm(`Удалить шаблон «${t.name}»?`)) persist(saved.filter((_, n) => n !== i))
              }}>Удалить</Button>
            </div>
          ))}
        </div>
      </div>
      {error && <p role="alert" className="text-kind-1">{error}</p>}
      {message && <p role="status" className="text-text-secondary">{message}</p>}
    </details>
  )
}
