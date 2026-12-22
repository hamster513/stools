import { useId, useState } from 'react'
import { ArrowDown, ArrowUp, Plus, Trash2 } from 'lucide-react'
import { Button } from '@/components/ui/Button'
import { FIELD } from '@/components/ui/Field'
import { useMe } from '@/api/auth'
import { queryForCves } from '../lib/queryTools'
import { PdqlTemplates, PersonalPdql } from '../components/PdqlTemplates'
import { CopyButton } from '../components/CopyButton'
import {
  catalog,
  buildQuery,
  devices,
  initial,
  operators,
  options,
  preset,
  sources,
  valueError,
  type Source,
  type Query,
  type Rule,
  type Group,
  type Op,
} from '../lib/pdql'

const systems = [
  'Windows 10',
  'Windows 11',
  'Windows Server',
  'Windows Server 2016',
  'Windows Server 2019',
  'Windows Server 2022',
  'Windows Server 2025',
  'Ubuntu',
  'Debian',
  'Red Hat Enterprise Linux',
  'RHEL',
  'CentOS',
  'AlmaLinux',
  'Rocky Linux',
  'Astra Linux',
  'РЕД ОС',
  'ALT Linux',
  'Альт',
  'SUSE Linux Enterprise Server',
  'Oracle Linux',
  'macOS',
]
const box = 'min-w-0 space-y-3 rounded border border-grid bg-surface p-4'
const icon =
  'rounded p-1 text-text-secondary hover:bg-row-hover hover:text-text disabled:opacity-30 focus-visible:outline-focus-ring'
const select = FIELD + ' min-w-0 max-w-full'
type Fields = ReturnType<typeof catalog>
function Conditions({
  value,
  fields,
  change,
  depth = 0,
}: {
  value: Group
  fields: Fields
  change: (v: Group) => void
  depth?: number
}) {
  const id = useId()
  const { items } = value
  const update = (i: number, item: Group | Rule) =>
    change({ ...value, items: items.map((old, j) => (j === i ? item : old)) })
  function add(asGroup: boolean) {
    const f = fields.find((v) => v.kind !== 'object')!
    const item: Rule = { field: f.key, op: 'eq', value: '' }
    change({ ...value, items: [...items, asGroup ? { join: 'and', items: [item] } : item] })
  }
  return (
    <div className="min-w-0 space-y-2">
      <div className="flex flex-wrap items-center gap-2">
        <select
          aria-label="Связь условий"
          className={FIELD + ' max-w-48'}
          value={value.join}
          onChange={(e) => change({ ...value, join: e.target.value as Group['join'] })}
        >
          <option value="and">Все условия (И)</option>
          <option value="or">Любое условие (ИЛИ)</option>
        </select>
        <Button onClick={() => add(false)}>
          <Plus size={14} />
          Условие
        </Button>
        {depth < 4 && (
          <Button onClick={() => add(true)}>
            <Plus size={14} />
            Группа
          </Button>
        )}
      </div>
      {!items.length && (
        <p className="text-xs text-text-secondary">
          {depth
            ? 'Добавьте условие или удалите группу.'
            : 'Без условий будут выбраны все записи источника в пределах лимита.'}
        </p>
      )}
      {items.map((item, i) => {
        const remove = (
          <button
            type="button"
            className={icon + ' self-start'}
            aria-label={'Удалить ' + ('items' in item ? 'группу ' : 'условие ') + (i + 1)}
            onClick={() => change({ ...value, items: items.filter((_, j) => i !== j) })}
          >
            <Trash2 size={16} />
          </button>
        )
        if ('items' in item)
          return (
            <div key={i} className="relative min-w-0 border-l-2 border-primary/60 pl-2 sm:pl-3">
              <div className="flex items-center justify-between text-xs text-text-secondary">
                <span>Группа {i + 1}</span>
                {remove}
              </div>
              <Conditions value={item} depth={depth + 1} fields={fields} change={(v) => update(i, v)} />
            </div>
          )
        const kind = fields.find((f) => f.key === item.field)!.kind
        const put = (v: string) => update(i, { ...item, value: v })
        const os = item.field === 'os'
        const error = valueError(item)
        const key = id + '-' + i
        const noValue = item.op === 'empty' || item.op === 'present'
        return (
          <div key={i} className="flex min-w-0 items-center gap-1">
            <div className="grid min-w-0 flex-1 items-start gap-1.5 sm:grid-cols-3">
              <select
                aria-label="Поле условия"
                value={item.field}
                className={select}
                onChange={(e) => {
                  const f = fields.find((a) => a.key === e.target.value)!
                  update(i, { field: f.key, op: options(f.kind)[0], value: '' })
                }}
              >
                {fields
                  .filter((f) => f.kind !== 'object')
                  .map((f) => (
                    <option key={f.key} value={f.key}>
                      {f.label}
                    </option>
                  ))}
              </select>
              <select
                aria-label="Операция"
                value={item.op}
                className={select}
                onChange={(e) =>
                  update(i, {
                    ...item,
                    op: e.target.value as Op,
                    value: noValue
                      ? ''
                      : item.op === 'any'
                        ? item.value.trim().replace(/\s+/g, ' ')
                        : item.value,
                  })
                }
              >
                {options(kind).map((op) => (
                  <option key={op} value={op}>
                    {operators[op]}
                  </option>
                ))}
              </select>
              {!noValue &&
                (kind === 'device' ? (
                  <select
                    aria-label="Значение"
                    className={select}
                    value={item.value}
                    onChange={(e) => put(e.target.value)}
                  >
                    <option value="">Выберите тип</option>
                    {Object.entries(devices).map(([v, label]) => (
                      <option key={v} value={v}>
                        {label}
                      </option>
                    ))}
                  </select>
                ) : item.op === 'any' ? (
                  <textarea
                    rows={3}
                    className={select + ' resize-y sm:col-span-3'}
                    aria-label="Список CVE"
                    value={item.value}
                    aria-invalid={!!error}
                    aria-describedby={key}
                    placeholder="CVE-2024-12345, CVE-2025-1234"
                    onChange={(e) => put(e.target.value)}
                  />
                ) : (
                  <input
                    aria-label="Значение"
                    aria-invalid={!!error}
                    aria-describedby={error || os || kind === 'cve' || item.op === 'like' ? key : undefined}
                    list={os ? key + '-systems' : undefined}
                    type={kind === 'date' ? 'date' : 'text'}
                    placeholder={
                      item.op === 'like'
                        ? '%Office%'
                        : kind === 'cve'
                          ? item.op === 'contains'
                            ? 'Фрагмент номера'
                            : 'CVE-2024-12345'
                          : os
                            ? 'Выберите или введите ОС'
                            : 'Значение'
                    }
                    className={select}
                    value={item.value}
                    onChange={(e) => put(e.target.value)}
                  />
                ))}
              {os && !noValue && (
                <datalist id={key + '-systems'}>
                  {systems.map((name) => (
                    <option key={name} value={name} />
                  ))}
                </datalist>
              )}
              {!noValue && (error || os || kind === 'cve' || item.op === 'like') && (
                <small className="text-text-secondary sm:col-span-3" id={key}>
                  {kind === 'cve' && item.op === 'any' && (
                    <span className="block">
                      Разделите номера пробелом, запятой, точкой с запятой или переносом строки. Повторы
                      исключаются.
                    </span>
                  )}
                  {error ? (
                    <span className="text-kind-1">{error}</span>
                  ) : item.op === 'like' ? (
                    '% — любое число символов, _ — один символ.'
                  ) : os ? (
                    item.op === 'contains' ? (
                      'Выберите семейство или введите часть названия ОС.'
                    ) : (
                      'Для точного сравнения укажите полное название ОС из MP VM.'
                    )
                  ) : item.op === 'contains' ? (
                    'Поиск по части номера CVE.'
                  ) : (
                    'Ищем узлы с указанной CVE. В колонке CVE могут быть и другие номера этого узла.'
                  )}
                </small>
              )}
            </div>
            {remove}
          </div>
        )
      })}
    </div>
  )
}

export function PdqlPage({ initialCves = [] }: { initialCves?: string[] }) {
  const login = useMe().data?.login
  return <PdqlEditor key={JSON.stringify([login, initialCves])} login={login} initialCves={initialCves} />
}

function PdqlEditor({ login, initialCves }: { login?: string; initialCves: string[] }) {
  const [q, setQ] = useState(() => queryForCves(initialCves))
  const [template, setTemplate] = useState(initialCves.length ? 6 : 0)
  const fields = catalog(q.source)
  const set = (part: Partial<Query>) => setQ({ ...q, ...part })
  const choose = (i: number) => {
    setTemplate(i)
    setQ(preset(i))
  }
  const output = q.columns.map((key) => fields.find((f) => f.key === key)!)
  const available = fields.filter((f) => !q.columns.includes(f.key))
  function move(i: number, by: number) {
    const columns = q.columns.slice()
    columns.splice(i + by, 0, ...columns.splice(i, 1))
    set({ columns })
  }
  let result: ReturnType<typeof buildQuery> | undefined
  let problem = ''
  try {
    result = buildQuery(q)
  } catch (e) {
    problem = e instanceof Error ? e.message : 'Проверьте параметры.'
  }
  return (
    <div className="h-full min-w-0 overflow-y-auto p-4 md:p-6">
      <div className="mx-auto max-w-7xl space-y-4 text-sm">
        <PersonalPdql login={login} text={result?.text} load={(query) => { setTemplate(0); setQ(query) }} />
        <PdqlTemplates current={template} choose={choose} />
        <div className="grid min-w-0 items-start gap-4 xl:grid-cols-[minmax(0,1.55fr)_minmax(0,1fr)]">
          <div className="min-w-0 space-y-3">
            <section className={box}>
              <h2 className="font-semibold">1. Что ищем</h2>
              <div className="flex flex-wrap gap-2">
                {(Object.keys(sources) as Source[]).map((k) => (
                  <Button
                    key={k}
                    aria-pressed={q.source === k}
                    variant={q.source === k ? 'primary' : 'secondary'}
                    onClick={() => {
                      if (q.source !== k) {
                        setTemplate(0)
                        setQ(initial(k))
                      }
                    }}
                  >
                    {sources[k]}
                  </Button>
                ))}
              </div>
              <p className="text-xs text-text-secondary">
                Смена источника или шаблона заменит текущие условия и колонки.
              </p>
            </section>
            <section className={box}>
              <h2 className="font-semibold">2. Условия</h2>
              <Conditions fields={fields} value={q.where} change={(where) => set({ where })} />
            </section>
            <section className={box}>
              <h2 className="font-semibold">3. Результат</h2>
              <select
                className={FIELD}
                aria-label="Способ вывода"
                value={q.mode}
                onChange={(e) =>
                  set({ mode: e.target.value as Query['mode'], sort: q.sort === 'Total' ? '' : q.sort })
                }
              >
                <option value="rows">Все строки</option>
                <option value="unique">Уникальные строки</option>
                <option value="count">Сгруппировать по выбранным колонкам и посчитать строки</option>
              </select>
              <div className="divide-y divide-grid">
                {output.map((f, i) => (
                  <div className="flex items-center gap-1 py-1" key={f.key}>
                    <span className="mr-auto">{f.label}</span>
                    <button
                      className={icon}
                      type="button"
                      aria-label={f.label + ' выше'}
                      disabled={!i}
                      onClick={() => move(i, -1)}
                    >
                      <ArrowUp size={15} />
                    </button>
                    <button
                      className={icon}
                      type="button"
                      aria-label={f.label + ' ниже'}
                      disabled={i === output.length - 1}
                      onClick={() => move(i, 1)}
                    >
                      <ArrowDown size={15} />
                    </button>
                    <button
                      type="button"
                      className={icon}
                      aria-label={'Убрать колонку ' + f.label}
                      onClick={() =>
                        set({
                          columns: q.columns.filter((k) => k !== f.key),
                          sort: q.sort === f.key ? '' : q.sort,
                        })
                      }
                    >
                      <Trash2 size={15} />
                    </button>
                  </div>
                ))}
              </div>
              {!!available.length && (
                <div className="flex flex-wrap gap-1.5">
                  {available.map((f) => (
                    <Button key={f.key} onClick={() => set({ columns: [...q.columns, f.key] })}>
                      <Plus size={12} />
                      {f.label}
                    </Button>
                  ))}
                </div>
              )}
              <div className="grid min-w-0 gap-2 sm:grid-cols-3">
                <label>
                  Сортировка
                  <select className={select} value={q.sort} onChange={(e) => set({ sort: e.target.value })}>
                    <option value="">Без сортировки</option>
                    {output.map((f) => (
                      <option key={f.key} value={f.key}>
                        {f.label}
                      </option>
                    ))}
                    {q.mode === 'count' && <option value="Total">Количество</option>}
                  </select>
                </label>
                <label>
                  Порядок
                  <select
                    disabled={!q.sort}
                    className={select}
                    value={q.desc ? 'desc' : 'asc'}
                    onChange={(e) => set({ desc: e.target.value === 'desc' })}
                  >
                    <option value="asc">По возрастанию</option>
                    <option value="desc">По убыванию</option>
                  </select>
                </label>
                <label>
                  Лимит строк
                  <input
                    className={select}
                    type="number"
                    min={1}
                    max={100000}
                    value={q.limit}
                    onChange={(e) => set({ limit: e.target.value })}
                  />
                </label>
              </div>
            </section>
          </div>
          <section className={box + ' xl:sticky xl:top-0'}>
            <div className="flex flex-wrap items-center justify-between gap-2 [&>span]:max-w-full [&>span]:flex-wrap">
              <h2 className="font-semibold">Запрос PDQL</h2>
              {result ? (
                <CopyButton key={result.text} label="Скопировать PDQL" text={result.text} />
              ) : (
                <Button disabled>Скопировать PDQL</Button>
              )}
            </div>
            {result ? (
              <>
                <p className="break-words text-text-secondary">{result.summary}</p>
                <pre
                  className="max-h-96 select-all overflow-auto whitespace-pre-wrap [overflow-wrap:anywhere] rounded border border-grid bg-app-bg p-3 font-mono text-xs leading-5"
                  aria-label="Готовый запрос"
                >
                  {result.text}
                </pre>
              </>
            ) : (
              <p className="text-kind-1" role="alert">
                {problem}
              </p>
            )}
            <p className="text-xs text-text-secondary">
              Скопируйте запрос и вставьте в редактор PDQL в MaxPatrol VM. Запрос не выполняется в STools.
              Доступность полей зависит от версии и прав в MP VM.
            </p>
          </section>
        </div>
      </div>
    </div>
  )
}
