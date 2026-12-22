import { useEffect, useMemo, useRef, useState } from 'react'
import { Button } from '@/components/ui/Button'
import { FIELD } from '@/components/ui/Field'
import { safeRows } from '../lib/summary'
import { CaseExport } from './CaseExport'
import { api } from '@/api/client'
import { bench, useDesk, persist, saved } from '../lib/desk'
import { cves, lookupTerms, searchOne, stix, navigator } from '../lib/outcomes'
import { downloadLocal } from '../lib/download'
import type { Row } from '../lib/workbench'

function save(name: string, v: unknown) {
  downloadLocal(name, JSON.stringify(v, null, 2), 'application/json')
}
const short = (s: string) => (s.length > 180 ? s.slice(0, 177) + '…' : s)
function Fields({ row }: { row: Row }) {
  const [open, setOpen] = useState(false)
  return (
    <details onToggle={(e) => setOpen(e.currentTarget.open)}>
      <summary className="cursor-pointer">Все поля</summary>
      {open && <pre className="w-72 whitespace-pre-wrap break-all">{JSON.stringify(row, null, 2)}</pre>}
    </details>
  )
}
function Packages({ rows, put }: { rows: Row[]; put: (rows: Row[]) => void }) {
  const packages = useMemo(() => {
    const seen = new Set<string>()
    return rows.flatMap((r) => {
      const name = r.Пакет || r.Компонент,
        version = r.Версия,
        os = r.Дистрибутив || ''
      const key = JSON.stringify([name, version, os])
      if (!name || !version || seen.has(key)) return []
      seen.add(key)
      return [{ name, version, os }]
    })
  }, [rows])
  const [result, setResult] = useState<Row[]>([]),
    [busy, setBusy] = useState(false)
  if (!packages.length) return null
  async function check() {
    setBusy(true)
    setResult([])
    try {
      setResult(await api.post<Row[]>('/api/toolbox/packages', { packages }))
    } catch {
      setResult([{ Статус: 'Сверка недоступна. Проверьте права на активы и VM и размер полей.' }])
    } finally {
      setBusy(false)
    }
  }
  return (
    <details className="rounded border border-grid p-3">
      <summary className="cursor-pointer font-semibold">
        Сопоставить версии с SBOM · {packages.length}
      </summary>
      <p className="my-2 text-xs">
        Во внутреннюю базу STools уйдут названия, версии и дистрибутивы. Выберите до 50 пакетов. Совпадение с
        находкой на другом хосте требует проверки исправлений поставщика.
      </p>
      <pre className="mb-2 max-h-40 overflow-auto whitespace-pre-wrap break-all">
        {packages
          .slice(0, 50)
          .map((p) => [p.name, p.version, p.os].join(' '))
          .join('\n')}
      </pre>
      <Button disabled={busy || packages.length > 50} onClick={check}>
        {busy ? 'Сверка…' : 'Сверить с SBOM'}
      </Button>
      {!!result.length && <Grid rows={result} />}
      {result.some((r) => r.Пакет) && (
        <Button onClick={() => put(result.filter((r) => r.Пакет))}>
          Добавить совпадения в расследование
        </Button>
      )}
    </details>
  )
}
function Grid({ rows, selected, change }: { rows: Row[]; selected?: Set<Row>; change?: (r: Row) => void }) {
  const [n, setN] = useState(0)
  const page = Math.min(n, Math.max(0, Math.ceil(rows.length / 100) - 1))
  const visible = rows.slice(page * 100, (page + 1) * 100)
  const keys = [...new Set(visible.flatMap((r) => Object.keys(r)))].slice(0, 24)
  if (!rows.length) return <p className="text-sm text-text-secondary">Нет строк для показа</p>
  return (
    <>
      <div className="max-h-[55vh] overflow-auto rounded border border-grid">
        <table className="min-w-full text-left text-xs">
          <thead className="sticky top-0 bg-surface">
            <tr>
              {change && <th className="p-2">№</th>}
              {keys.map((k) => (
                <th key={k} className="whitespace-nowrap p-2">
                  {k}
                </th>
              ))}
              <th className="p-2">Детали</th>
            </tr>
          </thead>
          <tbody>
            {visible.map((row, i) => (
              <tr key={i} className="border-t border-grid align-top hover:bg-row-hover">
                {change && (
                  <td className="p-2">
                    <input
                      type="checkbox"
                      aria-label={'Строка ' + (page * 100 + i + 1)}
                      checked={selected?.has(row)}
                      onChange={() => change(row)}
                    />
                  </td>
                )}
                {keys.map((k) => (
                  <td
                    key={k}
                    className="min-w-24 max-w-80 whitespace-pre-wrap break-words p-2 [overflow-wrap:anywhere]"
                  >
                    {!Object.hasOwn(row, k) ? (
                      '—'
                    ) : k === 'Ссылка' && /^\/(?![/\\])/.test(row[k]) ? (
                      <a className="underline" target="_blank" rel="noreferrer" href={row[k]}>
                        Открыть
                      </a>
                    ) : (
                      short(row[k] || '—')
                    )}
                  </td>
                ))}
                <td className="p-2">
                  <Fields row={row} />
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {rows.length > 100 && (
        <div className="flex items-center gap-2">
          <Button disabled={!page} onClick={() => setN(page - 1)}>
            Назад
          </Button>
          {page + 1} / {Math.ceil(rows.length / 100)}
          <Button disabled={(page + 1) * 100 >= rows.length} onClick={() => setN(page + 1)}>
            Дальше
          </Button>
        </div>
      )}
    </>
  )
}
function Explain({ rows }: { rows: Row[] }) {
  const [mode, setMode] = useState<'internal' | 'public' | 'redacted'>('internal')
  const [answer, setAnswer] = useState(''),
    [loading, setLoading] = useState(false)
  const tokens = lookupTerms(rows).filter((s) => /^(?:CVE-\d{4}-\d{4,19}|T\d{4}(?:\.\d{3})?)$/.test(s))
  const raw = safeRows(rows.slice(0, 100))
    .map((row) => JSON.stringify(row))
    .join('\n')
  const text =
    mode === 'internal'
      ? raw.slice(0, 12000)
      : mode === 'public'
        ? tokens.slice(0, 100).join('\n')
        : ['Событий: ' + rows.length, 'Индикаторов: ' + tokens.length].join('\n')
  async function explain() {
    setLoading(true)
    try {
      const out = await api.post<{ explanation: string; limitations: string }>('/api/toolbox/explain', {
        mode,
        text,
        confirmed: true,
      })
      setAnswer(out.explanation + '\n\nОграничения · ' + out.limitations)
    } catch {
      setAnswer('Задача недоступна. Проверьте права и настройки модели TBX.')
    } finally {
      setLoading(false)
    }
  }
  return (
    <details className="rounded border border-grid p-3">
      <summary className="cursor-pointer font-semibold">Объяснить с помощью ИИ</summary>
      <p className="my-2">
        Перед отправкой проверьте весь фрагмент. Для публичных номеров и счётчиков возможна внешняя модель.
      </p>
      <select
        aria-label="Данные для модели"
        disabled={loading}
        className={FIELD}
        value={mode}
        onChange={(e) => {
          setMode(e.target.value as typeof mode)
          setAnswer('')
        }}
      >
        <option value="internal">Фрагмент · только локальная модель</option>
        <option value="public">Только публичные CVE и ATT&CK</option>
        <option value="redacted">Только счётчики</option>
      </select>
      <pre className="my-2 max-h-64 overflow-auto whitespace-pre-wrap break-all text-xs">
        {text || 'Нет подходящих идентификаторов'}
      </pre>
      <Button disabled={!text || loading} onClick={explain}>
        {loading
          ? 'Ожидание…'
          : mode === 'internal'
            ? 'Передать локальной модели'
            : 'Подтвердить передачу модели'}
      </Button>
      {answer && <p className="mt-3 whitespace-pre-wrap break-words">Ответ модели · {answer}</p>}
    </details>
  )
}
export function ResultGrid({
  rows,
  session = false,
  tool,
}: {
  rows: Row[]
  session?: boolean
  tool: string
}) {
  const desk = useDesk()
  const [query, setQuery] = useState(''),
    [selected, setSelected] = useState(new Set<Row>()),
    [message, setMessage] = useState('')
  const [hits, setHits] = useState<Row[]>([]),
    [busy, setBusy] = useState(false)
  const [filter, setFilter] = useState(''),
    [target, setTarget] = useState('/toolbox/ioc')
  const key = 'tbx:filters:' + desk.login + ':' + tool
  const [filters, setFilters] = useState(() => saved(key))
  const run = useRef(0)
  useEffect(
    () => () => {
      run.current++
    },
    [],
  )
  const fields = useMemo(() => [...new Set(rows.slice(0, 100).flatMap((r) => Object.keys(r)))], [rows])
  const filtered = useMemo(() => {
    const terms = query.trim().toLowerCase().split(/\s+/).filter(Boolean)
    if (!terms.length) return rows
    return rows.filter((r) => {
      const s = (
        filter && Object.hasOwn(r, filter) ? r[filter] : filter ? '' : Object.values(r).join(' ')
      ).toLowerCase()
      return terms.every((q) => s.includes(q))
    })
  }, [query, filter, rows])
  const chosen = selected.size ? filtered.filter((r) => selected.has(r)) : filtered
  const [expanded, expand] = useState(false),
    [edited, edit] = useState<string | null>(null)
  const terms = lookupTerms(session ? safeRows(chosen) : chosen)
  const reviewed =
    edited === null
      ? terms
      : [
          ...new Set(
            edited
              .split('\n')
              .map((s) => s.trim())
              .filter(Boolean),
          ),
        ]
  const ids = cves(chosen)
  const techniques = terms.filter((t) => /^T\d{4}(?:\.\d{3})?$/.test(t))
  const transfer = !expanded
    ? ''
    : target.endsWith('/new')
      ? JSON.stringify(session ? safeRows(chosen) : chosen, null, 2)
      : terms.length
        ? terms.join('\n')
        : (session ? safeRows(chosen) : chosen).map((r) => r.Сообщение || JSON.stringify(r)).join('\n')
  const histogram = useMemo(() => {
    const m = new Map<string, number>()
    for (const r of filtered) {
      const k = r.Формат || r.Тип || r.Событие || r.Источник || r.Статус
      if (k) m.set(k, (m.get(k) ?? 0) + 1)
    }
    return [...m].sort((a, b) => b[1] - a[1]).slice(0, 10)
  }, [filtered])
  function clear() {
    edit(null)
    run.current++
    setBusy(false)
    setSelected(new Set())
    setHits([])
    setMessage('')
  }
  function put(values: Row[]) {
    try {
      desk.add(values.map((r) => ({ ...r, Инструмент: r.Инструмент || tool })))
      setMessage('В расследование добавлено строк · ' + values.length)
    } catch (e) {
      setMessage((e as Error).message)
    }
  }
  async function lookup() {
    const token = ++run.current
    setBusy(true)
    setHits([])
    setMessage('')
    const all: Row[] = []
    for (const t of reviewed) {
      if (token !== run.current) return
      try {
        all.push(...(await searchOne(t)))
      } catch {
        all.push({ Запрос: t, Статус: 'Ошибка источника' })
      }
      if (token !== run.current) return
      setHits([...all])
    }
    setBusy(false)
  }
  function output() {
    const payload = stix(chosen)
    if (!payload.objects.length) {
      setMessage('Нет подходящих индикаторов для STIX')
      return
    }
    save('indicators.stix.json', payload)
    setMessage('Выгружено индикаторов · ' + payload.objects.length + ' из ' + chosen.length)
  }
  const editFilters = (x: string[]) => {
    if (persist(key, x)) setFilters(x)
    else setMessage('Хранилище недоступно')
  }
  return (
    <div className="min-w-0 space-y-3">
      <div className="flex flex-wrap items-center gap-2">
        <select
          aria-label="Поле поиска"
          className={FIELD + ' max-w-52'}
          value={filter}
          onChange={(e) => {
            setFilter(e.target.value)
            clear()
          }}
        >
          <option value="">Все поля</option>
          {fields.map((k) => (
            <option key={k}>{k}</option>
          ))}
        </select>
        <input
          type="search"
          className={FIELD + ' min-w-0 flex-1 basis-52'}
          value={query}
          aria-label="Фильтр результатов"
          placeholder="Поиск по словам"
          onChange={(e) => {
            setQuery(e.target.value)
            clear()
          }}
        />
        <span>
          {filtered.length} из {rows.length} · выбрано {chosen.length}
        </span>
      </div>
      {tool === 'win-correlation' && (
        <div className="flex flex-wrap gap-2">
          <Button
            disabled={!query}
            onClick={() => editFilters([...new Set([query, ...filters])].slice(0, 12))}
          >
            Сохранить текст фильтра на устройстве
          </Button>
          {filters.map((x) => (
            <span key={x}>
              <Button
                onClick={() => {
                  clear()
                  setQuery(x)
                }}
              >
                {short(x)}
              </Button>
              <Button aria-label="Удалить фильтр" onClick={() => editFilters(filters.filter((f) => f !== x))}>
                ×
              </Button>
            </span>
          ))}
        </div>
      )}
      {!!histogram.length && (
        <details>
          <summary className="cursor-pointer">Распределение записей</summary>
          {histogram.map(([k, n]) => (
            <div key={k} className="flex items-center gap-2">
              <span className="w-52 truncate">{k}</span>
              <progress max={filtered.length} value={n} />
              {n}
            </div>
          ))}
        </details>
      )}
      <Grid
        rows={filtered}
        selected={selected}
        change={(r) => {
          const next = new Set(selected)
          if (!next.delete(r)) next.add(r)
          clear()
          setSelected(next)
        }}
      />
      {chosen.length > 0 && (
        <>
          <p className="text-xs text-text-secondary">
            {selected.size
              ? 'Действия применяются к отмеченным строкам.'
              : 'Без отметок действия применяются ко всей выборке.'}
          </p>
          <div className="flex flex-wrap items-center gap-2">
            {session ? (
              <Button
                onClick={() => {
                  desk.remove(chosen)
                  clear()
                }}
              >
                Убрать из сессии
              </Button>
            ) : (
              <Button variant="primary" onClick={() => put(chosen)}>
                В расследование · {chosen.length}
              </Button>
            )}
            <Button onClick={() => save('tbx.json', session ? safeRows(chosen) : chosen)}>
              {session ? 'JSON · поля отчёта' : 'Скачать JSON'}
            </Button>
            {!!ids.length && (
              <Button onClick={() => desk.send('/toolbox/pdql', ids.join('\n'))}>
                В PDQL · {ids.length} CVE
              </Button>
            )}
            {techniques.length > 0 && (
              <Button onClick={() => save('navigator.json', navigator(techniques))}>Слой ATT&CK</Button>
            )}
            {chosen.some((r) => r.Значение) && <Button onClick={output}>STIX 2.1</Button>}
            {selected.size > 0 && <Button onClick={clear}>Снять отметки</Button>}
          </div>
          {message && <p role="status">{message}</p>}
          <Packages
            key={JSON.stringify([
              query,
              filter,
              chosen.length,
              selected.size ? [...selected].map((r) => rows.indexOf(r)) : [],
            ])}
            rows={chosen}
            put={put}
          />
          <details onToggle={(e) => expand(e.currentTarget.open)} className="rounded border border-grid p-3">
            <summary className="cursor-pointer font-semibold">Передать в другой инструмент</summary>
            <select
              className={FIELD + ' mt-2 max-w-full'}
              aria-label="Назначение"
              value={target}
              onChange={(e) => setTarget(e.target.value)}
            >
              <option value="/toolbox/ioc">Извлечение IOC</option>
              <option value="/toolbox/data">Разбор логов</option>
              <option value="/toolbox/decoder">Декодер</option>
              <option value={bench + 'siem'}>Черновик для Threat Hunting</option>
              <option value={bench + 'ldap'}>Конструктор LDAP</option>
              <option value="/toolbox/scrub/new">Blindspot · весь отчёт</option>
            </select>
            <pre className="my-2 max-h-40 overflow-auto whitespace-pre-wrap break-all text-xs">
              {transfer.slice(0, 12000)}
              {transfer.length > 12000 ? '… (показано начало)' : ''}
            </pre>
            <Button onClick={() => desk.send(target, transfer)}>Передать в этой вкладке</Button>
          </details>
          {!!terms.length && (
            <details className="rounded border border-grid p-3">
              <summary className="cursor-pointer font-semibold">
                Что мы знаем об этом? · {terms.length}
              </summary>
              <p className="my-2 text-xs">
                Будут переданы указанные значения во внутренний поиск STools. До 50 за один раз. Снимки старше
                30 дней отмечаются отдельно. Сверьте дату аудита перед выводом.
              </p>
              <textarea
                aria-label="Значения для внутреннего поиска"
                rows={Math.min(6, terms.length + 1)}
                className={FIELD + ' mb-2 w-full'}
                disabled={busy}
                value={edited ?? terms.join('\n')}
                onChange={(e) => {
                  edit(e.target.value)
                  setHits([])
                }}
              />
              {busy ? (
                <Button
                  onClick={() => {
                    run.current++
                    setBusy(false)
                    setMessage('Поиск остановлен. Результат неполный.')
                  }}
                >
                  Остановить
                </Button>
              ) : (
                <Button
                  disabled={
                    !reviewed.length ||
                    reviewed.length > 50 ||
                    reviewed.some((t) => t.length > 253 || t.includes('://'))
                  }
                  onClick={lookup}
                >
                  Проверить в STools
                </Button>
              )}
              {!!hits.length && (
                <div className="mt-2 space-y-2">
                  <p>
                    По полученным записям · хостов{' '}
                    {new Set(hits.filter((h) => h.Объект?.startsWith('vm_hosts/')).map((h) => h.Объект)).size}{' '}
                    · образов{' '}
                    {new Set(hits.filter((h) => h.Объект?.startsWith('images/')).map((h) => h.Объект)).size}
                  </p>
                  <Grid rows={hits} />
                  <Button onClick={() => put(hits)}>Добавить результаты в расследование</Button>
                </div>
              )}
            </details>
          )}
          {session && <CaseExport rows={chosen} />}
          {session && (
            <Explain
              key={JSON.stringify([query, filter, chosen.length, rows.indexOf(chosen[0])])}
              rows={chosen}
            />
          )}
        </>
      )}
    </div>
  )
}
