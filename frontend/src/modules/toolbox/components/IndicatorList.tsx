import {AddToCase} from '../components/AddToCase'
import { useEffect, useRef, useState } from 'react'
import { api } from '@/api/client'
import { Button } from '@/components/ui/Button'
import { FIELD } from '@/components/ui/Field'
import { CopyButton } from './CopyButton'
import { downloadLocal } from '../lib/download'
import { exportRows, inspectUrl, type Indicator, type UrlReport } from '../lib/indicators'
import type { IndexItem, IndexSource } from '@/platform/search/api'

const panel = 'space-y-3 rounded border border-grid bg-surface p-4 text-sm break-words'
export function UrlDetails({ report: r }: { report: UrlReport }) {
  return (
    <section className={panel}>
      <h3 className="font-semibold">
        Хост · <bdi className="font-mono break-all">{r.host}</bdi>
      </h3>
      {r.warnings.map((w) => (
        <p key={w} className="border-l-2 border-kind-1 pl-3">
          {w}
        </p>
      ))}
      <dl className="grid gap-x-4 gap-y-1 sm:grid-cols-[auto_1fr]">
        {Object.entries({
          Unicode: r.unicode,
          Протокол: r.protocol,
          Порт: r.port,
          Путь: r.path,
          Фрагмент: r.fragment,
        })
          .filter(([, v]) => v)
          .map(([k, v]) => (
            <div key={k} className="contents">
              <dt className="text-text-secondary">{k}</dt>
              <dd className="break-all font-mono">
                <bdi>{v}</bdi>
              </dd>
            </div>
          ))}
      </dl>
      {!!r.params.length && <h4 className="font-semibold">Параметры · {r.params.length}</h4>}
      {r.params.map((p, i) => (
        <div key={i} className="space-y-2 border-t border-grid pt-2">
          <p className="break-all font-mono">
            <bdi>{p.key}</bdi> = <bdi>{p.value}</bdi>
          </p>
          {p.decoded && (
            <p className="break-all">
              Расшифровка · <bdi>{p.decoded}</bdi>
            </p>
          )}
          {p.nested && (
            <details>
              <summary className="cursor-pointer">Вложенная ссылка · {p.nested.host}</summary>
              <UrlDetails report={p.nested} />
            </details>
          )}
        </div>
      ))}
      <div className="flex flex-wrap items-center gap-2 border-t border-grid pt-3">
        <span className="min-w-0 flex-1 break-all font-mono text-xs">
          <bdi>{r.safe}</bdi>
        </span>
        <CopyButton text={r.safe} label="Скопировать обезвреженную ссылку" />
      </div>
    </section>
  )
}

type Hit = { items: IndexItem[]; has_more: boolean; sources: IndexSource[] }
const canLookup = (r: Indicator) => r.type !== 'URL' && r.value.length <= 255
export function IndicatorList({ rows }: { rows: Indicator[] }) {
  const [kind, setKind] = useState(''),
    [scope, setScope] = useState(''),
    [safe, setSafe] = useState(true)
  const [limit, setLimit] = useState(50),
    [active, setActive] = useState('')
  const [selected, setSelected] = useState<string[]>([]),
    [results, setResults] = useState(new Map<string, Hit | null>())
  const [busy, setBusy] = useState(false)
  const epoch = useRef(0)
  useEffect(
    () => () => {
      epoch.current++
    },
    [],
  )
  const counts = new Map<string, number>()
  for (const row of rows) counts.set(row.type, (counts.get(row.type) ?? 0) + 1)
  const visible = rows.filter((r) => (!kind || kind === r.type) && (!scope || scope === r.scope))
  const chosen=selected.length?visible.filter(r=>selected.includes(r.value)):visible
  async function lookup() {
    const id = ++epoch.current
    setBusy(true)
    for (const query of selected) {
      if (epoch.current !== id) return
      let hit: Hit | null = null
      try {
        hit = await api.post<Hit>('/api/search/index', { query, summary: false, limit: 3 })
      } catch {
        /* report separately from a successful empty search */
      }
      if (epoch.current !== id) return
      setResults((prev) => new Map(prev).set(query, hit))
    }
    setBusy(false)
  }
  if (!rows.length) return <p role="status">Индикаторы не найдены.</p>
  return (
    <section className="min-w-0 space-y-3 text-sm">
      <h2 className="font-semibold" role="status">
        Индикаторы · {rows.length} уникальных из {rows.reduce((n, r) => n + r.count, 0)} вхождений
      </h2>
      <div className="flex flex-wrap gap-2">
        {[['', rows.length] as const, ...counts].map(([name, n]) => (
          <Button
            key={name}
            aria-pressed={kind === name}
            variant={kind === name ? 'primary' : 'secondary'}
            onClick={() => {
              setKind(name)
              setScope('')
              setLimit(50)
              setSelected([])
              setActive('')
            }}
          >
            {name || 'Все'} · {n}
          </Button>
        ))}
        {(!kind || kind.startsWith('IPv')) && rows.some((r) => r.scope) && (
          <select
            className={FIELD}
            aria-label="Область IP"
            value={scope}
            onChange={(e) => {
              setScope(e.target.value)
              setSelected([])
              setLimit(50)
            }}
          >
            <option value="">Все адреса</option>
            {['Частный', 'Публичный', 'Специальный'].map((s) => (
              <option key={s}>{s}</option>
            ))}
          </select>
        )}
      </div>
      <div className="flex flex-wrap items-center gap-2">
        <label className="flex items-center gap-2">
          <input type="checkbox" checked={safe} onChange={(e) => setSafe(e.target.checked)} />
          Обезвредить при экспорте
        </label>
        {['TXT', 'CSV', 'JSON'].map((f) => (
          <Button
            key={f}
            disabled={!visible.length}
            onClick={() => downloadLocal('ioc.' + f.toLowerCase(), exportRows(visible, f, safe))}
          >
            {f}
          </Button>
        ))}
        <AddToCase count={chosen.length} collect={()=>chosen.map(r=>({Тип:r.type,Значение:r.value,Источник:'Индикаторы',Количество:String(r.count)}))}/>
        <CopyButton text={exportRows(visible, 'TXT', safe)} label="Скопировать список" />
      </div>
      <div className="flex flex-wrap items-center gap-2">
        <Button
          disabled={busy || !visible.some(canLookup)}
          onClick={() =>
            setSelected(
              visible
                .filter(canLookup)
                .slice(0, 20)
                .map((r) => r.value),
            )
          }
        >
          Выбрать до 20
        </Button>
        <Button disabled={busy || !selected.length} onClick={() => setSelected([])}>
          Снять выбор
        </Button>
        <Button variant="primary" loading={busy} disabled={!selected.length} onClick={lookup}>
          Найти в STools ({selected.length})
        </Button>
        {busy && (
          <Button
            onClick={() => {
              epoch.current++
              setBusy(false)
            }}
          >
            Остановить
          </Button>
        )}
      </div>
      <p className="text-xs text-text-secondary">
        Во внутренний поиск передаются только отмеченные значения. Полные URL исключены. Поиск по всем
        доступным источникам, до трёх совпадений на значение.
      </p>
      <div className="divide-y divide-grid rounded border border-grid">
        {visible.slice(0, limit).map((r) => {
          const hit = results.get(r.value),
            checked = selected.includes(r.value)
          return (
            <div key={r.type + r.value} className="space-y-2 px-3 py-2">
              <div className="flex flex-wrap items-center gap-2">
                {canLookup(r) && (
                  <input
                    type="checkbox"
                    aria-label={'Выбрать ' + r.value}
                    checked={checked}
                    disabled={busy || (!checked && selected.length >= 20)}
                    onChange={() =>
                      setSelected(checked ? selected.filter((x) => x !== r.value) : [...selected, r.value])
                    }
                  />
                )}
                <span className="w-20 text-xs text-text-secondary">{r.type}</span>
                <bdi className="min-w-32 flex-1 break-all font-mono text-xs">{r.value}</bdi>
                <span className="text-xs text-text-secondary">
                  {r.scope} ×{r.count}
                </span>
                {r.type === 'URL' && (
                  <Button onClick={() => setActive(active === r.value ? '' : r.value)}>
                    {active === r.value ? 'Свернуть' : 'Разобрать URL'}
                  </Button>
                )}
              </div>
              {active === r.value && r.type === 'URL' && <InlineUrl value={r.value} />}
              <IndicatorMatches hit={hit} />
            </div>
          )
        })}
      </div>
      {visible.length > limit && (
        <Button onClick={() => setLimit(limit + 50)}>Показать ещё · осталось {visible.length - limit}</Button>
      )}
    </section>
  )
}
function InlineUrl({ value }: { value: string }) {
  let report
  try {
    report = inspectUrl(value)
  } catch {
    return <p role="alert">Не удалось разобрать адрес в пределах ограничений.</p>
  }
  return <UrlDetails report={report} />
}

export function IndicatorMatches({ hit }: { hit: Hit | null | undefined }) {
  return (
    <>
      {hit === null && <p role="alert">Ошибка поиска. Повторите запрос.</p>}
      {hit && (
        <div className="space-y-1 text-xs text-text-secondary">
          {!hit.items.length && <p>Совпадений в доступном индексе нет</p>}
          {hit.items.map((item, i) => (
            <p key={i} className="break-all">
              {item.label} · {item.title} ·{' '}
              {item.reason === 'exact' ? 'Точное совпадение' : 'Связанная запись'}
              {item.historical ? ' · Архив' : ''}
            </p>
          ))}
          {hit.has_more && <p>Есть другие совпадения</p>}
          {(!hit.sources.length || hit.sources.some((s) => s.status !== 'ready')) && (
            <p>Индекс может быть неполным</p>
          )}
        </div>
      )}
    </>
  )
}
