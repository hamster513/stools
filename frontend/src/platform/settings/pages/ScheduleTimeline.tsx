import { useState } from 'react'
import { CalendarDays, ChevronLeft, ChevronRight, Clock3, X } from 'lucide-react'
import { dayGroups, duration, offsetDate, type Activity, type ActivityDay, type ActivityEvent } from '../scheduleActivity'
import { STATUS } from '@/platform/syncQueue/types'

type Span = 'day' | 'week'
const control = 'inline-flex min-h-8 items-center justify-center rounded px-2 text-xs hover:bg-row-hover focus-visible:ring-2 focus-visible:ring-focus-ring disabled:opacity-40'
const colors = { fact: 'bg-attack-suggested', plan: 'border border-dashed border-attack-suggested bg-attack-suggested/15',
  clash: 'border border-risk-high bg-risk-high/30', ongoing: 'bg-primary' }
const dayLabel = (iso: string, long = false) => new Date(iso + 'T12:00:00Z').toLocaleDateString('ru-RU',
  { timeZone: 'UTC', weekday: long ? 'long' : 'short', day: 'numeric', month: long ? 'long' : 'short' })

export function ScheduleTimeline({ data, span, setSpan, go }: {
  data: Activity; span: Span; setSpan: (span: Span) => void; go: (day: string | null) => void
}) {
  const [picked, setPicked] = useState('')
  const [first] = data.days, last = data.days[data.days.length - 1]
  const time = new Intl.DateTimeFormat('ru-RU', { timeZone: data.tz, hour: '2-digit', minute: '2-digit' })
  const stamp = new Intl.DateTimeFormat('ru-RU', { timeZone: data.tz, day: '2-digit', month: '2-digit', hour: '2-digit', minute: '2-digit' })
  const changeDay = (day: string | null) => { setPicked(''); go(day) }
  const changeSpan = (value: Span) => { setPicked(''); setSpan(value) }
  const next = offsetDate(first.date, data.days.length)
  const days = data.days.map(day => ({ day, fact: dayGroups(data.actual, day), plan: dayGroups(data.planned, day) }))
  const pos = (ms: number, day: ActivityDay) => (ms - Date.parse(day.start)) * 100 / (Date.parse(day.end) - Date.parse(day.start))
  const pools = days.flatMap(({ day, fact, plan }) => ([['fact', fact], ['plan', plan]] as const).flatMap(([kind, groups]) =>
    groups.map(group => ({ key: `${day.date}/${kind}/${group.from}`, group, planned: kind === 'plan' }))))
  const selected = pools.find(item => item.key === picked)
  const count = data.actual.length + data.planned.length
  const conflict = data.planned.filter(e => e.conflict).length
  function tip(events: ActivityEvent[], planned: boolean) {
    const firstEvent = events[0]
    return `${planned ? 'План' : 'Факт'} · ${time.format(new Date(firstEvent.start))} · ${events.length > 1 ? `Задач: ${events.length}` : firstEvent.title}`
  }
  return <section aria-label="Занятость очереди" className="overflow-hidden rounded-lg border border-grid bg-surface">
    <div className="flex flex-wrap items-center justify-between gap-3 px-4 py-3">
      <div className="flex items-center gap-2"><CalendarDays size={17} className="text-attack-suggested" aria-hidden />
        <h2 className="font-semibold">Занятость очереди</h2><span className="text-xs text-text-secondary">{data.tz}</span>
      </div>
      <div className="flex gap-0.5 rounded border border-grid p-0.5" role="group" aria-label="Масштаб шкалы">
        {(['day', 'week'] as const).map(s => <button key={s} className={`${control} ${span === s ? 'bg-row-selected font-semibold' : 'text-text-secondary'}`}
          aria-pressed={span === s} onClick={() => changeSpan(s)}>{s === 'day' ? 'День' : 'Неделя'}</button>)}
      </div>
    </div>
    <div className="flex flex-wrap items-center gap-2 border-y border-grid px-3 py-1.5">
      <button className={control} aria-label="Предыдущий период" onClick={() => changeDay(offsetDate(first.date, -data.days.length))}><ChevronLeft size={16}/></button>
      <span className="text-sm font-medium">{span === 'day' ? dayLabel(first.date, true) : `${dayLabel(first.date)} — ${dayLabel(last.date)}`}</span>
      <button className={control} aria-label="Следующий период" disabled={next > data.latest} onClick={() => changeDay(next)}><ChevronRight size={16}/></button>
      <button className={control} onClick={() => changeDay(null)}>Сегодня</button>
      <label className="ml-auto"><span className="sr-only">Дата шкалы</span><input type="date" max={data.latest} value={first.date}
        className="min-w-0 rounded border border-grid bg-app-bg px-1 py-1 text-xs" onChange={e => { if (e.target.value && e.target.value <= data.latest) changeDay(e.target.value) }} /></label>
    </div>
    <div className="space-y-1 px-3 py-2">
      {days.map(({ day, fact, plan }, index) => {
        const now = pos(Date.parse(data.now), day)
        const busy = fact.reduce((sum, group) => sum + (group.to - group.from) / 1000, 0)
        return <div key={day.date} className="grid grid-cols-[5.5rem_minmax(0,1fr)] items-end gap-x-2">
          {index === 0 && <><span/><div className="relative mb-1 mr-1 h-3 text-[10px] tabular-nums text-text-secondary">
            {day.ticks.map((at, i) => <span className="absolute" key={at} style={{ left: `${pos(Date.parse(at), day)}%` }}>{['00', '06', '12', '18'][i]}</span>)}
            <span className="absolute right-0">24</span></div></>}
          <div className="self-center text-xs"><button className="text-left font-medium hover:underline" onClick={() => { changeSpan('day'); changeDay(day.date) }}>{dayLabel(day.date)}</button>
            <div className="text-[10px] text-text-secondary">Занято {duration(busy)}</div></div>
          <div className="relative my-0.5 rounded border border-grid bg-app-bg py-0.5">
            {day.ticks.slice(1).map(at => <span key={at} className="pointer-events-none absolute inset-y-0 border-l border-grid" style={{ left: `${pos(Date.parse(at), day)}%` }} />)}
            {([['fact', fact], ['plan', plan]] as const).map(([kind, groups]) => <div key={kind} className="relative h-4">
              {groups.map(group => {
                const key = `${day.date}/${kind}/${group.from}`, planned = kind === 'plan'
                const clash = planned && group.events.some(e => e.conflict), ongoing = !planned && group.events.some(e => e.status === 'running')
                const point = group.to === group.from
                return <button key={key} type="button" aria-label={tip(group.events, planned)} title={tip(group.events, planned)}
                  aria-pressed={picked === key} onClick={() => setPicked(picked === key ? '' : key)}
                  className={`absolute top-0.5 h-3 min-w-[4px] rounded-sm focus-visible:z-10 focus-visible:outline-2 focus-visible:outline-focus-ring ${picked === key ? 'z-10 ring-2 ring-text' : ''} ${clash ? colors.clash : ongoing ? colors.ongoing : planned ? colors.plan : colors.fact}`}
                  style={{ left: `min(calc(100% - 4px), ${pos(group.from, day)}%)`, width: point ? '4px' : `${pos(group.to, day) - pos(group.from, day)}%` }} />
              })}
            </div>)}
            {now >= 0 && now < 100 && <div aria-label="Текущее время" title="Сейчас" className="pointer-events-none absolute inset-y-0 border-l-2 border-text" style={{ left: `${now}%` }} />}
          </div>
        </div>
      })}
    </div>
    <div className="flex flex-wrap items-center gap-x-4 gap-y-1 border-t border-grid px-4 py-2 text-xs text-text-secondary">
      <span className="flex items-center gap-1.5"><i className={`h-2 w-4 rounded-sm ${colors.fact}`} />Факт</span>
      <span className="flex items-center gap-1.5"><i className={`h-2 w-4 rounded-sm ${colors.plan}`} />План по медиане</span>
      <span className="flex items-center gap-1.5"><i className="h-2.5 w-1 border border-attack-suggested"/>Старт без замеров</span>
      {conflict > 0 && <span className="flex items-center gap-1.5 text-risk-high"><i className={`h-2 w-4 ${colors.clash}`} />Возможное ожидание · {conflict}</span>}
      {count === 0 && <span>В этом периоде запусков нет.</span>}
    </div>
    {selected && <div className="border-t border-grid bg-app-bg px-4 py-2 text-xs" role="region" aria-label="Сведения об интервале">
      <div className="flex items-center justify-between"><strong>{selected.planned ? 'Запланированные задачи' : 'Выполнение'}</strong>
        <button className={control} aria-label="Закрыть сведения" onClick={() => setPicked('')}><X size={14}/></button></div>
      <ul className="max-h-44 space-y-1 overflow-y-auto">{selected.group.events.map((e, i) => <li key={`${e.key}/${i}`} className="flex flex-wrap items-baseline gap-x-3 py-0.5">
        <span className="font-medium">{e.title}</span><span className="tabular-nums">{stamp.format(new Date(e.start))}
          {e.end && ` — ${stamp.format(new Date(e.end))}`}</span>
        <span className="inline-flex items-center gap-1 text-text-secondary"><Clock3 size={12}/>{e.end ? duration((Date.parse(e.end) - Date.parse(e.start)) / 1000) : 'Нет замеров'}</span>
        {e.status && <span>{STATUS[e.status] ?? e.status}</span>}{e.conflict && <span className="text-risk-high">Возможное ожидание</span>}
      </li>)}</ul>
    </div>}
  </section>
}
