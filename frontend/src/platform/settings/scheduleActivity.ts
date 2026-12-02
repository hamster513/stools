export interface Runtime { median: number; last: number; count: number }
export interface ActivityEvent {
  key: string; title: string; start: string; end: string | null
  status?: string; run_id?: number; conflict?: boolean
}
export interface ActivityDay { date: string; start: string; end: string; ticks: string[] }
export interface Activity {
  now: string; today: string; latest: string; tz: string; sample_days: number
  days: ActivityDay[]; stats: Record<string, Runtime>; actual: ActivityEvent[]; planned: ActivityEvent[]
}

export function duration(seconds: number | null | undefined): string {
  if (seconds == null || !Number.isFinite(seconds)) return '—'
  const value = Math.max(0, Math.round(seconds))
  if (value < 60) return `${value} с`
  const mins = Math.floor(value / 60)
  if (mins < 60) return `${mins} мин${value % 60 ? ` ${value % 60} с` : ''}`
  return `${Math.floor(mins / 60)} ч${mins % 60 ? ` ${mins % 60} мин` : ''}`
}

export function offsetDate(isoDay: string, days: number) {
  const d = new Date(isoDay + 'T12:00:00Z')
  d.setUTCDate(d.getUTCDate() + days)
  return d.toISOString().slice(0, 10)
}

export function dayGroups(events: ActivityEvent[], day: ActivityDay) {
  const begin = Date.parse(day.start), end = Date.parse(day.end)
  const groups: { from: number; to: number; events: ActivityEvent[] }[] = []
  const visible = events.map(event => {
    const start = Date.parse(event.start), finish = event.end ? Date.parse(event.end) : start
    return { event, start, finish }
  }).filter(e => e.start < end && (e.finish > begin || (e.start === e.finish && e.start >= begin)))
    .sort((a, b) => a.start - b.start)
  for (const { event, start, finish } of visible) {
    const from = Math.max(begin, start), to = Math.min(end, finish)
    const previous = groups.at(-1)
    if (previous && (from < previous.to || from === previous.from)) {
      previous.to = Math.max(previous.to, to)
      previous.events.push(event)
    } else {
      groups.push({ from, to, events: [event] })
    }
  }
  return groups
}
