import type { ScheduleView } from '@/platform/collector/types'

export const DAYS = ['Пн', 'Вт', 'Ср', 'Чт', 'Пт', 'Сб', 'Вс']

function dayLabel(days: number[]): string {
  const pattern = days.join('')
  if (pattern === '0123456') return 'Ежедневно'
  if (pattern === '01234') return 'По будням'
  if (pattern === '56') return 'По выходным'
  return days.map(d => DAYS[d]).join(', ')
}

export function scheduleText(s: ScheduleView | null): string {
  if (!s) return 'Вручную'
  const timing = s.weekdays?.length
    ? dayLabel(s.weekdays) + ' · ' + (s.run_times?.length ? s.run_times : [s.run_time]).join(', ')
    : `Каждые ${s.interval_hours} ч` + (s.window_from ? ` с ${s.window_from} до ${s.window_to}` : '')
  return s.enabled ? timing : `Выключено · ${timing}`
}
