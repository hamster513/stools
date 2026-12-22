import { useState, useEffect, type ReactNode } from 'react'
import { useRouter } from '@/lib/router'
import { TOOLBOX_SECTIONS } from '../nav'
import { bench, DeskContext, grouping, category, engine, type Option, type Entry } from '../lib/desk'
import type { Row } from '../lib/workbench'
const basic: Entry[] = [
  {
    id: 'session',
    title: 'Расследование',
    section: 'Рабочая сессия',
    hint: 'Хронология, отчёт, ИИ',
    to: bench + 'session',
  },
  ...TOOLBOX_SECTIONS.map((s) => ({
    id: s.to.slice(9) || 'blindspot',
    title: s.label,
    section: grouping[s.to.slice(9)] || 'Расследования',
    hint: s.tabs.map((t) => t.label).join(' '),
    to: s.to,
  })),
  { id: 'cron', title: 'Cron', section: 'Linux', hint: 'Расписание', to: '/toolbox/linux/cron' },
  ...['ldap', 'siem', 'xsd'].map((id) => ({
    id,
    title: id === 'xsd' ? 'XML по XSD' : 'Конструктор ' + id.toUpperCase(),
    hint: '',
    section: id === 'xsd' ? 'Данные и преобразования' : 'Конструкторы запросов',
    to: bench + id,
  })),
]
export function DeskProvider({
  login,
  children,
  onScrub,
}: {
  login: string
  children: ReactNode
  onScrub: (f: File) => void
}) {
  const { path, navigate } = useRouter()
  const [tools, setTools] = useState<Option[]>([]),
    [error, setError] = useState('')
  const [rows, setRows] = useState<Row[]>([])
  const [handoff, setHandoff] = useState<{ to: string; text: string }>()
  if (handoff && handoff.to !== path) setHandoff(undefined)
  useEffect(() => {
    const w = engine()
    w.onmessage = (e) => {
      if (e.data.catalog) setTools(e.data.catalog)
      else setError('Не удалось прочитать каталог')
      w.terminate()
    }
    w.onerror = () => {
      setError('Не удалось загрузить каталог. Обновите страницу.')
      w.terminate()
    }
    w.postMessage({ id: '' })
    return () => w.terminate()
  }, [])
  const entries = [
    ...basic,
    ...tools.map((t) => ({
      id: t.id,
      title: t.title,
      section: category(t.id),
      to: bench + t.id,
      hint: t.hint,
    })),
  ]
  function add(items: Row[]) {
    if (
      rows.length + items.length > 20000 ||
      JSON.stringify(rows).length + JSON.stringify(items).length > 12000000
    )
      throw Error('Сессия заполнена. Выберите меньше строк или очистите её.')
    setRows([...rows, ...items])
  }
  function send(to: string, text: string) {
    if (to === '/toolbox/scrub/new') onScrub(new File([text], 'report.txt', { type: 'text/plain' }))
    else setHandoff({ to, text })
    navigate(to)
  }
  return (
    <DeskContext.Provider
      value={{
        entries,
        tools,
        error,
        rows,
        login,
        add,
        remove: (items) => {
          const selected = new Set(items.map((x) => Number(x.Позиция) - 1))
          setRows(rows.filter((_, i) => !selected.has(i)))
        },
        clear: () => {
          setRows([])
          setHandoff(undefined)
        },
        send,
        incoming: handoff?.text ?? '',
      }}
    >
      {children}
    </DeskContext.Provider>
  )
}
