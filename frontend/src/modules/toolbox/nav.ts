import { ListTree, ScrollText, Logs, FileSearch, Mail, ScanSearch, Link2, Binary, Calculator, EyeOff, SquareTerminal, ListFilter, FileJson, Workflow, Regex, FileKey, type LucideIcon } from 'lucide-react'

export interface ToolboxTab {
  to: string
  label: string
  match: (path: string) => boolean
}

export interface ToolboxSection {
  to: string
  label: string
  icon: LucideIcon
  /** Вкладки сверху над страницей; у раздела без вкладок — только заголовок. */
  tabs: ToolboxTab[]
  match: (path: string) => boolean
}

const exact = (to: string) => (p: string) => p === to

// Карточка и форма задания живут под /toolbox/scrub/… — это вкладка «Задания» раздела Blindspot.
const BLINDSPOT_TABS: ToolboxTab[] = [
  { to: '/toolbox', label: 'Задания', match: (p) => p === '/toolbox' || p.startsWith('/toolbox/scrub/') },
  { to: '/toolbox/reverse', label: 'Обратный перевод', match: exact('/toolbox/reverse') },
  { to: '/toolbox/aliases', label: 'Соответствия', match: exact('/toolbox/aliases') },
]

const LINUX_TABS: ToolboxTab[] = [
  { to: '/toolbox/linux', label: 'Unix time', match: exact('/toolbox/linux') },
  { to: '/toolbox/linux/cron', label: 'Cron', match: exact('/toolbox/linux/cron') },
]

/** Разделы модуля ToolBox: пункты меню слева, у каждого — шапка с заголовком и вкладками. */
export const TOOLBOX_SECTIONS: ToolboxSection[] = [
  { to: '/toolbox', label: 'Blindspot', icon: EyeOff, tabs: BLINDSPOT_TABS, match: (p) => BLINDSPOT_TABS.some((t) => t.match(p)) },
  { to: '/toolbox/mail', label: 'Анализ писем', icon: Mail, tabs: [], match: exact('/toolbox/mail') },
  { to: '/toolbox/windows-events', label: 'События Windows', icon: Logs, tabs: [], match: exact('/toolbox/windows-events') },
  { to: '/toolbox/files', label: 'Анализ файлов', icon: FileSearch, tabs: [], match: exact('/toolbox/files') },
  { to: '/toolbox/ioc', label: 'Извлечение IOC', icon: ScanSearch, tabs: [], match: exact('/toolbox/ioc') },
  { to: '/toolbox/url', label: 'Анализ URL', icon: Link2, tabs: [], match: exact('/toolbox/url') },
  { to: '/toolbox/pdql', label: 'Конструктор PDQL', icon: ListTree, tabs: [], match: exact('/toolbox/pdql') },
  { to: '/toolbox/compare', label: 'Сравнение', icon: ListFilter, tabs: [], match: exact('/toolbox/compare') },
  { to: '/toolbox/validator', label: 'Валидатор', icon: FileJson, tabs: [], match: exact('/toolbox/validator') },
  { to: '/toolbox/data', label: 'Разбор логов', icon: ScrollText, tabs: [], match: exact('/toolbox/data') },
  { to: '/toolbox/decoder', label: 'Декодер', icon: Workflow, tabs: [], match: exact('/toolbox/decoder') },
  { to: '/toolbox/regex', label: 'Regex', icon: Regex, tabs: [], match: exact('/toolbox/regex') },
  { to: '/toolbox/certificates', label: 'Сертификаты', icon: FileKey, tabs: [], match: exact('/toolbox/certificates') },
  { to: '/toolbox/base64', label: 'Base64', icon: Binary, tabs: [], match: exact('/toolbox/base64') },
  { to: '/toolbox/ip', label: 'IP-калькулятор', icon: Calculator, tabs: [], match: exact('/toolbox/ip') },
  { to: '/toolbox/linux', label: 'Linux', icon: SquareTerminal, tabs: LINUX_TABS, match: (p) => LINUX_TABS.some((t) => t.match(p)) },
]

export const sectionFor = (path: string) => TOOLBOX_SECTIONS.find((s) => s.match(path)) ?? null
