import { MAX_INPUT_BYTES } from './structured.ts'
import { hasXmlDeclarations } from './validator.ts'

const windowsNS = 'http://schemas.microsoft.com/win/2004/08/events/event'
const providerName = 'Microsoft-Windows-Security-Auditing'
const titles = new Map(
  Object.entries({
    4624: 'Успешный вход',
    4625: 'Неудачная попытка входа',
    4634: 'Сеанс завершён',
    4648: 'Попытка входа с явно указанными учётными данными',
    4672: 'Новому сеансу назначены специальные привилегии',
    4688: 'Создан процесс',
    4740: 'Учётная запись заблокирована',
  }),
)
const logons = new Map(
  Object.entries({
    0: 'Системный',
    2: 'Интерактивный',
    3: 'Сетевой',
    4: 'Пакетный',
    5: 'Служба',
    7: 'Разблокировка',
    8: 'Сетевой (NetworkCleartext)',
    9: 'Новые учётные данные для исходящих подключений',
    10: 'Удалённый интерактивный',
    11: 'Интерактивный с кешированными данными',
    12: 'Удалённый интерактивный с кешированными данными',
    13: 'Разблокировка с кешированными данными',
  }),
)
const statusNames = new Map(
  Object.entries({
    C0000064: 'Учётная запись не найдена',
    C000006A: 'Неверный пароль',
    C000006D: 'Ошибка входа из-за имени или данных аутентификации',
    C000006E: 'Ограничение учётной записи',
    C000006F: 'Вход в запрещённое время',
    C0000070: 'Вход с этой станции запрещён',
    C0000071: 'Истёк срок действия пароля',
    C0000072: 'Учётная запись отключена',
    C0000193: 'Истёк срок действия учётной записи',
    C0000224: 'Необходимо сменить пароль',
    C0000234: 'Учётная запись заблокирована',
    C000015B: 'Тип входа не разрешён',
  }),
)
function status(code: string) {
  if (!/^(?:0x[\da-f]{1,8}|-?\d{1,10})$/i.test(code)) return ''
  const n = Number(code)
  if (n < -2147483648 || n > 4294967295) return ''
  return statusNames.get((n >>> 0).toString(16).toUpperCase()) ?? ''
}
const hint =
  'В «Просмотре событий» откройте «Подробности» → XML и скопируйте событие либо экспортируйте журнал в XML.'
const evtx = 'Выберите бинарный журнал EVTX через кнопку «Выбрать файл».'
export function isEvtx(bytes: Uint8Array) {
  return new TextDecoder().decode(bytes.subarray(0, 8)) === 'ElfFile\0'
}
const tooLarge = 'Размер ввода превышает 1 МиБ.'
export function decodeEvents(bytes: Uint8Array) {
  if (isEvtx(bytes)) throw new Error(evtx)
  if (bytes.length > MAX_INPUT_BYTES) throw new Error(tooLarge)
  const encoding =
    bytes[0] === 255 && bytes[1] === 254
      ? 'utf-16le'
      : bytes[0] === 254 && bytes[1] === 255
        ? 'utf-16be'
        : 'utf-8'
  try {
    return new TextDecoder(encoding, { fatal: true }).decode(bytes)
  } catch {
    throw new Error('Файл должен быть в UTF-8 или UTF-16 с BOM. ' + hint)
  }
}
type Fields = [string, string][]
export type RawEvent = {
  id: string
  provider: string
  computer: string
  time: string
  fields: Fields
  raw: string
}
type Obj = Record<string, unknown>
const object = (x: unknown): x is Obj => !!x && typeof x === 'object' && !Array.isArray(x)
function scalar(x: unknown): string {
  if (object(x)) x = x['#text'] ?? x.Value ?? x._text ?? x._
  return typeof x === 'string' || typeof x === 'number' || typeof x === 'boolean' ? String(x) : ''
}
function attr(x: unknown, key: string) {
  return scalar(object(x) ? (x[key] ?? x['@' + key] ?? x['@_' + key]) : x)
}
function jsonEvent(entry: unknown): RawEvent {
  const e = object(entry) && 'Event' in entry ? entry.Event : entry
  if (!object(e) || !object(e.System)) throw new Error('Нужны поля System и EventData. ' + hint)
  const sys = e.System,
    data = e.EventData,
    fields: Fields = []
  function append(k: string, v: unknown) {
    for (const item of Array.isArray(v) ? v : [v]) {
      if (k === 'Data' && object(item)) fields.push([attr(item, 'Name'), scalar(item)])
      else fields.push([k, scalar(item)])
    }
  }
  if (Array.isArray(data)) append('Data', data)
  else if (object(data)) for (const [k, v] of Object.entries(data)) append(k, v)
  else if (data != null) throw new Error('EventData должен быть объектом или массивом. ' + hint)
  return {
    id: scalar(sys.EventID),
    provider: attr(sys.Provider, 'Name'),
    computer: scalar(sys.Computer),
    time: attr(sys.TimeCreated, 'SystemTime'),
    fields,
    raw: JSON.stringify(entry),
  }
}
function xmlEvents(text: string): RawEvent[] {
  if (hasXmlDeclarations(text)) throw new Error('DTD и объявления ENTITY не поддерживаются.')
  const doc = new DOMParser().parseFromString(text, 'application/xml')
  const error = Array.from(doc.getElementsByTagNameNS('*', 'parsererror')).find(
    (el) =>
      el.namespaceURI === 'http://www.mozilla.org/newlayout/xml/parsererror.xml' ||
      el.namespaceURI === 'http://www.w3.org/1999/xhtml',
  )
  if (error) throw new Error('Ошибка XML. ' + (error.textContent ?? '').slice(0, 240))
  const root = doc.documentElement
  const windows = (el: Element) => !el.namespaceURI || el.namespaceURI === windowsNS
  if (!windows(root) || !['Event', 'Events'].includes(root.localName))
    throw new Error('Ожидается XML Event или Events. ' + hint)
  const elements = root.localName === 'Event' ? [root] : Array.from(root.children)
  const serializer = new XMLSerializer()
  return elements.map((el, i) => {
    const child = (parent: Element | undefined, name: string) =>
      parent && Array.from(parent.children).find((v) => v.localName === name && windows(v))
    const sys = child(el, 'System')
    if (!windows(el) || el.localName !== 'Event' || !sys)
      throw new Error('Запись ' + (i + 1) + ' не содержит Event/System. ' + hint)
    const fields: Fields = Array.from(child(el, 'EventData')?.children ?? [])
      .filter(windows)
      .map((v) => [v.getAttribute('Name') ?? v.localName, v.textContent ?? ''])
    return {
      id: child(sys, 'EventID')?.textContent ?? '',
      provider: child(sys, 'Provider')?.getAttribute('Name') ?? '',
      computer: child(sys, 'Computer')?.textContent ?? '',
      time: child(sys, 'TimeCreated')?.getAttribute('SystemTime') ?? '',
      fields,
      raw: serializer.serializeToString(el),
    }
  })
}
function timestamp(raw: string) {
  const m = /^(\d{4}-\d\d-\d\d)T(\d\d:\d\d:\d\d)(?:\.(\d{1,9}))?(Z|[+-]\d\d:\d\d)$/i.exec(raw)
  if (!m) return ''
  const date = new Date(m[1] + 'T' + m[2] + m[4])
  if (
    !Number.isFinite(date.getTime()) ||
    m[2].startsWith('24:') ||
    new Date(m[1]).toISOString().slice(0, 10) !== m[1]
  )
    return ''
  return date.toISOString().slice(0, 19) + (m[3] ? '.' + m[3] : '') + 'Z'
}
export function describe({ fields, ...event }: RawEvent, index: number) {
  const id = event.id.trim()
  if (!/^\d+$/.test(id))
    throw new Error('Запись ' + (index + 1) + '. В System нужен числовой EventID. ' + hint)
  const title = event.provider === providerName ? titles.get(id) : undefined
  const values = (key: string) =>
    fields.filter(([k, v]) => k === key && v.trim() && v.trim() !== '-').map(([, v]) => v.trim())
  const get = (key: string) => values(key).join(', ')
  const account = (prefix: string) => {
    const name = get(prefix + 'UserName'),
      domain = prefix === 'Target' && id === '4740' ? '' : get(prefix + 'DomainName')
    return name && domain ? domain + '\\' + name : name
  }
  const actor = title ? account('Subject') : '',
    target = title ? account('Target') : ''
  const source = title
    ? id === '4740'
      ? get('CallerComputerName') || get('TargetDomainName')
      : get('WorkstationName')
    : ''
  const ip = title ? get('IpAddress') : ''
  const info: Fields = []
  function add(label: string, value: string) {
    if (value) info.push([label, value])
  }
  add('Компьютер регистрации', event.computer)
  add('Инициатор', actor)
  add(id === '4740' ? 'Заблокированная запись' : 'Целевая учётная запись', target)
  add('Компьютер-источник', source)
  add('IP-адрес источника', ip)
  if (title) {
    if (['4624', '4625', '4634'].includes(id))
      for (const v of values('LogonType')) add('Тип входа', v + (logons.has(v) ? ' — ' + logons.get(v) : ''))
    if (id === '4625')
      for (const key of ['Status', 'SubStatus'])
        for (const v of values(key)) add(key, v + (status(v) ? ' — ' + status(v) : ''))
    if (id === '4648') add('Целевой сервер', get('TargetServerName'))
    if (id === '4672') add('Привилегии', get('PrivilegeList'))
    if (id === '4688') {
      add('Новый процесс', get('NewProcessName'))
      add('Родительский процесс', get('ParentProcessName'))
      add('Идентификатор процесса', get('NewProcessId'))
    } else add('Процесс', get('ProcessName'))
    add('SID инициатора', get('SubjectUserSid'))
    add('SID цели', get('TargetUserSid') || get('TargetSid'))
  }
  const queries = [
    ...new Set([
      event.computer,
      ...(title
        ? [
            'SubjectUserName',
            'TargetUserName',
            'SubjectUserSid',
            'TargetUserSid',
            'TargetSid',
            'WorkstationName',
            'IpAddress',
            'TargetServerName',
          ].flatMap(values)
        : []),
      source,
    ]),
  ].filter((q) => q && q !== '-' && q.length <= 255 && !/\p{Cc}/u.test(q))
  const utc = timestamp(event.time)
  return {
    ...event,
    id,
    index,
    utc,
    known: !!title,
    title: title ?? 'Без расшифровки',
    actor,
    target,
    source,
    ip,
    info,
    queries,
  }
}
export type WindowsEvent = ReturnType<typeof describe>
export function eventSummary(e: WindowsEvent) {
  return [
    e.id + ' · ' + e.title,
    e.provider,
    e.utc || (e.time ? e.time + ' (нет точного UTC)' : 'Время не указано'),
    ...e.info.map(([k, v]) => k + ' — ' + v),
  ]
    .filter(Boolean)
    .join('\n')
}
export type EventFilters = { id: string; user: string; ip: string; host: string }
export function filterEvents(rows: WindowsEvent[], filters: EventFilters) {
  const matches = (value: string, q: string) => value.toLowerCase().includes(q.trim().toLowerCase())
  return rows.filter(
    (r) =>
      (!filters.id || r.id === filters.id) &&
      matches(r.actor + ' ' + r.target, filters.user) &&
      matches(r.ip, filters.ip) &&
      matches(r.computer + ' ' + r.source, filters.host),
  )
}
export function parseEvents(input: string) {
  if (new TextEncoder().encode(input).length > MAX_INPUT_BYTES) throw new Error(tooLarge)
  const text = input.replace(/^\uFEFF/, '')
  if (!text.trim()) throw new Error('Вставьте событие или выберите файл.')
  if (text.startsWith('ElfFile\0')) throw new Error(evtx)
  let records: RawEvent[] = []
  if (text.trimStart().startsWith('<')) records = xmlEvents(text)
  else {
    let data: unknown
    try {
      data = JSON.parse(text)
    } catch {
      if (!/^[{[]/.test(text.trimStart())) throw new Error('Ожидается XML, JSON или JSONL. ' + hint)
      const lines = text.split(/\r\n|\r|\n/)
      const parsed: RawEvent[] = []
      lines.forEach((line, i) => {
        if (!line.trim()) return
        try {
          parsed.push(jsonEvent(JSON.parse(line)))
        } catch (e) {
          throw new Error(
            'JSON/JSONL, строка ' +
              (i + 1) +
              '. ' +
              (e instanceof SyntaxError ? 'Ошибка синтаксиса.' : e instanceof Error ? e.message : hint),
          )
        }
      })
      data = undefined
      records = parsed
    }
    if (data !== undefined) records = (Array.isArray(data) ? data : [data]).map(jsonEvent)
  }
  if (!records.length) throw new Error('В документе нет событий.')
  return sortEvents(records.map(describe))
}

export function sortEvents(rows: WindowsEvent[]) {
  const key = (e: WindowsEvent) =>
    e.utc ? e.utc.slice(0, 19) + e.utc.slice(19, -1).replace('.', '').padEnd(9, '0') : '~'
  return rows.sort((a, b) => (key(a) < key(b) ? -1 : key(a) > key(b) ? 1 : a.index - b.index))
}
