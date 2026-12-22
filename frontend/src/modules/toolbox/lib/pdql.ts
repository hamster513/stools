export const sources = {
  Host: 'Все узлы',
  WindowsHost: 'Windows',
  UnixHost: 'Unix',
  Software: 'Установленное ПО',
}
export type Source = keyof typeof sources
export const operators = {
  eq: 'Равно',
  ne: 'Не равно',
  like: 'По шаблону',
  after: 'С даты включительно',
  before: 'До даты',
  empty: 'Не заполнено',
  present: 'Заполнено',
}
export type Op = keyof typeof operators
export type Rule = { field: string; op: Op; value: string }
export type Group = { join: 'and' | 'or'; items: (Rule | Group)[] }
export type Query = {
  source: Source
  where: Group
  columns: string[]
  mode: 'rows' | 'unique' | 'count'
  sort: string
  desc: boolean
  limit: string
}
type Field = { key: string; label: string; kind: 'object' | 'text' | 'date' | 'device'; path: string }
export function catalog(source: Source): Field[] {
  if (!Object.hasOwn(sources, source)) throw new Error('Выберите источник.')
  const root = source === 'Software' ? 'Host' : source
  const fields: Field[] = [
    { key: 'host', label: 'Узел', path: '@' + root, kind: 'object' },
    { key: 'name', label: 'Имя узла (FQDN)', path: root + '.Fqdn', kind: 'text' },
    { key: 'os', label: 'ОС', path: root + '.OsName', kind: 'text' },
    { key: 'version', label: 'Версия ОС', path: root + '.OsVersion', kind: 'text' },
    { key: 'audit', label: 'Дата аудита', path: root + '.@AuditTime', kind: 'date' },
    { key: 'update', label: 'Дата обновления', path: root + '.@UpdateTime', kind: 'date' },
  ]
  if (source === 'WindowsHost')
    fields.push({ key: 'device', label: 'Тип устройства', path: 'WindowsHost.HostType', kind: 'device' })
  if (source === 'Software')
    fields.push(
      { key: 'product', label: 'Название ПО', path: 'Host.Softs.Name', kind: 'text' },
      { key: 'release', label: 'Версия ПО', path: 'Host.Softs.Version', kind: 'text' },
      { key: 'vendor', label: 'Производитель ПО', path: 'Host.Softs.Vendor', kind: 'text' },
    )
  return fields
}
export function options(kind: Field['kind']): Op[] {
  if (kind === 'object') return []
  const ops: Op[] = kind === 'date' ? ['after', 'before'] : ['eq', 'ne']
  if (kind === 'text') ops.push('like')
  return [...ops, 'empty', 'present']
}
export const templates = [
  'С нуля',
  'Узлы и версии ОС',
  'Рабочие станции Windows без аудита',
  'ПО по названию',
  'Количество узлов по ОС',
]
export function initial(source: Source = 'Host'): Query {
  return {
    source,
    where: { join: 'and', items: [] },
    columns: source === 'Software' ? ['host', 'product', 'release', 'vendor'] : ['host', 'os', 'version'],
    mode: 'rows',
    sort: '',
    desc: false,
    limit: '1000',
  }
}
export function preset(i: number): Query {
  const q = initial(i === 2 ? 'WindowsHost' : i === 3 ? 'Software' : 'Host')
  if (i === 1) q.sort = 'os'
  if (i === 2) {
    q.columns = ['name', 'os', 'audit']
    q.where.items = [
      { field: 'device', op: 'eq', value: 'Desktop' },
      { field: 'audit', op: 'empty', value: '' },
    ]
    q.sort = 'name'
  }
  if (i === 3) q.where.items = [{ field: 'product', op: 'like', value: '%Office%' }]
  if (i === 4) {
    q.columns = ['os']
    q.mode = 'count'
    q.sort = 'Total'
    q.desc = true
  }
  return q
}
export const devices = { Desktop: 'Рабочая станция', Server: 'Сервер' }
const symbol: Record<Op, string> = {
  eq: '=',
  ne: '!=',
  like: 'like',
  after: '>=',
  before: '<',
  empty: '=',
  present: '!=',
}
export function buildQuery(q: Query) {
  const fields = catalog(q.source)
  const field = (key: string) => {
    const f = fields.find((item) => item.key === key)
    if (!f) throw new Error('Поле недоступно для выбранного источника.')
    return f
  }
  const columns = q.columns.map(field)
  if (!columns.length || new Set(q.columns).size !== columns.length)
    throw new Error('Выберите колонки результата без повторов.')
  if (!['rows', 'unique', 'count'].includes(q.mode)) throw new Error('Выберите способ вывода.')
  if (!/^[1-9]\d{0,5}$/.test(q.limit) || Number(q.limit) > 100000)
    throw new Error('Укажите лимит от 1 до 100 000.')
  if (q.sort && !q.columns.includes(q.sort) && !(q.mode === 'count' && q.sort === 'Total'))
    throw new Error('Для сортировки выберите одну из колонок результата.')
  const names = columns.map((f) => f.path)
  const selected = new Set(names)
  let number = 0
  function group(g: Group, depth = 0): [string, string] {
    if (depth > 4 || !['and', 'or'].includes(g.join))
      throw new Error('Проверьте вложенность и связь условий.')
    if (!g.items.length) throw new Error('Добавьте условие в пустую группу или удалите её.')
    const parts: string[] = [],
      descriptions: string[] = []
    for (const item of g.items) {
      if ('items' in item) {
        const [part, desc] = group(item, depth + 1)
        parts.push('(' + part + ')')
        descriptions.push('(' + desc + ')')
        continue
      }
      const f = field(item.field)
      const msg = 'Условие ' + ++number + ' · ' + f.label + '. '
      if (!options(f.kind).includes(item.op)) throw new Error(msg + 'Выберите допустимую операцию.')
      selected.add(f.path)
      let literal = 'null',
        label = ''
      if (item.op !== 'empty' && item.op !== 'present') {
        const v = item.value
        if (!v.trim()) throw new Error(msg + 'Укажите значение.')
        if (v.length > 512 || /\p{Cc}|\p{Zl}|\p{Zp}/u.test(v))
          throw new Error(msg + 'Введите до 512 символов без переносов и управляющих знаков.')
        label = ' «' + v + '»'
        if (f.kind === 'date') {
          if (
            !/^[1-9]\d{3}-\d\d-\d\d$/.test(v) ||
            !Number.isFinite(Date.parse(v)) ||
            new Date(v).toISOString().slice(0, 10) !== v
          )
            throw new Error(msg + 'Укажите существующую дату.')
          literal = v
        } else {
          if (f.kind === 'device') {
            if (!Object.hasOwn(devices, v)) throw new Error(msg + 'Выберите тип устройства.')
            label = ' «' + devices[v as keyof typeof devices] + '»'
          }
          literal = "'" + v.replaceAll('\\', '\\\\').replaceAll("'", "\\'") + "'"
        }
      }
      parts.push(f.path + ' ' + symbol[item.op] + ' ' + literal)
      descriptions.push(f.label + ' ' + operators[item.op].toLowerCase() + label)
    }
    return [
      parts.join(g.join === 'and' ? ' and ' : ' or '),
      descriptions.join(g.join === 'and' ? ' и ' : ' или '),
    ]
  }
  const [condition, explain] = q.where.items.length ? group(q.where) : ['', '']
  if (q.source === 'Software') selected.add('Host.Softs.@Type')
  const steps = ['select(' + [...selected].join(', ') + ')']
  const filter =
    q.source === 'Software'
      ? "Host.Softs.@Type = 'Software'" + (condition ? ' and (' + condition + ')' : '')
      : condition
  if (filter) steps.push('filter(' + filter + ')')
  if (q.mode === 'count') steps.push('group(' + names.join(', ') + ', count(*) as Total)')
  else if (selected.size !== names.length) steps.push('select(' + names.join(', ') + ')')
  if (q.mode === 'unique') steps.push('unique()')
  let order = ''
  if (q.sort) {
    const sort = q.sort === 'Total' ? { path: 'Total', label: 'Количество' } : field(q.sort)
    steps.push('sort(' + sort.path + (q.desc ? ' DESC' : ' ASC') + ')')
    order = ' Сортировка по полю «' + sort.label + '» ' + (q.desc ? 'по убыванию.' : 'по возрастанию.')
  }
  steps.push('limit(' + q.limit + ')')
  const output =
    q.mode === 'count' ? 'Количество записей по полям' : q.mode === 'unique' ? 'Уникальные сочетания' : 'Поля'
  return {
    steps,
    text: steps.join(' | '),
    summary:
      sources[q.source] +
      (explain ? ' · ' + explain : '') +
      '. ' +
      output +
      ' — ' +
      columns.map((f) => f.label).join(', ') +
      '.' +
      order +
      ' До ' +
      q.limit +
      ' записей.',
  }
}
