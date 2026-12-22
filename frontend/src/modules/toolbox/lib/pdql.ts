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
  contains: 'Содержит',
  any: 'Любая из списка',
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
type Field = { key: string; label: string; kind: 'object' | 'text' | 'date' | 'device' | 'cve'; path: string }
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
  // Paths from the inventory and local-group queries in vm/core/mpvm.py.
  // Host collections are projection fields, not scalar string filters.
  if (source === 'Host')
    fields.push(
      { key: 'address', label: 'IP-адреса', path: 'Host.@IpAddresses', kind: 'object' },
      { key: 'group', label: 'Группы активов', path: 'Host.@Groups', kind: 'object' },
    )
  if (source === 'WindowsHost' || source === 'UnixHost')
    fields.push(
      { key: 'address', label: 'IP-адрес', path: root + '.IpAddress', kind: 'text' },
      { key: 'group', label: 'Имя локальной группы', path: root + '.Groups.Name', kind: 'text' },
    )
  if (source !== 'Software')
    fields.push({ key: 'cve', label: 'CVE', path: root + '.@Vulners.CVEs', kind: 'cve' })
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
  if (kind === 'cve') return ['eq', 'any', 'contains']
  const ops: Op[] = kind === 'date' ? ['after', 'before'] : ['eq', 'ne']
  if (kind === 'text') ops.push('contains', 'like')
  return [...ops, 'empty', 'present']
}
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

const rule = (field: string, op: Op, value = ''): Rule => ({ field, op, value })
const cve = (op: Op, withOs = false) => ({
  columns: ['host', 'os', 'cve'],
  rules: [rule('cve', op), ...(withOs ? [rule('os', 'contains')] : [])],
})
const noAudit = (type: 'Desktop' | 'Server') => ({
  source: 'WindowsHost' as const,
  columns: ['name', 'os', 'audit'],
  rules: [rule('device', 'eq', type), rule('audit', 'empty')],
  sort: 'name',
})
type Template = {
  title: string
  category: string
  source?: Source
  columns?: string[]
  rules?: Rule[]
  sort?: string
  mode?: Query['mode']
  desc?: boolean
}
export const templates: Template[] = [
  { title: 'С нуля', category: '' },
  { title: 'Узлы и версии ОС', category: 'Узлы и ОС', sort: 'os' },
  { title: 'Рабочие станции Windows без аудита', category: 'Аудит', ...noAudit('Desktop') },
  {
    title: 'ПО по названию',
    category: 'Установленное ПО',
    source: 'Software',
    rules: [rule('product', 'contains', 'Office')],
  },
  {
    title: 'Количество узлов по ОС',
    category: 'Узлы и ОС',
    columns: ['os'],
    mode: 'count',
    sort: 'Total',
    desc: true,
  },
  { title: 'Узлы с конкретной CVE', category: 'Уязвимости', ...cve('eq') },
  { title: 'Любая CVE из списка', category: 'Уязвимости', ...cve('any') },
  { title: 'CVE на выбранной ОС', category: 'Уязвимости', ...cve('eq', true) },
  { title: 'Фрагмент номера CVE', category: 'Уязвимости', ...cve('contains') },
  {
    title: 'Фрагмент имени узла',
    category: 'Узлы и ОС',
    columns: ['name', 'os', 'version'],
    rules: [rule('name', 'contains')],
  },
  { title: 'Узлы по ОС', category: 'Узлы и ОС', rules: [rule('os', 'contains')] },
  { title: 'Серверы Windows без аудита', category: 'Аудит', ...noAudit('Server') },
  {
    title: 'Последний аудит до даты',
    category: 'Аудит',
    columns: ['host', 'os', 'audit'],
    rules: [rule('audit', 'before')],
    sort: 'audit',
  },
  {
    title: 'ПО по производителю',
    category: 'Установленное ПО',
    source: 'Software',
    rules: [rule('vendor', 'contains')],
  },
  {
    title: 'Название и версия ПО',
    category: 'Установленное ПО',
    source: 'Software',
    rules: [rule('product', 'contains'), rule('release', 'eq')],
  },
  {
    title: 'ПО на выбранной ОС',
    category: 'Установленное ПО',
    source: 'Software',
    columns: ['host', 'os', 'product', 'release'],
    rules: [rule('os', 'contains')],
  },
  {
    title: 'Уникальные версии программы',
    category: 'Установленное ПО',
    source: 'Software',
    columns: ['product', 'release'],
    mode: 'unique',
    rules: [rule('product', 'contains')],
  },
]

export function preset(i: number): Query {
  const t = templates[i]
  const q = initial(t.source)
  if (t.columns) q.columns = [...t.columns]
  if (t.rules) q.where.items = t.rules.map((r) => ({ ...r }))
  if (t.mode) q.mode = t.mode
  if (t.sort) q.sort = t.sort
  if (t.desc) q.desc = true
  return q
}
export function cveValues({ op, value }: Rule) {
  const raw = value.trim().toUpperCase()
  if (!raw) throw new Error(op === 'contains' ? 'Введите фрагмент номера CVE.' : 'Укажите номер CVE.')
  if (op === 'contains') {
    if (!/^[A-Z0-9-]{1,64}$/.test(raw))
      throw new Error('В фрагменте CVE допустимы латинские буквы, цифры и дефис.')
    return [raw]
  }
  if (raw.length > 32768)
    throw new Error('Список слишком длинный. Разделите его на части до 32 768 символов.')
  const ids = op === 'any' ? raw.split(/[\s,;]+/).filter(Boolean) : [raw]
  if (!ids.length) throw new Error('Укажите номер CVE.')
  const invalid = ids.findIndex((id) => !/^CVE-\d{4}-\d{4,}$/.test(id))
  if (invalid >= 0)
    throw new Error(
      (op === 'any' ? 'Элемент ' + (invalid + 1) + '. ' : '') + 'Ожидается номер вида CVE-2024-12345.',
    )
  return [...new Set(ids)]
}

export function valueError(item: Rule) {
  if (item.field === 'cve') {
    try {
      cveValues(item)
    } catch (e) {
      return e instanceof Error ? e.message : 'Проверьте CVE.'
    }
  } else if (item.op === 'contains' && /[%_]/.test(item.value)) {
    return 'Знаки % и _ задают маску. Для маски выберите «По шаблону», для точного значения — «Равно».'
  }
  return ''
}

export const devices = { Desktop: 'Рабочая станция', Server: 'Сервер' }
const symbol: Record<Exclude<Op, 'any'>, string> = {
  eq: '=',
  ne: '!=',
  contains: 'like',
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
      if (f.kind === 'cve') {
        let ids: string[]
        try {
          ids = cveValues(item)
        } catch (e) {
          throw new Error(msg + (e instanceof Error ? e.message : 'Проверьте CVE.'))
        }
        const path = f.path + '.Item'
        const checks = ids.map((id) =>
          item.op === 'contains' ? path + " like '%" + id + "%'" : path + " = '" + id + "'",
        )
        parts.push(checks.length === 1 ? checks[0] : '(' + checks.join(' or ') + ')')
        descriptions.push('CVE ' + operators[item.op].toLowerCase() + ' «' + ids.join(', ') + '»')
        continue
      }
      if (item.op === 'any') throw new Error(msg + 'Список доступен только для CVE.')
      const error = valueError(item)
      if (error) throw new Error(msg + error)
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
          const pattern = item.op === 'contains' ? '%' + v + '%' : v
          literal = "'" + pattern.replaceAll('\\', '\\\\').replaceAll("'", "\\'") + "'"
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
