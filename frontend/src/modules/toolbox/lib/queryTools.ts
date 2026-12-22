import { buildQuery, catalog, initial, preset, type Group, type Op, type Query, type Rule } from './pdql.ts'

type Token = { text: string; pos: number }
const MAX_SOURCE = 256 * 1024

function problem(raw: string, offset: number, reason: string): never {
  const lines = raw.slice(0, offset).split('\n')
  throw new Error(`Строка ${lines.length}, столбец ${lines.at(-1)!.length + 1}. ${reason}`)
}

function tokens(raw: string): Token[] {
  if (raw.length > MAX_SOURCE) problem(raw, 0, 'Лимит импорта — 256 К символов.')
  const out: Token[] = []
  const pattern = /\s+|'(?:[^'\\]|\\['\\])*'|[\w@.-]+|!=|>=|[=,|<()*]/gy
  while (pattern.lastIndex < raw.length) {
    const pos = pattern.lastIndex
    const match = pattern.exec(raw)
    if (!match) problem(raw, pos, 'Неизвестный символ, незакрытая строка или неверное экранирование.')
    if (!match[0].trim()) continue
    if (out.length >= 24_000) problem(raw, pos, 'Слишком большой запрос.')
    out.push({ text: match[0], pos })
  }
  return out
}

export function queryForCves(ids: string[]) {
  if (!ids.length) return initial()
  const q = preset(6)
  q.where.items = [{ field: 'cve', op: 'any', value: ids.join('\n') }]
  return q
}

/** Parse only the VM builder's grammar. Rebuild and compare every token before replacing UI state. */
export function importPdql(raw: string): Query {
  const input = tokens(raw)
  let index = 0
  const peek = () => input[index]?.text ?? ''
  const fail = (why: string, at = index): never => problem(raw, input[at]?.pos ?? raw.length, why)
  function take(expected?: string) {
    const value = peek()
    if (!value || (expected && value !== expected))
      fail(expected ? `Ожидалось «${expected}».` : 'Неожиданный конец запроса.')
    index++
    return value
  }
  function accept(value: string) {
    if (peek() !== value) return false
    index++
    return true
  }
  function step(name: string) {
    if (peek() !== '|' || input[index + 1]?.text !== name) return false
    index += 2
    take('(')
    return true
  }

  take('select')
  take('(')
  const first: string[] = []
  do {
    first.push(take())
  } while (accept(','))
  take(')')
  const source = first.some((p) => p.startsWith('Host.Softs.'))
    ? 'Software'
    : first[0].replace(/^@/, '').split('.')[0]
  if (source !== 'Host' && source !== 'WindowsHost' && source !== 'UnixHost' && source !== 'Software')
    return fail('Неизвестный источник MP VM.', 2)
  const q = initial(source)
  const fields = catalog(q.source)
  function key(path: string, at = index - 1) {
    return fields.find((f) => f.path === path)?.key ?? fail('Поле недоступно для этого источника.', at)
  }
  q.columns = first.flatMap((path, i) => (path === 'Host.Softs.@Type' ? [] : [key(path, 2 + i * 2)]))

  function rule(): Rule {
    const path = take()
    const field = key(path.replace(/\.Item$/, ''))
    const op = take()
    const literal = take()
    if (literal === 'null' && (op === '=' || op === '!='))
      return { field, op: op === '=' ? 'empty' : 'present', value: '' }
    let value = literal.startsWith("'") ? literal.slice(1, -1).replace(/\\(['\\])/g, '$1') : literal
    const operations = new Map<string, Op>([
      ['=', 'eq'],
      ['!=', 'ne'],
      ['>=', 'after'],
      ['<', 'before'],
      ['like', 'like'],
    ])
    let operation = operations.get(op) ?? fail('Оператор не поддерживается.', index - 2)
    if (operation === 'like' && /^%[^%_]+%$/.test(value)) {
      operation = 'contains'
      value = value.slice(1, -1)
    }
    return { field, op: operation, value }
  }
  let ruleCount = 0
  function group(depth: number): Group {
    if (depth > 5) fail('Слишком много вложенных групп.')
    const items: Group['items'] = []
    let join: Group['join'] | undefined
    do {
      if (accept('(')) {
        const child = group(depth + 1)
        if (
          child.join === 'or' &&
          child.items.every((r) => 'field' in r && r.field === 'cve' && r.op === 'eq')
        ) {
          items.push({
            field: 'cve',
            op: 'any',
            value: (child.items as Rule[]).map((r) => r.value).join('\n'),
          })
          ruleCount -= child.items.length - 1
        } else items.push(child)
      } else {
        items.push(rule())
        ruleCount++
      }
      if (accept(')')) return { items, join: join ?? 'and' }
      const next = take()
      if (next !== 'and' && next !== 'or') return fail('Ожидалось and, or или конец группы.', index - 1)
      if (join && next !== join) fail('Для сочетания and и or укажите группы в скобках.', index - 1)
      join = next
    } while (peek())
    return fail('Не закрыта группа условий.')
  }

  if (step('filter')) {
    if (source === 'Software') {
      take('Host.Softs.@Type')
      take('=')
      take("'Software'")
      if (accept('and')) {
        take('(')
        q.where = group(0)
      }
      take(')')
    } else q.where = group(0)
  }
  if (ruleCount > 300) fail('Лимит импорта — 300 условий.')
  if (step('group')) {
    q.mode = 'count'
    q.columns = []
    do {
      q.columns.push(key(take()))
      take(',')
    } while (peek() !== 'count')
    for (const token of ['count', '(', '*', ')', 'as', 'Total', ')']) take(token)
  } else {
    if (step('select')) {
      q.columns = []
      do {
        q.columns.push(key(take()))
      } while (accept(','))
      take(')')
    }
    if (step('unique')) {
      q.mode = 'unique'
      take(')')
    }
  }
  if (step('sort')) {
    const path = take()
    q.sort = path === 'Total' ? path : key(path)
    q.desc = accept('DESC')
    if (!q.desc) take('ASC')
    take(')')
  }
  if (!step('limit')) fail('Ожидался этап limit. Поддерживаются этапы конструктора MP VM.')
  q.limit = take()
  take(')')
  if (peek()) fail('Неизвестный этап после limit.')
  let rebuilt: Token[]
  try {
    rebuilt = tokens(buildQuery(q).text)
  } catch (e) {
    return fail(e instanceof Error ? e.message : 'Проверьте значения полей.', 0)
  }
  for (let i = 0; i < Math.max(rebuilt.length, input.length); i++)
    if (rebuilt[i]?.text !== input[i]?.text)
      fail('При сборке изменился бы запрос. Проверьте поля и порядок этапов.', i)
  return q
}

export const filterFields = {
  ldap: {
    sAMAccountName: 'Имя входа',
    userPrincipalName: 'UPN',
    displayName: 'Отображаемое имя',
    cn: 'Общее имя',
    mail: 'Почта',
    objectClass: 'Класс объекта',
    objectCategory: 'Категория',
    dNSHostName: 'DNS-имя',
    operatingSystem: 'ОС',
    memberOf: 'Член группы (DN)',
    department: 'Отдел',
  },
  siem: {
    'event_src.title': 'Продукт',
    msgid: 'Код события',
    'event_src.host': 'Узел события',
    'event_src.ip': 'IP узла события',
    'src.host': 'Хост',
    'src.ip': 'IP источника',
    'dst.ip': 'IP назначения',
    'subject.account.name': 'Учётная запись',
    'object.name': 'Объект',
    'object.process.name': 'Имя процесса',
    'object.process.cmdline': 'Командная строка',
    'object.process.fullpath': 'Путь процесса',
  },
}
export type FilterMode = keyof typeof filterFields
export const comparisons = {
  eq: 'Равно',
  ne: 'Не равно',
  contains: 'Содержит',
  prefix: 'Начинается с',
  present: 'Заполнено',
}
export type FilterRow = { field: string; op: keyof typeof comparisons; value: string }
export type FilterBlock = { join: 'and' | 'or'; rows: FilterRow[] }

export function newRow(mode: FilterMode, value = ''): FilterRow {
  let field = mode === 'ldap' ? 'sAMAccountName' : 'event_src.title'
  if (mode === 'siem' && value) {
    field = /^(?:\d{1,3}\.){3}\d{1,3}$/.test(value)
      ? 'src.ip'
      : /^[a-z0-9._-]+\.[a-z]{2,}$/i.test(value)
        ? 'src.host'
        : 'object.name'
  }
  return { field, op: 'eq', value }
}

export function buildFilter(mode: FilterMode, blocks: FilterBlock[], join: FilterBlock['join']) {
  const fields: Record<string, string> = filterFields[mode]
  const selected = new Set<string>()
  const combine = (items: string[], logic: FilterBlock['join']) => {
    if (!items.length) throw new Error('Добавьте условие или удалите пустую группу.')
    if (logic !== 'and' && logic !== 'or') throw new Error('Укажите связь условий.')
    if (items.length === 1) return items[0]
    return mode === 'ldap'
      ? '(' + (logic === 'and' ? '&' : '|') + items.join('') + ')'
      : '(' + items.join(' ' + logic + ' ') + ')'
  }
  if (blocks.reduce((n, b) => n + b.rows.length, 0) > 100)
    throw new Error('Лимит — 100 условий. Разделите значения на несколько запросов.')
  let n = 0
  const parts = blocks.map((block) =>
    combine(
      block.rows.map(({ field, op, value }) => {
        n++
        if (!Object.hasOwn(fields, field) || !Object.hasOwn(comparisons, op))
          throw new Error(`Условие ${n}. Проверьте поле и операцию.`)
        selected.add(field)
        if (mode === 'ldap' && op === 'present') return '(' + field + '=*)'
        if (!value.trim() || value.length > 512 || /[\ud800-\udfff]/u.test(value))
          throw new Error(`Условие ${n}. Введите от 1 до 512 символов.`)
        if (mode === 'ldap') {
          const safe = value.replace(
            /[()*\\\p{Cc}]/gu,
            (c) => '\\' + c.charCodeAt(0).toString(16).padStart(2, '0'),
          )
          const pattern = op === 'contains' ? '*' + safe + '*' : op === 'prefix' ? safe + '*' : safe
          const expr = '(' + field + '=' + pattern + ')'
          return op === 'ne' ? '(!' + expr + ')' : expr
        }
        if (op === 'present' || /[\p{Cc}\p{Zl}\p{Zp}]/u.test(value))
          throw new Error(`Условие ${n}. Проверьте операцию и уберите управляющие символы.`)
        const operator = op === 'contains' ? 'contains' : op === 'prefix' ? 'startswith' : '='
        return (op === 'ne' ? 'not ' : '') + field + ' ' + operator + ' ' + JSON.stringify(value)
      }),
      block.join,
    ),
  )
  const query = combine(parts, join)
  if (query.length > 32_768) throw new Error('Сократите запрос до 32 768 символов.')
  return {
    query,
    fields: ['time', ...selected].join(', '),
    fields_label: ['Время', ...[...selected].map((key) => fields[key])].join(', '),
    is_full_pdql: false,
  }
}
