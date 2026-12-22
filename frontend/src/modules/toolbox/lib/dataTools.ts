import type { Artifact, Report, Row, Utility } from './workbench.ts'
import { validationLocation } from './validator.ts'
import { parseTimestamp } from './unixtime.ts'
import { parseCsv } from './structured.ts'

type ObjectData = Record<string, unknown>
const object = (value: unknown): value is ObjectData =>
  value != null && typeof value === 'object' && !Array.isArray(value)
const message = (e: unknown) => (e instanceof Error ? e.message.slice(0, 320) : 'Ошибка разбора')
const pointer = (key: string) => key.replaceAll('~', '~0').replaceAll('/', '~1')
const show = (x: unknown) =>
  x === undefined ? '∅' : JSON.stringify(x, (_, v) => (typeof v === 'bigint' ? String(v) : v)).slice(0, 2048)
function limit(data: unknown) {
  let total = 0
  function visit(value: unknown, level: number) {
    if (++total > 50000 || level > 80) throw Error('Превышено ограничение в 50 000 значений или 80 уровней.')
    if (value && typeof value === 'object') for (const child of Object.values(value)) visit(child, level + 1)
  }
  visit(data, 0)
}

function parts(files: Artifact[]) {
  return files.length > 1
    ? files.map((f) => f.text)
    : files[0].text.split(/^---[ \t]*\r?$/m).map((s) => s.replace(/^\r?\n/, ''))
}
function diagnostics(name: string, text: string, e: unknown): Row {
  const err = e as { line?: number; column?: number; linePos?: { line: number; col: number }[] }
  const loc = validationLocation(text, message(e), 'json')
  return {
    Источник: name,
    Результат: 'Ошибка',
    Строка: String(err.linePos?.[0]?.line || err.line || loc?.line || ''),
    Столбец: String(err.linePos?.[0]?.col || err.column || loc?.column || ''),
    Сообщение: message(e),
  }
}

async function yaml(text: string) {
  const { parseDocument } = await import('yaml')
  const document = parseDocument(text, { strict: true, uniqueKeys: true })
  const error = document.errors[0] || document.warnings[0]
  if (error) throw error
  const data: unknown = document.toJS({ maxAliasCount: 50 })
  limit(data)
  return data
}

function validator(kind: 'yaml' | 'toml', example: string): Utility {
  const format = kind.toUpperCase()
  return {
    id: 'data-' + kind,
    title: 'Проверка ' + format,
    hint: 'Локальная проверка синтаксиса ' + format + ' с координатами ошибки.',
    example,
    multiple: true,
    async run(files) {
      const rows: Row[] = []
      for (const { name, text } of files) {
        try {
          const value = kind === 'yaml' ? await yaml(text) : (await import('smol-toml')).parse(text)
          limit(value)
          rows.push({
            Источник: name,
            Результат: 'Корректный ' + format,
            Корень: Array.isArray(value) ? 'массив' : object(value) ? 'объект' : 'скаляр',
            'Элементов верхнего уровня': String(
              value && typeof value === 'object' ? Object.keys(value).length : 1,
            ),
          })
        } catch (e) {
          rows.push(diagnostics(name, text, e))
        }
      }
      return { rows }
    },
  }
}

// JSON.parse has already accepted the input. Preserve positions of array elements
// and repeated field names using their RFC 6901 paths rather than text search.
function jsonLines(text: string) {
  const lines = new Map<string, string>()
  const tokens = text.matchAll(/"(?:\\.|[^"\\])*"|[{}[\],:]|[^\s{}[\],:"]+/g)
  let current = tokens.next(),
    line = 1,
    offset = 0
  function item() {
    return current.value?.[0] || ''
  }
  function step() {
    current = tokens.next()
    const pos = current.value?.index ?? text.length
    for (; offset < pos; offset++) if (text[offset] === '\n') line++
  }
  function visit(path: string) {
    lines.set(path, String(line))
    const opening = item()
    step()
    if (opening !== '{' && opening !== '[') return
    let index = 0
    while (item() && item() !== ']' && item() !== '}') {
      let key = String(index++)
      if (opening === '{') {
        key = JSON.parse(item())
        step()
        step()
      }
      visit(path + '/' + pointer(key))
      if (item() === ',') step()
    }
    step()
  }
  line += (text.slice(0, current.value?.index ?? 0).match(/\n/g) || []).length
  offset = current.value?.index ?? 0
  visit('#')
  return lines
}

async function schema(files: Artifact[]): Promise<Report> {
  const inputs = parts(files)
  if (inputs.length !== 2) throw Error('Требуются схема и JSON-документ. Разделите их строкой ---.')
  const [definition, document] = inputs
  let source = files[0].name,
    text = definition
  try {
    const spec = JSON.parse(definition)
    if (!object(spec) && typeof spec !== 'boolean')
      throw Error('Схема должна быть объектом или логическим значением.')
    limit(spec)
    function check(value: unknown) {
      if (!value || typeof value !== 'object') return
      for (const [k, v] of Object.entries(value)) {
        if (
          ['$ref', '$dynamicRef', '$recursiveRef'].includes(k) &&
          (typeof v !== 'string' || !v.startsWith('#'))
        )
          throw Error('Разрешены только локальные ссылки внутри схемы.')
        check(v)
      }
    }
    check(spec)
    const { Validator } = await import('@cfworker/json-schema')
    const draft = String(object(spec) ? spec.$schema || '' : '')
    const version = draft.includes('draft-04')
      ? '4'
      : draft.includes('draft-07')
        ? '7'
        : draft.includes('2019-09')
          ? '2019-09'
          : '2020-12'
    if (draft && !/draft-0[47]|2019-09|2020-12/.test(draft)) throw Error('Неизвестная версия JSON Schema.')
    const validator = new Validator(spec, version, false)
    text = document
    source = files[1]?.name || files[0].name + ' · документ'
    const data = JSON.parse(document)
    limit(data)
    const result = validator.validate(data)
    if (result.valid)
      return { rows: [{ Источник: source, Результат: 'Соответствует схеме', Версия: version }] }
    const lines = jsonLines(document)
    return {
      rows: result.errors
        .slice(0, 500)
        .map((e) => ({
          Источник: source,
          Результат: 'Ошибка',
          Строка: lines.get(e.instanceLocation) || '',
          Путь: e.instanceLocation,
          Правило: e.keywordLocation,
          Сообщение: e.error,
        })),
      notes: ['Строки отсчитаны от начала JSON-документа. Всего замечаний ' + result.errors.length + '.'],
    }
  } catch (e) {
    return { rows: [diagnostics(source, text, e)] }
  }
}

type Format = 'json' | 'yaml' | 'csv' | 'xml'
async function read(text: string, format: Format, notes: string[]) {
  if (format === 'json') return JSON.parse(text)
  if (format === 'yaml') return yaml(text)
  if (format === 'csv') {
    const head = text.split(/\r?\n/, 1)[0]
    const delimiter = [',', ';', '\t'].sort((a, b) => head.split(b).length - head.split(a).length)[0]
    const [names, ...rows] = parseCsv(text, delimiter)
    if (!names?.length || names.some((n) => !n) || new Set(names).size !== names.length)
      throw Error('CSV требует непустые уникальные заголовки.')
    notes.push('Значения CSV остаются строками. Типы не определяются автоматически.')
    return rows.map((row, i) => {
      if (row.length !== names.length) throw Error('Несовпадение числа полей в записи ' + (i + 2))
      return Object.fromEntries(names.map((name, j) => [name, row[j]]))
    })
  }
  if (/<!\s*(?:DOCTYPE|ENTITY)\b/i.test(text)) throw Error('DTD и объявления сущностей запрещены.')
  const { XMLParser, XMLValidator } = await import('fast-xml-parser')
  const checked = XMLValidator.validate(text)
  if (checked !== true) throw Error('XML, строка ' + checked.err.line + ' — ' + checked.err.msg)
  notes.push(
    'XML преобразован в дерево. Атрибуты имеют префикс @_, значения текстовые. Порядок смешанного содержимого и комментарии могут быть утрачены.',
  )
  return new XMLParser({
    ignoreAttributes: false,
    ignoreDeclaration: true,
    ignorePiTags: true,
    parseTagValue: false,
    parseAttributeValue: false,
    trimValues: false,
  }).parse(text)
}

async function write(value: unknown, format: Format, notes: string[]) {
  if (format === 'json') return JSON.stringify(value, null, 2)
  if (format === 'yaml') return (await import('yaml')).stringify(value)
  if (format === 'csv') {
    const rows = Array.isArray(value) ? value : [value]
    if (!rows.length || !rows.every(object)) throw Error('Для CSV нужен объект или непустой массив объектов.')
    const fields = [...new Set(rows.flatMap((r) => Object.keys(r)))]
    if (!fields.length || fields.length * rows.length > 100000)
      throw Error('Допустимо от 1 до 100 000 ячеек.')
    notes.push(
      'CSV теряет типы. Объекты и массивы записаны в JSON. Пустая строка, null и отсутствующее значение могут совпасть. Формулы экранированы.',
    )
    const table = rows.map((r) =>
      fields.map((k) => {
        const cell = Object.hasOwn(r, k) ? r[k] : null
        return cell !== null && typeof cell === 'object' ? JSON.stringify(cell) : cell
      }),
    )
    return (await import('papaparse')).default.unparse([fields, ...table], { escapeFormulae: true })
  }
  function validate(node: unknown) {
    if (Array.isArray(node)) node.forEach(validate)
    else if (object(node))
      for (const [k, v] of Object.entries(node)) {
        if (!/^(?:@_)?[\p{L}_][\p{L}\d_.-]*$/u.test(k) && k !== '#text')
          throw Error('Недопустимое имя для XML — ' + k.slice(0, 100))
        if ((k.startsWith('@_') || k === '#text') && v !== null && typeof v === 'object')
          throw Error('Атрибут и текст XML должны быть скалярами.')
        validate(v)
      }
  }
  validate(value)
  notes.push(
    'XML теряет типы и различие между одиночным значением и массивом из одного элемента. Для нескольких корней добавляется root.',
  )
  const data =
    object(value) &&
    Object.keys(value).length === 1 &&
    !Object.keys(value)[0].startsWith('@_') &&
    !Object.hasOwn(value, '#text') &&
    !Array.isArray(Object.values(value)[0])
      ? value
      : { root: Array.isArray(value) ? { item: value } : object(value) ? value : { '#text': value } }
  const { XMLBuilder, XMLValidator } = await import('fast-xml-parser')
  const output = new XMLBuilder({ ignoreAttributes: false, format: true }).build(data)
  if (XMLValidator.validate(output) !== true)
    throw Error('Входные данные не представимы в виде одного XML-документа.')
  return output
}

async function convert(files: Artifact[]): Promise<Report> {
  const rows: Row[] = [],
    notes: string[] = []
  const match = /^#\s*(json|yaml|csv|xml)\s*->\s*(json|yaml|csv|xml)\s*\r?\n/i.exec(files[0].text)
  if (!match) throw Error('В первой строке задайте направление, например # json -> yaml.')
  const from = match[1].toLowerCase() as Format,
    to = match[2].toLowerCase() as Format
  const value = await read(files[0].text.slice(match[0].length), from, notes)
  limit(value)
  const text = await write(value, to, notes)
  if (text.length > 4_000_000) throw Error('Результат превышает 4 млн знаков.')
  rows.push({
    Источник: files[0].name,
    Из: from,
    В: to,
    Символов: String(text.length),
    Замечания: notes.join(' '),
  })
  return { rows, text, notes }
}

function config(text: string) {
  const values: Record<string, string[]> = Object.create(null)
  const stack: string[] = []
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.trim()
    if (!line || /^[;#]/.test(line)) continue
    if (/^\[.+\]$/.test(line)) {
      stack.splice(0, stack.length, line.slice(1, -1))
      continue
    }
    if (line.endsWith('{') || /^<\w.*>$/.test(line)) {
      stack.push(line.replace(/[\s{>]+$/, '').replace(/^</, ''))
      continue
    }
    if (line === '}' || /^<\//.test(line)) {
      stack.pop()
      continue
    }
    const parts = /^([^\s=]+)(?:\s*=\s*|\s+)?(.*)$/.exec(line)
    if (!parts) throw Error('Не распознана строка конфигурации.')
    const key = [...stack, parts[1]].join(' → ')
    ;(values[key] ??= []).push(parts[2])
  }
  return values
}

function compare(files: Artifact[], configuration: boolean): Report {
  const sources = parts(files)
  if (sources.length < 2 || sources.length > 3)
    throw Error('Нужны две или три версии в порядке «база, A, B».')
  const header = /^#\s*ignore\s*=\s*([^\r\n]*)\r?\n/i.exec(sources[0])
  const excluded = new Set(
    (header?.[1] || '')
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean),
  )
  if (header) sources[0] = sources[0].slice(header[0].length)
  const three = sources.length === 3
  const notes = [three ? 'Порядок версий — база, A, B.' : 'Порядок версий — база, A.']
  if (configuration)
    notes.push(
      'Сравниваются построчные директивы в пределах секции. Порядок повторений сохранён. Полнострочные комментарии пропущены.',
    )
  else
    notes.push(
      'Элементы массивов сопоставляются по индексу. Поля исключаются по имени или пути JSON Pointer.',
    )
  const rows: Row[] = []
  function clean(value: unknown, path: string): unknown {
    if (Array.isArray(value))
      return value.map((v, i) => (excluded.has(path + '/' + i) ? null : clean(v, path + '/' + i)))
    if (!object(value)) return value
    const entries = Object.keys(value)
      .sort()
      .flatMap((k) => {
        const next = path + '/' + pointer(k)
        if (
          excluded.has(k) ||
          excluded.has(next) ||
          (configuration && excluded.has(k.split(' → ').pop() || ''))
        )
          return []
        return [[k, clean(value[k], next)]]
      })
    return Object.fromEntries(entries)
  }
  const values = sources.map((text) => {
    const value = configuration ? config(text) : JSON.parse(text)
    limit(value)
    return clean(value, '')
  })
  let differences = 0,
    conflicts = 0
  function visit(base: unknown, a: unknown, b: unknown, path: string) {
    const nodes = three ? [base, a, b] : [base, a]
    if (nodes.every(object)) {
      for (const key of new Set(nodes.flatMap((v) => Object.keys(v)))) {
        const get = (i: number) => (nodes[i] && Object.hasOwn(nodes[i], key) ? nodes[i][key] : undefined)
        visit(get(0), get(1), get(2), path + '/' + pointer(key))
      }
      return
    }
    if (nodes.every(Array.isArray)) {
      for (let i = 0; i < Math.max(...nodes.map((v) => v.length)); i++)
        visit(nodes[0][i], nodes[1][i], nodes[2]?.[i], path + '/' + i)
      return
    }
    const [before, left, right] = nodes.map((v) => JSON.stringify(v))
    const changedA = before !== left,
      changedB = three && before !== right
    if (!changedA && !changedB) return
    differences++
    const conflict = changedA && changedB && left !== right
    if (conflict) conflicts++
    const status = conflict
      ? 'Конфликт'
      : changedA && changedB
        ? 'Одинаковое изменение'
        : changedB
          ? 'Изменено в B'
          : 'Изменено в A'
    if (rows.length < 5000)
      rows.push({
        Путь: path || '/',
        Результат: status,
        База: show(base),
        A: show(a),
        ...(three ? { B: show(b) } : {}),
      })
  }
  visit(values[0], values[1], values[2], '')
  if (differences > rows.length) notes.push('Показаны первые 5000 различий.')
  notes.push('∅ означает отсутствие значения. В ячейках показано до 2048 знаков.')
  if (files.length > 1) notes.push('Файлы по порядку — ' + files.map((f) => f.name).join(', '))
  return { rows, notes, summary: 'Различий ' + differences + ' · Конфликтов ' + conflicts }
}

const similar = new Map([...'АВЕКМНОРСТХаеорсухіΙΟΡΑΧ'].map((c, i) => [c, 'ABEKMHOPCTXaeopcyxiIOPAX'[i]]))
function unicode(files: Artifact[]): Report {
  const rows: Row[] = [],
    notes: string[] = []
  for (const file of files) {
    let line = 1,
      index = 0
    const scripts = new Set<string>()
    for (const char of file.text) {
      if (rows.length >= 20000) {
        notes.push('Показаны первые 20 000 символов.')
        break
      }
      const script = /\p{Script=Latin}/u.test(char)
        ? 'Латиница'
        : /\p{Script=Cyrillic}/u.test(char)
          ? 'Кириллица'
          : /\p{Script=Greek}/u.test(char)
            ? 'Греческая'
            : /\p{Script=Arabic}/u.test(char)
              ? 'Арабская'
              : /\p{Script=Han}/u.test(char)
                ? 'Иероглифы'
                : /\p{Script=Hebrew}/u.test(char)
                  ? 'Иврит'
                  : ''
      if (script) scripts.add(script)
      const hidden = /[\p{Z}\p{Cc}\p{Cf}\p{Default_Ignorable_Code_Point}]/u.test(char)
      const code = char.codePointAt(0)!.toString(16).toUpperCase().padStart(4, '0')
      rows.push({
        Источник: file.name,
        Строка: String(line),
        Позиция: String(++index),
        Символ: hidden ? '⟦U+' + code + '⟧' : char,
        Код: 'U+' + code,
        Письменность: script,
        Невидимый: hidden ? 'да' : '',
        Похож: similar.get(char) || '',
        NFKC: !hidden && char.normalize('NFKC') !== char ? char.normalize('NFKC') : '',
      })
      if (char === '\n') line++
    }
    if (scripts.size > 1) notes.push(file.name + ' — смешаны письменности: ' + [...scripts].join(', ') + '.')
  }
  notes.push('Список визуально похожих букв ограничен. Смешение письменностей возможно и в обычном тексте.')
  return { rows, notes }
}

const epochOffset = 116444736000000000n
function ticks(input: string): bigint {
  const ft = /^filetime\s*[:= ]\s*(\d{1,20})$/i.exec(input)
  if (ft) {
    if (BigInt(ft[1]) > 18446744073709551615n) throw Error('Значение вне диапазона FILETIME.')
    return BigInt(ft[1]) - epochOffset
  }
  if (/^-?\d+(?:\.\d+)?$/.test(input)) {
    const time = parseTimestamp(input)
    if (!time.ok) throw Error(time.error)
    if (time.unit === 'ns') return BigInt(input) / 100n
    if (time.unit === 'us') return BigInt(input) * 10n
    if (time.unit === 's') {
      const [whole, fraction = ''] = input.split('.')
      return (
        BigInt(whole) * 10000000n +
        (input.startsWith('-') ? -1n : 1n) * BigInt(fraction.padEnd(7, '0').slice(0, 7))
      )
    }
    return BigInt(input) * 10000n
  }
  const iso = /^(\d{4}-\d\d-\d\d)T\d\d:\d\d(?::\d\d(?:\.(\d{1,9}))?)?(Z|[+-]\d\d:\d\d)$/i.exec(input)
  if (!iso || !Number.isFinite(Date.parse(input)) || new Date(iso[1]).toISOString().slice(0, 10) !== iso[1])
    throw Error('Используйте ISO 8601 с Z или смещением, Unix time или FILETIME.')
  return BigInt(Date.parse(input)) * 10000n + BigInt((iso[2] || '').padEnd(7, '0').slice(3, 7))
}

function time(files: Artifact[]): Report {
  const rows: Row[] = [],
    notes = [
      'Разности в секундах отсчитаны от предыдущей корректной записи файла. Точность FILETIME — 100 нс.',
    ]
  for (const file of files) {
    let previous: bigint | undefined
    const formatters = new Map<string, Intl.DateTimeFormat>()
    file.text.split(/\r?\n/).forEach((line, i) => {
      if (!line.trim() || rows.length >= 20000) return
      const [input, zone = 'UTC'] = line.split('|').map((v) => v.trim())
      const common = {
        Источник: file.name,
        Строка: String(i + 1),
        'Исходное время': input,
        'Часовой пояс': zone,
      }
      try {
        const current = ticks(input)
        const millis = (current < 0n ? current - 9999n : current) / 10000n
        const instant = new Date(Number(millis))
        const utc = instant
          .toISOString()
          .replace(/Z$/, String(current - millis * 10000n).padStart(4, '0') + 'Z')
        if (formatters.size >= 100 && !formatters.has(zone))
          throw Error('Не более 100 разных зон в одном файле.')
        if (!formatters.has(zone))
          formatters.set(
            zone,
            new Intl.DateTimeFormat('ru-RU', {
              year: 'numeric',
              month: '2-digit',
              day: '2-digit',
              hour: '2-digit',
              minute: '2-digit',
              second: '2-digit',
              timeZone: zone,
              timeZoneName: 'longOffset',
            }),
          )
        const delta = current - (previous ?? current)
        const absolute = delta < 0n ? -delta : delta
        const difference =
          (delta < 0n ? '-' : '') +
          String(absolute / 10000000n) +
          '.' +
          String(absolute % 10000000n).padStart(7, '0')
        const filetime = current + epochOffset
        rows.push({
          ...common,
          Время: utc,
          Местное: formatters.get(zone)!.format(instant),
          Unix: String(millis),
          FILETIME: filetime >= 0n && filetime <= 18446744073709551615n ? String(filetime) : 'вне диапазона',
          'Разность, с': previous === undefined ? '' : difference,
        })
        previous = current
      } catch (e) {
        rows.push({ ...common, Ошибка: message(e) })
      }
    })
  }
  if (rows.length >= 20000) notes.push('Ограничение вывода — 20 000 записей.')
  return { rows, notes }
}

async function generate(files: Artifact[]): Promise<Report> {
  const match = /^(json|csv|logs|ip|domains)\s+([1-9]\d{0,3})$/i.exec(files[0].text.trim())
  if (!match || Number(match[2]) > 2000) throw Error('Укажите формат и количество от 1 до 2000.')
  const format = match[1].toLowerCase()
  const records = Array.from({ length: Number(match[2]) }, (_, i) => ({
    id: i + 1,
    time: new Date(Date.UTC(2026, 0, 1, 0, 0, i)).toISOString(),
    ip: '2001:db8::' + (i + 1).toString(16),
    host: 'host-' + (i + 1) + '.example.test',
    user: 'user' + (i % 8),
    status: i % 5 ? 'ok' : 'failed',
  }))
  const text =
    format === 'json'
      ? JSON.stringify(records, null, 2)
      : format === 'csv'
        ? (await import('papaparse')).default.unparse(records)
        : records
            .map((r) =>
              format === 'ip'
                ? r.ip
                : format === 'domains'
                  ? r.host
                  : [r.time, r.host, 'demo[1]:', r.status, r.user, 'from', r.ip].join(' '),
            )
            .join('\n')
  return {
    rows: [
      { Формат: format, Записей: String(records.length), Описание: 'Синтетические данные для тестирования' },
    ],
    text,
  }
}

export const dataTools: Utility[] = [
  validator('yaml', 'server:\n  name: пример\n  ports: [80, 443]'),
  validator('toml', '[server]\nname = "пример"\nports = [80, 443]'),
  {
    id: 'data-schema',
    title: 'Проверка JSON Schema',
    hint: 'Сначала схема, затем JSON-документ. Два файла или разделитель --- на отдельной строке. По умолчанию draft 2020-12.',
    example: '{"type":"object","properties":{"port":{"type":"integer"}}}\n---\n{\n  "port": "443"\n}',
    multiple: true,
    run: schema,
  },
  {
    id: 'data-convert',
    title: 'Конвертер JSON, YAML, XML и CSV',
    hint: 'Задайте пару форматов в первой строке по образцу # json -> csv. Проверьте предупреждения перед сохранением.',
    example: '# json -> csv\n[{"host":"web","ports":[80,443]},{"host":"db","ports":[5432]}]',
    run: convert,
  },
  {
    id: 'data-compare',
    title: 'Сравнение версий JSON',
    hint: 'База, версия A и необязательная B. Загрузите файлы или разделите строкой ---. Первая строка # ignore=id,/meta/date исключает поля.',
    example: '# ignore=date\n{"port":80,"date":1}\n---\n{"port":81,"date":2}\n---\n{"port":82,"date":3}',
    multiple: true,
    run: (files) => compare(files, false),
  },
  {
    id: 'data-config',
    title: 'Сравнение конфигураций',
    hint: 'База, версия A и необязательная B. Разделитель --- на отдельной строке. Для исключений добавьте # ignore=поле1,поле2.',
    example: '[service]\nAllow=web\nAllow=db\n---\n[service]\nAllow=db\nAllow=web',
    multiple: true,
    run: (files) => compare(files, true),
  },
  {
    id: 'data-unicode',
    title: 'Инспектор Unicode',
    hint: 'Кодовые точки, невидимые символы, смешение письменностей и похожие буквы.',
    example: 'exаmple\u200b.test',
    multiple: true,
    run: unicode,
  },
  {
    id: 'data-time',
    title: 'FILETIME, ISO 8601 и часовые пояса',
    hint: 'Строка — FILETIME с префиксом, Unix time или ISO 8601 со смещением. После | можно указать зону IANA. Unix на выходе в мс.',
    example:
      'FILETIME: 116444736000000000 | Europe/Moscow\n2026-03-08T06:59:59Z | America/New_York\n2026-03-08T07:00:00Z | America/New_York',
    multiple: true,
    run: time,
  },
  {
    id: 'data-generate',
    title: 'Генератор тестовых данных',
    hint: 'Форматы json, csv, logs, ip или domains. Укажите количество от 1 до 2000.',
    example: 'logs 10',
    run: generate,
  },
]
