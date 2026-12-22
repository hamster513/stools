import type { Artifact, Report, Row, Utility } from './workbench.ts'

type Kind = 'id' | 'number' | 'string' | 'regex' | 'hex' | 'ref' | 'symbol' | 'end'
type Token = { kind: Kind; value: string; line: number }
class SyntaxIssue extends Error {
  line: number
  constructor(line: number, message: string) {
    super(message)
    this.line = line
  }
}

// Never construct a RegExp from user text or expand an include directive.
function tokens(text: string) {
  const result: Token[] = []
  let i = 0,
    line = 1
  const word = /[a-zA-Z_]\w*|0x[\da-fA-F]+|0o[0-7]+|\d+(?:\.\d+|KB|MB)?|[$#@!]\w*|==|!=|>=|<=|<<|>>|\.\./y
  const add = (kind: Kind, value: string, n = line) => result.push({ kind, value, line: n })
  while (i < text.length) {
    if (result.length > 100000) throw new SyntaxIssue(line, 'Слишком много элементов в файле')
    const c = text[i],
      start = line
    if (/\s/.test(c)) {
      if (c === '\n') line++
      i++
      continue
    }
    if (text.startsWith('//', i)) {
      const next = text.indexOf('\n', i + 2)
      i = next < 0 ? text.length : next
      continue
    }
    if (text.startsWith('/*', i)) {
      i += 2
      while (i < text.length && !text.startsWith('*/', i)) if (text[i++] === '\n') line++
      if (i === text.length) throw new SyntaxIssue(start, 'Не закрыт комментарий')
      i += 2
      continue
    }
    if (c === '"' || c === '/') {
      i++
      let inClass = false,
        closed = false
      const begin = i
      while (i < text.length) {
        const part = text[i++]
        if (part === '\n' || part === '\r') break
        if (part === '\\') {
          if (i >= text.length || /[\r\n]/.test(text[i])) break
          if (text[i] === 'x' && !/^[\da-fA-F]{2}$/.test(text.slice(i + 1, i + 3)))
            throw new SyntaxIssue(line, 'Ожидались две шестнадцатеричные цифры после \\x')
          i++
          continue
        }
        if (c === '/' && part === '[') inClass = true
        if (c === '/' && part === ']') inClass = false
        if (part === c && !inClass) {
          closed = true
          break
        }
      }
      if (!closed)
        throw new SyntaxIssue(start, c === '/' ? 'Не закрыто регулярное выражение' : 'Не закрыта строка')
      if (c === '/') {
        while (text[i] === 'i' || text[i] === 's') i++
        add('regex', '/…/')
      } else add('string', i === begin + 1 ? '' : '…')
      continue
    }
    if (c === '{' && result.at(-1)?.value === '=') {
      const open = i
      let begin = ++i
      const parts: string[] = []
      while (i < text.length && text[i] !== '}') {
        if (text.startsWith('//', i) || text.startsWith('/*', i)) {
          parts.push(text.slice(begin, i))
          const block = text[i + 1] === '*'
          const next = text.indexOf(block ? '*/' : '\n', i + 2)
          if (next < 0) throw new SyntaxIssue(line, 'Не закрыта последовательность байтов или комментарий')
          i = next + (block ? 2 : 1)
          begin = i
        } else i++
      }
      if (i === text.length) throw new SyntaxIssue(start, 'Не закрыта последовательность байтов')
      parts.push(text.slice(begin, i))
      add('hex', parts.join(' '), start)
      for (let j = open; j < i; j++) if (text[j] === '\n') line++
      i++
      continue
    }
    if (text.startsWith('!=', i)) {
      add('symbol', '!=')
      i += 2
      continue
    }
    word.lastIndex = i
    const value = word.exec(text)?.[0]
    if (value) {
      add(
        /^\d/.test(value)
          ? 'number'
          : /^[$#@!]/.test(value)
            ? 'ref'
            : /^[a-zA-Z_]/.test(value)
              ? 'id'
              : 'symbol',
        value,
      )
      i += value.length
      continue
    }
    if (!'{}:,.()[]+-*=<>|&~^%\\'.includes(c)) throw new SyntaxIssue(line, 'Неожиданный символ')
    add('symbol', c)
    i++
  }
  add('end', '')
  return result
}

const operators = new Map([
  ['or', 1],
  ['and', 2],
  ['==', 3],
  ['!=', 3],
  ['>', 3],
  ['<', 3],
  ['>=', 3],
  ['<=', 3],
  ['contains', 3],
  ['matches', 3],
  ['icontains', 3],
  ['startswith', 3],
  ['endswith', 3],
  ['istartswith', 3],
  ['iendswith', 3],
  ['iequals', 3],
  ['at', 4],
  ['in', 4],
  ['..', 4],
  ['|', 5],
  ['^', 6],
  ['&', 7],
  ['<<', 8],
  ['>>', 8],
  ['+', 9],
  ['-', 9],
  ['*', 10],
  ['\\', 10],
  ['%', 10],
])
const sections = ['meta', 'strings', 'condition']
const modifiers = ['ascii', 'wide', 'nocase', 'fullword', 'private', 'xor', 'base64', 'base64wide']
const reserved = new Set([
  ...sections,
  ...operators.keys(),
  'rule',
  'private',
  'global',
  'include',
  'import',
  'true',
  'false',
  'any',
  'all',
  'none',
  'of',
  'them',
  'for',
  'not',
  'defined',
  'filesize',
  'entrypoint',
])
function parseFile(file: Artifact, rows: Row[]) {
  if (file.text.length > 2_000_000) throw new SyntaxIssue(1, 'Размер текста превышает 2 млн символов')
  const list = tokens(file.text)
  const rules = new Set<string>()
  let i = 0,
    name = '',
    partial = false
  const current = () => list[i]
  const at = (s: string) => current().value === s
  const take = () => list[i++]
  const accept = (s: string) => {
    if (!at(s)) return false
    take()
    return true
  }
  function fail(message: string, t = current()): never {
    throw new SyntaxIssue(t.line, message)
  }
  function expect(s: string) {
    if (!accept(s)) fail('Ожидается «' + s + '»')
  }
  function identifier() {
    if (current().kind !== 'id' || reserved.has(current().value)) fail('Ожидается допустимый идентификатор')
    return take()
  }
  function report(t: Token, level: string, message: string) {
    if (rows.length >= 20000) fail('Превышен лимит результатов', t)
    rows.push({
      Источник: file.name,
      Строка: String(t.line),
      Правило: name,
      Статус: level,
      Сообщение: message,
    })
  }
  function limited(t: Token, message: string) {
    partial = true
    report(t, 'Частично', message)
  }
  function declaration() {
    return sections.includes(current().value) && list[i + 1]?.value === ':'
  }
  const patterns = new Set<string>(),
    used = new Set<string>()
  let allUsed = false,
    anonymous = 0
  function reference(t: Token, pattern = false) {
    const key = t.value.slice(1)
    if (pattern && accept('*')) {
      if (!key) {
        allUsed = true
        return
      }
      limited(t, 'Маска идентификаторов не развёрнута')
      return
    }
    if (!key || !patterns.has(key)) fail('Ссылка на необъявленную строку $' + key, t)
    used.add(key)
  }
  function expression(min = 1, depth = 0) {
    if (depth > 80) fail('Слишком глубокая вложенность условия')
    const t = current()
    if (accept('not') || accept('defined') || accept('~') || accept('-')) expression(11, depth + 1)
    else if (accept('(')) {
      expression(1, depth + 1)
      expect(')')
    } else if (t.kind === 'ref') {
      take()
      reference(t)
    } else if (
      ['any', 'all', 'none'].includes(t.value) ||
      (t.kind === 'number' && list[i + 1]?.value === 'of')
    ) {
      take()
      expect('of')
      if (accept('them')) {
        if (!patterns.size && !anonymous) fail('В условии them нет объявленных строк', t)
        allUsed = true
      } else {
        expect('(')
        do {
          if (current().kind !== 'ref' || !current().value.startsWith('$')) fail('Ожидается ссылка на строку')
          reference(take(), true)
        } while (accept(','))
        expect(')')
      }
    } else if (
      ['number', 'string', 'regex'].includes(t.kind) ||
      ['true', 'false', 'filesize', 'entrypoint'].includes(t.value)
    )
      take()
    else if (t.kind === 'id' && !reserved.has(t.value)) {
      take()
      if (!rules.has(t.value) && !/^u?int(8|16|32)(be)?$/.test(t.value)) {
        if (!partial) limited(t, 'Модули и внешние идентификаторы не разрешаются')
      }
    } else fail('Ожидается операнд в условии')
    for (;;) {
      if (accept('[')) {
        expression(1, depth + 1)
        expect(']')
        continue
      }
      if (accept('.')) {
        identifier()
        continue
      }
      if (accept('(')) {
        if (!accept(')')) {
          do {
            expression(1, depth + 1)
          } while (accept(','))
          expect(')')
        }
        continue
      }
      const precedence = operators.get(current().value)
      if (!precedence || precedence < min) return
      take()
      expression(precedence + 1, depth + 1)
    }
  }
  function condition() {
    if (at('}') || current().kind === 'end') fail('Пустой раздел condition')
    const start = i
    let extended = false
    const stack: string[] = []
    while (!at('}') && current().kind !== 'end') {
      if (at('for') || (at('%') && list[i + 1]?.value === 'of')) extended = true
      if (at('(')) stack.push(')')
      if (at('[')) stack.push(']')
      if ((at(']') || at(')')) && stack.pop() !== current().value) fail('Непарная скобка')
      if (at('{') || declaration()) fail('Лишняя секция или скобка в condition')
      take()
    }
    if (stack.length) fail('Не закрыта скобка в условии')
    if (extended) limited(list[start], 'Циклы и процентные кванторы — проверен только баланс скобок')
    else {
      i = start
      expression()
      if (!at('}') && current().kind !== 'end') fail('Неожиданный элемент после выражения')
    }
  }
  function pattern() {
    if (current().kind !== 'ref' || !current().value.startsWith('$'))
      fail('Ожидается идентификатор строки с $')
    const t = take()
    const id = t.value.slice(1)
    if (id && patterns.has(id)) fail('Повторный идентификатор строки', t)
    if (id) patterns.add(id)
    else anonymous++
    expect('=')
    const value = current()
    if (value.kind === 'hex') {
      const hex = value.value.trim()
      if (!hex || !/^[0-9a-fA-F?~\s|()[\]-]+$/.test(hex)) fail('Недопустимая последовательность байтов')
      if (/[~|()[\]-]/.test(hex))
        limited(value, 'Сложная последовательность байтов — проверены только символы')
      else if (!/^(?:[\da-fA-F?]{2}\s*)+$/.test(hex)) fail('В байте должно быть две цифры или знака ?')
    } else if (value.kind === 'regex') limited(value, 'Регулярное выражение — проверены только разделители')
    else if (value.kind !== 'string' || !value.value)
      fail('Ожидается непустая строка, набор байтов или регулярное выражение')
    take()
    const flags = new Set<string>()
    while (current().kind === 'id' && !declaration()) {
      if (!modifiers.includes(current().value) || flags.has(current().value))
        fail('Неизвестный или повторный модификатор строки')
      const flag = take()
      flags.add(flag.value)
      if (at('(') && ['xor', 'base64', 'base64wide'].includes(flag.value)) {
        take()
        if (flag.value === 'xor') {
          if (current().kind !== 'number') fail('Ожидается число')
          take()
          if (accept('-')) {
            if (current().kind !== 'number') fail('Ожидается конец диапазона')
            take()
          }
        } else {
          if (current().kind !== 'string') fail('Ожидается алфавит')
          take()
        }
        expect(')')
        limited(flag, 'Параметры модификатора требуют проверки компилятором')
      }
    }
    if (flags.has('xor') && flags.has('nocase')) fail('Модификаторы xor и nocase несовместимы', t)
  }
  while (current().kind !== 'end') {
    name = ''
    const start = current()
    if (accept('import') || accept('include')) {
      if (current().kind !== 'string' || !current().value) fail('Ожидается строка в кавычках')
      take()
      report(start, 'Частично', 'Директива ' + start.value + ' распознана без загрузки содержимого')
      continue
    }
    const flags = new Set<string>()
    while (at('global') || at('private')) {
      if (flags.has(current().value)) fail('Повторный модификатор правила')
      flags.add(take().value)
    }
    expect('rule')
    const id = identifier()
    name = id.value
    if (rules.has(name)) fail('Повторное имя правила', id)
    const tags = new Set<string>()
    if (accept(':')) {
      do {
        const tag = identifier()
        if (tags.has(tag.value)) fail('Повторная метка', tag)
        tags.add(tag.value)
      } while (!at('{'))
    }
    expect('{')
    patterns.clear()
    used.clear()
    anonymous = 0
    allUsed = false
    partial = false
    let meta = 0
    if (accept('meta')) {
      expect(':')
      do {
        identifier()
        expect('=')
        const negative = accept('-')
        if (
          current().kind !== 'number' &&
          (negative || (current().kind !== 'string' && !at('true') && !at('false')))
        )
          fail('Ожидается значение метаданных')
        take()
        meta++
      } while (!declaration() && !at('}') && current().kind !== 'end')
    }
    if (accept('strings')) {
      expect(':')
      do {
        pattern()
      } while (!declaration() && !at('}') && current().kind !== 'end')
    }
    expect('condition')
    expect(':')
    condition()
    expect('}')
    if (!allUsed && !partial && (patterns.size > used.size || anonymous))
      report(start, 'Предупреждение', 'Не все строки использованы в условии')
    rules.add(name)
    report(
      start,
      partial ? 'Частично' : 'Структура разобрана',
      'Меток ' +
        tags.size +
        ' · полей meta ' +
        meta +
        ' · строк ' +
        (patterns.size + anonymous) +
        ' · условие присутствует',
    )
  }
  if (!rules.size) fail('В файле нет правил')
}

function check(files: Artifact[]): Report {
  const rows: Row[] = []
  for (const file of files) {
    try {
      parseFile(file, rows)
    } catch (error) {
      if (!(error instanceof SyntaxIssue)) throw error
      rows.push({
        Источник: file.name,
        Строка: String(error.line),
        Правило: '',
        Статус: 'Ошибка',
        Сообщение: error.message,
      })
    }
  }
  return {
    rows,
    summary:
      'Файлов ' + files.length + ' · с ошибками ' + rows.filter((row) => row.Статус === 'Ошибка').length,
    notes: [
      'rule задаёт имя и метки, meta описывает правило, strings объявляет образцы, condition связывает их обязательным условием.',
      'Статическая проверка подмножества синтаксиса до первой ошибки в файле. Без компиляции, выполнения, загрузки модулей и include. Типы выражений, содержимое регулярных выражений и полная совместимость версий не проверяются.',
    ],
  }
}

export const yaraTools: Utility[] = [
  {
    id: 'yara',
    title: 'Проверка правил YARA',
    multiple: true,
    run: check,
    hint: 'Проверка структуры, ссылок на строки, скобок и базового синтаксиса условия. Правила не запускаются.',
    example:
      'rule Sample : demo {\n  meta:\n    description = "Пример"\n  strings:\n    $text = "example"\n  condition:\n    $text and filesize < 1MB\n}',
  },
]
