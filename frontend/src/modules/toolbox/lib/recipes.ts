import { RegExpParser, visitRegExpAST } from '@eslint-community/regexpp'
import { decodeStep, decodeText, OPERATIONS, type Operation } from './decoder.ts'
import { MAX_PATTERN_LENGTH } from './regex.ts'

export const patterns = [
  { label: 'Идентификатор CVE', flags: 'gi', pattern: String.raw`\bCVE-(?<year>\d{4})-(?<number>\d{4,})\b` },
  {
    label: 'Адрес IPv4',
    flags: 'g',
    pattern: String.raw`\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b`,
  },
  {
    label: 'MAC-адрес',
    flags: 'gi',
    pattern: String.raw`\b[0-9a-f]{2}(?<sep>[:-])(?:[0-9a-f]{2}\k<sep>){4}[0-9a-f]{2}\b`,
  },
  { label: 'SHA-256 в Hex', flags: 'gi', pattern: String.raw`\b[a-f0-9]{64}\b` },
  { label: 'URL HTTP или HTTPS', flags: 'gi', pattern: String.raw`\bhttps?://[^\s<>"']+` },
  { label: 'Адрес почты', flags: 'gi', pattern: String.raw`\b[\w.+-]+@[\w.-]+\.[a-z]{2,}\b` },
  { label: 'SID Windows', flags: 'gi', pattern: String.raw`\bS-1-\d+(?:-\d+){1,15}\b` },
  {
    label: 'SSH · вход или отказ',
    flags: 'g',
    pattern: String.raw`(?<result>Accepted|Failed) (?<method>\S+) for (?:invalid user )?(?<user>\S+) from (?<ip>\S+)`,
  },
  {
    label: 'Журнал HTTP · запрос',
    flags: 'g',
    pattern: String.raw`"(?<method>[A-Z]+) (?<path>[^ "\r\n]+) HTTP/[\d.]+" (?<status>\d{3})`,
  },
  {
    label: 'Время ISO 8601',
    flags: 'g',
    pattern: String.raw`\b\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:\d\d)`,
  },
]

function escaped(value: string) {
  return value.replace(/[.*+?^\x24{}()|[\]\\]/g, '\\$&')
}

export function logPattern(template: string) {
  if (template.length > 1000 || /[\r\n]/.test(template))
    throw Error('Шаблон журнала должен занимать одну строку до 1000 знаков.')
  const names = new Set<string>()
  const definitions = new Map(
    Object.entries({
      word: '\\S+',
      int: '[0-9]+',
      ip: '[0-9A-Fa-f:.]+',
      time: '\\S+',
      rest: '[^\\r\\n]*',
    }),
  )
  const literal = (s: string) => escaped(s).replace(/[ \t]+/g, '[ \\t]+')
  let result = '^',
    offset = 0
  for (const match of template.matchAll(/\{([a-zA-Z_]\w*):(\w+)\}/g)) {
    const [, name, kind] = match
    const expression = definitions.get(kind)
    if (!expression) throw Error('Неизвестный тип поля ' + kind + '.')
    if (names.has(name)) throw Error('Имя поля повторяется — ' + name + '.')
    if (kind === 'rest' && match.index + match[0].length !== template.length)
      throw Error('Поле rest допустимо только в конце строки.')
    names.add(name)
    result += literal(template.slice(offset, match.index)) + '(?<' + name + '>' + expression + ')'
    offset = match.index + match[0].length
  }
  if (!names.size) throw Error('Укажите поле вида {host:word}.')
  return result + literal(template.slice(offset)) + '$'
}

// Preserve punctuation and constant segments. Generalize only positions with
// variable decimal runs, falling back to exact alternatives on counterexamples.
export function suggestPattern(positive: string, negative: string) {
  const values = (text: string) => [...new Set(text.split(/\r?\n/).filter(Boolean))]
  const yes = values(positive),
    no = values(negative)
  if (!yes.length) throw Error('Введите хотя бы один положительный пример.')
  if (yes.length + no.length > 200 || positive.length + negative.length > 102400)
    throw Error('До 200 строк или 100 КиБ примеров.')
  if (no.some((s) => yes.includes(s))) throw Error('Один пример указан одновременно в обоих списках.')
  const split = (s: string) => s.match(/\d+|[^\d]+/g) || []
  const all = yes.map(split)
  const parts = all[0].map((s, i) => {
    const column = all.map((row) => row[i])
    if (column.every((v) => v === s)) return { literal: s }
    if (!column.every((v) => v && /^\d+$/.test(v))) return null
    const lengths = column.map((v) => v.length)
    return { min: Math.min(...lengths), max: Math.max(...lengths) }
  })
  const accepts = (value: string) => {
    const fields = split(value)
    return (
      fields.length === parts.length &&
      parts.every(
        (part, i) =>
          part &&
          (part.literal != null
            ? fields[i] === part.literal
            : /^\d+$/.test(fields[i]) && fields[i].length >= part.min && fields[i].length <= part.max),
      )
    )
  }
  const generalized =
    all.every((row) => row.length === parts.length) && parts.every(Boolean) && !no.some(accepts)
  const pattern = generalized
    ? '^' +
      parts
        .map((p) =>
          p?.literal != null
            ? escaped(p.literal)
            : '\\d{' + p!.min + (p!.min === p!.max ? '' : ',' + p!.max) + '}',
        )
        .join('') +
      '$'
    : '^(?:' + yes.map(escaped).join('|') + ')$'
  if (pattern.length > MAX_PATTERN_LENGTH)
    throw Error('Предложение превышает 2000 символов. Сократите примеры.')
  return pattern
}

export function explain(pattern: string, flags: string) {
  if (pattern.length > MAX_PATTERN_LENGTH) throw Error('Сократите шаблон до 2000 символов.')
  const parser = new RegExpParser()
  parser.parseFlags(flags)
  const root = parser.parsePattern(pattern, 0, pattern.length, {
    unicode: flags.includes('u'),
    unicodeSets: flags.includes('v'),
  })
  const result: { token: string; meaning: string }[] = []
  const emit = (token: string, meaning: string) => {
    if (result.length < 150) result.push({ token, meaning })
  }
  const assertions = {
    start: 'Начало',
    end: 'Конец',
    word: 'Граница слова',
    lookahead: 'Просмотр вперёд',
    lookbehind: 'Просмотр назад',
  }
  const sets = {
    digit: 'Цифра',
    word: 'Символ слова',
    space: 'Пробельный символ',
    property: 'Свойство Unicode',
    any: 'Один символ',
  }
  visitRegExpAST(root, {
    onAlternativeEnter(node) {
      if (node.parent.alternatives.length > 1) emit(node.raw, 'Одна из альтернатив')
    },
    onAssertionEnter(node) {
      emit(node.raw, ('negate' in node && node.negate ? 'Отрицание · ' : '') + assertions[node.kind])
    },
    onCharacterSetEnter(node) {
      emit(node.raw, ('negate' in node && node.negate ? 'Исключение · ' : '') + sets[node.kind])
    },
    onCharacterClassEnter(node) {
      emit(node.raw, node.negate ? 'Любой символ вне набора' : 'Один символ из набора')
    },
    onCapturingGroupEnter(node) {
      emit(node.raw, node.name ? 'Именованная группа ' + node.name : 'Захватывающая группа')
    },
    onGroupEnter(node) {
      emit(node.raw, 'Группа без захвата')
    },
    onQuantifierEnter(node) {
      const amount =
        node.min === node.max
          ? String(node.min)
          : node.min + '…' + (Number.isFinite(node.max) ? node.max : '∞')
      emit(node.raw, 'Повторений ' + amount + (node.greedy ? ' · жадный' : ' · ленивый'))
    },
    onBackreferenceEnter(node) {
      emit(node.raw, 'Повтор значения группы ' + node.ref)
    },
    onCharacterEnter(node) {
      if (node.parent.type === 'CharacterClass' || node.parent.type === 'CharacterClassRange') return
      const previous = result.at(-1)
      if (previous?.meaning === 'Буквальный текст') previous.token += node.raw
      else emit(node.raw, 'Буквальный текст')
    },
  })
  if (!result.length) emit('∅', 'Пустое совпадение')
  return result
}

export function decoderKey(login: string | undefined) {
  return login ? 'toolbox.decoder.operations.v1.' + encodeURIComponent(login) : ''
}

export function loadRecipes(serialized: string | null): Operation[][] {
  try {
    if (!serialized || serialized.length > 5000) return []
    const parsed: unknown = JSON.parse(serialized)
    return Array.isArray(parsed)
      ? parsed
          .filter(
            (v): v is Operation[] =>
              Array.isArray(v) &&
              v.length > 0 &&
              v.length <= 12 &&
              v.every((op) => typeof op === 'string' && Object.hasOwn(OPERATIONS, op)),
          )
          .slice(0, 10)
      : []
  } catch {
    return []
  }
}

export async function executeRecipe(input: Uint8Array, operations: Operation[]) {
  if (!operations.length || operations.length > 12) throw Error('Допустимо от 1 до 12 операций.')
  const steps: { operation: Operation; bytes: Uint8Array }[] = []
  let bytes = input
  for (const operation of operations) {
    if (!Object.hasOwn(OPERATIONS, operation)) throw Error('Неизвестная операция.')
    try {
      bytes = await decodeStep(bytes, operation)
    } catch (error) {
      throw Error(
        'Шаг ' +
          (steps.length + 1) +
          ' · ' +
          (error instanceof Error ? error.message : 'Ошибка декодирования.'),
      )
    }
    steps.push({ operation, bytes })
  }
  return steps
}

export function encodingHints(bytes: Uint8Array): Operation[] {
  if (!bytes.length) return []
  if (bytes[0] === 0x1f && bytes[1] === 0x8b) return ['gzip']
  if (bytes[0] === 0x78 && (bytes[0] * 256 + bytes[1]) % 31 === 0) return ['deflate']
  if (bytes[0] === 0xff && bytes[1] === 0xfe) return ['utf16le']
  if (bytes[0] === 0xfe && bytes[1] === 0xff) return ['utf16be']
  const result: Operation[] = []
  const sample = bytes.subarray(0, 4096)
  let even = 0,
    odd = 0
  for (let i = 0; i < sample.length; i++)
    if (!sample[i]) {
      if (i % 2) odd++
      else even++
    }
  if (odd > sample.length / 5 && even < odd / 4) result.push('utf16le')
  if (even > sample.length / 5 && odd < even / 4) result.push('utf16be')
  const text = decodeText(bytes)?.trim()
  if (!text || text.includes('\0')) return result
  if (/^[\w-]+\.[\w-]+\.[\w-]*$/.test(text)) result.push('jwt')
  if (/%[\da-f]{2}/i.test(text)) result.push('url')
  if (/^"[\s\S]*"$/.test(text)) result.push('json')
  const compact = text.replace(/\s+/g, '')
  if (/^(?:0x)?(?:[\da-f]{2})+$/i.test(compact)) result.push('hex')
  if (compact.length >= 4 && compact.length % 4 === 0 && /^[a-z\d+/]+={0,2}$/i.test(compact))
    result.push('base64')
  result.push('utf8')
  return result
}
