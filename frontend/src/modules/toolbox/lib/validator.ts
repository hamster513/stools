import { MAX_INPUT_BYTES } from './structured.ts'

export type ValidationFormat = 'json' | 'xml'
export interface ValidationResult {
  status: 'valid' | 'invalid' | 'unsupported'
  message: string
  line?: number
  column?: number
  offset?: number
  tokenLength?: number
  excerpt?: string
}

const XML_ERROR_NAMESPACES = new Set(['http://www.mozilla.org/newlayout/xml/parsererror.xml', 'http://www.w3.org/1999/xhtml'])

export function decodeValidationFile(bytes: Uint8Array): string {
  if (bytes.byteLength > MAX_INPUT_BYTES) throw new Error('Файл превышает 1 МиБ.')
  try { return new TextDecoder('utf-8', { fatal: true }).decode(bytes) }
  catch { throw new Error('Не удалось прочитать UTF-8. Сохраните файл в кодировке UTF-8.') }
}

// Offsets for selection refer to the textarea value (LF), even for files with CRLF.
export function validationLocation(input: string, message: string, format: ValidationFormat) {
  const source = input.replace(/^\uFEFF/, '')
  const token = format === 'json' && /^Unexpected token '(.+?)', [\s\S]*is not valid JSON$/u.exec(message)
  const coordinates = !token && /\bline(?: number)?\s+(\d+)(?:(?:\s+at|,)?\s+column\s+(\d+))?/i.exec(message)
  const position = !token && format === 'json' && /\bposition\s+(\d+)/i.exec(message)
  let line: number | undefined
  let column: number | undefined
  let index: number | undefined
  if (position) index = Number(position[1])
  else if (coordinates) {
    line = Number(coordinates[1])
    if (coordinates[2]) column = Number(coordinates[2])
  } else if (token) {
    // V8 sometimes reports the token but no coordinates. Never choose between duplicates.
    const first = source.indexOf(token[1])
    if (first >= 0 && first === source.lastIndexOf(token[1])) index = first
  } else if (/^unexpected end of JSON/i.test(message)) index = source.length

  if (index !== undefined) {
    if (index > source.length) return
    const prefix = source.slice(0, index).replace(/\r\n?/g, '\n')
    line = 1
    for (let i = 0; i < prefix.length; i++) if (prefix[i] === '\n') line++
    column = prefix.length - prefix.lastIndexOf('\n')
  }
  if (!line || line < 1) return
  const text = source.replace(/\r\n?/g, '\n')
  let start = 0
  for (let n = 1; n < line; n++) {
    start = text.indexOf('\n', start) + 1
    if (!start) return
  }
  const end = text.indexOf('\n', start)
  const row = text.slice(start, end < 0 ? undefined : end)
  // Blink/WebKit count code points in XML diagnostics. Textarea offsets use UTF-16.
  let local = (column ?? 1) - 1
  if (column && format === 'xml' && /line \d+ at column/i.test(message)) {
    local = 0
    let current = 1
    for (const char of row) {
      if (current === column) break
      local += char.length
      current++
    }
    if (current !== column) column = undefined
  }
  if (!column || local < 0 || local > row.length) {
    column = undefined
    local = 0
  }
  // For a mismatched tag the XML parser points just after '>'. Mark the reported name.
  const mismatch = format === 'xml' && /Opening and ending tag mismatch: (\S+) line \d+ and (\S+)/.exec(message)
  const closing = mismatch && /<\/([^\s<>]+)\s*>$/.exec(row.slice(0, local))
  let tokenLength: number | undefined
  let detail: string | undefined
  if (column && mismatch && closing && closing[1] === mismatch[2]) {
    const shift = closing[0].length - 2
    column -= Array.from(closing[0].slice(2)).length
    local -= shift
    tokenLength = closing[1].length
    detail = 'Закрывающий тег </' + closing[1] + '> не соответствует открывающему тегу <' + mismatch[1] + '>.'
  }
  const from = Math.max(0, local - 100)
  const excerpt = (from ? '…' : '') + row.slice(from, from + 200) + (row.length > from + 200 ? '…' : '')
  return { line, column, offset: input.length - source.length + start + local, excerpt, tokenLength, detail }
}

function invalid(input: string, message: string, format: ValidationFormat): ValidationResult {
  const { detail, ...location } = validationLocation(input, message, format) ?? { detail: undefined }
  return { status: 'invalid', message: (detail ?? message).slice(0, 600), ...location }
}

/** Ignore literal declarations in comments, CDATA and processing instructions. */
export function hasXmlDeclarations(source: string): boolean {
  const markup = source.replace(/<!--[\s\S]*?-->|<!\[CDATA\[[\s\S]*?\]\]>|<\?[\s\S]*?\?>/g, '')
  return /<!\s*(?:DOCTYPE|ENTITY)\b/i.test(markup)
}

function xmlErrors(doc: Document): Element[] {
  return Array.from(doc.getElementsByTagNameNS('*', 'parsererror')).filter(node => XML_ERROR_NAMESPACES.has(node.namespaceURI ?? ''))
}

/** Disambiguate a user's legitimate parsererror element from DOMParser diagnostics. */
function genuineError(source: string, parser: DOMParser): boolean {
  const declaration = /^<\?xml\s[\s\S]*?\?>/.exec(source)?.[0] ?? ''
  if (declaration) {
    const check = parser.parseFromString(declaration + '<tbx-check/>', 'application/xml')
    if (check.documentElement.localName !== 'tbx-check' || check.documentElement.namespaceURI) return true
  }
  const wrapped = parser.parseFromString('<tbx-check>' + source.slice(declaration.length) + '<tbx-end/></tbx-check>', 'application/xml')
  const root = wrapped.documentElement
  if (root.localName !== 'tbx-check' || root.namespaceURI || root.children.length !== 2
      || root.lastElementChild?.localName !== 'tbx-end' || root.lastElementChild?.namespaceURI) return true
  return Array.from(root.childNodes).some(node => node.nodeType === 3 && /[^\t\r\n ]/.test(node.textContent ?? ''))
}

export function validateDocument(input: string, format: ValidationFormat): ValidationResult {
  if (new TextEncoder().encode(input).byteLength > MAX_INPUT_BYTES) return { status: 'unsupported', message: 'Размер ввода превышает 1 МиБ.' }
  const source = input.replace(/^\uFEFF/, '')
  if (!source.trim()) return { status: 'invalid', message: 'Вставьте документ или загрузите файл.' }
  if (format === 'json') {
    try {
      // Syntax only: never serialize parsed values or reject legal large numbers.
      JSON.parse(source)
      return { status: 'valid', message: 'Синтаксис JSON корректен.' }
    } catch (error) {
      return invalid(input, error instanceof Error ? error.message : 'Ошибка синтаксиса JSON.', format)
    }
  }
  if (hasXmlDeclarations(source)) return { status: 'unsupported', message: 'DTD и объявления ENTITY не поддерживаются. Внешние ресурсы не загружаются.' }
  if (typeof DOMParser === 'undefined') return { status: 'unsupported', message: 'Проверка XML доступна в браузере.' }
  const parser = new DOMParser()
  const doc = parser.parseFromString(source, 'application/xml')
  const errors = xmlErrors(doc)
  if (errors.length && genuineError(source, parser)) {
    const detail = errors[0].textContent?.split('Below is a rendering')[0].trim() || 'Ошибка синтаксиса XML.'
    return invalid(input, detail, format)
  }
  return { status: 'valid', message: 'Синтаксис XML корректен.' }
}
