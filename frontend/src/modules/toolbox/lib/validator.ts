import { MAX_INPUT_BYTES } from './structured.ts'

export type ValidationFormat = 'json' | 'xml'
export interface ValidationResult {
  status: 'valid' | 'invalid' | 'unsupported'
  message: string
  line?: number
  column?: number
  excerpt?: string
}

const XML_ERROR_NAMESPACES = new Set(['http://www.mozilla.org/newlayout/xml/parsererror.xml', 'http://www.w3.org/1999/xhtml'])

export function decodeValidationFile(bytes: Uint8Array): string {
  if (bytes.byteLength > MAX_INPUT_BYTES) throw new Error('Файл превышает 1 МиБ.')
  try { return new TextDecoder('utf-8', { fatal: true }).decode(bytes) }
  catch { throw new Error('Не удалось прочитать UTF-8. Сохраните файл в кодировке UTF-8.') }
}

function invalid(source: string, message: string): ValidationResult {
  const coordinates = /line(?: number)?\s+(\d+)(?:\s+at|,)?\s+column\s+(\d+)/i.exec(message)
  const offset = /(?:at\s+)?position\s+(\d+)/i.exec(message)
  let line: number | undefined, column: number | undefined
  if (coordinates) { line = Number(coordinates[1]); column = Number(coordinates[2]) }
  else if (offset || /unexpected end/i.test(message)) {
    const prefix = source.slice(0, offset ? Number(offset[1]) : source.length).split(/\r\n|\r|\n/)
    line = prefix.length; column = prefix[prefix.length - 1].length + 1
  }
  const result: ValidationResult = { status: 'invalid', message: message.slice(0, 600) }
  if (line && column && line > 0 && column > 0) {
    result.line = line; result.column = column
    const text = source.split(/\r\n|\r|\n/)[line - 1]
    if (text !== undefined) {
      const start = Math.max(0, Math.min(column - 1, text.length) - 100)
      result.excerpt = (start ? '…' : '') + text.slice(start, start + 200) + (text.length > start + 200 ? '…' : '')
    }
  }
  return result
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
      return invalid(source, error instanceof Error ? error.message : 'Ошибка синтаксиса JSON.')
    }
  }
  if (hasXmlDeclarations(source)) return { status: 'unsupported', message: 'DTD и объявления ENTITY не поддерживаются. Внешние ресурсы не загружаются.' }
  if (typeof DOMParser === 'undefined') return { status: 'unsupported', message: 'Проверка XML доступна в браузере.' }
  const parser = new DOMParser()
  const doc = parser.parseFromString(source, 'application/xml')
  const errors = xmlErrors(doc)
  if (errors.length && genuineError(source, parser)) {
    const detail = errors[0].textContent?.split('Below is a rendering')[0].trim() || 'Ошибка синтаксиса XML.'
    return invalid(source, detail)
  }
  return { status: 'valid', message: 'Синтаксис XML корректен.' }
}
