import { sha256 } from '@noble/hashes/sha2.js'
import { bytesToHex } from '@noble/hashes/utils.js'
import { hexDump } from './base64.ts'

export const FILE_LIMIT = 16 * 1024 * 1024
const zipError = 'Не удалось прочитать каталог ZIP. Он повреждён либо использует неподдерживаемый формат.'
type ArchiveEntry = { name: string; size: number; encrypted: boolean; macro: boolean }
type Archive = { entries: ArchiveEntry[]; total: number; encrypted: number; macros: boolean; family: string }
const office = new Map([
  ['word/document.xml', 'Word'],
  ['xl/workbook.xml', 'Excel'],
  ['ppt/presentation.xml', 'PowerPoint'],
])

// Read only the central directory. Never allocate memory based on uncompressed sizes.
function directory(bytes: Uint8Array, view: DataView): Archive {
  const u16 = (at: number) => view.getUint16(at, true)
  const u32 = (at: number) => view.getUint32(at, true)
  let end = bytes.length - 22
  const earliest = Math.max(0, end - 65535)
  while (end >= earliest && (u32(end) !== 0x06054b50 || end + 22 + u16(end + 20) !== bytes.length)) end--
  if (end < earliest) throw new Error(zipError)
  const total = u16(end + 10)
  let at = u32(end + 16)
  if (u32(end + 4) !== 0 || u16(end + 8) !== total || total === 65535 || at + u32(end + 12) !== end)
    throw new Error(zipError)
  const entries: ArchiveEntry[] = [],
    families = new Set<string>()
  const utf8 = new TextDecoder()
  let encrypted = 0,
    macros = false,
    types = false
  for (let i = 0; i < total; i++) {
    if (at + 46 > end || u32(at) !== 0x02014b50) throw new Error(zipError)
    const length = u16(at + 28),
      next = at + 46 + length + u16(at + 30) + u16(at + 32)
    const local = u32(at + 42),
      size = u32(at + 24),
      packed = u32(at + 20)
    if (
      !length ||
      next > end ||
      local + 30 > u32(end + 16) ||
      u32(local) !== 0x04034b50 ||
      size === 0xffffffff ||
      local + 30 + u16(local + 26) + u16(local + 28) + packed > u32(end + 16)
    )
      throw new Error(zipError)
    const name = utf8.decode(bytes.subarray(at + 46, at + 46 + length))
    const locked = Boolean((u16(at + 8) | u16(local + 6)) & 1)
    const macro = /(?:^|[\\/])vbaProject\.bin$/i.test(name)
    if (locked) encrypted++
    if (macro) macros = true
    if (name === '[Content_Types].xml') types = true
    const family = office.get(name)
    if (family) families.add(family)
    if (i < 500)
      entries.push({
        name: name.length > 512 ? name.slice(0, 509) + '…' : name,
        size,
        encrypted: locked,
        macro,
      })
    at = next
  }
  if (at !== end) throw new Error(zipError)
  return { entries, total, encrypted, macros, family: types && families.size === 1 ? [...families][0] : '' }
}

const extensions: Record<string, string[]> = {
  PDF: ['pdf'],
  PNG: ['png'],
  JPEG: ['jpg', 'jpeg', 'jfif'],
  GIF: ['gif'],
  ELF: ['elf', 'so', 'o', 'bin'],
  'Windows PE': ['exe', 'dll', 'sys', 'scr', 'cpl', 'ocx', 'efi', 'com'],
  'OLE / CFB': [
    'doc',
    'xls',
    'ppt',
    'msg',
    'msi',
    'dot',
    'xlt',
    'pps',
    'docx',
    'xlsx',
    'pptx',
    'docm',
    'xlsm',
    'pptm',
  ],
  ZIP: ['zip', 'jar', 'apk', 'epub', 'odt', 'ods', 'odp', 'xpi', 'war', 'vsix'],
  Word: ['docx', 'docm', 'dotx', 'dotm'],
  Excel: ['xlsx', 'xlsm', 'xltx', 'xltm', 'xlam'],
  PowerPoint: ['pptx', 'pptm', 'ppsx', 'ppsm', 'potx', 'potm'],
}
export function inspectFile(name: string, type: string, bytes: Uint8Array) {
  if (bytes.length > FILE_LIMIT) throw new Error('Файл превышает 16 МиБ.')
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength)
  const starts = (...signature: number[]) => signature.every((b, i) => bytes[i] === b)
  const ext = /\.([^.\\/]+)$/.exec(name)?.[1].toLowerCase() ?? ''
  let format = '',
    warning = '',
    archive: Archive | undefined
  if (!bytes.length) warning = 'Файл пуст.'
  else if (starts(0x25, 0x50, 0x44, 0x46, 0x2d)) format = 'PDF'
  else if (starts(0x89, 0x50, 0x4e, 0x47, 13, 10, 26, 10)) format = 'PNG'
  else if (starts(255, 216, 255)) format = 'JPEG'
  else if (starts(71, 73, 70, 56, 55, 97) || starts(71, 73, 70, 56, 57, 97)) format = 'GIF'
  else if (starts(0x7f, 69, 76, 70)) format = 'ELF'
  else if (starts(77, 90)) {
    const pos = bytes.length >= 64 ? view.getUint32(60, true) : 0
    if (pos >= 64 && pos + 4 <= bytes.length && view.getUint32(pos, true) === 0x4550) format = 'Windows PE'
    else warning = 'Есть заголовок MZ, но сигнатура PE не подтверждена.'
  } else if (starts(0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1)) {
    format = 'OLE / CFB'
    warning =
      'Общий контейнер старых документов Office, MSG и других файлов. Точный тип и наличие макросов не определены.'
  } else if (starts(80, 75, 3, 4) || starts(80, 75, 5, 6) || starts(80, 75, 7, 8)) {
    format = 'ZIP'
    try {
      archive = directory(bytes, view)
      format = archive.family || 'ZIP'
    } catch {
      warning = zipError
    }
  }
  const mismatch = Boolean(
    ext &&
      format &&
      !extensions[format].includes(ext) &&
      !(format === 'ZIP' && !archive && /^(doc|ppt|xls)[xm]$/.test(ext)),
  )
  return {
    name,
    type,
    extension: ext,
    size: bytes.length,
    format: format || 'Неизвестный формат',
    mismatch,
    warning,
    archive,
    sha256: bytesToHex(sha256(bytes)),
    hex: hexDump(bytes, 256),
  }
}
export type FileReport = ReturnType<typeof inspectFile>
