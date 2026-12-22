import { bytesToHex } from '@noble/hashes/utils.js'
import { sha256, sha384, sha512 } from '@noble/hashes/sha2.js'
import type { Artifact, Report, Row, Utility } from './workbench.ts'
import { inspectFile } from './fileInspector.ts'

const decoder = new TextDecoder()
const content = (file: Artifact) => (file.bytes.length ? file.bytes : new TextEncoder().encode(file.text))
const textOf = (file: Artifact) => file.text || decoder.decode(file.bytes)
async function digests(files: Artifact[], compare = false): Promise<Report> {
  const { md5, sha1 } = await import('@noble/hashes/legacy.js')
  const algorithms = { MD5: md5, 'SHA-1': sha1, 'SHA-256': sha256, 'SHA-384': sha384, 'SHA-512': sha512 }
  const rows: Row[] = []
  if (!compare) {
    for (const file of files) {
      const data = content(file)
      const row: Row = { Источник: file.name, Байт: String(data.length) }
      for (const [name, hash] of Object.entries(algorithms)) row[name] = bytesToHex(hash(data))
      rows.push(row)
    }
  } else {
    if (files.length < 2) throw Error('Нужны файл контрольных сумм и проверяемые файлы')
    const targets = files.slice(1)
    const cache = new Map<string, string>()
    const found = new Set<string>()
    const manifest = textOf(files[0]).split(/\r?\n/)
    for (const [i, line] of manifest.entries()) {
      if (!line.trim() || line.startsWith('#')) continue
      const gnu = /^([\da-f]+)\s+\*?(.+)$/i.exec(line.trim())
      const bsd = /^(MD5|SHA-?\d+)\s*\((.+)\)\s*=\s*([\da-f]+)$/i.exec(line.trim())
      const expected = (gnu?.[1] || bsd?.[3] || '').toLowerCase()
      const name = (gnu?.[2] || bsd?.[2] || '').replace(/^\.\//, '')
      const alg = Object.entries(algorithms).find(([, hash]) => hash.outputLen * 2 === expected.length)
      const row: Row = {
        Источник: name,
        Строка: String(i + 1),
        Алгоритм: alg?.[0] || '',
        Ожидается: expected,
        Вычислено: '',
        Сообщение: '',
      }
      if (!alg || (bsd && bsd[1].toUpperCase().replace('-', '') !== alg[0].replace('-', ''))) {
        row.Сообщение = 'Неизвестный формат или длина'
      } else {
        const candidates = targets.filter((x) => x.name === name)
        if (!candidates.length) row.Сообщение = 'Нет файла'
        else if (candidates.length > 1) row.Сообщение = 'Имя неоднозначно'
        else {
          found.add(name)
          const key = alg[0] + '/' + name
          if (!cache.has(key)) cache.set(key, bytesToHex(alg[1](content(candidates[0]))))
          row.Вычислено = cache.get(key)!
          row.Сообщение = expected === row.Вычислено ? 'Совпадает' : 'Расхождение'
        }
      }
      rows.push(row)
    }
    for (const file of targets)
      if (!found.has(file.name)) rows.push({ Источник: file.name, Сообщение: 'Не проверен' })
  }
  return {
    rows,
    notes: [
      'MD5 и SHA-1 приведены для совместимости со старыми списками. Для новых сумм используйте SHA-256 или выше.',
    ],
  }
}

async function jwt(files: Artifact[]): Promise<Report> {
  const { decodeProtectedHeader, decodeJwt, compactVerify, importSPKI } = await import('jose')
  const [token, ...rest] = textOf(files[0]).trim().split(/\r?\n/)
  const key = files[1] ? textOf(files[1]).trim() : rest.join('\n').trim()
  let header, claims
  try {
    header = decodeProtectedHeader(token)
    claims = decodeJwt(token)
  } catch {
    throw Error('Некорректный JWT, нужны три части compact JWS')
  }
  const now = Math.floor(Date.now() / 1000)
  const rows: Row[] = []
  let signature = 'Не проверялась — нет публичного ключа'
  const allowed = [
    'RS256',
    'RS384',
    'RS512',
    'PS256',
    'PS384',
    'PS512',
    'ES256',
    'ES384',
    'ES512',
    'EdDSA',
    'Ed25519',
  ]
  if (key) {
    if (!/^-----BEGIN PUBLIC KEY-----[\s\w+/=]+-----END PUBLIC KEY-----$/.test(key))
      throw Error('Нужен публичный ключ PEM SPKI')
    if (!header.alg || !allowed.includes(header.alg)) signature = 'Алгоритм не поддержан'
    else {
      try {
        const publicKey = await importSPKI(key, header.alg)
        await compactVerify(token, publicKey, { algorithms: [header.alg] })
        signature = 'Подпись подтверждена предоставленным ключом'
      } catch {
        signature = 'Подпись не подтверждена или ключ несовместим'
      }
    }
  }
  for (const [part, record] of [
    ['Заголовок', header],
    ['Claims', claims],
  ] as const) {
    for (const [name, value] of Object.entries(record)) {
      const shown = JSON.stringify({ [name]: value }, (k, v) =>
        /secret|password|token|cookie|authorization|jwk|jku|x5u|key|session|signature/i.test(k)
          ? '[скрыто]'
          : v,
      )
      rows.push({
        Раздел: part,
        Поле: name,
        Значение: shown.slice(shown.indexOf(':') + 1, -1).slice(0, 2000),
      })
    }
  }
  for (const name of ['iat', 'nbf', 'exp'] as const) {
    const value = claims[name]
    let status = 'Не задано',
      time = ''
    if (typeof value === 'number' && Math.abs(value) < 8.64e12) {
      time = new Date(value * 1000).toISOString()
      status =
        name === 'exp'
          ? now >= value
            ? 'Истёк'
            : 'Срок не истёк'
          : value > now
            ? name === 'iat'
              ? 'Выдан в будущем'
              : 'Ещё не действует'
            : 'Время наступило'
    } else if (value !== undefined) status = 'Неверный NumericDate'
    rows.push({ Раздел: 'Сроки', Поле: name, Значение: time, Сообщение: status })
  }
  rows.push({ Раздел: 'Подпись', Сообщение: signature })
  return {
    rows,
    summary: signature,
    notes: [
      'Сроки проверены по часам устройства отдельно от подписи. Издатель, аудитория и доверие к ключу не проверяются. Ссылки из JWT не загружаются.',
    ],
  }
}

async function x509() {
  await import('reflect-metadata')
  return import('@peculiar/x509')
}
async function certificateTools(files: Artifact[], mode: 'chain' | 'compare' | 'csr'): Promise<Report> {
  const lib = await x509()
  const rows: Row[] = []
  const notes: string[] = []
  const names = (
    value: InstanceType<typeof lib.X509Certificate> | InstanceType<typeof lib.Pkcs10CertificateRequest>,
  ) =>
    value.extensions
      .find((e) => e instanceof lib.SubjectAlternativeNameExtension)
      ?.names.items.map((x) => x.type + ' ' + x.value)
      .join(', ') || ''
  if (mode === 'csr') {
    for (const file of files) {
      try {
        const source = textOf(file)
        const csr = new lib.Pkcs10CertificateRequest(
          source.includes('-----BEGIN') ? source.trim() : content(file).slice().buffer,
        )
        const verified = await csr.verify().catch(() => false)
        rows.push({
          Источник: file.name,
          Субъект: csr.subject,
          SAN: names(csr),
          Алгоритм: csr.signatureAlgorithm.name,
          'Ключ SHA-256': bytesToHex(new Uint8Array(await csr.publicKey.getThumbprint('SHA-256'))),
          Расширения: csr.extensions.map((e) => e.type).join(', '),
          Сообщение: verified ? 'Подпись CSR подтверждена' : 'Подпись CSR не подтверждена',
        })
      } catch {
        notes.push('Не удалось разобрать CSR — ' + file.name)
      }
    }
    return { rows, notes }
  }
  function parse(file: Artifact) {
    const text = textOf(file)
    const blocks = text.match(/-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g)
    if (
      text.includes('PRIVATE KEY') ||
      (blocks && blocks.join('').replace(/\s/g, '') !== text.replace(/\s/g, ''))
    )
      throw Error('Загрузите только сертификаты')
    try {
      return (blocks || [content(file).slice().buffer]).map((block) => ({
        cert: new lib.X509Certificate(block),
        file: file.name,
      }))
    } catch {
      throw Error('Ожидается сертификат X.509 в PEM или DER')
    }
  }
  const hasRoots = mode === 'chain' && files.length >= 2
  const path = (hasRoots ? files.slice(0, -1) : files).flatMap(parse)
  const roots = hasRoots ? parse(files.at(-1)!) : []
  if (path.length > 100 || roots.length > 100) throw Error('До 100 сертификатов и 100 корней')
  type Cert = (typeof path)[number]['cert']
  const fingerprint = async (c: Cert) => bytesToHex(new Uint8Array(await c.getThumbprint('SHA-256')))
  async function describe(cert: Cert): Promise<Row> {
    return {
      Субъект: cert.subject,
      SAN: names(cert),
      Издатель: cert.issuer,
      Серия: cert.serialNumber,
      С: cert.notBefore.toISOString(),
      До: cert.notAfter.toISOString(),
      Алгоритм: cert.signatureAlgorithm.name,
      'SHA-256': await fingerprint(cert),
      'Ключ SHA-256': bytesToHex(new Uint8Array(await cert.publicKey.getThumbprint('SHA-256'))),
      CA: cert.getExtension(lib.BasicConstraintsExtension)?.ca ? 'Да' : 'Нет',
      Расширения: cert.extensions.map((e) => e.type).join(', '),
    }
  }
  if (mode === 'compare') {
    if (path.length !== 2) throw Error('Для сравнения нужны два сертификата')
    const [a, b] = await Promise.all(path.map((item) => describe(item.cert)))
    for (const field of Object.keys(a))
      rows.push({
        Поле: field,
        Первый: a[field],
        Второй: b[field],
        Сообщение: a[field] === b[field] ? 'Совпадает' : 'Различается',
      })
    return { rows }
  }
  const verify = (child: Cert, parent: Cert) =>
    child.verify({ publicKey: parent.publicKey, signatureOnly: true }).catch(() => false)
  let root: (typeof roots)[number] | undefined
  const last = path.at(-1)!.cert
  for (const item of roots) {
    if ((await fingerprint(last)) === (await fingerprint(item.cert))) {
      root = item
      break
    }
    if (item.cert.subject === last.issuer && (await verify(last, item.cert))) {
      root = item
      path.push(item)
      break
    }
  }
  const now = new Date()
  let valid = !!root
  for (const [i, { cert, file }] of path.entries()) {
    const parent = path[i + 1]?.cert
    const problems: string[] = []
    const constraints = cert.getExtension(lib.BasicConstraintsExtension)
    const usage = cert.getExtension(lib.KeyUsagesExtension)
    if (now < cert.notBefore || now > cert.notAfter) problems.push('Вне срока действия')
    if (i > 0 && (!constraints?.ca || (usage && !(usage.usages & lib.KeyUsageFlags.keyCertSign))))
      problems.push('Нет прав CA')
    if (i > 0 && constraints?.pathLength != null && constraints.pathLength < i - 1)
      problems.push('Превышена длина пути')
    let signature = 'Нет издателя'
    if (parent) {
      if (cert.issuer !== parent.subject) problems.push('Имя издателя не совпало')
      if (await verify(cert, parent)) signature = 'Подтверждена'
      else {
        signature = 'Не подтверждена'
        problems.push('Ошибка подписи')
      }
    } else if (root) signature = 'Заданный корень доверия'
    else problems.push('Нет заданного корня')
    if (problems.length) valid = false
    rows.push({
      Источник: file,
      Подпись: signature,
      Сообщение: problems.join(', ') || 'Базовые проверки пройдены',
      ...(await describe(cert)),
    })
  }
  notes.push(
    hasRoots
      ? 'Набор доверия — последний файл ' + files.at(-1)!.name + ' (' + roots.length + ').'
      : 'Корни не загружены. Доверие не установлено.',
  )
  notes.push(
    'Проверка ограничена переданным порядком, именами издателей, подписями, сроками и правами CA. Системное хранилище, отзыв, политики, ограничения имён, критичные расширения, EKU и имя хоста не проверяются.',
  )
  return {
    rows,
    notes,
    summary: valid
      ? 'Базовые проверки пути до заданного корня пройдены'
      : 'Путь до заданного корня не подтверждён',
  }
}

const noMarker = 'Признак не найден'
const present = 'Обнаружена'
const machinePE: Record<number, string> = {
  332: 'x86',
  34404: 'x64',
  448: 'ARM',
  43620: 'ARM64',
  512: 'IA64',
}
const machineELF: Record<number, string> = {
  3: 'x86',
  62: 'x64',
  40: 'ARM',
  183: 'ARM64',
  243: 'RISC-V',
  8: 'MIPS',
}
function executable(data: Uint8Array, pe: boolean, fields: Row): string {
  const view = new DataView(data.buffer, data.byteOffset, data.byteLength)
  if (pe) {
    const start = view.getUint32(60, true)
    const cpu = view.getUint16(start + 4, true)
    const timestamp = view.getUint32(start + 8, true)
    const length = view.getUint16(start + 20, true)
    const optional = start + 24
    const kind = view.getUint16(optional, true)
    const wide = kind === 0x20b
    const directories = wide ? 112 : 96
    if ((kind !== 0x10b && !wide) || length < directories || optional + length > data.length) throw Error()
    fields.Архитектура = machinePE[cpu] || String(cpu)
    fields.Формат = wide ? 'PE32+' : 'PE32'
    fields.Секций = String(view.getUint16(start + 6, true))
    fields.Компоновка = new Date(timestamp * 1000).toISOString()
    fields['Точка входа RVA'] = '0x' + view.getUint32(optional + 16, true).toString(16)
    fields.Подсистема = String(view.getUint16(optional + 68, true))
    if (view.getUint32(optional + directories - 4, true) <= 4) return noMarker
    if (length < directories + 40) throw Error()
    const offset = view.getUint32(optional + directories + 32, true)
    const size = view.getUint32(optional + directories + 36, true)
    if (!size && !offset) return noMarker
    if (offset % 8 || offset < optional + length || offset + size > data.length || size <= 8) throw Error()
    const actual = view.getUint32(offset, true)
    if (actual <= 8 || actual > size) throw Error()
    fields['WIN_CERTIFICATE'] = 'Тип ' + view.getUint16(offset + 6, true) + ', ' + actual + ' Б'
    return view.getUint16(offset + 6, true) === 2 ? 'Контейнер Authenticode' : 'Таблица сертификатов'
  }
  const little = data[5] === 1,
    wide = data[4] === 2
  if (![1, 2].includes(data[4]) || ![1, 2].includes(data[5]) || data.length < (wide ? 64 : 52)) throw Error()
  const cpu = view.getUint16(18, little)
  fields.Архитектура = machineELF[cpu] || String(cpu)
  fields.Формат = (wide ? 'ELF64' : 'ELF32') + (little ? ' LE' : ' BE')
  fields.Тип = String(view.getUint16(16, little))
  fields['Точка входа'] =
    '0x' + (wide ? view.getBigUint64(24, little) : view.getUint32(24, little)).toString(16)
  fields.Секций = String(view.getUint16(wide ? 60 : 48, little))
  fields.Сегментов = String(view.getUint16(wide ? 56 : 44, little))
  return decoder.decode(data.slice(-64)).endsWith('~Module signature appended~\n')
    ? 'Маркер подписи модуля'
    : 'Проверен только маркер подписи модуля, не найден'
}
function xmlFields(text: string, fields: Row) {
  if (/<!DOCTYPE|<!ENTITY/i.test(text)) throw Error()
  for (const match of text.matchAll(
    /<(?:[\w.-]+:)?(title|creator|subject|created|modified|lastModifiedBy|description|keywords|Company|Application|AppVersion|Pages|CreateDate|ModifyDate|CreatorTool|Producer)\b[^>]*>([^<]{1,2048})<\//gi,
  )) {
    fields[match[1]] = match[2].replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&amp;/g, '&')
  }
}
async function office(bytes: Uint8Array, fields: Row) {
  const { unzipSync } = await import('fflate')
  let signature = false,
    total = 0
  const files = unzipSync(bytes, {
    filter: (entry) => {
      if (/^_xmlsignatures\/sig[^/]*\.xml$/i.test(entry.name)) signature = true
      if (!/^docProps\/(core|app)\.xml$/i.test(entry.name)) return false
      total += entry.originalSize
      if (
        total > 1024 * 1024 ||
        entry.size > 1024 * 1024 ||
        entry.originalSize > Math.max(1, entry.size) * 200
      )
        throw Error()
      return true
    },
  })
  for (const file of Object.values(files)) xmlFields(decoder.decode(file), fields)
  return signature ? 'Есть часть XML Signature' : noMarker
}
function pdf(data: Uint8Array, fields: Row) {
  const text = new TextDecoder('latin1').decode(data)
  fields.Версия = text.slice(5, 8)
  for (const match of text.matchAll(
    /\/(Title|Author|Subject|Creator|Producer|Keywords|CreationDate|ModDate)\s*\(((?:\\.|[^()\\]){0,2048})\)/g,
  )) {
    const value = match[2].replace(/\\([()\\])/g, '$1')
    fields[match[1]] = value.startsWith('þÿ')
      ? new TextDecoder('utf-16be').decode(Uint8Array.from(value.slice(2), (c) => c.charCodeAt(0)))
      : value
  }
  const xmp = text.indexOf('<x:xmpmeta')
  if (xmp >= 0) xmlFields(decoder.decode(data.subarray(xmp, xmp + 262144)), fields)
  fields.Шифрование = /\/Encrypt\b/.test(text) ? 'Есть признак' : 'Признак не найден'
  return /\/ByteRange\s*\[/.test(text) && /\/(?:Type|FT)\s*\/Sig\b/.test(text)
    ? 'Есть признаки PDF Signature'
    : noMarker
}
export async function inspectMetadata(files: Artifact[]): Promise<Report> {
  const rows: Row[] = []
  const notes = new Set<string>()
  for (const file of files) {
    const data = content(file)
    const fields: Row = {}
    let format = '',
      signature = 'Не определено'
    try {
      const info = inspectFile(file.name, '', data)
      format = info.format
      fields['SHA-256'] = info.sha256
      if (info.warning) notes.add(file.name + ' — ' + info.warning)
      if (format === 'Windows PE' || format === 'ELF')
        signature = executable(data, format === 'Windows PE', fields)
      else if (format === 'PDF') {
        signature = pdf(data, fields)
        notes.add(
          'PDF — только открытые строки Info и XMP, без декодирования потоков. Маркеры подписи могут быть неполными.',
        )
      } else if (info.archive?.family) {
        fields.Макросы = info.archive.macros ? present : noMarker
        if (info.archive.encrypted || info.archive.total > 5000) throw Error()
        signature = await office(data, fields)
      } else if (
        format === 'JPEG' ||
        format === 'PNG' ||
        (data[0] === data[1] && [73, 77].includes(data[0]))
      ) {
        const exifr = await import('exifr')
        const parse = exifr.parse || exifr.default.parse
        const tags = await parse(data, { gps: true, exif: true })
        if (!tags) notes.add(file.name + ' — EXIF не найден')
        else
          for (const [k, v] of Object.entries(tags).slice(0, 200)) {
            if (v instanceof Date) fields[k] = v.toISOString()
            else if (['string', 'number', 'boolean'].includes(typeof v)) fields[k] = String(v).slice(0, 2048)
            else if (Array.isArray(v) && v.length < 16 && v.every((n) => typeof n === 'number'))
              fields[k] = v.join(', ')
          }
      } else notes.add(file.name + ' — подробный разбор формата не поддерживается')
    } catch {
      notes.add(file.name + ' — разбор неполный, данные повреждены, зашифрованы или превышают лимиты')
    }
    rows.push({
      Источник: file.name,
      Формат: format,
      Байт: String(data.length),
      Подпись: signature,
      Проверка: 'Не выполнялась',
      ...fields,
    })
  }
  return {
    rows,
    notes: [...notes],
    summary:
      'Статический анализ. Наличие контейнера подписи не подтверждает целостность и доверие к издателю.',
  }
}

export const fileTools: Utility[] = [
  {
    id: 'file-metadata',
    title: 'Метаданные файлов',
    hint: 'EXIF и GPS, Office Open XML, PDF, заголовки PE и ELF. Только признаки встроенных подписей, без криптографической проверки.',
    binary: true,
    multiple: true,
    run: inspectMetadata,
  },
  {
    id: 'file-hash',
    title: 'Хеши файлов и текста',
    hint: 'SHA-256, SHA-384, SHA-512, SHA-1 и MD5. Для текста используются байты UTF-8 без нормализации.',
    multiple: true,
    run: (files) => digests(files),
    example: 'abc',
  },
  {
    id: 'file-checksums',
    title: 'Сверка контрольных сумм',
    hint: 'Первым выберите манифест GNU или BSD, затем сами файлы. Сопоставление по точному имени.',
    binary: true,
    multiple: true,
    run: (files) => digests(files, true),
  },
  {
    id: 'file-jwt',
    title: 'JWT и проверка подписи',
    hint: 'JWT в первой строке, публичный ключ PEM SPKI ниже или вторым файлом. Проверка только локальным ключом.',
    multiple: true,
    run: jwt,
  },
  {
    id: 'file-chain',
    title: 'Цепочка X.509',
    hint: 'PEM или DER. Сначала сертификат узла и промежуточные по порядку, последним отдельный файл доверенных корней. Вставленный текст не задаёт доверие.',
    multiple: true,
    run: (files) => certificateTools(files, 'chain'),
  },
  {
    id: 'file-cert-compare',
    title: 'Сравнение сертификатов',
    hint: 'Два X.509 в отдельных файлах или в одном тексте PEM. Отпечатки сертификатов и ключей SHA-256.',
    multiple: true,
    run: (files) => certificateTools(files, 'compare'),
  },
  {
    id: 'file-csr',
    title: 'Запрос на сертификат CSR',
    hint: 'PKCS#10 в PEM или DER. Проверка подписи запроса вложенным публичным ключом.',
    multiple: true,
    run: (files) => certificateTools(files, 'csr'),
  },
]
