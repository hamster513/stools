import PostalMime, { type Address } from 'postal-mime'
import MsgReader from '@kenjiuno/msgreader'
import { Parser } from 'htmlparser2'
import { sha256 } from '@noble/hashes/sha2.js'
import { bytesToHex } from '@noble/hashes/utils.js'
import { FILE_LIMIT, inspectFile } from './fileInspector.ts'
import { extract } from './indicators.ts'

function attachment(name: string, type: string, bytes: Uint8Array, index: number) {
  return {
    index,
    name: name || 'Без имени',
    type: type || 'Тип не указан',
    size: bytes.length,
    sha256: bytesToHex(sha256(bytes)),
  }
}
function htmlContent(html: string) {
  const links = new Set<string>(),
    text: string[] = []
  const mismatches = new Set<string>()
  let anchor: { href: string; start: number } | undefined
  let hidden = 0
  const ignored = new Set(['script', 'style', 'head', 'template'])
  const parser = new Parser({
    onopentag(name, attrs) {
      if (ignored.has(name)) hidden++
      if (hidden) return
      if (name === 'a' && attrs.href) anchor = { href: attrs.href, start: text.length }
      for (const attr of ['href', 'src', 'action']) {
        const value = attrs[attr]?.trim()
        if (value && /^(?:https?|hxxps?):/i.test(value)) links.add(value)
      }
      if (['p', 'br', 'div', 'tr', 'li'].includes(name)) text.push('\n')
    },
    onclosetag(name) {
      if (ignored.has(name)) hidden--
      if (name === 'a' && anchor) {
        const label = text.slice(anchor.start).join('').trim()
        try {
          const shown = new URL(label),
            target = new URL(anchor.href)
          if (shown.hostname && target.hostname && shown.hostname !== target.hostname && mismatches.size < 10)
            mismatches.add(
              'Текст ссылки указывает на ' + shown.hostname + ', а переход ведёт на ' + target.hostname + '.',
            )
        } catch {
          /* label or href is not an absolute URL */
        }
        anchor = undefined
      }
    },
    ontext(value) {
      if (!hidden) text.push(value)
    },
  })
  parser.end(html)
  return { links: [...links], mismatches, text: text.join('').trim() }
}
function addresses(items: Address[] = []) {
  return items
    .flatMap((item) => item.group ?? [item])
    .map((a) => (a.name ? a.name + ' <' + a.address + '>' : a.address))
    .join(', ')
}
const options = {
  maxNestingDepth: 20,
  maxHeadersSize: 256 * 1024,
  maxPartCount: 300,
  forceRfc822Attachments: true,
}
function readMsg(input: ArrayBuffer) {
  // The CommonJS package exposes its constructor differently in Node and Vite.
  const Reader = (MsgReader as unknown as { default?: typeof MsgReader }).default ?? MsgReader
  const reader = new Reader(input)
  return { reader, data: reader.getFileData() }
}
export async function parseMail(input: string | ArrayBuffer, msg = false) {
  const size = typeof input === 'string' ? new TextEncoder().encode(input).length : input.byteLength
  if (size > FILE_LIMIT) throw new Error('Письмо превышает 16 МиБ.')
  const warnings: string[] = [],
    files: ReturnType<typeof attachment>[] = []
  let html = '',
    plain = '',
    sender = '',
    subject = '',
    to = '',
    date = ''
  let raw = input
  if (msg) {
    if (typeof input === 'string') throw new Error('Выберите файл MSG.')
    const { reader, data } = readMsg(input)
    if (
      data.error ||
      !(data.headers || data.senderEmail || data.subject || data.body || data.html || data.bodyHtml)
    )
      throw new Error('Не удалось прочитать письмо Outlook MSG.')
    raw = (data.headers ?? '').trim() + '\r\n\r\n'
    plain = data.body ?? ''
    html = data.bodyHtml || (data.html ? new TextDecoder().decode(data.html) : '')
    sender = data.senderSmtpAddress || data.senderEmail || data.senderName || ''
    subject = data.subject ?? ''
    to =
      data.recipients
        ?.map((r) => r.smtpAddress || r.email || r.name)
        .filter(Boolean)
        .join(', ') ?? ''
    date = data.clientSubmitTime || data.messageDeliveryTime || ''
    if ((data.attachments?.length ?? 0) > 200) throw new Error('В письме больше 200 вложений.')
    for (const [index, entry] of (data.attachments ?? []).entries()) {
      try {
        const file = reader.getAttachment(entry)
        files.push(attachment(file.fileName, entry.attachMimeTag ?? '', file.content, index))
      } catch {
        warnings.push('Не удалось извлечь вложение ' + (entry.fileName || 'без имени'))
      }
    }
    if (!plain && !html) warnings.push('Текст письма недоступен. Возможен формат RTF.')
  }
  const email = await PostalMime.parse(raw, options)
  const headers = (key: string) => email.headers.filter((h) => h.key === key).map((h) => h.value)
  if (!msg) {
    if (
      !email.headers.some((h) =>
        /^(from|to|cc|date|subject|received|authentication-results|message-id|content-type|return-path|reply-to|received-spf|dkim-signature)$/.test(
          h.key,
        ),
      )
    )
      throw new Error('Не найдены заголовки письма. Вставьте исходные заголовки или выберите EML/MSG.')
    plain = email.text ?? ''
    html = email.html ?? ''
    for (const [index, file] of email.attachments.entries()) {
      if (typeof file.content === 'string') throw new Error('Не удалось прочитать вложение.')
      files.push(attachment(file.filename ?? '', file.mimeType, new Uint8Array(file.content), index))
    }
  }
  const from = email.from?.address || sender
  const reply = addresses(email.replyTo),
    returnPath = email.returnPath || headers('return-path')[0] || ''
  const route = headers('received').reverse()
  const auth = [
    ...headers('authentication-results'),
    ...headers('received-spf').map((result) => 'Received-SPF: ' + result),
  ]
  const checks = auth.flatMap((line) =>
    [...line.matchAll(/\b(spf|dkim|dmarc)\s*=\s*([a-z_-]+)/gi)].map(
      (m) => m[1].toUpperCase() + '=' + m[2].toLowerCase(),
    ),
  )
  if (headers('from').length > 1) warnings.push('Несколько заголовков From.')
  const domain = (address: string) => address.match(/@([^>\s,]+)/)?.[1]?.toLowerCase()
  for (const [label, address] of [
    ['Reply-To', reply],
    ['Return-Path', returnPath],
  ]) {
    if (domain(from) && domain(address) && domain(from) !== domain(address))
      warnings.push('Домен ' + label + ' отличается от From.')
  }
  if (checks.some((c) => /=(fail|softfail|permerror)$/.test(c)))
    warnings.push('В заголовках есть отрицательный результат проверки подлинности.')
  const parsed = htmlContent(html)
  warnings.push(...parsed.mismatches)
  const body = plain || parsed.text
  const fields: Record<string, string> = {
    Тема: email.subject || subject,
    Дата: email.date || date,
    From: email.from ? addresses([email.from]) : sender,
    Кому: addresses(email.to) || to,
    Копия: addresses(email.cc),
    'Reply-To': reply,
    'Return-Path': returnPath,
    'Message-ID': email.messageId ?? '',
  }
  const indicators = extract(
    [
      ...email.headers.map((h) => h.value),
      ...(msg ? [sender, subject, to] : []),
      body,
      ...(plain && parsed.text && plain.trim() !== parsed.text ? [parsed.text] : []),
      ...parsed.links,
      ...files.map((f) => f.sha256),
    ].join('\n'),
  )
  return { fields, route, auth, checks, files, body, warnings, indicators }
}
export type MailReport = Awaited<ReturnType<typeof parseMail>>

export type MailFile = MailReport['files'][number]
export async function inspectAttachment(input: string | ArrayBuffer, msg: boolean, file: MailFile) {
  const len = typeof input === 'string' ? new TextEncoder().encode(input).length : input.byteLength
  if (len > FILE_LIMIT) throw new Error('Письмо превышает 16 МиБ.')
  let bytes: Uint8Array
  if (msg) {
    if (typeof input === 'string') throw new Error('Нужен оригинал MSG.')
    const { reader, data } = readMsg(input)
    const entry = data.attachments?.[file.index]
    if (!entry) throw new Error('Вложение не найдено.')
    bytes = reader.getAttachment(entry).content
  } else {
    const email = await PostalMime.parse(input, options)
    const part = email.attachments[file.index]
    if (!part || typeof part.content === 'string') throw new Error('Вложение не найдено.')
    bytes = new Uint8Array(part.content)
  }
  const report = inspectFile(file.name, file.type, bytes)
  if (report.sha256 !== file.sha256)
    throw new Error('Вложение не совпадает с исходным. Заново разберите письмо.')
  return report
}
