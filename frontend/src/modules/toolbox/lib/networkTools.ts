import type { Utility, Artifact, Report, Row } from './workbench.ts'
import { parseDocument, type DataRow } from './structured.ts'
import {
  intersectRanges,
  mergeRanges,
  parseNetwork,
  subtractRanges,
  toCidrs,
  type Range,
} from './networks.ts'
import { readPackets } from './packetReader.ts'
import { portsText, scopeTokens, sectionKey } from '../../ksc/pages/netrules/model.ts'

const hidden = '[скрыто]'
const lines = (text: string) =>
  text
    .trim()
    .split(/\r?\n/)
    .map((x) => x.trim())
    .filter(Boolean)
const normalize = (s: string) => s.toLowerCase().replace(/[\s_-]/g, '')
function table(text: string) {
  const header = text.split('\n', 1)[0]
  const delimiter = header.includes('\t') ? '\t' : header.includes(';') ? ';' : ','
  return parseDocument(text, 'csv', delimiter).rows
}
function safeHost(raw: string) {
  try {
    const url = new URL(raw.includes('://') ? raw : 'http://' + raw)
    return ['http:', 'https:'].includes(url.protocol) ? url.host : ''
  } catch {
    return ''
  }
}
function method(value: string) {
  return /^(GET|HEAD|POST|OPTIONS|PUT|PATCH|DELETE|CONNECT|TRACE)$/i.test(value) ? value : ''
}
function date(value: string) {
  const t = Date.parse(value)
  return Number.isFinite(t) ? new Date(t).toISOString() : ''
}
type Pair = { name: string; value: string }
function details(headers: Pair[], cookies: Pair[] = []) {
  // Unknown header values, bodies and request targets can all carry credentials.
  const values: string[] = [],
    names = new Set<string>()
  const cookie = (key: string) => {
    if (/^[\w.-]{1,64}$/.test(key)) names.add(key + '=' + hidden)
  }
  for (const { name } of cookies) cookie(name)
  for (const { name, value } of headers) {
    if (!/^[\w:-]{1,64}$/.test(name) || typeof value !== 'string') continue
    const key = name.toLowerCase()
    let shown = hidden
    if (key === 'content-type' && /^[\w+.-]+\/[\w+.-]+$/.test(value.split(';')[0]))
      shown = value.split(';')[0]
    if (key === 'content-length' && /^\d+$/.test(value)) shown = value
    if (key === 'host') shown = safeHost(value)
    if (key === 'date') shown = date(value)
    if (key === 'cookie' || key === 'set-cookie') {
      for (const item of value.split(';', key === 'cookie' ? undefined : 1)) {
        const pos = item.indexOf('=')
        if (pos > 0) cookie(item.slice(0, pos).trim())
      }
    }
    values.push(name + '=' + shown)
  }
  return { Заголовки: values.join('\n'), Cookies: [...names].join(', ') }
}
function http(files: Artifact[]): Report {
  const rows: Row[] = [],
    notes: string[] = []
  for (const file of files) {
    let host = ''
    const parts = file.text.split(/\r?\n(?=HTTP\/\d(?:\.\d)? \d{3}|[A-Z]+ \S+ HTTP\/\d)/)
    for (const part of parts) {
      const [start, ...rest] = part
        .trimStart()
        .split(/\r?\n\r?\n/, 1)[0]
        .split(/\r?\n/)
      const request = /^(\w+) (\S+) HTTP\/\d/.exec(start)
      const status = /^HTTP\/\d(?:\.\d)? (\d{3})/.exec(start)
      if (!request && !status) {
        notes.push('Не удалось распознать HTTP')
        continue
      }
      const fields: Pair[] = []
      for (const line of rest) {
        const pos = line.indexOf(':')
        if (pos > 0) fields.push({ name: line.slice(0, pos), value: line.slice(pos + 1).trim() })
      }
      const header = (name: string) => fields.find((x) => x.name.toLowerCase() === name)?.value || ''
      if (request) host = safeHost(/^https?:\/\//i.test(request[2]) ? request[2] : header('host'))
      rows.push({
        Источник: file.name,
        Время: date(header('date')),
        Хост: host,
        Сообщение: request ? 'Запрос ' + method(request[1]) : 'Ответ ' + status?.[1],
        ...details(fields),
      })
    }
  }
  return { rows, notes }
}
type Message = { headers?: Pair[]; cookies?: Pair[]; bodySize?: number; headersSize?: number }
type Entry = {
  startedDateTime: string
  time: number
  request: Message & { method: string; url: string }
  response: Message & { status: number; content?: { size: number } }
}
function har(files: Artifact[]): Report {
  const rows: Row[] = [],
    hosts = new Set<string>()
  let errors = 0,
    bytes = 0,
    unknown = 0
  for (const file of files) {
    let entries: Entry[]
    try {
      entries = JSON.parse(file.text).log.entries
    } catch {
      throw Error('Ожидается HAR с log.entries')
    }
    if (!Array.isArray(entries)) throw Error('Отсутствуют записи HAR')
    for (const { startedDateTime, time, request, response } of entries) {
      const host = safeHost(request.url)
      if (host) hosts.add(host)
      const code = Number(response.status)
      const error = !code || code >= 400
      if (error) errors++
      const size = Number(response.bodySize ?? -1)
      if (size >= 0) bytes += size
      else unknown++
      const req = details(request.headers || [], request.cookies)
      const res = details(response.headers || [], response.cookies)
      rows.push({
        Время: date(startedDateTime),
        Источник: file.name,
        Хост: host,
        Сообщение: [method(request.method), code || 'без ответа', error ? 'ошибка' : ''].join(' ').trim(),
        мс: time >= 0 ? String(Number(time)) : '',
        'Получено, Б': size >= 0 ? String(size) : '',
        'Контент, Б': String(Number(response.content?.size ?? -1)),
        Запрос: req.Заголовки,
        Ответ: res.Заголовки,
        Cookies: [req.Cookies, res.Cookies].filter(Boolean).join('\n'),
      })
    }
  }
  rows.sort((a, b) => a.Время.localeCompare(b.Время))
  return {
    rows,
    summary: `Доменов ${hosts.size} · ошибок ${errors} · получено ${bytes} Б · размер неизвестен для ${unknown}`,
  }
}

function dnsRecords(files: Artifact[]): Report {
  const rows: Row[] = [],
    notes: string[] = []
  const aliases = new Map<string, string>()
  const fqdn = (s: string) => s.toLowerCase().replace(/\.$/, '')
  function add(file: Artifact, index: number, name: string, type: string, data: string, ttl: string) {
    type = type.toUpperCase()
    const host = fqdn(name)
    if (!/^[\w.*@-]{1,254}$/.test(host) || !/^[A-Z0-9]{1,16}$/.test(type)) {
      notes.push('Не распознана запись ' + index)
      return
    }
    const value =
      /^(A|AAAA|CNAME|NS|PTR|MX|SRV|SOA)$/.test(type) && /^[\w.*: @-]+$/.test(data) ? data : hidden
    if (type === 'CNAME' && value !== hidden) {
      const target = fqdn(value)
      if (aliases.has(host) && aliases.get(host) !== target)
        notes.push('Разные CNAME для ' + host + ' — показан последний')
      aliases.set(host, target)
    }
    rows.push({
      Источник: file.name,
      Строка: String(index),
      Хост: host,
      Тип: type,
      Значение: value,
      TTL: /^\d+$/.test(ttl) ? ttl : '',
      Сообщение: '',
    })
  }
  for (const file of files) {
    const text = file.text.trim()
    if (/^[{[]/.test(text) || /(^|[,;\t])"?(type|recordtype|тип)"?[,;\t]/i.test(text.split('\n', 1)[0])) {
      let parsed
      try {
        parsed = /^[{[]/.test(text) ? JSON.parse(text) : table(text)
      } catch {
        throw Error('Неверный формат DNS')
      }
      const records: DataRow[] = Array.isArray(parsed) ? parsed : parsed.Answer || parsed.records || [parsed]
      records.forEach((item, i) => {
        const row = Object.fromEntries(Object.entries(item).map(([k, v]) => [normalize(k), String(v)]))
        const type = row.type || row.recordtype || row.тип || ''
        const byNumber: Record<string, string> = {
          '1': 'A',
          '2': 'NS',
          '5': 'CNAME',
          '12': 'PTR',
          '15': 'MX',
          '16': 'TXT',
          '28': 'AAAA',
        }
        add(
          file,
          i + 1,
          row.name || row.hostname || row.имя || '',
          byNumber[type] || type,
          row.data || row.value || row.recorddata || row.значение || '',
          row.ttl || '',
        )
      })
    } else {
      file.text.split(/\r?\n/).forEach((line, i) => {
        const clean = line.replace(/;.*/, '').trim()
        if (!clean || clean.startsWith('#')) return
        const m = /^(\S+)\s+(?:(\d+)\s+)?(?:IN\s+)?(\w+)\s+(.+)$/i.exec(clean)
        if (m) add(file, i + 1, m[1], m[3], m[4], m[2])
        else notes.push('Не распознана строка ' + (i + 1))
      })
    }
  }
  for (const row of rows) {
    let current = row.Хост
    const chain = new Set<string>()
    while (aliases.has(current) && !chain.has(current) && chain.size < 64) {
      chain.add(current)
      current = aliases.get(current)!
    }
    const warning = chain.has(current) ? 'Цикл CNAME' : aliases.has(current) ? 'Цепочка длиннее 64' : ''
    row.Сообщение = [...chain, current, warning].filter(Boolean).join(' → ')
    if (warning) notes.push(warning)
  }
  return { rows, notes: [...new Set(notes)].slice(0, 30) }
}

function contains(a: Range, b: Range) {
  return a.family === b.family && a.start <= b.start && a.end >= b.end
}
function overlaps(a: Range, b: Range) {
  return a.family === b.family && a.start <= b.end && a.end >= b.start
}
function range(input: string) {
  const values = input.split('-').map((x) => parseNetwork(x))
  const [a, b] = values
  if (!b) return a
  if (values.length !== 2 || a.family !== b.family || a.start > b.end) throw Error('Некорректный диапазон IP')
  return { ...a, end: b.end }
}
function addressSets(files: Artifact[]): Report {
  const groups = files.flatMap((file) => file.text.split(/^\s*---\s*$/m))
  if (groups.length > 2) throw Error('Ожидаются два списка сетей')
  const rows: Row[] = []
  const [a, b = []] = groups.map((group) =>
    group
      .trim()
      .split(/[\s,;]+/)
      .filter(Boolean)
      .map(range),
  )
  function show(operation: string, values: Range[]) {
    for (const net of toCidrs(values)) {
      const r = parseNetwork(net)
      rows.push({ Операция: operation, Сеть: net, Адресов: String(r.end - r.start + 1n) })
    }
  }
  show('Объединение', mergeRanges([...a, ...b]))
  if (groups.length === 2) {
    const first = mergeRanges(a),
      second = mergeRanges(b)
    show('Пересечение', intersectRanges(first, second))
    show('Свободно A ∖ B', subtractRanges(first, second))
    show('Вне A', subtractRanges(second, first))
  }
  const sorted = [...a, ...b].sort(
    (x, y) =>
      x.family - y.family || (x.start === y.start ? Number(y.end - x.end) : Number(x.start - y.start)),
  )
  const parents: Range[] = []
  if (sorted.length > 20000) throw Error('Предел 20 000 входных сетей')
  for (const item of sorted) {
    while (parents.length && !contains(parents.at(-1)!, item)) parents.pop()
    const previous = parents.at(-1)
    const cidr = toCidrs([item]).join(', ')
    rows.push({
      Операция: 'Вложенность',
      Сеть: '│ '.repeat(Math.min(parents.length, 128)) + (previous ? '└ ' : '') + cidr,
      Адресов: String(item.end - item.start + 1n),
    })
    if (!previous || !contains(item, previous)) parents.push(item)
  }
  return { rows, summary: 'A — ' + a.length + ' · B — ' + b.length }
}

function routes(files: Artifact[]): Report {
  const rows: Row[] = [],
    notes: string[] = []
  const entries: { row: Row; net: Range; prefix: number; metric: number }[] = []
  const queries: string[] = []
  for (const file of files) {
    lines(file.text).forEach((line, index) => {
      if (line.startsWith('#')) return
      if (line.startsWith('?')) {
        if (queries.length >= 100) throw Error('До 100 адресов для выбора маршрута')
        queries.push(line.slice(1).trim())
        return
      }
      try {
        const words = line.split(/[\s,;]+/)
        const after = (key: string) => (words.includes(key) ? words[words.indexOf(key) + 1] : '')
        let [dest, gateway, device, metric] = words
        if (words.includes('via') || words.includes('dev')) {
          gateway = after('via')
          device = after('dev')
          metric = after('metric')
          if (words.some((w) => ['table', 'from', 'nexthop', 'linkdown'].includes(w))) throw Error()
        } else if (words.length === 5 && gateway.includes('.')) {
          const mask = parseNetwork(gateway).start.toString(2).padStart(32, '0')
          if (!/^1*0*$/.test(mask)) throw Error()
          dest += '/' + mask.replace(/0+$/, '').length
          ;[gateway, device, metric] = words.slice(2)
        } else if (words.length === 4 && /^\d+$/.test(dest) && words[2].includes(':')) {
          ;[device, metric, dest, gateway] = words
        }
        if (dest === 'default') dest = gateway?.includes(':') ? '::/0' : '0.0.0.0/0'
        const net = parseNetwork(dest)
        const cidr = toCidrs([net])[0]
        if (metric && !/^\d+$/.test(metric)) throw Error()
        if (gateway && !/^(?:on-link|на канале|-)$/i.test(gateway)) parseNetwork(gateway)
        if (device && !/^[\w.:%-]+$/.test(device)) throw Error()
        const row = {
          Источник: file.name,
          Строка: String(index + 1),
          Сеть: cidr,
          Шлюз: gateway || 'напрямую',
          Интерфейс: device || '',
          Метрика: metric || '0',
          Сообщение: '',
        }
        rows.push(row)
        entries.push({ row, net, prefix: Number(cidr.split('/')[1]), metric: Number(metric || 0) })
      } catch {
        notes.push('Пропущена строка ' + (index + 1))
      }
    })
  }
  for (const query of queries) {
    const target = parseNetwork(query)
    if (target.start !== target.end) throw Error('После ? нужен один IP')
    const candidates = entries
      .filter((e) => contains(e.net, target))
      .sort((a, b) => b.prefix - a.prefix || a.metric - b.metric)
    if (!candidates.length) {
      notes.push('Нет маршрута для ' + query)
      continue
    }
    const best = candidates.filter(
      (e) => e.prefix === candidates[0].prefix && e.metric === candidates[0].metric,
    )
    for (const { row } of best)
      row.Сообщение += (best.length > 1 ? 'Равнозначный' : 'Выбран') + ' → ' + query + ' '
  }
  return {
    rows,
    notes: notes.slice(0, 20),
    summary:
      'Одна таблица, самый длинный префикс, затем минимальная метрика (по умолчанию 0). Без политик, проверки доступности и балансировки.',
  }
}

const services = [
  '20/tcp FTP Data',
  '21/tcp FTP',
  '22/tcp SSH',
  '23/tcp Telnet',
  '25/tcp SMTP',
  '53/tcp DNS',
  '53/udp DNS',
  '67/udp DHCP',
  '68/udp DHCP',
  '69/udp TFTP',
  '80/tcp HTTP',
  '88/tcp Kerberos',
  '88/udp Kerberos',
  '110/tcp POP3',
  '123/udp NTP',
  '135/tcp RPC',
  '137/udp NetBIOS',
  '139/tcp NetBIOS',
  '143/tcp IMAP',
  '161/udp SNMP',
  '162/udp SNMP Trap',
  '389/tcp LDAP',
  '443/tcp HTTPS',
  '443/udp HTTP/3',
  '445/tcp SMB',
  '465/tcp SMTPS',
  '500/udp IKE',
  '514/udp Syslog',
  '587/tcp SMTP Submission',
  '636/tcp LDAPS',
  '853/tcp DNS over TLS',
  '993/tcp IMAPS',
  '995/tcp POP3S',
  '1433/tcp SQL Server',
  '1521/tcp Oracle',
  '1812/udp RADIUS',
  '2049/tcp NFS',
  '3306/tcp MySQL',
  '3389/tcp RDP',
  '3389/udp RDP',
  '5353/udp mDNS',
  '5432/tcp PostgreSQL',
  '5900/tcp VNC',
  '5985/tcp WinRM',
  '5986/tcp WinRM TLS',
  '6379/tcp Redis',
  '8080/tcp HTTP alt',
  '8443/tcp HTTPS alt',
  '9200/tcp Elasticsearch',
  '27017/tcp MongoDB',
]
function ports(files: Artifact[]): Report {
  const terms = files.flatMap((file) => file.text.toLowerCase().split(/[\s,;]+/)).filter(Boolean)
  const rows: Row[] = []
  for (const service of services) {
    const [port, protocol] = service.split(/[ /]/, 2)
    const name = service.slice(service.indexOf(' ') + 1)
    if (terms.some((t) => t === '*' || (t.match(/^\d+$/) ? port === t : service.toLowerCase().includes(t)))) {
      rows.push({ Порт: port, Транспорт: protocol, Сервис: name })
    }
  }
  return { rows, summary: 'Часто используемые порты. Номер порта сам по себе не подтверждает сервис.' }
}

const columns: Record<string, string> = {
  rulename: 'name',
  displayname: 'name',
  название: 'name',
  имяправила: 'name',
  названиеправила: 'name',
  действие: 'action',
  направление: 'direction',
  профиль: 'profile',
  profiles: 'profile',
  профили: 'profile',
  протокол: 'protocol',
  localip: 'localaddress',
  remoteip: 'remoteaddress',
  localports: 'localport',
  remoteports: 'remoteport',
  локальныепорты: 'localport',
  удаленныепорты: 'remoteport',
  удалённыепорты: 'remoteport',
  номер: 'position',
  order: 'position',
  '№': 'position',
  включено: 'enabled',
  включен: 'enabled',
  src: 'source',
  sourceip: 'source',
  sourceaddress: 'source',
  источник: 'source',
  dst: 'destination',
  destinationip: 'destination',
  destinationaddress: 'destination',
  назначение: 'destination',
  sport: 'sourceport',
  dport: 'destinationport',
  port: 'destinationport',
  имя: 'name',
  порядок: 'position',
  адреса: 'addresses',
  локальныйipадрес: 'localaddress',
  удаленныйipадрес: 'remoteaddress',
}
const wildcard = /^(?:|any|all|любые|любой|все|всё|\*|—)$/i
function linuxRule(line: string) {
  const tokens = line.split(/\s+/)
  const input = tokens[1] === 'INPUT'
  const value: DataRow = { direction: input ? 'in' : tokens[1] === 'OUTPUT' ? 'out' : '?', profile: '*' }
  const opts: Record<string, string> = {
    '-j': 'action',
    '-p': 'protocol',
    '-s': 'source',
    '-d': 'destination',
    '--sport': 'sourceport',
    '--dport': 'destinationport',
    '--dports': 'destinationport',
    '--sports': 'sourceport',
    '--source': 'source',
    '--destination': 'destination',
  }
  for (let i = 2; i < tokens.length; i += 2) {
    const key = tokens[i]
    if (key === '-m' && ['tcp', 'udp', 'multiport'].includes(tokens[i + 1])) continue
    const name = opts[key]
    if (!name || name in value || !tokens[i + 1]) {
      value.unsupported = true
      break
    }
    value[name] = name.includes('port') ? tokens[i + 1].replace(/:/g, '-') : tokens[i + 1]
  }
  return value
}
function importRules(file: Artifact) {
  let text = file.text.trim()
  const names = new Map<string, string>()
  if (text.startsWith('#map ')) {
    const [mapping, ...rest] = text.split(/\r?\n/)
    for (const pair of mapping.slice(5).split(';')) {
      const [from, to] = pair.split('=')
      if (!from || !to) throw Error('Ожидается #map Столбец=action;Столбец2=profile')
      names.set(normalize(from), normalize(to))
    }
    text = rest.join('\n')
  }
  let raw: DataRow[]
  if (/^[{[]/.test(text)) {
    let parsed
    try {
      parsed = JSON.parse(text)
    } catch {
      throw Error('Неверный JSON правил')
    }
    raw = Array.isArray(parsed) ? parsed : parsed.items || parsed.rules || [parsed]
  } else if (/^-A\s/m.test(text)) {
    raw = lines(text)
      .filter((line) => !/^(#|\*|:|COMMIT)/.test(line))
      .map(linuxRule)
  } else if (/^(Rule Name|Имя правила)\s*:/im.test(text)) {
    raw = text
      .split(/(?=^(?:Rule Name|Имя правила)\s*:)/im)
      .filter((x) => x.trim())
      .map((block) => {
        const row: DataRow = {}
        for (const line of lines(block)) {
          const pos = line.indexOf(':')
          if (pos > 0) row[line.slice(0, pos)] = line.slice(pos + 1).trim()
        }
        return row
      })
  } else raw = table(text)
  if (!Array.isArray(raw)) throw Error('Ожидается массив правил')
  return raw.map((item) => {
    const normalized: DataRow = Object.create(null)
    for (const [k, v] of Object.entries(item)) {
      const key = names.get(normalize(k)) || normalize(k)
      const column = Object.hasOwn(columns, key) ? columns[key] : key
      if (column in normalized) normalized.unsupported = true
      normalized[column] = v
    }
    return normalized
  })
}
type Rule = {
  row: Row
  section: string
  enabled: boolean
  partial: boolean
  position: number
  action: string
  profiles: string[]
  direction: string
  protocol: string
  fields: Range[][]
}
const ignored = new Set(
  (
    'id key name policyid policyname layer position profile enabled action direction protocol localport remoteport ' +
    'source destination sourceport destinationport localaddress remoteaddress scope shadowedby change overridden overriddenreason ' +
    'description grouping group displaygroup'
  ).split(' '),
)
function firewallRule(input: DataRow, file: string, index: number): Rule {
  const field = (key: string) =>
    String(input[key] ?? '')
      .trim()
      .toLowerCase()
  const aliases = (key: string, map: Record<string, string>) => {
    const value = field(key)
    return Object.hasOwn(map, value) ? map[value] : wildcard.test(value) ? '*' : value
  }
  const action = aliases('action', {
    accept: 'allow',
    разрешить: 'allow',
    разрешение: 'allow',
    block: 'deny',
    drop: 'deny',
    reject: 'deny',
    запретить: 'deny',
    блокировать: 'deny',
  })
  const direction = aliases('direction', {
    inbound: 'in',
    outbound: 'out',
    входящие: 'in',
    исходящие: 'out',
    входящий: 'in',
    исходящий: 'out',
    оба: '*',
  })
  const protocol = aliases('protocol', { '6': 'tcp', '17': 'udp', '1': 'icmp', '58': 'icmpv6', '256': '*' })
  const profiles = field('profile')
    .split(/[,;|]/)
    .map((s) => (wildcard.test(s.trim()) ? '*' : s.trim()))
  const position = Number(field('position') || index)
  const enabled = !/^(?:false|disabled|0|нет|no|откл)$/i.test(field('enabled')) && !input.overridden
  let partial =
    !['allow', 'deny'].includes(action) ||
    !field('direction') ||
    !['in', 'out', '*'].includes(direction) ||
    !['tcp', 'udp', 'icmp', 'icmpv6', '*'].includes(protocol) ||
    !Number.isSafeInteger(position) ||
    !/^(?:|true|false|enabled|disabled|0|1|да|нет|yes|no|откл|вкл)$/i.test(field('enabled'))
  const incoming = direction === 'in'
  const local = incoming ? 'destination' : 'source',
    remote = incoming ? 'source' : 'destination'
  let localIp = field('localaddress') || field(local),
    remoteIp = field('remoteaddress') || field(remote)
  let localPort = field('localport') || field(local + 'port'),
    remotePort = field('remoteport') || field(remote + 'port')
  if (
    direction === '*' &&
    [field('source'), field('destination'), field('sourceport'), field('destinationport')].some(
      (s) => !wildcard.test(s),
    )
  )
    partial = true
  if (
    (field('localaddress') && field(local)) ||
    (field('remoteaddress') && field(remote)) ||
    (field('localport') && field(local + 'port')) ||
    (field('remoteport') && field(remote + 'port'))
  )
    partial = true
  if (input.scope) {
    const scope = input.scope as Parameters<typeof scopeTokens>[0]
    if (scope) {
      try {
        const tokens = scopeTokens(scope, '')
        if (
          scope.unread.length ||
          scope.icmp_type != null ||
          scope.networks != null ||
          tokens.some((t) => ['hidden', 'host', 'warning'].includes(t.kind))
        )
          partial = true
        const format = (side: 'local' | 'remote') =>
          scope[side].map((a) => a.ip + (a.mask == null ? '' : '/' + a.mask)).join(',')
        localIp = format('local')
        remoteIp = format('remote')
        localPort = portsText(scope, 'local_ports', '').replace(/–/g, '-')
        remotePort = portsText(scope, 'remote_ports', '').replace(/–/g, '-')
      } catch {
        partial = true
      }
    }
  } else if ('scope' in input || !wildcard.test(field('addresses'))) partial = true
  for (const key of Object.keys(input)) {
    if (!ignored.has(key) && !(input.scope && key === 'addresses') && !wildcard.test(field(key)))
      partial = true
  }
  function parseField(value: string, ports: boolean): Range[] {
    if (value.length > 4096) {
      partial = true
      return []
    }
    if (wildcard.test(value))
      return ports
        ? [{ family: 4, start: 0n, end: 65535n }]
        : [parseNetwork('0.0.0.0/0'), parseNetwork('::/0')]
    try {
      return mergeRanges(
        value.split(/\s*[,;]\s*/).map((s) => {
          if (!ports) return range(s)
          if (!/^\d{1,5}(-\d{1,5})?$/.test(s)) throw Error()
          const [start, end = start] = s.split('-').map((x) => BigInt(x))
          if (start > end || end > 65535n) throw Error()
          return { family: 4, start, end } as Range
        }),
      )
    } catch {
      partial = true
      return []
    }
  }
  const fields = [
    parseField(localIp, false),
    parseField(remoteIp, false),
    parseField(localPort, true),
    parseField(remotePort, true),
  ]
  if (input.policyid != null && !/^\d+$/.test(field('policyid'))) partial = true
  const section = sectionKey({
    policy_id: Number(field('policyid') || 0),
    layer: field('layer'),
    profile: '',
  })
  const row: Row = {
    Источник: file,
    Строка: String(index),
    Порядок: String(position),
    Правило: String(input.name || index),
    Профиль: profiles.join(', '),
    Направление: direction,
    Действие: action,
    Протокол: protocol,
    'Локальный IP': localIp || '*',
    'Удалённый IP': remoteIp || '*',
    'Локальный порт': localPort || '*',
    'Удалённый порт': remotePort || '*',
    Сообщение: partial ? 'Неполный анализ — неподдерживаемые условия' : !enabled ? 'Отключено' : '',
  }
  return { row, section, enabled, partial, profiles, position, action, direction, protocol, fields }
}
function covers(a: Rule, b: Rule) {
  return (
    (a.direction === '*' || a.direction === b.direction) &&
    (a.protocol === '*' || a.protocol === b.protocol) &&
    (a.profiles.includes('*') || b.profiles.every((x) => a.profiles.includes(x))) &&
    a.fields.every((ranges, i) => b.fields[i].every((x) => ranges.some((y) => contains(y, x))))
  )
}
function intersects(a: Rule, b: Rule) {
  return (
    a.section === b.section &&
    (a.direction === '*' || b.direction === '*' || a.direction === b.direction) &&
    (a.protocol === '*' || b.protocol === '*' || a.protocol === b.protocol) &&
    (a.profiles.includes('*') ||
      b.profiles.includes('*') ||
      b.profiles.some((x) => a.profiles.includes(x))) &&
    a.fields.every((ranges, i) => ranges.some((x) => b.fields[i].some((y) => overlaps(x, y))))
  )
}
function firewall(files: Artifact[]): Report {
  const rows: Row[] = [],
    notes = new Set<string>()
  for (const file of files) {
    const records = importRules(file)
    if (records.length > 2500) throw Error('Для попарного сравнения загрузите до 2500 правил за раз')
    const rules = records
      .map((r, i) => firewallRule(r, file.name, i + 1))
      .sort((a, b) => a.position - b.position)
    const previous: Rule[] = []
    for (const rule of rules) {
      rows.push(rule.row)
      if (rule.partial) notes.add('Неполный анализ. Неизвестные условия исключены из сравнения.')
      if (rule.partial || !rule.enabled) continue
      const findings: string[] = []
      for (const other of previous) {
        if (!intersects(other, rule)) continue
        const same = other.action === rule.action,
          covered = covers(other, rule)
        let result = 'Пересечение'
        if (same && covered && covers(rule, other)) result = 'Дубль'
        else if (covered && other.position < rule.position) {
          result = !same
            ? 'В тени другого действия'
            : rule.action === 'allow'
              ? 'Избыточное разрешение'
              : 'Покрыто'
        } else if (!same) result = 'Пересечение разных действий'
        findings.push(result + ' №' + other.position)
        if (findings.length === 10) {
          findings.push('Показаны первые 10 совпадений')
          break
        }
      }
      previous.push(rule)
      rule.row.Сообщение = findings.join(' · ') || 'Нет совпадений'
    }
  }
  return {
    rows,
    notes: [...notes],
    summary:
      'Попарно внутри файла, слоя и политики. Первое совпадение по порядку, без эмуляции приоритетов ОС. Пропущенные профиль, протокол, адрес или порт считаются любыми.',
  }
}

export const networkTools: Utility[] = [
  {
    id: 'net-pcap',
    title: 'PCAP и PCAPNG',
    binary: true,
    multiple: true,
    run: readPackets,
    hint: 'Протоколы и соединения по первой паре адресов и портов, DNS, SNI и версии TLS. Без сборки фрагментов и TCP-потоков. До 100 000 пакетов на файл.',
  },
  {
    id: 'net-dns',
    title: 'Записи DNS и CNAME',
    multiple: true,
    run: dnsRecords,
    hint: 'Строки dig, JSON или CSV с name, type, data, ttl. Цепочки CNAME строятся по всем файлам. TXT скрыт.',
    example: 'www.example.test. 3600 IN CNAME app.example.test.\napp.example.test. 60 IN A 192.0.2.1',
  },
  {
    id: 'net-http',
    title: 'Запросы и ответы HTTP',
    multiple: true,
    run: http,
    hint: 'Исходные сообщения HTTP. Показывает имена cookies и заголовки. Скрывает путь, тело и чувствительные значения.',
    example:
      'GET / HTTP/1.1\nHost: example.test\nCookie: sid=demo\n\nHTTP/1.1 200 OK\nContent-Type: text/plain',
  },
  {
    id: 'net-har',
    title: 'Архив HAR',
    multiple: true,
    run: har,
    hint: 'Хронология, длительность, ошибки и объём тела ответов. URL сокращены до домена и порта.',
    example: JSON.stringify({
      log: {
        entries: [
          {
            startedDateTime: '2025-01-01T10:00:00Z',
            time: 143,
            request: { method: 'GET', url: 'https://example.test/' },
            response: { status: 404, bodySize: 237 },
          },
        ],
      },
    }),
  },
  {
    id: 'net-routes',
    title: 'Таблица маршрутизации',
    run: routes,
    hint: 'Linux ip route, строки Windows route print или «сеть шлюз интерфейс метрика». Для выбора добавьте строку ? IP.',
    example:
      'default via 192.0.2.1 dev eth0 metric 1\n198.51.100.0/24 via 192.0.2.2 dev eth0 metric 10\n? 198.51.100.22',
  },
  {
    id: 'net-ports',
    title: 'Справочник портов',
    run: ports,
    hint: 'Порты или названия служб через пробел. * — весь локальный список.',
    example: '53 443 SSH',
  },
  {
    id: 'net-ip',
    title: 'Группы IP и CIDR',
    multiple: true,
    run: addressSets,
    hint: 'IPv4 и IPv6, диапазоны через дефис. Разделите общий пул A и занятые сети B строкой --- или загрузите два файла.',
    example: '192.0.2.0/24\n2001:db8::/126\n---\n192.0.2.0/26\n192.0.2.64/26\n2001:db8::1',
  },
  {
    id: 'net-firewall',
    title: 'Анализ правил Firewall',
    multiple: true,
    run: firewall,
    hint: 'KSC JSON, Windows netsh или CSV, Linux iptables-save. Для своих названий укажите первой строкой #map Имя=action;Зона=profile. Неподдержанные условия отмечаются отдельно.',
    example:
      'position;profile;direction;action;protocol;remoteAddress;localPort\n1;Domain;In;Allow;TCP;192.0.2.0/24;443\n2;Domain;In;Allow;TCP;192.0.2.1;443\n3;Public;In;Block;TCP;*;443',
  },
]
