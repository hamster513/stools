import { networkTools } from './networkTools.ts'
import { SaxesParser } from 'saxes'
import { parseCsv } from './structured.ts'
import type { Artifact, Report, Row, Utility } from './workbench.ts'

const security = 'Microsoft-Windows-Security-Auditing'
const sysmon = 'Microsoft-Windows-Sysmon'
const operational = 'Microsoft-Windows-Sysmon/Operational'
const catalog = [
  [
    security,
    'Security',
    '4624',
    'Успешный вход',
    'TargetUserName, TargetLogonId, LogonType, IpAddress',
    '4625, 4634, 4672',
  ],
  [
    security,
    'Security',
    '4625',
    'Отказ во входе',
    'TargetUserName, Status, SubStatus, IpAddress',
    '4624, 4740',
  ],
  [security, 'Security', '4634', 'Завершение сеанса', 'TargetUserName, TargetLogonId', '4624, 4647'],
  [
    security,
    'Security',
    '4647',
    'Выход по инициативе пользователя',
    'TargetUserName, TargetLogonId',
    '4624, 4634',
  ],
  [
    security,
    'Security',
    '4648',
    'Вход с явными учётными данными',
    'TargetUserName, TargetServerName, ProcessName',
    '4624, 4688',
  ],
  [security, 'Security', '4672', 'Назначены специальные привилегии', 'SubjectLogonId, PrivilegeList', '4624'],
  [
    security,
    'Security',
    '4688',
    'Создание процесса',
    'NewProcessId, NewProcessName, CommandLine, SubjectLogonId',
    '4624, 4689',
  ],
  [security, 'Security', '4689', 'Завершение процесса', 'ProcessId, ProcessName, Status', '4688'],
  [
    security,
    'Security',
    '4697',
    'Установка службы',
    'ServiceName, ServiceFileName, ServiceAccount',
    'System 7045',
  ],
  [security, 'Security', '4698', 'Создание задания', 'TaskName, TaskContent, SubjectUserName', '4699, 4702'],
  [
    security,
    'Security',
    '4720',
    'Создание учётной записи',
    'TargetUserName, TargetSid, SubjectUserName',
    '4722, 4726',
  ],
  [
    security,
    'Security',
    '4740',
    'Блокировка учётной записи',
    'TargetUserName, TargetSid, CallerComputerName',
    '4625',
  ],
  [
    'Service Control Manager',
    'System',
    '7045',
    'Установка службы',
    'ServiceName, ImagePath, StartType, AccountName',
    'Security 4697',
  ],
  [
    sysmon,
    operational,
    '1',
    'Создание процесса',
    'ProcessGuid, ParentProcessGuid, Image, CommandLine',
    '3, 5',
  ],
  [sysmon, operational, '3', 'Сетевое соединение', 'ProcessGuid, Image, DestinationIp, DestinationPort', '1'],
  [sysmon, operational, '5', 'Завершение процесса', 'ProcessGuid, ProcessId, Image', '1'],
]

type Parse = (file: Artifact, rows: Row[], note: (message: string) => void) => void
const events: Parse = ({ text }, rows) => {
  text.split(/\r?\n/).forEach((value, i) => {
    const line = value.trim()
    if (!line) return
    const [id, provider, channel] = line.split('|').map((v) => v.trim())
    const matches = catalog.filter(
      ([p, c, n]) =>
        (id === '*' || id === n) &&
        (!provider || provider.toLowerCase() === p.toLowerCase()) &&
        (!channel || channel.toLowerCase() === c.toLowerCase()),
    )
    for (const [Поставщик, Канал, ID, Описание, Поля, Связанные] of matches)
      rows.push({ Строка: String(i + 1), ID, Поставщик, Канал, Описание, Поля, Связанные })
    if (!matches.length)
      rows.push({
        Строка: String(i + 1),
        ID: id,
        Поставщик: provider || '',
        Канал: channel || '',
        Описание: 'Нет записи для сочетания ID, поставщика и канала',
      })
  })
}

const known = new Map(
  Object.entries({
    'S-1-0-0': 'Null SID',
    'S-1-1-0': 'Все',
    'S-1-3-0': 'Создатель-владелец',
    'S-1-5-7': 'Анонимный вход',
    'S-1-5-11': 'Прошедшие проверку',
    'S-1-5-18': 'LOCAL SYSTEM',
    'S-1-5-19': 'LOCAL SERVICE',
    'S-1-5-20': 'NETWORK SERVICE',
    'S-1-5-32-544': 'Администраторы',
    'S-1-5-32-545': 'Пользователи',
    'S-1-5-32-546': 'Гости',
    'S-1-5-32-555': 'Пользователи удалённого рабочего стола',
    'S-1-5-32-551': 'Операторы архива',
    'S-1-5-32-573': 'Читатели журнала событий',
  }),
)
const aliases = new Map(
  Object.entries({
    BA: 'S-1-5-32-544',
    BU: 'S-1-5-32-545',
    BG: 'S-1-5-32-546',
    SY: 'S-1-5-18',
    LS: 'S-1-5-19',
    NS: 'S-1-5-20',
    WD: 'S-1-1-0',
    AU: 'S-1-5-11',
    AN: 'S-1-5-7',
    CO: 'S-1-3-0',
  }),
)
function principal(account: string): Row {
  const name = account.replace(/^\*/, '')
  const sid = aliases.get(name) || name
  if (!/^S-\d+-\d+(?:-\d+){1,15}$/i.test(sid)) return { Субъект: account }
  return {
    Субъект: account,
    SID: sid.toUpperCase(),
    Имя: known.get(sid.toUpperCase()) || 'Неизвестный SID',
    RID: /^S-1-5-21-/i.test(sid) ? sid.split('-').pop() || '' : '',
  }
}

function aceInfo(flags: string, permissions: string): Row {
  const desc = new Map(
    Object.entries({
      F: 'Полный доступ',
      FA: 'Полный доступ к файлу',
      GA: 'Все права',
      GR: 'Чтение',
      GX: 'Запуск',
      GW: 'Запись',
      M: 'Изменение',
      R: 'Чтение',
      W: 'Запись',
      RX: 'Чтение и запуск',
      FR: 'Чтение файла',
      FW: 'Запись файла',
      FX: 'Запуск файла',
      RC: 'Чтение ACL',
      WD: 'Изменение ACL',
      WO: 'Смена владельца',
      SD: 'Удаление',
    }),
  )
  const rights =
    desc.get(permissions) || (permissions.match(/.{1,2}/g) || []).map((r) => desc.get(r) || r).join(', ')
  return {
    Флаги: flags,
    Наследование: /ID|\(I\)/.test(flags) ? 'унаследовано' : 'явная запись',
    Передача: [
      flags.includes('OI') ? 'файлы' : '',
      flags.includes('CI') ? 'контейнеры' : '',
      flags.includes('IO') ? 'только потомки' : '',
      flags.includes('NP') ? 'без дальнейшей передачи' : '',
    ]
      .filter(Boolean)
      .join(', '),
    Права: permissions,
    Описание: /^0x/i.test(permissions) ? 'битовая маска' : rights,
  }
}
const access: Parse = ({ text }, rows, note) => {
  let path = ''
  text.split(/\r?\n/).forEach((raw, i) => {
    const line = raw.trim(),
      Строка = String(i + 1)
    if (!line || /^(?:Successfully processed|Успешно обработано)/i.test(line)) return
    if (/^\*?S-\d+-/i.test(line)) {
      rows.push({ Строка, ...principal(line) })
      return
    }
    if (/^[OGDS]:/.test(line)) {
      for (const part of line.split(/(?=[OGDS]:)/)) {
        const section = part[0],
          body = part.slice(2)
        if (section === 'O' || section === 'G') {
          rows.push({ Строка, Тип: section === 'O' ? 'Владелец' : 'Группа', ...principal(body) })
          continue
        }
        const list = section === 'D' ? 'DACL' : 'SACL'
        const control = body.split('(')[0]
        if (!body.includes('('))
          rows.push({
            Строка,
            Список: list,
            Управление: control,
            Тип: control === 'NO_ACCESS_CONTROL' ? 'NULL ACL' : 'Пустой список',
          })
        if ((body.match(/\(/g) || []).length !== (body.match(/\)/g) || []).length)
          note('Строка ' + Строка + ' — незавершённая ACE.')
        for (const match of body.matchAll(/\(([^()]*)\)/g)) {
          const fields = match[1].split(';')
          if (fields.length !== 6) {
            note('Строка ' + Строка + ' — сложная или неполная ACE.')
            continue
          }
          const [type, flags, rights, object, inherit, user] = fields
          rows.push({
            Строка,
            Список: list,
            Управление: control,
            Тип: ['D', 'OD'].includes(type) ? 'Запрет' : ['A', 'OA'].includes(type) ? 'Разрешение' : type,
            Объект: object,
            Потомок: inherit,
            ...principal(user),
            ...aceInfo(flags, rights),
          })
        }
      }
      return
    }
    const match = /:((?:\([^()]+\))*[A-Z,]*)$/.exec(line)
    if (!match || !match[1]) {
      note('Строка ' + Строка + ' — запись не распознана.')
      return
    }
    const left = line.slice(0, match.index)
    const account = /^(.*?)\s+((?:\*?S-\d+-[\d-]+|[^\s\\]+\\[^\\]+|[^\s\\]+))$/i.exec(left)
    if (!/^\s/.test(raw)) path = account?.[1] || ''
    const user = /^\s/.test(raw) ? left : account?.[2] || left
    const flags = match[1].match(/\((?:I|OI|CI|IO|NP|DENY)\)/g)?.join('') || ''
    const rights = match[1].slice(flags.length).replace(/[()]/g, '')
    rows.push({
      Строка,
      Путь: path,
      Тип: flags.includes('DENY') ? 'Запрет' : 'Разрешение',
      ...principal(user),
      ...aceInfo(flags, rights),
    })
  })
  note(
    'Итоговые права не определены. Нужны полный ACL, порядок ACE, группы и токен доступа. Сложные условия требуют ручной проверки.',
  )
}

function field(row: Row, names: string) {
  for (const key of names.split('|')) if (row[key] != null && row[key] !== '') return row[key]
  return ''
}

function records(file: Artifact, note: (text: string) => void) {
  const text = file.text.replace(/^\uFEFF/, '').replace(/^#TYPE[^\n]*\n/, '')
  const header = text.split(/\r?\n/, 1)[0]
  const delimiter = ['\t', ';', ','].sort((a, b) => header.split(b).length - header.split(a).length)[0]
  const records: Row[] = []
  if (header.includes(delimiter)) {
    const [columns, ...data] = parseCsv(text, delimiter)
    let line = 1 + (file.text.includes('#TYPE ') ? 1 : 0)
    for (const values of data) {
      const index = String(++line)
      line += values.reduce((sum, v) => sum + (v.match(/\r\n|\r|\n/g) || []).length, 0)
      if (columns.length !== values.length) {
        note('Строка ' + index + ' — число полей отличается от заголовка.')
        continue
      }
      const row = Object.fromEntries(columns.map((c, i) => [c.trim().toLowerCase(), values[i].trim()]))
      records.push({ ...row, Строка: index })
    }
  } else {
    let row: Row = {}
    const flush = () => {
      if (row.Строка) records.push(row)
      row = {}
    }
    text.split(/\r?\n/).forEach((line, i) => {
      const pair = /^\s*([^:]+?)\s*:\s*(.*)$/.exec(line)
      if (!line.trim()) {
        flush()
        return
      }
      if (!pair) return
      const key = pair[1].trim().toLowerCase()
      if (Object.hasOwn(row, key)) flush()
      row.Строка ||= String(i + 1)
      if (key !== '__proto__') row[key] = pair[2]
    })
    flush()
  }
  if (!records.length) note('Нет записей. Ожидается CSV, TSV или текст со строками «поле: значение».')
  return records
}

type ExportKind = 'autoruns' | 'services'
function exported(kind: ExportKind): Parse {
  return (file, rows, note) => {
    let location = ''
    for (const record of records(file, note)) {
      const get = (names: string) => field(record, names)
      location = get('entry location|location|расположение записи|расположение|раздел') || location
      const name = get(
        'entry|service_name|servicename|name|rule name|имя правила|имя службы|имя|запись|название|элемент',
      )
      const display = get('displayname|display_name|отображаемое имя')
      const command = get(
        'launch string|command line|commandline|pathname|binary_path_name|path|команда|командная строка|строка запуска|путь к исполняемому файлу|путь',
      )
      const user = get(
        'user|startname|service_start_name|account|учётная запись|учетная запись|пользователь|имя учётной записи',
      )
      const enabled = get('enabled|включено|включен|включено правило|активно')
      const common = {
        Строка: record.Строка,
        Имя: name || display,
        Хост: get('pscomputername|systemname|компьютер|хост'),
        Включено: enabled,
      }
      if (kind === 'services') {
        rows.push({
          ...common,
          Описание: display,
          Пользователь: user,
          Команда: command,
          Статус: get('state|status|состояние|статус'),
          Запуск: get('startmode|starttype|start_type|тип запуска|режим запуска'),
          PID: get('processid|pid|ид процесса'),
          Зависимости: get('dependencies|requiredservices|зависимости'),
        })
      } else {
        const image = get('image path|imagepath|путь к образу|путь образа')
        if (!name && !image && !command && location) continue
        rows.push({
          ...common,
          Расположение: location,
          Категория: get('category|категория'),
          Пользователь: user,
          Команда: command,
          Файл: image,
          Издатель: get('publisher|издатель'),
          SHA256: get('sha-256|sha256'),
          'Исходное время': get('time|timestamp|время'),
        })
      }
      if (!name && !display) note('Есть записи без распознанного имени. Проверьте заголовки.')
    }
  }
}

type Item = { name: string; line: string; text: string; attrs: Row; children: Item[] }
function xmlTree(text: string) {
  const parser = new SaxesParser({ xmlns: true })
  const root: Item = { name: '', line: '', attrs: {}, text: '', children: [] }
  const stack = [root]
  let count = 0,
    line = '1'
  parser.on('doctype', () => {
    throw Error('DTD запрещены.')
  })
  parser.on('opentagstart', () => {
    line = String(parser.line)
  })
  parser.on('opentag', (tag) => {
    if (++count > 100000 || stack.length > 100)
      throw Error('Превышено ограничение XML по числу элементов или глубине.')
    const attrs = Object.fromEntries(Object.values(tag.attributes).map((a) => [a.local, a.value]))
    const node: Item = { name: tag.local, line, text: '', attrs, children: [] }
    stack[stack.length - 1].children.push(node)
    stack.push(node)
  })
  const append = (value: string) => {
    stack[stack.length - 1].text += value
  }
  parser.on('text', append)
  parser.on('cdata', append)
  parser.on('closetag', () => {
    stack.pop()
  })
  parser.write(text).close()
  return root.children[0]
}
function find(parent: Item, key: string): Item[] {
  return parent.children.flatMap((n) => (n.name === key ? [n] : find(n, key)))
}
function first(parent: Item, key: string) {
  return parent.children.find((n) => n.name === key)?.text.trim() || ''
}
function leaves(node: Item, depth = 0): string {
  const result: string[] = []
  if (node.text.trim()) result.push(node.name + '=' + node.text.trim().slice(0, 512))
  if (depth < 5)
    for (const child of node.children.slice(0, 20)) {
      if (result.length >= 20) break
      const text = leaves(child, depth + 1)
      if (text) result.push(text)
    }
  return result.join(', ').slice(0, 2048)
}

const tasks: Parse = ({ text }, rows, note) => {
  const root = xmlTree(text)
  for (const task of root.name === 'Task' ? [root] : find(root, 'Task')) {
    const uri = find(task, 'URI')[0]?.text || task.attrs.name || ''
    const principals = find(task, 'Principal')
    const triggers = find(task, 'Triggers').flatMap((n) => n.children)
    const schedule = triggers
      .map((t) => t.name + ' ' + leaves(t))
      .join(' · ')
      .slice(0, 4096)
    for (const block of find(task, 'Actions')) {
      const account =
        principals.find((p) => p.attrs.id && p.attrs.id === block.attrs.Context) ||
        (principals.length === 1 ? principals[0] : undefined)
      if (!account) note('Не определена учётная запись запуска.')
      for (const action of block.children)
        rows.push({
          Строка: action.line,
          Задание: uri,
          Тип: action.name,
          Триггеры: schedule,
          Пользователь: account ? first(account, 'UserId') || first(account, 'GroupId') : '',
          Контекст: block.attrs.Context || '',
          Уровень: account ? first(account, 'RunLevel') : '',
          Команда: first(action, 'Command') || leaves(action),
          Аргументы: first(action, 'Arguments'),
          Каталог: first(action, 'WorkingDirectory'),
        })
    }
  }
  if (!rows.length) note('Не найдены действия задания Task/Actions.')
}

const gpo: Parse = ({ text }, rows, note) => {
  const root = xmlTree(text)
  for (const policy of root.name === 'GPO' ? [root] : find(root, 'GPO')) {
    const name = first(policy, 'Name')
    for (const link of policy.children.filter((c) => c.name === 'LinksTo'))
      rows.push({
        Строка: link.line,
        GPO: name,
        Область: first(link, 'SOMPath') || first(link, 'SOMName'),
        Тип: 'Привязка',
        Включено: first(link, 'Enabled'),
        Принудительно: first(link, 'NoOverride'),
      })
    for (const scope of policy.children.filter((c) => ['Computer', 'User'].includes(c.name))) {
      const base = { GPO: name, Область: scope.name, Включено: first(scope, 'Enabled') }
      const extensions = find(scope, 'ExtensionData')
      for (const ext of extensions.length ? extensions : [scope]) {
        const container = ext.children.find((n) => n.name === 'Extension') || ext
        for (const item of container.children.filter(
          (n) => !['Enabled', 'VersionDirectory', 'VersionSysvol'].includes(n.name),
        )) {
          rows.push({
            ...base,
            Строка: item.line,
            Расширение: first(ext, 'Name'),
            Тип: item.name,
            Параметр: first(item, 'Name') || item.attrs.name || '',
            Состояние: first(item, 'State'),
            Значение: leaves(item),
          })
        }
      }
    }
  }
  note('Связи и настройки из отчёта. Итоговое применение GPO зависит от порядка, фильтров и наследования.')
}

function utility(id: string, title: string, hint: string, example: string, parse: Parse): Utility {
  return {
    id: 'win-' + id,
    title,
    hint,
    example,
    multiple: true,
    run(files): Report {
      const rows: Row[] = [],
        notes = new Set<string>()
      for (const file of files) {
        const local: Row[] = []
        const note = (message: string) => {
          if (notes.size < 50) notes.add(file.name + ' — ' + message)
        }
        try {
          parse(file, local, note)
        } catch (error) {
          note(error instanceof Error ? error.message.slice(0, 200) : 'Ошибка формата')
          continue
        }
        for (const row of local) {
          if (rows.length >= 25000) {
            note('Лимит отчёта 25 000 строк.')
            break
          }
          rows.push({ Источник: file.name, ...row })
        }
      }
      return { rows, notes: [...notes], summary: title + ' · ' + rows.length }
    },
  }
}

export const windowsTools: Utility[] = [
  utility(
    'events',
    'Справочник Event ID',
    'Введите ID или ID|поставщик|канал. Звёздочка показывает весь локальный справочник.',
    '4624|Microsoft-Windows-Security-Auditing|Security\n7045\n1|Microsoft-Windows-Sysmon',
    events,
  ),
  utility(
    'access',
    'SID, SDDL и icacls',
    'Укажите SID, строку SDDL или вставьте вывод icacls.',
    'S-1-5-18\nO:SYG:BAD:PAI(D;CI;GW;;;BU)(A;OICIID;FR;;;AU)\nC:\\Reports CORP\\anna:(I)(RX)',
    access,
  ),
  utility(
    'gpo',
    'Отчёт GPO',
    'XML Get-GPOReport по одному или нескольким объектам.',
    '<GPO><Name>Базовая политика</Name><LinksTo><SOMPath>example.test/Staff</SOMPath><Enabled>true</Enabled></LinksTo><Computer><Enabled>true</Enabled><ExtensionData><Extension><p:Policy xmlns:p="urn:policy"><p:Name>Аудит</p:Name><p:State>Enabled</p:State></p:Policy></Extension></ExtensionData></Computer></GPO>',
    gpo,
  ),
  utility(
    'autoruns',
    'Автозапуск Autoruns',
    'CSV или TSV. Поддерживаются русские и английские заголовки.',
    'Запись;Расположение;Пользователь;Строка запуска;Издатель\nОтчёты;Run;Анна;C:\\Reports\\daily.exe;Пример',
    exported('autoruns'),
  ),
  utility(
    'services',
    'Службы Windows',
    'CSV Win32_Service или текст с полями SERVICE_NAME, START_TYPE и BINARY_PATH_NAME.',
    'Name,DisplayName,StartName,StartMode,PathName\nReports,Отчёты,LocalService,Auto,C:\\Reports\\daily.exe',
    exported('services'),
  ),
  utility(
    'tasks',
    'Планировщик заданий',
    'XML планировщика заданий Windows. Команды выводятся как текст.',
    '<Task xmlns="urn:tasks"><RegistrationInfo><URI>Отчёт</URI></RegistrationInfo><Triggers><TimeTrigger><StartBoundary>2026-03-10T09:00:00</StartBoundary></TimeTrigger></Triggers><Principals><Principal id="A"><UserId>anna</UserId></Principal></Principals><Actions Context="A"><Exec><Command>report.exe</Command><Arguments>daily</Arguments></Exec></Actions></Task>',
    tasks,
  ),
  {
    ...networkTools.find((t) => t.id === 'net-firewall')!,
    id: 'win-firewall',
    title: 'Правила Windows Firewall',
    hint: 'Вставьте вывод netsh advfirewall firewall show rule name=all или таблицу CSV с адресами и портами.',
  },
]
