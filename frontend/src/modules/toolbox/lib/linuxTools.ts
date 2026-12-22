import { describeCron, nextRuns, parseCron } from './cron.ts'
import type { Artifact, Report, Row, Utility } from './workbench.ts'

const topics = {
  permissions: 'Права и ACL',
  users: 'Пользователи и группы',
  sudoers: 'Sudoers',
  ssh: 'Входы SSH',
  audit: 'События auditd',
  journal: 'Journalctl',
  history: 'История команд',
  processes: 'Процессы и сокеты',
  systemd: 'Службы systemd',
  crontab: 'Задания cron',
  config: 'Конфигурация',
  packages: 'Пакеты',
}
type Topic = keyof typeof topics
type Input = { name: string; lines: string[]; host: string; snapshot: string; format: string }
type Add = (line: number, fields: Row) => Row
type Context = Input & { add: Add; note: (text: string) => void; files: Artifact[]; today: Date }
type Parser = (context: Context) => void

function source(file: Artifact): Input {
  const lines = file.text.replace(/^\uFEFF/, '').split(/\r?\n/)
  const header = lines[0].startsWith('#') ? lines[0] : ''
  const label = (key: string) => header.match(new RegExp('\\b' + key + '=([^\\s]+)'))?.[1] || ''
  const host = label('host'),
    snapshot = label('snapshot'),
    format = label('format')
  if (host || snapshot || format) lines[0] = ''
  return { name: file.name, lines, host, snapshot, format }
}

function detect(input: Input): Topic | undefined {
  const name = (input.format || input.name).toLowerCase()
  if (Object.hasOwn(topics, name)) return name as Topic
  const head = input.lines.slice(0, 12).join('\n')
  if (/getfacl|chmod|ls-la/.test(name) || /^(?:# file:|[bcdlps-][rwxstST-]{9}|[0-7]{3,4}$)/m.test(head))
    return 'permissions'
  if (/passwd|(?:^|\/)group\b/.test(name) || /^[^:\s]+:[^:]*:\d+:/m.test(head)) return 'users'
  if (/sudoers/.test(name) || /^(?:\w+_Alias\s|Defaults\b)|\sALL\s*=/m.test(head)) return 'sudoers'
  if (/audit/.test(name) || /\baudit\(\d+(?:\.\d+)?:\d+\)/.test(head)) return 'audit'
  if (/journal/.test(name) || /"MESSAGE"\s*:/.test(head)) return 'journal'
  if (/auth\.log|secure|^ssh\b/.test(name) || /sshd(?:-session)?\[/.test(head)) return 'ssh'
  if (/history/.test(name) || /^(?:#\d{9,}|: \d+:\d+;)/m.test(head)) return 'history'
  if (
    /^(?:ps|ss)\b|netstat/.test(name) ||
    /^\s*PID\s+PPID|^(?:USER|UID)\s+PID|^Netid\s|^Proto\s|^tcp6?\s+/m.test(head)
  )
    return 'processes'
  if (
    /\.service|\.timer|\.socket|\.target|systemd/.test(name) ||
    /^\[(Unit|Service|Install|Timer)\]/m.test(head)
  )
    return 'systemd'
  if (/cron/.test(name) || /^(?:@\w+|(?:[\d,*/-]+\s+){4}\S+)\s+/m.test(head)) return 'crontab'
  if (/dpkg|rpm/.test(name) || /^ii\s+/m.test(head)) return 'packages'
  if (
    /sshd_config|nginx|apache|httpd|sysctl|fstab|resolv/.test(name) ||
    /^(?:nameserver |PermitRootLogin |net\.\S+\s*=)/m.test(head)
  )
    return 'config'
}

function timestamp(raw: string): Row {
  const epoch = /^\d{9,}(?:\.\d+)?$/.test(raw)
  const zone = epoch ? 'UTC' : raw.match(/(?:Z|[+-]\d\d:?\d\d)$/)?.[0]
  const date = new Date(epoch ? Number(raw) * 1000 : Date.parse(raw))
  return {
    'Исходное время': raw,
    'Часовой пояс': zone || 'не указан',
    Время: zone && Number.isFinite(date.getTime()) ? date.toISOString() : '',
  }
}

const bits = ['SUID', 'SGID', 'Sticky Bit']
function mode(value: string): Row | undefined {
  const octal = /^[0-7]{3,4}$/.test(value)
  let symbolic = '',
    number = 0
  if (octal) {
    number = parseInt(value, 8)
    for (let i = 0; i < 9; i++) {
      const set = number & (1 << (8 - i))
      symbolic +=
        i % 3 === 2 && number & (1 << (11 - Math.floor(i / 3)))
          ? i === 8
            ? set
              ? 't'
              : 'T'
            : set
              ? 's'
              : 'S'
          : set
            ? 'rwx'[i % 3]
            : '-'
    }
  } else {
    if (!/^[r-][w-][xsS-][r-][w-][xsS-][r-][w-][xtT-]$/.test(value)) return
    symbolic = value
    for (let i = 0; i < 9; i++) {
      if (/[rwxst]/.test(value[i])) number |= 1 << (8 - i)
      if (/[sStT]/.test(value[i])) number |= 1 << (11 - Math.floor(i / 3))
    }
  }
  return {
    Режим: number.toString(8).padStart(4, '0'),
    Права: symbolic,
    Флаги: bits.filter((_, i) => number & (1 << (11 - i))).join(', '),
  }
}

const permissions: Parser = ({ lines, add, note }) => {
  let meta: Row = {}
  let entries: Row[] = []
  function flush() {
    for (const type of ['нет', 'по умолчанию']) {
      const group = entries.filter((r) => r.Наследование === type)
      const mask = group.find((r) => r.Тип === 'mask')?.Права
      const extended = group.some((r) => r.Субъект)
      for (const r of group) {
        const limited = r.Тип === 'group' || (r.Тип === 'user' && r.Субъект)
        r.Маска = mask || ''
        r['С учётом маски'] = !limited
          ? r.Права
          : mask
            ? [...r.Права].map((s, i) => (mask[i] === '-' ? '-' : s)).join('')
            : extended
              ? 'маска отсутствует'
              : r.Права
      }
    }
    entries = []
  }
  lines.forEach((value, i) => {
    const line = value.trim()
    if (!line || /^total\s/.test(line)) return
    const attr = /^# (file|owner|group|flags): (.+)$/.exec(line)
    if (attr) {
      if (attr[1] === 'file') {
        flush()
        meta = {}
      }
      const keys: Row = { file: 'Файл', owner: 'Владелец', group: 'Группа', flags: 'Флаги' }
      meta[keys[attr[1]]] = attr[2]
      return
    }
    const acl = /^(default:)?(user|group|mask|other):([^:]*):([r-][w-][x-])(?:\s+#.*)?$/.exec(line)
    if (acl) {
      entries.push(
        add(i, {
          ...meta,
          Тип: acl[2],
          Субъект: acl[3],
          Права: acl[4],
          Наследование: acl[1] ? 'по умолчанию' : 'нет',
        }),
      )
      return
    }
    if (line.startsWith('#')) return
    const ls =
      /^([bcdlps-])(\S{9})([+@.]?)\s+\d+\s+(\S+)\s+(\S+)\s+\S+\s+(?:\d{4}-\d\d-\d\d\s+\S+|\S+\s+\S+\s+\S+)\s+(.+)$/.exec(
        line,
      )
    const result = mode(
      ls?.[2] ||
        line
          .replace(/^chmod\s+/, '')
          .split(/\s+/)[0]
          .replace(/^[-dl](?=.{9}$)/, ''),
    )
    if (result)
      add(
        i,
        ls
          ? {
              ...result,
              Файл: ls[6],
              Тип: ls[1],
              Владелец: ls[4],
              Группа: ls[5],
              ACL: ls[3] === '+' ? 'есть' : '',
            }
          : result,
      )
    else note('Строка ' + (i + 1) + ' — нужен режим вида 4755 или rwsr-xr-x.')
  })
  flush()
}

const users: Parser = ({ lines, add, note }) => {
  lines.forEach((line, i) => {
    if (!line || line.startsWith('#')) return
    const [name, , id, gid, , home, shell, ...extra] = line.split(':')
    if (name && /^\d+$/.test(id) && gid != null && home == null && line.split(':').length === 4)
      add(i, { Тип: 'Группа', Группа: name, GID: id, Участники: gid })
    else if (name && /^\d+$/.test(id) && /^\d+$/.test(gid) && shell != null && !extra.length)
      add(i, {
        Тип: 'Пользователь',
        Пользователь: name,
        UID: id,
        GID: gid,
        Каталог: home,
        Оболочка: shell,
        Вход: /\/(?:nologin|false)$/.test(shell)
          ? 'ограничен оболочкой'
          : 'проверить PAM и статус учётной записи',
      })
    else note('Строка ' + (i + 1) + ' — неполная запись passwd или group.')
  })
}

const sudoers: Parser = ({ lines, files, add, note }) => {
  let pending = '',
    start = 0
  lines.forEach((raw, i) => {
    if (!pending) start = i
    const line = pending + raw.trim()
    pending = ''
    if (line.endsWith('\\')) {
      pending = line.slice(0, -1) + ' '
      return
    }
    const include = /^[#@]include(dir)?\s+(.+)/.exec(line)
    if (include) {
      const path = include[2].replace(/^"|"$/g, '')
      const found = files.some(
        (f) =>
          f.name === path || (include[1] ? f.name.startsWith(path + '/') : f.name === path.split('/').pop()),
      )
      add(start, {
        Тип: include[1] ? 'Каталог' : 'Файл',
        Путь: path,
        Статус: found ? 'передан, проверить полноту' : 'отсутствует в выгрузке',
      })
      return
    }
    if (!line || line.startsWith('#')) return
    const alias = /^(\w+_Alias)\s+(\w+)\s*=\s*(.+)/.exec(line)
    if (alias) {
      add(start, { Тип: alias[1], Алиас: alias[2], Значение: alias[3] })
      return
    }
    if (/^Defaults\b/.test(line)) {
      add(start, { Тип: 'Defaults', Значение: line })
      return
    }
    const rule = /^(.+?)\s+([^\s=]+)\s*=\s*(?:\(([^)]+)\)\s*)?(.+)$/.exec(line)
    if (rule)
      add(start, {
        Тип: 'Правило',
        Субъект: rule[1],
        Группы: rule[1]
          .split(/,\s*/)
          .filter((s) => s.startsWith('%'))
          .join(', '),
        Узлы: rule[2],
        RunAs: rule[3] || 'по умолчанию',
        NOPASSWD: /\bNOPASSWD:/.test(rule[4]) ? 'есть' : 'не указан',
        Команды: rule[4],
      })
    else note('Строка ' + (i + 1) + ' — составное или неполное правило.')
  })
  if (pending) note('Оборванное продолжение строки.')
  note('Алиасы и порядок включений не раскрыты. Показаны записи, без расчёта итоговых полномочий.')
}

const logs: Parser = ({ lines, add, note, format }) => {
  const ssh = format === 'ssh'
  let skipped = 0
  lines.forEach((value, i) => {
    const line = value.trim()
    if (!line || line.startsWith('--')) return
    let row: Row = {}
    if (line.startsWith('{')) {
      try {
        const log = JSON.parse(line)
        if (typeof log.MESSAGE !== 'string') throw Error()
        const time = String(log.__REALTIME_TIMESTAMP || log._SOURCE_REALTIME_TIMESTAMP || '')
        row = {
          ...timestamp(/^\d{15,}$/.test(time) ? String(Number(time) / 1e6) : time),
          'Исходное время': time,
          Хост: String(log._HOSTNAME || ''),
          Служба: String(log._SYSTEMD_UNIT || log.SYSLOG_IDENTIFIER || ''),
          PID: String(log._PID || ''),
          Уровень: String(log.PRIORITY ?? ''),
          Сообщение: log.MESSAGE,
        }
      } catch {
        skipped++
        return
      }
    } else {
      const match =
        /^([A-Za-zА-Яа-яёЁ.]+\s+\d{1,2}\s+\d\d:\d\d:\d\d|\d{4}-\d\d-\d\d[T ]\S+)\s+(\S+)\s+([^\s[:]+)(?:\[(\d+)\])?:\s*(.*)$/.exec(
          line,
        )
      if (!match && !ssh) {
        skipped++
        return
      }
      row = {
        ...timestamp(match?.[1] || ''),
        Хост: match?.[2] || '',
        Служба: match?.[3] || '',
        PID: match?.[4] || '',
        Сообщение: match?.[5] || line,
      }
    }
    if (!row.Время) note('Есть записи без полного времени и часового пояса. Они исключены из хронологии UTC.')
    if (ssh) {
      const auth =
        /\b(Accepted|Failed)\s+(\S+)\s+for (?:invalid user )?(\S+) from (\S+)(?: port (\d+))?/.exec(
          row.Сообщение,
        )
      if (!auth || (row.Служба && !/^sshd(?:-session)?(?:\.service)?$/.test(row.Служба))) {
        skipped++
        return
      }
      Object.assign(row, {
        Результат: auth[1] === 'Accepted' ? 'Успех' : 'Отказ',
        Метод: auth[2],
        Пользователь: auth[3],
        IP: auth[4],
        Порт: auth[5] || '',
      })
    }
    add(i, row)
  })
  if (skipped)
    note('Пропущено строк вне формата ' + (ssh ? 'входов SSH' : 'journalctl') + ' — ' + skipped + '.')
}

const audit: Parser = ({ lines, host, add, note }) => {
  const events = new Map<string, { row: Row; types: Set<string>; records: string[]; positions: number[] }>()
  lines.forEach((line, i) => {
    if (!line.trim()) return
    const event = /\bmsg=audit\((\d+(?:\.\d+)?):(\d+)\)/.exec(line)
    const type = /(?:^|\s)type=(\w+)/.exec(line)?.[1]
    if (!event || !type) {
      note('Строка ' + (i + 1) + ' — отсутствуют type или метка audit.')
      return
    }
    const node = /(?:^|\s)node=(\S+)/.exec(line)?.[1] || host
    const key = JSON.stringify([node, event[1], event[2]])
    let current = events.get(key)
    if (!current) {
      const row = add(i, { ...timestamp(event[1]), Хост: node, Номер: event[2] })
      current = { row, types: new Set(), records: [], positions: [] }
      events.set(key, current)
    }
    current.types.add(type)
    current.records.push(line)
    current.positions.push(i + 1)
    for (const [field, label] of [
      ['pid', 'PID'],
      ['auid', 'AUID'],
      ['uid', 'UID'],
      ['exe', 'Файл'],
      ['acct', 'Пользователь'],
    ]) {
      const value = line.match(new RegExp('\\b' + field + '=(?:"([^"]+)"|([^\\s]+))'))
      if (value) current.row[label] ||= value[1] || value[2]
    }
  })
  for (const { row, types, records, positions } of events.values()) {
    row.Типы = [...types].join(', ')
    row.Строка = positions.join(', ')
    row.Сообщение = records.join('\n')
    row.Завершение = types.has('EOE') ? 'EOE' : 'полнота неизвестна'
  }
}

const history: Parser = ({ lines, add, note }) => {
  let time = ''
  lines.forEach((line, i) => {
    if (!line.trim()) return
    if (/^#\d+$/.test(line)) {
      time = line.slice(1)
      return
    }
    const zsh = /^: (\d+):(\d+);(.*)/.exec(line)
    const cmd = zsh?.[3] || line.trim().replace(/^\d+\s+/, '')
    const stamp = zsh?.[1] || time
    const program = cmd
      .replace(/^sudo\s+/, '')
      .split(/\s+/)[0]
      .split('/')
      .pop()
    const categories: Row = {
      Сеть: 'ssh scp curl wget ip ss ping netstat',
      Файлы: 'cd ls mv rm cat cp find chmod chown',
      Службы: 'service systemctl journalctl',
      Пакеты: 'apt yum rpm dnf dpkg',
      'Учётные записи': 'id passwd whoami useradd su',
    }
    const group = Object.keys(categories).find((key) => categories[key].split(' ').includes(program || ''))
    add(i, {
      ...timestamp(stamp),
      Категория: group || 'Прочее',
      Команда: cmd,
      Длительность: zsh?.[2] || '',
      Метка: stamp ? 'есть' : 'без времени',
    })
    if (!stamp) note('Есть команды без времени. Порядок в файле сохранён.')
    time = ''
  })
}

const processes: Parser = ({ lines, add, note }) => {
  let ef = false,
    relations = false
  lines.forEach((raw, i) => {
    const line = raw.trim()
    if (!line || /^(?:Proto|Netid|State|Active)\b/.test(line)) return
    if (/^PID\s+PPID\b/.test(line)) {
      relations = true
      return
    }
    if (/^(USER|UID)\s+PID/.test(line)) {
      relations = false
      ef = /\bPPID\b/.test(line)
      return
    }
    const cols = line.split(/\s+/)
    if (/^(?:tcp|udp|raw)[46]?$/.test(cols[0])) {
      const ss = !/^\d+$/.test(cols[1])
      const state = ss ? cols[1] : /^[A-Z_]+$/.test(cols[5]) ? cols[5] : ''
      const local = cols[ss ? 4 : 3],
        remote = cols[ss ? 5 : 4]
      if (!local?.includes(':') || !remote?.includes(':')) {
        note('Строка ' + (i + 1) + ' — адрес не распознан.')
        return
      }
      const pids = new Set([...line.matchAll(/(?:pid=|\s)(\d+)(?=\/|,fd=|\))/g)].map((m) => m[1]))
      if (!pids.size) pids.add('')
      for (const pid of pids)
        add(i, {
          Тип: 'Сокет',
          Протокол: cols[0],
          Состояние: state,
          Назначение:
            state === 'LISTEN'
              ? 'прослушивание'
              : state === 'UNCONN' || !state
                ? 'без установленной связи'
                : 'соединение',
          Локальный: local,
          Удалённый: remote,
          PID: pid,
        })
    } else if (relations && /^\d+$/.test(cols[0]) && /^\d+$/.test(cols[1])) {
      add(i, { Тип: 'Связь PID', PID: cols[0], PPID: cols[1] })
    } else if (/^\d+$/.test(cols[1]) && cols.length >= (ef ? 8 : 11)) {
      add(i, {
        Тип: 'Процесс',
        Пользователь: cols[0],
        PID: cols[1],
        PPID: ef ? cols[2] : '',
        Старт: cols[ef ? 4 : 8],
        Команда: cols.slice(ef ? 7 : 10).join(' '),
      })
    } else note('Строка ' + (i + 1) + ' — ожидается ps aux, ps -ef, ss -tunap или netstat -tunap.')
  })
}

function linkProcesses(rows: Row[]) {
  const relations = new Map<string, Row | null>()
  for (const r of rows) if (r.Тип === 'Связь PID') relations.set(r.PID, relations.has(r.PID) ? null : r)
  const processes = new Map<string, Row | null>()
  for (const r of rows) if (r.Тип === 'Процесс') processes.set(r.PID, processes.has(r.PID) ? null : r)
  for (const [pid, process] of processes) {
    if (!process || !relations.has(pid)) continue
    const relation = relations.get(pid)
    if (!relation || (process.PPID && process.PPID !== relation.PPID)) {
      process.PPID = ''
      process.Связь = 'неоднозначный PPID'
    } else if (!process.PPID) {
      process.PPID = relation.PPID
      process['Источник PPID'] = relation.Источник + ':' + relation.Строка
    }
  }
  for (const r of rows) {
    if (r.Тип === 'Сокет') {
      const process = processes.get(r.PID)
      r.Связь = !r.PID
        ? 'нет PID'
        : process === null
          ? 'PID повторяется'
          : process
            ? process.Источник + ':' + process.Строка
            : 'процесс не найден'
      if (process) r.Команда = process.Команда
    } else if (r.Тип === 'Процесс') {
      const path = [r.PID]
      let node = r
      while (node.PPID && node.PPID !== '0') {
        const parent = processes.get(node.PPID)
        if (path.includes(node.PPID) || path.length >= 64) {
          r.Связь = 'цикл или глубина от 64'
          break
        }
        if (!parent) {
          r.Связь = parent === null ? 'повтор PPID' : 'родитель вне выборки'
          break
        }
        path.unshift(parent.PID)
        node = parent
      }
      r.Дерево = r.PPID ? path.join(' → ') : 'нет PPID'
      if (!processes.get(r.PID)) {
        r.Дерево = ''
        r.Связь = 'PID повторяется'
      }
    }
  }
}

const systemd: Parser = ({ lines, add, note, name }) => {
  let section = '',
    pending = '',
    start = 0
  lines.forEach((raw, i) => {
    if (!pending) start = i
    const line = pending + raw.trim()
    pending = ''
    if (line.endsWith('\\')) {
      pending = line.slice(0, -1) + ' '
      return
    }
    if (!line || /^[#;]/.test(line)) return
    if (/^\[.+\]$/.test(line)) {
      section = line.slice(1, -1)
      return
    }
    const m = /^([\w.-]+)\s*=\s*(.*)$/.exec(line)
    if (!m) {
      note('Строка ' + (i + 1) + ' — неизвестная директива.')
      return
    }
    const key = m[1]
    const kind = /^(?:Wants|Requires|Before|After|BindsTo|Conflicts|PartOf)$/.test(key)
      ? 'Зависимость'
      : /^Exec/.test(key)
        ? 'Запуск'
        : /^(User|Group|DynamicUser)$/.test(key)
          ? 'Учётная запись'
          : /^(Limit|NoNewPrivileges|Protect|Private|Capability|Restrict|Memory|CPU|SystemCall)/.test(key)
            ? 'Ограничение'
            : /^(WantedBy|RequiredBy|OnCalendar|OnBootSec)$/.test(key)
              ? 'Автозапуск'
              : 'Параметр'
    add(start, {
      Служба: name.split('.d/')[0],
      Секция: section,
      Тип: kind,
      Параметр: key,
      Значение: m[2] || '(сброс)',
      ...(key === 'User' ? { Пользователь: m[2] } : {}),
    })
  })
  note(
    'Показаны исходные директивы. Для итоговой конфигурации нужны все дополнения и порядок загрузки. Установка в автозапуск не подтверждена.',
  )
}

const crontab: Parser = ({ lines, format, name, add, note, today }) => {
  const system = format === 'system' || (!format && /(?:^|\/)(?:crontab(?:\.txt)?$|cron\.d\/)/.test(name))
  const starts = new Map<number, Row>()
  let zone = '',
    schedules = 0
  lines.forEach((value, i) => {
    const line = value.trim()
    if (!line || line.startsWith('#')) return
    if (/^\w+\s*=/.test(line)) {
      if (/^CRON_TZ\s*=/.test(line)) zone = line.split('=')[1].trim()
      return
    }
    const parts = line.split(/\s+/)
    const expression = parts.splice(0, line.startsWith('@') ? 1 : 5).join(' ')
    const user = system ? parts.shift() || '' : ''
    const result = parseCron(expression)
    if (!result.ok || !parts.length) {
      note('Строка ' + (i + 1) + ' — ' + (result.ok ? 'нет команды' : result.error))
      return
    }
    const row = add(i, {
      Расписание: expression,
      Календарь: describeCron(result.cron),
      Пользователь: user,
      Команда: parts.join(' '),
      Формат: system ? 'системный' : 'пользовательский',
      Зона: zone || 'локальная',
    })
    if (zone || result.cron.kind === 'reboot') return
    if (++schedules > 500) {
      note('Расчёт календаря ограничен первыми 500 расписаниями.')
      return
    }
    const times = nextRuns(result.cron, today, 12)
    row['Следующие старты'] =
      times
        .slice(0, 3)
        .map((t) => t.toLocaleString('ru-RU'))
        .join(', ') || 'нет в горизонте расчёта'
    for (const t of times) {
      const first = starts.get(+t)
      if (first) {
        row.Совпадение ||= 'строка ' + first.Строка + ' · ' + t.toLocaleString('ru-RU')
        first.Совпадение ||= 'строка ' + row.Строка + ' · ' + t.toLocaleString('ru-RU')
      } else starts.set(+t, row)
    }
  })
  note(
    'Сравнены по 12 ближайших стартов внутри файла в часовом поясе браузера. CRON_TZ и @reboot исключены. Совпадение старта не доказывает пересечение длительности.',
  )
}

const config: Parser = ({ lines, format, name, add, note }) => {
  let scope: string[] = []
  lines.forEach((raw, i) => {
    const line = raw.split('#')[0].trim()
    if (!line || line.startsWith(';')) return
    if (/^(?:}|<\/)/.test(line)) {
      scope.pop()
      return
    }
    if (line.endsWith('{') || /^<\w.*>$/.test(line)) {
      scope.push(line.replace(/[\s{>]+$/, '').replace(/^</, ''))
      return
    }
    if (/^Match\s/i.test(line)) {
      scope = [line]
      return
    }
    const mount = line.split(/\s+/)
    if (
      /fstab/.test(format || name) ||
      (/^(UUID=|LABEL=|\/\S+|tmpfs|none)/.test(line) && mount.length >= 4)
    ) {
      if (mount.length < 4) {
        note('Неполная строка fstab ' + (i + 1))
        return
      }
      add(i, {
        Тип: 'fstab',
        Устройство: mount[0],
        Путь: mount[1],
        ФС: mount[2],
        Опции: mount[3],
        Dump: mount[4] || '',
        Проверка: mount[5] || '',
      })
      return
    }
    const match = /^([^\s=]+)(?:\s*=\s*|\s+)(.+)$/.exec(line.replace(/;$/, ''))
    if (!match) {
      note('Строка ' + (i + 1) + ' — неполная директива.')
      return
    }
    if (/^include/i.test(match[1])) note('Проверьте файлы Include отдельно.')
    add(i, { Область: scope.join(' → ') || 'общая', Параметр: match[1], Значение: match[2] })
  })
  note(
    'Разбор построчный. Условия, подстановки, переопределения и составные строки требуют проверки по полной конфигурации.',
  )
}

const packages: Parser = ({ lines, format, add, note }) => {
  const distro =
    lines
      .find((s) => /^PRETTY_NAME=/.test(s))
      ?.slice(12)
      .replace(/^"|"$/g, '') || ''
  lines.forEach((raw, i) => {
    const line = raw.trim()
    if (!line || /^(?:#|\w+=|\|\||Desired=|\+{3}|un\s|rc\s)/.test(line)) return
    const deb = /^ii\s+([^:\s]+)(?::\S+)?\s+(\S+)\s+(\S+)/.exec(line)
    const rpm = /^(\S+)-([^- ]+)-([^- ]+)\.([\w]+)$/.exec(line)
    const flat = /^(?:([\w.+-]+)(?::\S+)?)\s+(\S+)(?:\s+(\S+))?$/.exec(line)
    if (!deb && !rpm && !flat) {
      note('Строка ' + (i + 1) + ' — неизвестный формат пакета.')
      return
    }
    const pkg = deb?.[1] || rpm?.[1] || flat?.[1] || ''
    add(i, {
      Тип: deb ? 'dpkg' : rpm ? 'rpm' : format || 'список',
      Пакет: pkg,
      Продукт: pkg,
      Версия: rpm ? rpm[2] + '-' + rpm[3] : deb?.[2] || flat?.[2] || '',
      Архитектура: rpm?.[4] || deb?.[3] || flat?.[3] || '',
      Дистрибутив: distro || 'не указан',
    })
  })
  note(
    'Совпадение названия предположительно. Сверьте полный релиз, дистрибутив и перенесённые исправления с данными VM.',
  )
}

const parsers: Record<Topic, Parser> = {
  permissions,
  users,
  sudoers,
  ssh: logs,
  audit,
  journal: logs,
  history,
  processes,
  systemd,
  crontab,
  config,
  packages,
}

function analyze(files: Artifact[], selected?: Topic): Report {
  const rows: Row[] = [],
    notes = new Set<string>(),
    today = new Date()
  const groups = new Map<string, Row[]>()
  const inputs = files.map(source)
  const names = new Set<string>()
  const hosts = new Set<string>(),
    snapshots = new Set<string>()
  for (const input of inputs) {
    const topic = selected || detect(input)
    const note = (text: string) => {
      if (notes.size < 60) notes.add(input.name + ' — ' + text)
    }
    if (!topic) {
      note('Формат неизвестен. Добавьте первой строкой # format=history или выберите раздел вручную.')
      continue
    }
    if (input.snapshot) snapshots.add(input.snapshot)
    if (input.host) hosts.add(input.host)
    const local: Row[] = []
    const add: Add = (i, fields) => {
      const row: Row = {
        Раздел: topics[topic],
        Источник: input.name,
        Строка: String(i + 1),
        Снимок: input.snapshot,
        ...fields,
        Хост: fields.Хост || input.host,
      }
      if (row.Хост) hosts.add(row.Хост)
      if (rows.length < 25000) {
        rows.push(row)
        local.push(row)
      } else note('Отчёт ограничен 25 000 строками.')
      return row
    }
    parsers[topic]({
      ...input,
      format: ['ssh', 'journal'].includes(topic) ? topic : input.format,
      files,
      add,
      note,
      today,
    })
    if (local.length) names.add(topics[topic])
    if (input.host && input.snapshot) {
      const key = JSON.stringify([input.host, input.snapshot])
      if (!groups.has(key)) groups.set(key, [])
      for (const row of local) if (row.Хост === input.host) groups.get(key)!.push(row)
    } else {
      groups.set(String(groups.size), local)
      if (inputs.length > 1)
        note(
          'Связи ограничены файлом. Для объединения добавьте # host=web snapshot=01 в начало каждого файла.',
        )
    }
  }
  if (!selected && (hosts.size > 1 || snapshots.size > 1))
    return {
      rows: [],
      notes: ['В выборке несколько хостов или снимков. Разделите файлы и события перед сборкой отчёта.'],
    }
  for (const group of groups.values()) {
    linkProcesses(group)
    const gids = new Map<string, string>(),
      extra = new Map<string, string[]>()
    for (const r of group)
      if (r.Тип === 'Группа') {
        gids.set(r.GID, r.Группа)
        for (const user of r.Участники.split(',')) {
          if (!extra.has(user)) extra.set(user, [])
          extra.get(user)!.push(r.Группа)
        }
      }
    for (const r of group)
      if (r.Тип === 'Пользователь') {
        r.Группа = gids.get(r.GID) || 'нет данных'
        r['Дополнительные группы'] = extra.get(r.Пользователь)?.join(', ') || ''
      }
  }
  if (!selected) {
    notes.add(
      'Проверьте права UID 0, правила NOPASSWD, задания cron и службы. Сопоставьте успешные входы с предыдущими отказами.',
    )
    if (!hosts.size || !snapshots.size) notes.add('Принадлежность одному хосту и снимку не подтверждена.')
  }
  if (notes.size >= 60) notes.add('Часть замечаний скрыта.')
  const count = (field: string, value?: string) =>
    rows.filter((r) => (value ? r[field] === value : r[field])).length
  const summary =
    selected === 'ssh'
      ? 'Успехов ' + count('Результат', 'Успех') + ' · Отказов ' + count('Результат', 'Отказ')
      : selected
        ? topics[selected] + ' · ' + rows.length
        : 'Источников ' +
          files.length +
          ' · Разделов ' +
          names.size +
          ' · Процессов ' +
          count('Тип', 'Процесс') +
          ' · Сокетов ' +
          count('Тип', 'Сокет') +
          ' · Пользователей ' +
          count('Тип', 'Пользователь') +
          ' · SSH ' +
          count('Результат') +
          ' · Автозапуск ' +
          (count('Расписание') + count('Тип', 'Автозапуск')) +
          ' · Меток UTC ' +
          count('Время')
  return { rows, notes: [...notes], summary }
}

function tool(topic: Topic, hint: string, example: string): Utility {
  return {
    id: 'linux-' + topic,
    title: topics[topic],
    hint,
    example,
    multiple: true,
    run: (files) => analyze(files, topic),
  }
}
const sshExample =
  '2026-03-10T12:15:00Z web sshd[112]: Failed password for invalid user guest from 2001:db8::1 port 2200 ssh2\n2026-03-10T12:18:01Z web sshd[121]: Accepted publickey for anna from 192.0.2.1 port 2210 ssh2'
const psExample =
  'UID PID PPID C STIME TTY TIME CMD\nroot 1 0 0 08:00 ? 00:01 init\nwww 25 1 0 08:30 ? 00:00 nginx\ntcp LISTEN 0 128 [::]:443 [::]:* users:(("nginx",pid=25,fd=8))'
export const linuxTools: Utility[] = [
  {
    id: 'linux-host',
    title: 'Анализ Linux-хоста',
    hint: 'Загрузите файлы одного снимка с исходными именами. Для связей укажите первой строкой каждого файла # host=web snapshot=01.',
    example: '# host=web snapshot=01\n' + psExample,
    multiple: true,
    run: (files) => analyze(files),
  },
  tool(
    'permissions',
    'chmod в восьмеричной или символьной записи, ls -la и getfacl.',
    '4755\nrwxr-sr-T\n-rw-r-----+ 1 anna ops 120 Apr 10 11:30 notes.txt\n# file: notes.txt\n# owner: anna\n# group: ops\nuser:ivan:rwx\nmask::r--\ndefault:group:ops:rwx\ndefault:mask::r-x',
  ),
  tool(
    'users',
    'Вставьте passwd и group. Для связи файлов добавьте # host=web snapshot=01.',
    'anna:x:1000:10:Анна:/home/anna:/bin/bash\nstaff:x:10:\nops:x:20:anna',
  ),
  tool(
    'sudoers',
    'Правила sudoers, алиасы и доступность подключаемых файлов.',
    'User_Alias TEAM = anna, ivan\n%ops ALL=(root) NOPASSWD: /usr/bin/id\n@include /etc/sudoers.d/team',
  ),
  tool('ssh', 'Успешные и неудачные входы из auth.log и secure.', sshExample),
  tool(
    'audit',
    'Записи одного файла по узлу, времени и серийному номеру.',
    'node=web type=SYSCALL msg=audit(1712345678.123:19): pid=31 uid=1000\nnode=web type=EOE msg=audit(1712345678.123:19):',
  ),
  tool(
    'journal',
    'Текст или JSON по одному событию в строке. Поиск по службе, времени, уровню и PID.',
    '{"__REALTIME_TIMESTAMP":"1712345678000000","_HOSTNAME":"web","_SYSTEMD_UNIT":"nginx.service","PRIORITY":"6","_PID":"25","MESSAGE":"Служба запущена"}',
  ),
  tool(
    'history',
    'Bash и расширенная история Zsh. Категория по первой команде.',
    '#1712345678\nls -la\n: 1712345680:2;systemctl status nginx\nip addr',
  ),
  tool(
    'processes',
    'ps aux, ps -ef или PID PPID с заголовком, ss и netstat. Для связи файлов добавьте # host=web snapshot=01.',
    psExample,
  ),
  tool(
    'systemd',
    'Unit-файлы и дополнения systemd.',
    '[Unit]\nAfter=network.target\n[Service]\nUser=www\nExecStart=/usr/bin/example\nNoNewPrivileges=yes\n[Install]\nWantedBy=multi-user.target',
  ),
  tool(
    'crontab',
    'Системный /etc/crontab или первая строка # format=system. Для личного расписания укажите # format=user.',
    '# format=system\n0 9 * * 1-5 root /opt/report\n0 9 * * * www /opt/cache',
  ),
  tool(
    'config',
    'sshd, nginx, Apache, sysctl, fstab и resolv.conf. Одна директива на строку.',
    'PermitRootLogin no\nMatch Group ops\n    AllowTcpForwarding no',
  ),
  tool(
    'packages',
    'Списки dpkg -l, dpkg-query или rpm -qa. Добавьте PRETTY_NAME из os-release.',
    'PRETTY_NAME="Debian 12"\nii  example  1.2-3+deb12u1  amd64  Пример',
  ),
]
