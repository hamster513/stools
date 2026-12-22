import type { Utility, Row, Artifact } from './workbench.ts'
import { bulletin, inventoryDiff, parseFeed, normalizeLogs } from './evidence.ts'
import { parseMail } from './mail.ts'
import { readEvtx } from './evtx.ts'
import { parseEvents, eventSummary, isEvtx } from './windowsEvents.ts'
import { inspectUrl } from './indicators.ts'
import { CVSS30, CVSS31, CVSS40 } from '@pandatix/js-cvss'
import { parseDocument } from 'yaml'
import { unzipSync, strFromU8 } from 'fflate'
import { SaxesParser } from 'saxes'

async function article(f: Artifact) {
  if (/\.(eml|msg)$/i.test(f.name)) {
    const mail = await parseMail(f.bytes.slice().buffer, /\.msg$/i.test(f.name))
    return mail.fields.Тема + '\n' + mail.body
  }
  if (/\.docx$/i.test(f.name)) {
    let size = 0
    const doc = unzipSync(f.bytes, {
      filter: (x) => {
        if (x.name !== 'word/document.xml') return false
        if ((size += x.originalSize) > 8 * 1024 * 1024) throw Error('Слишком большой документ')
        return true
      },
    })
    if (!doc['word/document.xml']) throw Error('Нет документа DOCX')
    let out = ''
    const parser = new SaxesParser()
    parser.on('doctype', () => {
      throw Error('DTD запрещён')
    })
    parser.on('text', (t) => {
      out += t
    })
    parser.on('closetag', (n) => {
      if (n.name === 'w:p') out += '\n'
    })
    parser.write(strFromU8(doc['word/document.xml'])).close()
    return out
  }
  if (f.text.includes('\0') || f.text.startsWith('%PDF'))
    throw Error('Нужны текст, EML, MSG или DOCX. Из PDF сначала извлеките текст.')
  return f.text
}
const cvssLabels: Record<string, string> = {
  AV: 'Вектор атаки',
  AC: 'Сложность',
  AT: 'Предварительные условия',
  PR: 'Привилегии',
  UI: 'Действия пользователя',
  S: 'Область влияния',
  C: 'Конфиденциальность',
  I: 'Целостность',
  A: 'Доступность',
  VC: 'Конфиденциальность системы',
  VI: 'Целостность системы',
  VA: 'Доступность системы',
  SC: 'Конфиденциальность связанных систем',
  SI: 'Целостность связанных систем',
  SA: 'Доступность связанных систем',
}
const cvssValues: Record<string, string> = {
  'AV:N': 'Сеть',
  'AV:A': 'Смежная сеть',
  'AV:L': 'Локально',
  'AV:P': 'Физически',
  'S:U': 'Без изменения',
  'S:C': 'Изменена',
  'UI:R': 'Требуется',
  'UI:P': 'Пассивное',
  'UI:A': 'Активное',
  'AT:P': 'Есть',
}
function cvss(text: string) {
  const v = text.trim()
  const score = v.startsWith('CVSS:4.0/')
    ? new CVSS40(v).Score()
    : v.startsWith('CVSS:3.1/')
      ? new CVSS31(v).BaseScore()
      : v.startsWith('CVSS:3.0/')
        ? new CVSS30(v).BaseScore()
        : NaN
  if (!Number.isFinite(score)) throw Error('Укажите вектор CVSS 3.0, 3.1 или 4.0')
  return {
    summary:
      v.split('/')[0] + ' · ' + (v.startsWith('CVSS:3') ? 'базовый балл ' : 'балл ') + score.toFixed(1),
    rows: v
      .split('/')
      .slice(1)
      .map((pair) => {
        const [key, value] = pair.split(':')
        return {
          Метрика: key,
          Описание: cvssLabels[key] || 'Дополнительная метрика',
          Значение: value,
          Смысл:
            cvssValues[pair] ??
            ({ N: 'Нет', H: 'Высокий', L: 'Низкий', X: 'Не задано' } as Record<string, string>)[value] ??
            value,
        }
      }),
  }
}

const fromMail = async (f: Artifact) => {
  const m = await parseMail(f.bytes.slice().buffer, /\.msg$/i.test(f.name))
  const date = new Date(m.fields.Дата)
  const time =
    Number.isFinite(date.getTime()) && /(Z|[+-]\d\d:?\d\d|GMT)$/i.test(m.fields.Дата)
      ? date.toISOString()
      : m.fields.Дата
  const rows: Row[] = [
    { Источник: f.name, Время: time, Событие: 'Письмо', Сообщение: m.fields.Тема, От: m.fields.From },
  ]
  for (const [i, header] of m.route.entries()) {
    const raw = header.split(';').at(-1)?.trim() || ''
    rows.push({
      Источник: f.name,
      Событие: 'Received · ' + (i + 1),
      Время: raw && /[+-]\d{4}$/.test(raw) && !isNaN(Date.parse(raw)) ? new Date(raw).toISOString() : raw,
      Сообщение: header,
    })
  }
  for (const v of m.auth) rows.push({ Источник: f.name, Событие: 'Результаты из заголовков', Сообщение: v })
  for (const i of m.indicators) rows.push({ Источник: f.name, Событие: i.type, Значение: i.value })
  return { rows, notes: m.warnings }
}

export const investigations: Utility[] = [
  {
    id: 'bulletin',
    title: 'Анализ бюллетеня',
    hint: 'Вставьте текст или загрузите TXT, DOCX, EML, MSG. Проверьте найденные фрагменты перед внутренним поиском.',
    multiple: true,
    example: 'Продукт Example 1.2 до 1.3\nCVE-2025-12345\nРекомендация — обновить приложение.\nT1059.001',
    run: async (files) => ({
      rows: (await Promise.all(files.map(async (f) => bulletin(await article(f), f.name)))).flat(),
      notes: ['Версии и рекомендации выделены по тексту. Подтвердите применимость у производителя.'],
    }),
  },
  {
    id: 'cve-list',
    title: 'Список CVE',
    hint: 'Вставьте номера через пробел, запятую или с новой строки. Внутренний поиск запускается отдельно.',
    example: 'CVE-2025-12345, CVE-2024-1234',
    run: ([f]) => {
      const ids = [
        ...new Set(
          f.text
            .trim()
            .toUpperCase()
            .split(/[,;\s]+/),
        ),
      ]
      const bad = ids.findIndex((s) => !/^CVE-\d{4}-\d{4,19}$/.test(s))
      if (bad >= 0) throw Error('Проверьте CVE под номером ' + (bad + 1))
      return { rows: ids.map((Значение) => ({ Тип: 'CVE', Значение, Источник: f.name })) }
    },
  },
  {
    id: 'cvss',
    title: 'Калькулятор CVSS',
    hint: 'Вектор CVSS 3.0, 3.1 или 4.0',
    example: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
    run: ([f]) => cvss(f.text),
  },
  {
    id: 'sbom',
    title: 'Состав ПО · SBOM',
    hint: 'CycloneDX или SPDX в JSON. Введите один документ или сравните два файла A и B.',
    multiple: true,
    example: '{"components":[{"name":"library","version":"1.0"}]}',
    run: (fs) => {
      if (fs.length > 2) throw Error('Выберите один или два SBOM')
      const [a, b] = fs.map((f) => parseFeed(f.text, f.name))
      return {
        rows: b ? inventoryDiff(a, b) : a,
        summary: b ? 'Изменения от ' + fs[0].name + ' к ' + fs[1].name : fs[0].name,
      }
    },
  },
  {
    id: 'scanner',
    title: 'Отчёты сканеров',
    hint: 'Trivy JSON, Nessus XML или OpenVAS XML',
    multiple: true,
    run: (fs) => ({ rows: fs.flatMap((f) => parseFeed(f.text, f.name)) }),
  },
  {
    id: 'sigma',
    title: 'Проверка Sigma',
    hint: 'Правило в YAML. Проверка структуры, ссылок на условия и источника событий.',
    example:
      'title: Login\ndetection:\n  selection:\n    EventID: 4624\n  condition: selection\nlogsource:\n  product: windows\n  service: security',
    run: ([f]) => {
      const doc = parseDocument(f.text)
      if (doc.errors.length) throw doc.errors[0]
      const data = doc.toJS({ maxAliasCount: 0 })
      if (!data?.title || !data.logsource || !data.detection?.condition)
        throw Error('Требуются title, logsource и detection.condition')
      const keys = Object.keys(data.detection).filter((k) => k !== 'condition' && k !== 'timeframe')
      const conditions = [data.detection.condition].flat().join(' ')
      if (!keys.length) throw Error('Нет условий отбора')
      const missing = (conditions.match(/\b[a-zA-Z_]\w*\*?/g) || []).filter(
        (k) =>
          !['of', 'and', 'or', 'not', 'all', 'them'].includes(k) &&
          !keys.some((x) => (k.endsWith('*') ? x.startsWith(k.slice(0, -1)) : k === x)),
      )
      return {
        summary: data.title + ' · ' + Object.values(data.logsource).join(' / '),
        rows: keys.map((k) => ({ Выборка: k, Поля: JSON.stringify(data.detection[k]), Условие: conditions })),
        notes: missing.map((k) => 'Проверьте ссылку на выборку ' + k),
      }
    },
  },
  {
    id: 'win-correlation',
    title: 'Объединение EVTX',
    hint: 'Загрузите журналы EVTX, XML, JSON или JSONL. Для сопоставления используйте фильтр по хосту, сеансу, PID и времени.',
    multiple: true,
    run: async (fs) => {
      const rows: Row[] = [],
        notes: string[] = []
      for (const f of fs) {
        const data = isEvtx(f.bytes)
          ? await readEvtx({ file: new Blob([f.bytes.slice().buffer]) }, () => {})
          : { rows: parseEvents(f.text), summary: null }
        const s = data.summary
        if (s && (s.broken || s.skipped || s.dirty || s.truncated || s.next || s.badHeader))
          notes.push(
            f.name + ' · журнал неполный или повреждён. Пропущено ' + s.skipped + ', повреждено ' + s.broken,
          )
        for (const e of data.rows) {
          const values = e.correlation
          const sid = values.TargetLogonId || values.SubjectLogonId || ''
          rows.push({
            Время: e.utc || e.time,
            Хост: e.computer,
            Код: e.id,
            Событие: e.title,
            Пользователь: e.target || e.actor,
            Сеанс: sid,
            PID: values.NewProcessId || values.ProcessId || '',
            IP: e.ip,
            Источник: f.name,
            Запись: String(e.index + 1),
            Поставщик: e.provider,
            Сообщение: eventSummary(e),
          })
        }
      }
      rows.sort((a, b) => a.Время.localeCompare(b.Время))
      const last = new Map<string, Row>()
      for (const row of rows) {
        const session = row.Сеанс
        if (!row.Хост || !session || session === '0x0' || !row.Время.endsWith('Z')) continue
        const key = row.Хост.toLowerCase() + '|' + session
        const previous = last.get(key)
        const gap = previous ? Date.parse(row.Время) - Date.parse(previous.Время) : NaN
        if (previous && gap >= 0 && gap <= 3600000 && row.Код !== '4624') {
          row['Связано с'] =
            previous.Источник +
            ' · ' +
            previous.Запись +
            ' · хост и сеанс, интервал ' +
            Math.round(gap / 1000) +
            ' с'
        }
        if (['4634', '4647'].includes(row.Код)) last.delete(key)
        else last.set(key, row)
      }
      return {
        rows,
        notes: [...notes, 'Совпадение PID или сеанса требует проверки времени и перезагрузок хоста.'],
      }
    },
  },
  {
    id: 'mail-route',
    title: 'Путь письма',
    hint: 'EML или MSG. Цепочка Received от раннего к позднему, результаты аутентификации и индикаторы.',
    binary: true,
    run: ([f]) => fromMail(f),
  },
  {
    id: 'url-tree',
    title: 'Цепочка URL',
    hint: 'Вложенные ссылки и параметры отслеживания. Ссылки не открываются.',
    example: 'https://example.org/?utm_medium=email&next=https%3A%2F%2Fexample.com',
    run: ([f]) => {
      const rows: Row[] = []
      function visit(u: ReturnType<typeof inspectUrl>, depth: number) {
        rows.push({
          Уровень: String(depth),
          Домен: u.host,
          Unicode: u.unicode,
          Путь: u.path,
          Замечания: u.warnings.join(', '),
        })
        for (const p of u.params) {
          rows.push({
            Уровень: String(depth),
            Параметр: p.key,
            Значение: /token|key|pass|session|code|secret/i.test(p.key)
              ? 'Скрыто'
              : p.nested
                ? 'Вложенный URL'
                : p.value,
            Замечания: /^(?:utm_|gclid|fbclid|yclid|msclkid)/i.test(p.key) ? 'Отслеживание' : '',
          })
          if (p.nested) visit(p.nested, depth + 1)
        }
      }
      visit(inspectUrl(f.text.trim()), 0)
      return { rows }
    },
  },
  {
    id: 'logs-extra',
    title: 'CEF и LEEF',
    hint: 'Журнал CEF, LEEF, Syslog или key=value. Сводка и поиск по строкам.',
    example: 'CEF:0|Vendor|Device|1|10|Alarm|3|src=192.0.2.1',
    run: (fs) => ({
      rows: fs.flatMap((f) => normalizeLogs(f.text).map((r) => ({ ...r, Источник: f.name }))),
    }),
  },
]
