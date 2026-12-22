import type { Row } from './workbench.ts'
import { extract } from './indicators.ts'
import { SaxesParser } from 'saxes'
import { parseLogs } from './logs.ts'

export function timeline(rows: Row[]) {
  return rows
    .map((r) => {
      const values = [
        ...new Set([r.Время, r.timestamp, r.time, r.date, r.UTC].map((v) => v?.trim()).filter(Boolean)),
      ]
      const times = [
        ...new Set(
          values
            .filter((v) => /[T ]\d\d:\d\d.*(?:Z|[+-]\d\d:?\d\d)$/i.test(v))
            .map((v) => Date.parse(v))
            .filter(Number.isFinite),
        ),
      ]
      const conflict = times.length > 1
      return {
        ...r,
        Время: values[0] || '',
        ...(conflict ? { 'Конфликт времени': values.join(' · ') } : {}),
        UTC: times.length === 1 ? new Date(times[0]).toISOString() : 'Не определено',
      }
    })
    .sort((a, b) => (a.UTC === b.UTC ? 0 : a.UTC < b.UTC ? -1 : 1))
}
export function bulletin(text: string, name: string) {
  const rows: Row[] = []
  text.split(/\r?\n/).forEach((line, i) => {
    if (rows.length >= 10000) throw Error('Разделите документ на части до 10 000 находок.')
    const add = (type: string, value: string) =>
      rows.push({
        Тип: type,
        Значение: value,
        Источник: name,
        Строка: String(i + 1),
        Фрагмент: line.slice(0, 512),
      })
    for (const item of extract(line)) add(item.type, item.value)
    if (/обнови|рекоменду|устранени|remediat|upgrade |patch |mitigat/i.test(line))
      add('Рекомендация', line.trim().slice(0, 512))
    if (/(?:продукт|затронут|affected|vendor|version|версии?|^ПО\b)/iu.test(line))
      add('Продукт и версия', line.trim().slice(0, 512))
    for (const m of line.matchAll(
      /([\p{L}][\p{L}\d._-]{1,60})\s+((?:(?:до|от|before|through|[<>]=?|v)\s*)?\d+(?:\.\d+){1,5}(?:\s*[-–]\s*\d+(?:\.\d+){1,5})?)/giu,
    ))
      if (!/^(?:до|от|before|through|версия|version)$/iu.test(m[1])) add('Версия', m[0])
  })
  return rows
}
type Data = Record<string, unknown>
const objects = (v: unknown): Data[] => (Array.isArray(v) ? v.filter((x) => x && typeof x === 'object') : [])
export function parseFeed(text: string, name: string): Row[] {
  const out: Row[] = []
  if (text.trimStart().startsWith('<')) {
    const parser = new SaxesParser()
    let row: Row | undefined,
      host = '',
      key = '',
      buf = ''
    parser.on('doctype', () => {
      throw Error('DTD запрещён')
    })
    parser.on('opentag', (n) => {
      if (n.name === 'ReportHost') host = n.attributes.name || ''
      if (n.name === 'ReportItem' || n.name === 'result') {
        row = {
          Источник: name,
          Хост: host,
          Название: n.attributes.pluginName || '',
          ID: n.attributes.pluginID || n.attributes.id || '',
          Порт: n.attributes.port || '',
          Критичность: n.attributes.severity || '',
        }
      }
      if (row && n.name === 'ref' && n.attributes.type === 'cve')
        row.CVE = [row.CVE, n.attributes.id].filter(Boolean).join(', ')
      key = n.name
      buf = ''
    })
    parser.on('text', (t) => {
      buf += t
    })
    parser.on('closetag', (n) => {
      if (!row) return
      if (n.name === 'ReportItem' || n.name === 'result') {
        out.push(row)
        row = undefined
        return
      }
      const field: Record<string, string> = {
        host: 'Хост',
        port: 'Порт',
        name: 'Название',
        severity: 'Критичность',
        solution: 'Решение',
        cve: 'CVE',
      }
      if (n.name === key && Object.hasOwn(field, key) && buf.trim())
        row[field[key]] = [row[field[key]], buf.trim()].filter(Boolean).join(', ')
    })
    parser.write(text).close()
    if (!out.length) throw Error('Нет результатов Nessus или OpenVAS')
    return out
  }
  const root = JSON.parse(text)
  if (!root || ![root.packages, root.components, root.Results].some(Array.isArray))
    throw Error('Ожидается CycloneDX, SPDX или Trivy JSON.')
  const visit = (v: unknown, level = 0) => {
    if (level > 48) throw Error('Слишком много уровней вложенности')
    for (const c of objects(v)) {
      const purl = String(
        c.purl ?? objects(c.externalRefs).find((r) => r.referenceType === 'purl')?.referenceLocator ?? '',
      )
      out.push({
        Источник: name,
        Компонент: [c.group, c.name].filter(Boolean).join('/'),
        Версия: String(c.version ?? c.versionInfo ?? ''),
        PURL: purl,
        ID: String(c.SPDXID ?? c['bom-ref'] ?? ''),
        Лицензия: String(c.licenseConcluded ?? ''),
      })
      visit(c.components, level + 1)
    }
  }
  visit(root.components ?? root.packages)
  for (const target of objects(root.Results))
    for (const v of objects(target.Vulnerabilities))
      out.push({
        Источник: name,
        Образ: String(target.Target ?? ''),
        Компонент: String(v.PkgName ?? ''),
        Версия: String(v.InstalledVersion ?? ''),
        CVE: String(v.VulnerabilityID ?? ''),
        Критичность: String(v.Severity ?? ''),
        Исправлено: String(v.FixedVersion ?? ''),
      })
  return out
}
export function inventoryDiff(a: Row[], b: Row[]) {
  const index = (rows: Row[]) => {
    const map = new Map<string, Set<string>>()
    for (const r of rows) {
      const id = r.PURL?.replace(/@[^/?#]+(?=[?#]|$)/, '') || r.Компонент
      if (!id) throw Error('Нужны компоненты с названием или PURL')
      if (!map.has(id)) map.set(id, new Set())
      map.get(id)!.add(r.Версия || 'без версии')
    }
    return map
  }
  const x = index(a),
    y = index(b)
  return [...new Set([...x.keys(), ...y.keys()])].flatMap((id) => {
    const A = [...(x.get(id) ?? [])].sort().join(', '),
      B = [...(y.get(id) ?? [])].sort().join(', ')
    return A === B ? [] : [{ Компонент: id, Изменение: !A ? 'Добавлен' : !B ? 'Удалён' : 'Версия', A, B }]
  })
}
export function normalizeLogs(text: string): Row[] {
  return text.split(/\r?\n/).map((line, i): Row => {
    const base = { Строка: String(i + 1), Сообщение: line }
    const m = /(CEF|LEEF):([\d.]+)\|/.exec(line)
    if (m) {
      const fields = line.slice(m.index + m[0].length).split(/(?<!\\)\|/)
      const n = m[1] === 'CEF' ? 6 : m[2].startsWith('2') ? 5 : 4
      if (fields.length > n) {
        const more = fields.slice(n).join('|')
        const pairs = Array.from(more.matchAll(/(?:^|\s)([\w.-]+)=(.*?)(?=\s+[\w.-]+=|$)/g), (p) => [
          'ext.' + p[1],
          p[2],
        ])
        return {
          Формат: m[1],
          ...base,
          Производитель: fields[0],
          Продукт: fields[1],
          Код: fields[3],
          Событие: m[1] === 'CEF' ? fields[4] : '',
          Уровень: m[1] === 'CEF' ? fields[5] : '',
          ...Object.fromEntries(pairs),
        }
      }
    }
    if (line.trim()) {
      try {
        const entry = parseLogs(line, 'auto', ',').entries[0]
        if (entry && entry.kind !== 'unknown')
          return {
            Формат: entry.kind,
            ...base,
            ...Object.fromEntries(Object.entries(entry.values).map(([k, v]) => [k, String(v)])),
          }
      } catch {
        /* исходная строка остаётся доступной */
      }
    }
    return { Формат: 'Не распознано', ...base }
  })
}
