import type { Row } from './workbench.ts'

const printable = [
  'UTC',
  'Время',
  'Источник',
  'Строка',
  'Запись',
  'Инструмент',
  'Хост',
  'IP',
  'Код',
  'Тип',
  'Событие',
  'Статус',
  'Совпадение',
  'Основание',
  'Дата',
  'Давность',
  'CVE',
  'Объект',
  'Уровень',
  'Количество',
  'Критичность',
  'Версия',
  'Компонент',
  'Пользователь',
  'Значение',
  'Производитель',
  'Сеанс',
  'PID',
  'Порт',
  'Служба',
  'Узел',
  'Протокол',
  'Результат',
  'Правило',
]
function safe(v: string) {
  return v
    .replace(/\b(?:https?|ftp):\/\/\S+/gi, '[ссылка]')
    .replace(
      /(?:password|passwd|secret|пароль|token|key|cookie|authorization|bearer)\s*[:= ]\s*.*/gi,
      '[скрыто]',
    )
    .slice(0, 300)
}
export function safeRows(rows: Row[]): Row[] {
  return rows.map((r) =>
    Object.fromEntries(
      printable
        .filter(
          (k) =>
            Object.hasOwn(r, k) &&
            r[k] &&
            (k !== 'Значение' || /^(?:CVE|ATT&CK|IPv4|IPv6|Домен|SHA-256)$/.test(r.Тип)),
        )
        .map((k) => [k, safe(r[k])]),
    ),
  )
}
export function caseReport(rows: Row[]) {
  const ids = new Set(rows.flatMap((r) => (r.CVE || r.Значение || '').match(/\bCVE-\d{4}-\d{4,}\b/gi) ?? []))
  const incomplete = rows.filter((r) =>
    /ошиб|старше|нет доступа|не опред|неизвест|часть|не распознан/i.test(
      [r.Статус, r.Давность, r.UTC].join(' '),
    ),
  )
  const count = (k: string) =>
    new Set(rows.filter((r) => r.Объект?.startsWith(k + '/')).map((r) => r.Объект)).size
  const stale = rows.filter((r) => r.Давность === 'Старше 30 дней').length
  const lines = [
    'STools · Материалы расследования',
    new Date().toISOString(),
    '',
    'Выбрано записей · ' + rows.length + '   CVE · ' + ids.size,
    'В выбранных результатах VM · хостов ' + count('vm_hosts') + ', записей образов ' + count('images'),
    'Ограничения по времени или полноте · ' + incomplete.length + '   Снимки старше 30 дней · ' + stale,
    'Количество учитывает только полученные строки. Отсутствие совпадений не доказывает отсутствие риска.',
    '',
    'Рекомендуемые проверки',
    ...(ids.size
      ? ['Сверьте затронутые версии с бюллетенем производителя и проверьте актуальность аудита.']
      : []),
    ...(incomplete.length
      ? ['Уточните даты, часовые пояса, доступность источников и пропущенные записи.']
      : []),
    'Сверьте ключевые события и их источники перед выводами.',
    '',
    'Наблюдения',
  ]
  safeRows(rows).forEach((r, i) => {
    lines.push(
      '',
      String(i + 1) +
        '. ' +
        Object.keys(r)
          .map((k) => k + ' — ' + r[k])
          .join(' · '),
    )
  })
  return lines.join('\n')
}
