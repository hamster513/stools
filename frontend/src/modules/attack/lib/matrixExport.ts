import {
  coverageColors, coverageLabels, exposureText, layerText, reportDetails, selectionText, techniqueName,
  type Coverage, type MatrixView,
} from './matrixView.ts'

const prevalenceColors = ['#d6dbe2', '#f0d7dc', '#e7b5bf', '#da8b9b', '#c5667d']

export function navigatorLayer(view: MatrixView) {
  // Navigator enables unspecified techniques by default. Explicitly disable the excluded parent/tactic pairs.
  const techniques = view.columns.flatMap(({ tactic, all }) => all.map(row => {
    const cell = row.cell
    const base = { techniqueID: cell.technique_id, tactic: tactic.shortname, enabled: row.visible }
    if (!row.visible) return base
    const metadata = [{ name: 'Покрытие', value: coverageLabels[row.status] }]
    if (row.sources.length) metadata.push({ name: 'Экспозиция', value: exposureText(row) })
    if (row.gap) metadata.push({ name: 'Разрыв', value: 'Есть экспозиция без покрытия' })
    if (view.overlay) metadata.push({ name: 'Мировая распространённость', value: `${cell.level}/4` },
      { name: 'Группировки РФ', value: cell.ru ? String(cell.ru.actors) : 'Нет сведений' })
    const color = view.overlay && cell.level > 0 && (row.status === 'uncovered' || row.status === 'unknown')
      ? prevalenceColors[cell.level] : coverageColors[row.status]
    return { ...base, color, comment: techniqueName(row), metadata, showSubtechniques: false }
  }))
  const major = view.version.match(/\d+/)?.[0]
  return {
    name: `STools · Матрица ATT&CK ${view.version}`, domain: 'enterprise-attack',
    versions: { layer: '4.5', navigator: '4.9.0', ...(major ? { attack: major } : {}) },
    description: selectionText(view), hideDisabled: true,
    layout: { layout: 'side', showID: true, showName: true, expandedSubtechniques: 'none' },
    selectTechniquesAcrossTactics: false, metadata: [
      { name: 'Версия ATT&CK', value: view.version }, { name: 'Слои', value: layerText(view) },
      { name: 'Фильтры', value: selectionText(view) },
    ],
    legendItems: [
      ...Object.entries(coverageLabels).map(([key, label]) => ({ label, color: coverageColors[key as Coverage] })),
      ...(view.overlay ? prevalenceColors.slice(1).map((color, i) => ({ color, label: `Распространённость ${i + 1}/4` })) : []),
    ],
    techniques,
  }
}

function csvCell(value: string | number) {
  let text = String(value)
  if (/^[\t\r\n]|^\s*[=+@-]/.test(text)) text = "'" + text
  return '"' + text.replaceAll('"', '""') + '"'
}

export function reportCsv(view: MatrixView, date: string) {
  const header = ['Тип строки', 'Тактика', 'Статус тактики', 'Техник в тактике', 'Закрыто в тактике',
    'Требуют подтверждения в тактике', 'Техник по фильтрам', 'ID техники', 'Техника', 'Статус техники',
    'Экспозиция', 'Разрыв', 'Версия ATT&CK', 'Слои', 'Фильтры', 'Дата отчёта']
  const context = [view.version, layerText(view), selectionText(view), date]
  const tacticData = (c: MatrixView['columns'][number]) => [c.name, c.state, c.all.length,
    view.coverageOn ? c.confirmed : '', view.coverageOn ? c.suggested : '', c.visible.length]
  const rows: (string | number)[][] = [header]
  for (const column of view.columns.filter(c => c.visible.length)) {
    rows.push(['Тактика', ...tacticData(column), '', '', '', '', '', ...context])
  }
  for (const { column, row } of reportDetails(view)) {
    rows.push(['Техника', ...tacticData(column), row.cell.technique_id, techniqueName(row),
      coverageLabels[row.status], exposureText(row), row.gap ? 'Да' : 'Нет', ...context])
  }
  if (rows.length === 1) rows.push(['Пустая выборка', '', '', '', '', '', 0, '', '', '', '', '', ...context])
  return '\uFEFF' + rows.map(row => row.map(csvCell).join(';')).join('\r\n') + '\r\n'
}
