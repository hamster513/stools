import pdfMake from 'pdfmake/build/pdfmake'
import fonts from 'pdfmake/build/vfs_fonts'
import type { Content, TableCell, TDocumentDefinitions } from 'pdfmake/interfaces'
import {
  coverageLabels, exposureText, layerText, reportDetails, reportTotals, selectionText, techniqueName, type MatrixView,
} from './matrixView'

pdfMake.addVirtualFileSystem(fonts)
const ink = '#172d44', muted = '#4c6072', rule = '#d7e0e6'
const tableLayout = {
  hLineWidth: () => 0.5, vLineWidth: () => 0, hLineColor: () => rule,
  paddingLeft: () => 6, paddingRight: () => 6, paddingTop: () => 4, paddingBottom: () => 4,
}
function headers(labels: string[]): TableCell[] {
  return labels.map(text => ({ text, bold: true, fontSize: 8, color: '#ffffff', fillColor: ink }))
}
export async function saveReportPdf(view: MatrixView, date: string, filename: string) {
  const totals = reportTotals(view)
  const columns = view.columns.filter(c => c.visible.length)
  const details = reportDetails(view)
  const stats: [string, string | number, string][] = [
    ['Техник в выборке', view.visible.length, ink],
    ['Закрыты', totals.confirmed, '#197454'],
    ['Требуют подтверждения', totals.suggested, '#8a5614'],
    ['Без покрытия', totals.uncovered, '#a33c35'],
  ]
  const content: Content[] = [
    { text: 'STools   /   Enterprise ATT&CK ' + view.version, color: '#126b71', bold: true, fontSize: 10 },
    { text: 'Отчёт о покрытии ATT&CK', fontSize: 26, bold: true, margin: [0, 9, 0, 5] },
    { text: date, color: muted, margin: [0, 0, 0, 12] },
    { text: [{ text: 'Слои   ', bold: true }, layerText(view)] },
    { text: [{ text: 'Выборка   ', bold: true }, selectionText(view)], margin: [0, 4, 0, 12] },
    { table: { widths: ['*', '*', '*', '*'], body: [stats.map(([label, count, color], i) => ({
      stack: [{ text: i && !view.coverageOn ? '—' : String(count), bold: true, fontSize: 21, color },
        { text: label, color: muted, fontSize: 8 }], fillColor: '#f0f5f7', margin: [2, 4, 0, 4],
    }))] }, layout: tableLayout },
  ]
  if (!view.coverageOn) content.push({ text: 'Оценка покрытия недоступна для выбранных слоёв.', margin: [0, 10, 0, 0] })
  if (!columns.length) content.push({ text: 'По выбранным фильтрам техник нет.', margin: [0, 14, 0, 0] })
  else {
    content.push({ text: 'Покрытие тактик', style: 'heading' },
      { text: 'Статус вычислен по всем техникам тактики. Последний столбец учитывает фильтры.', style: 'caption' },
      { table: { headerRows: 1, keepWithHeaderRows: 1, dontBreakRows: true, widths: ['*', 124, 77, 58],
        body: [headers(['Тактика', 'Статус', 'Подтверждено', 'В выборке']),
          ...columns.map(c => [c.name, c.state, view.coverageOn ? `${c.confirmed} / ${c.all.length}` : '—', String(c.visible.length)])] }, layout: tableLayout })
    if (details.length) {
      content.push({ text: 'Техники для разбора', style: 'heading', pageBreak: 'before' },
        { text: `Без покрытия и с экспозицией — ${totals.gaps} уникальных техник. Техника может относиться к нескольким тактикам.`, style: 'caption' },
        { table: { headerRows: 1, keepWithHeaderRows: 1, dontBreakRows: true, widths: [78, 42, '*', 79, 74],
          body: [headers(['Тактика', 'ID', 'Техника', 'Статус', 'Экспозиция']),
            ...details.map(({ column, row }) => [column.name, { text: row.cell.technique_id, bold: true }, techniqueName(row),
              coverageLabels[row.status], exposureText(row) || '—'])] }, layout: tableLayout })
    } else if (view.coverageOn) content.push({ text: 'В выборке нет техник без покрытия или с ожидающей подтверждения привязкой.', style: 'caption' })
  }
  const doc: TDocumentDefinitions = {
    info: { title: 'Отчёт о покрытии MITRE ATT&CK', author: 'STools' },
    pageSize: 'A4', pageMargins: [36, 34, 36, 40], defaultStyle: { font: 'Roboto', fontSize: 9, color: ink },
    styles: { heading: { fontSize: 16, bold: true, margin: [0, 15, 0, 4] }, caption: { color: muted, fontSize: 9, margin: [0, 3, 0, 9] } },
    content, footer: (page, pages) => ({ margin: [36, 9, 36, 0], fontSize: 8, color: muted,
      columns: [{ text: 'STools  /  Покрытие ATT&CK' }, { text: `${page} / ${pages}`, alignment: 'right' }] }),
  }
  await pdfMake.createPdf(doc).download(filename)
}
