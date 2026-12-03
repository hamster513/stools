import { tacticLabel, type AttackMatrix, type AttackMatrixCell } from '../api/types.ts'

export type Coverage = 'confirmed' | 'suggested' | 'uncovered' | 'unknown'
export const coverageLabels: Record<Coverage, string> = {
  confirmed: 'Закрыта', suggested: 'Требует подтверждения', uncovered: 'Без покрытия', unknown: 'Покрытие не оценено',
}
export const coverageColors: Record<Coverage, string> = {
  confirmed: '#2c936f', suggested: '#d99b37', uncovered: '#c95d59', unknown: '#8795a5',
}

export interface MatrixFilters {
  enabled: Record<string, boolean>
  coverage: Coverage | null
  exposed: boolean
  gaps: boolean
  ru: boolean
  world: boolean
  overlay: boolean
}

export function matrixView(data: AttackMatrix, filters: MatrixFilters) {
  const active = data.layers.filter(layer => layer.available && (filters.enabled[layer.id] ?? true))
  const coverage = active.filter(l => l.kind === 'coverage')
  const exposure = active.filter(l => l.kind === 'exposure')
  const coverageOn = coverage.length > 0
  const filterLabels = [
    coverageOn && filters.coverage ? coverageLabels[filters.coverage] : '',
    filters.exposed ? 'С экспозицией' : '',
    coverageOn && filters.gaps ? 'Только разрывы' : '',
    filters.overlay && filters.ru ? 'Только РФ' : '',
    filters.overlay && filters.world ? 'Только WW' : '',
  ].filter(Boolean)
  const assess = (cell: AttackMatrixCell) => {
    const statuses = coverage.map(l => cell.layers[l.id]?.status)
    let status: Coverage = 'unknown'
    if (coverageOn) {
      if (statuses.includes('confirmed')) status = 'confirmed'
      else if (statuses.includes('suggested')) status = 'suggested'
      else status = 'uncovered'
    }
    const sources = exposure.filter(l => (cell.layers[l.id]?.count ?? 0) > 0)
    const exposed = sources.length > 0
    const gap = status === 'uncovered' && exposed
    const visible = (!coverageOn || !filters.coverage || status === filters.coverage)
      && (!filters.exposed || exposed) && (!coverageOn || !filters.gaps || gap)
      && (!filters.overlay || !filters.ru || cell.ru !== null)
      && (!filters.overlay || !filters.world || cell.actor_groups > 0 || cell.campaigns > 0)
    return { cell, status, sources, exposed, gap, visible }
  }
  const byId = new Map<string, ReturnType<typeof assess>>()
  const columns = data.tactics.map(tactic => {
    const all = tactic.techniques.map(cell => {
      let row = byId.get(cell.technique_id)
      if (!row) {
        row = assess(cell)
        byId.set(cell.technique_id, row)
      }
      return row
    })
    const confirmed = all.filter(row => row.status === 'confirmed').length
    const suggested = all.filter(row => row.status === 'suggested').length
    const gaps = all.filter(row => row.gap).length
    const state = !all.length ? 'Нет техник' : !coverageOn ? 'Покрытие не оценено'
      : confirmed === all.length ? 'Закрыта' : confirmed > 0 ? 'Частично закрыта'
      : suggested > 0 ? 'Требует подтверждения' : 'Без покрытия'
    return { tactic, name: tacticLabel(tactic.shortname), all, visible: all.filter(row => row.visible), confirmed, suggested, gaps, state }
  })
  const unique = [...byId.values()]
  const visible = unique.filter(row => row.visible)
  return { version: data.attack_version, active, exposure, coverageOn, columns, unique, visible, filterLabels, overlay: filters.overlay }
}
export type MatrixView = ReturnType<typeof matrixView>
export type MatrixRow = MatrixView['unique'][number]

export const selectionText = (view: MatrixView) => view.filterLabels.join(' · ') || 'Все техники'
export const layerText = (view: MatrixView) => view.active.map(l => l.title).join(', ') || 'Слои выключены'
export const exposureText = (row: MatrixRow) => row.sources.map(l => `${l.title} (${row.cell.layers[l.id]!.count})`).join(', ')
export const techniqueName = (row: MatrixRow) => row.cell.name_ru || row.cell.name

export function reportTotals(view: MatrixView) {
  const totals = { confirmed: 0, suggested: 0, uncovered: 0, unknown: 0, gaps: 0 }
  for (const row of view.visible) {
    totals[row.status]++
    if (row.gap) totals.gaps++
  }
  return totals
}

export function reportDetails(view: MatrixView) {
  return view.columns.flatMap(column => column.visible
    .filter(row => row.status === 'uncovered' || row.status === 'suggested')
    .sort((a, b) => Number(b.gap) - Number(a.gap) || a.cell.technique_id.localeCompare(b.cell.technique_id))
    .map(row => ({ column, row })))
}
