import assert from 'node:assert/strict'
import { test } from 'node:test'
import type { AttackMatrix, AttackMatrixCell, LayerMeta } from '../api/types.ts'
import { matrixView, reportDetails, reportTotals, type MatrixFilters } from './matrixView.ts'
import { navigatorLayer, reportCsv } from './matrixExport.ts'

function layer(id: string, kind: LayerMeta['kind']): LayerMeta {
  return { id, title: id, kind, available: true, note: null, unit: ['ед.', 'ед.', 'ед.'] }
}
function cell(id: string, marks: AttackMatrixCell['layers'], world = false): AttackMatrixCell {
  return { technique_id: id, name: id, name_ru: null, subtechnique_count: 0, level: 0, actor_groups: Number(world),
    campaigns: 0, sightings: 0, ru: null, layers: marks, covered: true, gap: false }
}
const confirmed = { count: 1, status: 'confirmed' } as const, suggested = { count: 1, status: 'suggested' } as const
const ad = { count: 4, status: null }
const both = cell('T1001', { siem: suggested, hunt: confirmed }, true)
const review = cell('T1002', { siem: suggested, ad })
const unmarked = { ...cell('T1003', { ad }), name_ru: '=опасно;"А"\nстрока' }
function column(shortname: string, techniques: AttackMatrixCell[]) {
  return { shortname, name: shortname, techniques, observable: true, blind: false, covered: 1, gaps: 0 }
}
const data: AttackMatrix = { attack_version: '19.1', sightings_window: null, ru_source: null,
  layers: [layer('siem', 'coverage'), layer('hunt', 'coverage'), layer('ad', 'exposure')],
  tactics: [column('execution', [both, review, unmarked]), column('impact', [both]), column('discovery', [unmarked])] }
const filters: MatrixFilters = { enabled: {}, coverage: null, exposed: false, gaps: false, ru: false, world: false, overlay: false }
test('counts distinct visible techniques and gives confirmation precedence only for selected layers', () => {
  const view = matrixView(data, filters)
  assert.deepEqual(reportTotals(view), { confirmed: 1, suggested: 1, uncovered: 1, unknown: 0, gaps: 1 })
  assert.deepEqual(view.columns.map(c => c.state), ['Частично закрыта', 'Закрыта', 'Без покрытия'])
  const suggestedOnly = matrixView(data, { ...filters, enabled: { hunt: false }, coverage: 'suggested' })
  assert.deepEqual(suggestedOnly.visible.map(r => r.cell.technique_id), ['T1001', 'T1002'])
  assert.equal(suggestedOnly.columns[0].state, 'Требует подтверждения')
  const gaps = matrixView(data, { ...filters, gaps: true })
  assert.equal(gaps.visible.length, 1)
  assert.equal(gaps.columns[0].state, 'Частично закрыта')
  assert.equal(reportDetails(gaps).length, 2)
})
test('disabled coverage, unavailable layers, inapplicable filters and empty selections', () => {
  const d = { ...data, layers: data.layers.map(l => ({ ...l, available: l.id === 'ad' })) }
  const off = matrixView(d, { ...filters, coverage: 'uncovered', gaps: true, enabled: { siem: true } })
  assert.equal(off.coverageOn, false)
  assert.equal(reportTotals(off).unknown, 3)
  assert.equal(reportDetails(off).length, 0)
  assert.equal(off.columns[0].state, 'Покрытие не оценено')
  const empty = matrixView(data, { ...filters, overlay: true, ru: true, world: true })
  assert.equal(empty.visible.length, 0)
  assert(navigatorLayer(empty).techniques.every(t => !t.enabled))
  assert(reportCsv(empty, 'date').includes('Пустая выборка'))
})
test('Navigator and report exports match filtered tactic pairs and retain actionable status and safe CSV text', () => {
  const view = matrixView(data, { ...filters, coverage: 'uncovered', exposed: true })
  const json = navigatorLayer(view)
  assert.equal(json.domain, 'enterprise-attack')
  assert.equal(json.versions.layer, '4.5')
  assert.equal(json.versions.attack, '19')
  assert(json.hideDisabled)
  assert.deepEqual(json.techniques.filter(t => t.enabled).map(t => [t.techniqueID,t.tactic]),
    [['T1003','execution'],['T1003','discovery']])
  const csv = reportCsv(view, 'date')
  assert(csv.startsWith('\uFEFF') && csv.includes('"\'=опасно;""А""\nстрока"'))
  assert(!csv.includes('T1002') && csv.includes('Частично закрыта') && csv.includes('ad (4)'))
})
