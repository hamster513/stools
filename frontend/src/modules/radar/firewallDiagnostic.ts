export type Ref = { kind: string; id?: string; name?: string; value?: string; raw?: string; object_type?: string; type?: string }
export type Cell = { any: boolean | null; negated: boolean | null; items: Ref[]; complete?: boolean }
export type Ports = { any: boolean; ranges: [number, number][] }
export type PolicyObject = {
  id: string; type: string; name: string; value?: string; raw?: string; protocol?: string; complete?: boolean
  source_ports?: Ports; destination_ports?: Ports; members?: Ref[]; in_cycle?: boolean; incomplete_reasons?: string[]
}
export type Rule = {
  rule_id: string; policy_id: string; number?: string; name?: string; parent_rule_id?: string; target_policy_id?: string
  enabled: boolean | null; action: string; action_raw?: string; source: Cell; destination: Cell; service: Cell
  conditions?: { type: string; raw?: string[] }[]; incomplete_reasons?: string[]; complete?: boolean
}

const conditions = new Map([
  ['identity', 'Учётная запись'], ['ingress_interface', 'Входящий интерфейс'],
  ['egress_interface', 'Исходящий интерфейс'], ['application', 'Приложение'],
  ['time', 'Время действия'], ['other', 'NetTrace не уточнил тип условия'],
])
const limitations = new Map([
  ['rule_details_not_collected', 'Подробности правил отсутствуют. Повторите сбор менеджера Check Point и синхронизацию NetTrace.'],
  ['unsupported_condition', 'Есть условия, которые NetTrace не оценивает.'],
  ['unsupported_object', 'Есть неподдерживаемые объекты.'],
  ['unresolved_reference', 'Есть ссылки с неизвестным объектом.'],
  ['unknown_action', 'Действие правила не распознано.'],
  ['inline_layer_not_collected', 'Вложенный слой собран не полностью.'],
  ['duplicate_name', 'В каталоге есть объекты с одинаковыми именами.'],
])

export const limitationName = (code: string) => limitations.get(code) ?? 'Другое ограничение NetTrace.'
export const conditionName = (code: string) => conditions.get(code) ?? 'Неизвестный тип условия'

const types = new Set(['host', 'network', 'range', 'group', 'service', 'gateway', 'cluster', 'interface', 'dns', 'dynamic'])
const flag = (value?: boolean | null) => value === true ? 'да' : value === false ? 'нет' : 'неизвестно'

// Never serialise a rule or use names, IDs, raw values or unrecognised keys in a shareable report.
export function diagnostic(rule: Rule, catalog: Map<string, PolicyObject>) {
  const lines = ['Правило · включено ' + flag(rule.enabled) + ' · полное ' + flag(rule.complete)]
  const counters = new Map<string, number>()
  const count = (key: string) => counters.set(key, (counters.get(key) ?? 0) + 1)
  const code = (key: string) => count('ограничение ' + (limitations.has(key) ? key : 'прочее'))
  function flush() {
    for (const [label, total] of counters) lines.push('  ' + label + ' × ' + total)
    counters.clear()
  }
  rule.incomplete_reasons?.forEach(code)
  rule.conditions?.forEach(c => count('условие ' + (conditions.has(c.type) ? c.type : 'прочее')))
  flush()
  for (const [label, cell] of [['Источник', rule.source], ['Назначение', rule.destination], ['Сервис', rule.service]] as const) {
    lines.push(label + ' · любой ' + flag(cell?.any) + ' · отрицание ' + flag(cell?.negated) + ' · полнота ' + flag(cell?.complete))
    const seen = new Set<string>(), path = new Set<string>()
    let budget = 4096
    function visit(items: Ref[]) {
      for (const item of items) {
        if (--budget < 0) return
        const id = item.kind === 'ref' ? item.id : undefined
        const obj = id ? catalog.get(id) : undefined
        const type = obj?.type ?? item.object_type ?? item.type
        const category = type && types.has(type) ? type : 'прочее'
        if (!obj) {
          const state = item.kind === 'literal' ? 'значение' : item.kind === 'ref' ? 'нет объекта по ссылке'
            : item.kind === 'unsupported' ? 'не поддерживается' : item.kind === 'unresolved' ? 'ссылка не разрешена' : 'прочее'
          count(state + ' · ' + category)
          continue
        }
        count('ссылка найдена · ' + category)
        if (obj.in_cycle || path.has(obj.id)) { count('цикл'); continue }
        if (seen.has(obj.id)) continue
        if (path.size >= 48) { count('предел глубины'); continue }
        seen.add(obj.id)
        if (obj.complete === false) count('неполный объект')
        if (obj.source_ports?.any === false) count('ограничение исходного порта')
        obj.incomplete_reasons?.forEach(code)
        path.add(obj.id)
        if (obj.members) visit(obj.members)
        path.delete(obj.id)
      }
    }
    visit(cell?.items ?? [])
    if (budget < 0) count('достигнут предел обхода')
    flush()
  }
  return lines.join('\n')
}
