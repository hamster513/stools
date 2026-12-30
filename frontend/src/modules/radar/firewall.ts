export const accessLabels = {
  all: 'Разрешено всем внешним источникам',
  subset: 'Частичный доступ',
  blocked: 'Запрещено по политике',
  unknown: 'Недостаточно данных',
} as const

export type FirewallStatus = keyof typeof accessLabels

export const ingressLabels = {
  explicit: 'Вход указан в NAT',
  inferred: 'Вход определён по подсети',
  ambiguous: 'Несколько возможных входов',
  unknown: 'Входящий интерфейс не определён',
} as const

export interface FirewallSegment {
  protocol: string
  ports: string
  status: FirewallStatus
  sources: string[]
  exclusions: string[]
  uncertain_sources?: string[]
  uncertain_exclusions?: string[]
  rules?: { rule_id: string; layer: string; number: string; name: string; action?: string }[]
  rule_ids: string[]
  reasons: string[]
}

export interface FirewallAccess {
  analysis_version?: number
  status: FirewallStatus
  package?: string
  collected_at?: string
  snapshot_id?: string
  snapshot?: { id?: string; collected_at?: string }
  policy_source?: { name?: string }
  reason: string
  ingress_status?: keyof typeof ingressLabels
  interfaces?: string[]
  segments: FirewallSegment[]
}

export function firewallRulesUrl(device: number, ruleId?: string) {
  return '/radar/nettrace/firewall/' + device + (ruleId ? '?rule_id=' + encodeURIComponent(ruleId) : '')
}

export const actionNames: Record<string, string> = {
  allow: 'Разрешить', deny: 'Запретить', reject: 'Отклонить', jump: 'Перейти в слой', unknown: 'Не определено',
}

const legacyCodes = new Map([
  ['unsupported_condition', 'условие не поддерживается'], ['unsupported_object', 'тип объекта не поддерживается'],
  ['unresolved_reference', 'ссылка не разрешена'], ['unknown_action', 'действие не определено'],
  ['inline_layer_not_collected', 'нет вложенного слоя'], ['other', 'тип условия не уточнён'],
  ['ingress_interface', 'входящий интерфейс'], ['egress_interface', 'исходящий интерфейс'],
  ['platform_default', 'по умолчанию'], ['identity', 'учётная запись'],
])

export function groupSegments(segments: FirewallSegment[]) {
  const groups = new Map<string, { segment: FirewallSegment; services: Map<string, Set<string>> }>()
  for (const { protocol, ports, ...evidence } of segments) {
    const key = JSON.stringify(evidence)
    let group = groups.get(key)
    if (!group) {
      const reasons = evidence.reasons.map(reason => reason.replace(/\b[a-z_]+\b/g, code => legacyCodes.get(code) ?? code))
      group = { segment: { ...evidence, protocol, ports, reasons }, services: new Map() }
      groups.set(key, group)
    }
    const ranges = group.services.get(protocol) ?? new Set<string>()
    ranges.add(ports)
    group.services.set(protocol, ranges)
  }
  return Array.from(groups.values(), ({ segment, services }) => ({
    segment, services: Array.from(services, ([protocol, ports]) =>
      protocol === 'other' ? 'Другие IP-протоколы' : protocol.toUpperCase() + ' ' + [...ports].join(', ')),
  }))
}
