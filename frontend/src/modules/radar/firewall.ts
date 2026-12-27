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
  rules?: { rule_id: string; layer: string; number: string; name: string }[]
  rule_ids: string[]
  reasons: string[]
}

export interface FirewallAccess {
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
