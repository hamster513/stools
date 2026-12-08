import type { HostRiskFields } from './pathApi'

export function EolNotice({ host }: { host?: HostRiskFields | null }) {
  return host?.os_eol ? <span className="block text-xs font-medium text-risk-critical">EoL · поддержка ОС завершена</span> : null
}
