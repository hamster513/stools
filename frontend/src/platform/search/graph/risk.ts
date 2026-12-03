import { LEVEL_LABELS } from '@/modules/vm/api/types'
import type { GraphRisk } from '../api'

export function riskDescription(risk: GraphRisk) {
  const level = risk.level === 'info' ? 'информационный' : risk.level && LEVEL_LABELS[risk.level]
  return [risk.source, level && `риск — ${level}`, risk.reason].filter(Boolean).join(' · ')
}

export function riskCaption(risk: GraphRisk) {
  if (risk.state === 'clear') return `✓ ${risk.reason}`
  if (risk.state === 'unknown' && risk.source === 'VM') return `? ${risk.reason}`
  return risk.reason
}
