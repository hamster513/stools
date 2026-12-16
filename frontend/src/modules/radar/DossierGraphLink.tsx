import { Network } from 'lucide-react'
import { Link } from '@/lib/router'
import { dossierGraphUrl, singleIp } from '@/platform/search/graph/dossierLink'

import { object } from './nettraceApi'
import type { PublicationServer } from './pathApi'

function natAddress(record: Record<string, unknown>): string | null {
  const address = singleIp(record.external) ?? singleIp(record.internal)
  if (address) return address
  for (const side of [object(record.destination), object(record.source)]) {
    for (const phase of [side.original, side.translated]) {
      const term = object(phase)
      const literal = singleIp(term.value)
      if (literal) return literal
      if (term.resolved === true && Array.isArray(term.addresses)) {
        for (const value of term.addresses) {
          const ip = singleIp(value)
          if (ip) return ip
        }
      }
    }
  }
  return null
}

export function NatGraphLink({ record, server }: { record: Record<string, unknown>; server?: PublicationServer }) {
  const ip = natAddress(record)
  if (ip) return <DossierGraphLink value={ip} />
  return server ? <DossierGraphLink value={server.name} assetId={server.source === 'asset' ? server.id : undefined} /> : null
}

interface Props { value: unknown; assetId?: number; ipOnly?: boolean; domain?: boolean }

export function DossierGraphLink({ value, assetId, ipOnly, domain }: Props) {
  const subject = ipOnly ? singleIp(value) : value
  const to = dossierGraphUrl(subject, assetId, domain)
  if (!to) return null
  const title = 'Открыть граф досье для ' + subject
  return <Link to={to} title={title} aria-label={title}
    className="inline-flex items-center gap-1 rounded py-1 text-xs font-medium text-primary hover:underline focus-visible:outline">
    <Network size={14} aria-hidden />Граф досье
  </Link>
}
