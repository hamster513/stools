import { BrickWall, Bug, Cable, FileText, FolderTree, Globe2, Info, Monitor, Network, Package, Radar, Router, ShieldCheck, UserRound, UsersRound } from 'lucide-react'
const ICONS = { host: Monitor, user: UserRound, group: UsersRound, policy: ShieldCheck, cve: Bug, software: Package, evidence: FileText, category: FolderTree, observations: Info, entry: Globe2, firewall: BrickWall, nat: Router, proxy: Network, endpoint: Cable, sensor: Radar }
export function ObjectIcon({ kind, size = 18, className = '' }: { kind: keyof typeof ICONS; size?: number; className?: string }) {
  const Icon = ICONS[kind]
  return <Icon size={size} aria-hidden className={`shrink-0 ${className}`} />
}
