import { singleIp } from './dossierLink.ts'
import type { GraphNode } from './model.ts'

export function roleAddress(node: GraphNode, root?: Pick<GraphNode, 'id' | 'title'>) {
  if (!node.row || !['entry', 'proxy', 'endpoint', 'sensor'].includes(node.kind)) return
  // The listener port follows the final colon, including for IPv6.
  const socket = node.kind === 'proxy' ? node.row.facts.find(f => f.label === 'Сокет')?.value : undefined
  const bind = socket?.match(/^(.+):\d+$/)?.[1]
  let ip = singleIp(bind)
  if (!ip || ip === '0.0.0.0' || ip === '::') ip = singleIp(node.title)
  if (!ip || ip === '0.0.0.0' || ip === '::') return

  // Local addresses identify different endpoints on different nginx hosts.
  if (ip.startsWith('127.') || ip.startsWith('169.254.') || ip === '::1' || /^fe[89ab][0-9a-f]:/.test(ip)) {
    const scope = node.row.href.split('?')[0].match(/^\/radar\/nginx\/([1-9]\d*)$/)?.[1]
    if (!scope) return
    return { id: `radar:ip:${ip}@nginx:${scope}`, ip }
  }
  if (root && root.id.startsWith('radar:') && singleIp(root.title) === ip) return { id: root.id, ip }
  return { id: `radar:ip:${ip}`, ip }
}
