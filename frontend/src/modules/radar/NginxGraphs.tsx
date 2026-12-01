import { ArrowRight, Network } from 'lucide-react'
import { ACTION, streamListen, type NginxDocument, type Route, type Target } from './api'

type GraphRoute = Pick<Route, 'match' | 'parents' | 'action' | 'destination' | 'removed_prefix' | 'targets' | 'file' | 'line'>

function httpListen(value: string) {
  return value.replace(/^(?:\*:|0\.0\.0\.0:)?(\d+)(?=\s|$)/, '0.0.0.0:$1')
}

function endpoint(t: Target) {
  if (t.dynamic || t.address.includes('unix:')) return t.address
  return t.address.replace(/^([a-z][a-z0-9+.-]*:\/\/[^/]+)\/.*$/i, '$1')
}

function routeGroups(routes: GraphRoute[]) {
  const groups = new Map<string, GraphRoute[]>()
  for (const route of routes) {
    const key = JSON.stringify([route.action, route.targets.length
      ? route.targets.map(t => [endpoint(t), t.port, t.parameters]) : route.destination])
    const group = groups.get(key)
    if (group) group.push(route)
    else groups.set(key, [route])
  }
  return [...groups.values()]
}

function RouteLabel({ route, showDestination }: { route: GraphRoute; showDestination: boolean }) {
  return <li className="break-all" title={`${route.file}:${route.line}`}>
    <code>{[...route.parents, route.match === '(server)' ? 'На уровне server' : route.match].join(' → ')}</code>
    {showDestination && <code className="block text-xs text-text-secondary">{route.destination}</code>}
    {route.removed_prefix && <span className="block text-xs text-text-secondary">Снять префикс {route.removed_prefix}</span>}
  </li>
}

function TargetLabel({ target }: { target: Target }) {
  return <li className="break-all">
    <code>{endpoint(target)}</code>
    {target.local && <span className="ml-2 text-xs text-text-secondary">на этом сервере</span>}
    {target.dynamic && <span className="ml-2 text-xs text-kind-2">динамический адрес</span>}
    {target.parameters && <span className="ml-2 font-mono text-xs text-text-secondary">{target.parameters}</span>}
  </li>
}

function VhostGraph({ title, listen, origin, routes, showSource }: {
  title: string; listen: string; origin: { file: string; line: number }; routes: GraphRoute[]; showSource: (file: string) => void
}) {
  const groups = routeGroups(routes)
  return <section aria-label={title} className="min-w-0 overflow-hidden rounded border border-border">
    <header className="flex flex-wrap items-baseline justify-between gap-2 border-b border-grid bg-panel px-4 py-2">
      <h3 className="break-all font-semibold">{title}</h3>
      <button className="break-all text-left text-xs text-primary underline" onClick={() => showSource(origin.file)}>{origin.file}:{origin.line}</button>
    </header>
    <div className="overflow-x-auto p-3">
      <div className="flex min-w-[35rem] items-center text-sm">
        <div className="w-36 shrink-0 rounded border border-primary/40 bg-panel p-2.5">
          <Network size={16} className="mb-1 text-primary" aria-hidden /><span className="break-words font-mono">{listen || 'listen не задан явно'}</span>
        </div>
        <span className="w-4 shrink-0 border-t border-grid" aria-hidden />
        <ul className="min-w-0 flex-1">{groups.map((group, i) => {
          const first = group[0]
          const varied = group.some(r => r.destination !== first.destination)
          return <li key={i} className="relative flex items-center py-1.5 pl-4 before:absolute before:inset-y-0 before:left-0 before:border-l before:border-grid first:before:top-1/2 last:before:bottom-1/2">
            <span className="absolute left-0 top-1/2 w-4 border-t border-grid" aria-hidden />
            <div className="w-2/5 min-w-0 rounded border border-border bg-panel p-2.5">
              <ul className="space-y-1">{group.slice(0, 4).map((r, n) => <RouteLabel key={n} route={r} showDestination={varied} />)}</ul>
              {group.length > 4 && <details className="mt-1"><summary className="cursor-pointer text-xs text-primary">Ещё маршрутов: {group.length - 4}</summary>
                <ul className="mt-1 space-y-1">{group.slice(4).map((r, n) => <RouteLabel key={n} route={r} showDestination={varied} />)}</ul></details>}
            </div>
            <ArrowRight size={18} className="mx-1.5 shrink-0 text-text-secondary" aria-hidden />
            <div className="min-w-0 flex-1 rounded border border-border bg-panel p-2.5">
              {first.targets.length ? <>
                {!varied && first.destination && (first.targets.length > 1 || endpoint(first.targets[0]) !== first.destination) &&
                  <p className="mb-1 break-all font-mono text-xs text-text-secondary">{first.destination}</p>}
                <ul className="space-y-1">{first.targets.map((t, n) => <TargetLabel key={n} target={t} />)}</ul>
              </> : <><p>{ACTION[first.action] ?? first.action}</p>{first.destination && <code className="break-all">{first.destination}</code>}</>}
            </div>
          </li>
        })}</ul>
      </div>
    </div>
  </section>
}

export function NginxGraphs({ doc, showSource }: { doc: NginxDocument; showSource: (file: string) => void }) {
  return <div className="min-w-0 space-y-3">
    {!!doc.server_addr_hints?.length && <div className="flex flex-wrap items-baseline gap-x-3 gap-y-1 text-sm">
      <span className="text-text-secondary">Адреса в условиях <code>map $server_addr</code></span>
      {doc.server_addr_hints.map(h => <button key={h.ip} className="font-mono text-primary underline" onClick={() => showSource(h.file)} title={`${h.file}:${h.line}`}>{h.ip}</button>)}
    </div>}
    {doc.servers.map((site, i) => {
      const routes = site.routes.filter(r => r.match !== '(server)' || r.action !== 'unknown' || site.routes.length === 1)
      return <VhostGraph key={i} title={site.names.join(', ') || 'HTTP без server_name'} listen={site.listen.map(httpListen).join(', ')}
        origin={site} routes={routes} showSource={showSource} />
    })}
    {doc.streams?.map((site, i) => <VhostGraph key={'stream' + i} title={`Stream · ${streamListen(site) || 'без listen'}`} listen={streamListen(site)}
      origin={site} routes={[{ ...site, parents: [], match: 'stream', action: site.destination ? 'proxy' : 'unknown' }]} showSource={showSource} />)}
    {!doc.servers.length && !doc.streams?.length && <p className="text-sm text-text-secondary">В снимке нет виртуальных серверов.</p>}
  </div>
}
