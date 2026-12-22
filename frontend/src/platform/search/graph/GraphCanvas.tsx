import { forwardRef, useEffect, useId, useImperativeHandle, useMemo, useRef, useState, type PointerEvent } from 'react'
import { Focus, Minus, MoreHorizontal, Plus, RotateCcw } from 'lucide-react'
import { Button } from '@/components/ui/Button'
import { ObjectIcon } from '../ObjectIcon'
import { riskOf, routeCaption, routeOffsets } from './exposureView'
import { highlightedPath, networkHeadings, routeCurve, ruleLabel } from './networkGraph'
import { riskCaption, riskDescription } from './risk'
import { EdgeServicesDialog } from './EdgeServicesDialog'
import { serviceSummary } from './networkServices'
import { layoutGraph, type Graph, type GraphNode, type Point } from './model'

const LABELS = { host: 'Хост', user: 'Пользователь', group: 'Группа', policy: 'Политика', cve: 'Уязвимость', software: 'Уязвимое ПО', evidence: 'Сведения', category: 'Категория', entry: 'Внешний адрес', firewall: 'Firewall', nat: 'Правило NAT', proxy: 'Прокси nginx', endpoint: 'Назначение', sensor: 'ScanFactory' }
const short = (text: string, length: number) => text.length > length ? `${text.slice(0, length - 1)}…` : text
interface Camera extends Point { zoom: number }
function fitted(points: Record<string, Point>, width: number, height: number): Camera {
  let left = Infinity, right = -Infinity, top = Infinity, bottom = -Infinity
  for (const p of Object.values(points)) {
    left = Math.min(left, p.x - 102); right = Math.max(right, p.x + 102)
    top = Math.min(top, p.y - 104); bottom = Math.max(bottom, p.y + 136)
  }
  if (!Number.isFinite(left)) return { x: 0, y: 0, zoom: 1 }
  return { x: (left + right) / 2, y: (top + bottom) / 2, zoom: Math.min(1.15, width / (right - left), height / (bottom - top)) }
}
function initialCamera(fit: Camera, root: Point | undefined, width: number, height: number): Camera {
  if (!root || fit.zoom >= .9) return fit
  const x = Math.abs(root.x - fit.x) * .9 + 104 > width / 2 ? root.x : fit.x
  const y = Math.abs(root.y - fit.y) * .9 + 88 > height / 2 ? root.y : fit.y
  return { x, y, zoom: .9 }
}
const tones: Record<GraphNode['kind'], string> = {
  entry: 'text-kind-2', firewall: 'text-kind-3', nat: 'text-kind-3', sensor: 'text-kind-accepted', proxy: 'text-focus-ring', endpoint: 'text-focus-ring',
  host: 'text-text-secondary', user: 'text-text-secondary', group: 'text-kind-accepted', policy: 'text-kind-3',
  cve: 'text-kind-1', software: 'text-kind-3', evidence: 'text-text-secondary', category: 'text-text-secondary',
}

export interface CanvasHandle { focus: (id: string) => void }
interface Props {
  graph: Graph; routes: Graph; onCompact?: () => void; showRouteLabels: boolean; selected: string | null; onSelect: (id: string | null) => void
  onMenu: (node: GraphNode, point: Point, trigger: Element) => void
}
export const GraphCanvas = forwardRef<CanvasHandle, Props>(function GraphCanvas({ graph, routes, onCompact, showRouteLabels, selected, onSelect, onMenu }, ref) {
  const marker = useId().replace(/:/g, '')
  const svg = useRef<SVGSVGElement>(null)
  const [serviceEdgeId, setServiceEdgeId] = useState<string | null>(null)
  const serviceTrigger = useRef<HTMLButtonElement>(null)
  const serviceEdge = serviceEdgeId ? graph.edges.find(edge => edge.id === serviceEdgeId) : undefined
  const [size, setSize] = useState({ width: 0, height: 0 })
  useEffect(() => {
    const element = svg.current
    if (!element) return
    const resize = new ResizeObserver(([entry]) => {
      const { width, height } = entry.contentRect
      if (width && height) setSize({ width, height })
    })
    resize.observe(element)
    return () => resize.disconnect()
  }, [])
  const offsets = useMemo(() => routeOffsets(graph.edges), [graph.edges])
  const [placed, setPlaced] = useState<{ graph: Graph | null; points: Record<string, Point> }>({ graph: null, points: {} })
  const points = useMemo(() => layoutGraph(graph, size, placed.points), [graph, size, placed.points])
  if (size.width && placed.graph !== graph) setPlaced({ graph, points })
  const nodeById = useMemo(() => new Map(graph.nodes.map(n => [n.id, n])), [graph.nodes])
  const pathSelection = useMemo(() => {
    const node = selected && nodeById.get(selected)
    return node ? highlightedPath(routes, node) : null
  }, [selected, routes, nodeById])
  const headers = useMemo(() => networkHeadings(graph, points), [graph, points])
  const [view, setCamera] = useState<Camera | null>(null)
  const fit = useMemo(() => fitted(Object.fromEntries(graph.nodes.map(n => [n.id, points[n.id]])), size.width || 1, size.height || 1), [points, size, graph.nodes])
  const onPath = (node: GraphNode) => !pathSelection || node.id === selected || pathSelection.nodes.has(node.id) ||
    (node.bundle ?? (node.kind === 'firewall' ? node.roles : undefined))?.some(n => pathSelection.nodes.has(n.id))
  const focusFit = !view && pathSelection && fit.zoom < .9
    ? fitted(Object.fromEntries(graph.nodes.filter(onPath).map(n => [n.id, points[n.id]])), size.width, size.height)
    : fit
  const camera = view ?? initialCamera(focusFit, points[selected ?? graph.rootId], size.width, size.height)
  if (!view && size.width && !headers.length && graph.nodes.length) setCamera(camera)
  const bottom = graph.nodes.reduce((max, node) => Math.max(max, points[node.id].y), -Infinity)
  useImperativeHandle(ref, () => ({ focus(id) {
    if (!points[id]) return
    setCamera({ ...points[id], zoom: 1 })
    const node = [...(svg.current?.querySelectorAll<SVGGElement>('[data-node-id]') ?? [])].find(n => n.dataset.nodeId === id)
    node?.focus({ preventScroll: true })
  } }), [points])
  useEffect(() => {
    const element = svg.current
    if (!element) return
    const wheel = (event: WheelEvent) => {
      event.preventDefault()
      setCamera(current => {
        const camera = current ?? fit
        return { ...camera, zoom: Math.min(2.5, Math.max(Math.min(fit.zoom, .08), camera.zoom * Math.exp(-Math.max(-100, Math.min(100, event.deltaY)) * .005))) }
      })
    }
    element.addEventListener('wheel', wheel, { passive: false })
    return () => element.removeEventListener('wheel', wheel)
  }, [fit])
  const drag = useRef<{ id: string | null; start: Point; original: Point; scale: number; pointer: number; moved: boolean } | null>(null)
  function down(e: PointerEvent<SVGSVGElement>) {
    if (e.button !== 0 || (e.target as Element).closest('[data-edge-more]')) return
    const id = (e.target as Element).closest('[data-node-id]')?.getAttribute('data-node-id') ?? null
    drag.current = { id, start: { x: e.clientX, y: e.clientY }, original: id ? points[id] : camera, scale: svg.current?.getScreenCTM()?.a ?? 1, pointer: e.pointerId, moved: false }
    e.currentTarget.setPointerCapture(e.pointerId)
  }
  function move(e: PointerEvent<SVGSVGElement>) {
    const d = drag.current
    if (!d || d.pointer !== e.pointerId) return
    const dx = (e.clientX - d.start.x) / d.scale, dy = (e.clientY - d.start.y) / d.scale
    if (Math.hypot(e.clientX - d.start.x, e.clientY - d.start.y) < 3 && !d.moved) return
    d.moved = true
    if (!view) setCamera(camera)
    if (d.id) setPlaced(p => ({ ...p, points: { ...p.points, [d.id!]: { x: d.original.x + dx, y: d.original.y + dy } } }))
    else setCamera({ ...camera, x: d.original.x - dx, y: d.original.y - dy })
  }
  function up(e: PointerEvent<SVGSVGElement>) {
    const d = drag.current
    if (d?.pointer === e.pointerId && !d.moved) onSelect(d.id)
    if (e.currentTarget.hasPointerCapture(e.pointerId)) e.currentTarget.releasePointerCapture(e.pointerId)
    drag.current = null
  }
  function zoom(factor: number) { setCamera({ ...camera, zoom: Math.min(2.5, Math.max(Math.min(fit.zoom, .08), camera.zoom * factor)) }) }
  return <div className="min-w-0">
    <div className="flex flex-wrap items-center gap-2 border-b border-grid bg-surface px-3 py-2">
      <Button aria-label="Уменьшить масштаб" onClick={() => zoom(1 / 1.25)}><Minus size={15} /></Button>
      <span className="w-12 text-center text-xs tabular-nums">{Math.round(camera.zoom * 100)}%</span>
      <Button aria-label="Увеличить масштаб" onClick={() => zoom(1.25)}><Plus size={15} /></Button>
      <Button aria-label="Вписать граф" title="Вписать граф" onClick={() => setCamera(fit)}><Focus size={15} /><span className="hidden sm:inline">Вписать</span></Button>
      <Button aria-label="Сбросить расположение" title="Сбросить расположение" onClick={() => { const fresh = layoutGraph(graph, size); setPlaced({ graph, points: fresh }); setCamera(initialCamera(fitted(fresh, size.width, size.height), fresh[graph.rootId], size.width, size.height)) }}><RotateCcw size={15} /><span className="hidden sm:inline">Сбросить расположение</span></Button>
      {onCompact && <Button onClick={onCompact}>Свернуть группы</Button>}
      <Button aria-label="Действия узла" title="Действия узла" disabled={!selected} onClick={e => { const node = graph.nodes.find(n => n.id === selected); if (node) { const r = e.currentTarget.getBoundingClientRect(); onMenu(node, { x: r.left, y: r.bottom }, e.currentTarget) } }}><MoreHorizontal size={15} /><span className="hidden sm:inline">Действия узла</span></Button>
    </div>
    {size.width < 580 && graph.nodes.length > 1 && <label className="flex items-center gap-2 border-b border-grid bg-surface px-3 py-2 text-xs text-text-secondary">К узлу
      <select aria-label="Перейти к узлу" className="min-h-10 min-w-0 flex-1 rounded border border-grid bg-app-bg px-2 text-sm text-text" value={selected ?? ''} onChange={event => {
        const id = event.target.value
        if (points[id]) { onSelect(id); setCamera({ ...points[id], zoom: 1 }) }
      }}><option value="">Выберите объект</option>{graph.nodes.map(n => <option key={n.id} value={n.id}>{n.title} · {LABELS[n.kind]}</option>)}</select>
    </label>}
    <svg ref={svg} role="group" tabIndex={0} aria-label="Граф связей" className="block h-[max(18rem,calc(100dvh-13rem))] sm:h-[max(24rem,calc(100dvh-11rem))] w-full touch-none select-none bg-app-bg outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-focus-ring"
      viewBox={`${camera.x - size.width / (2 * camera.zoom)} ${camera.y - size.height / (2 * camera.zoom)} ${size.width / camera.zoom} ${size.height / camera.zoom}`}
      onKeyDown={e => {
        if (e.target !== e.currentTarget) return
        const arrows: Record<string, Point> = { ArrowLeft: { x: -48, y: 0 }, ArrowRight: { x: 48, y: 0 }, ArrowUp: { x: 0, y: -48 }, ArrowDown: { x: 0, y: 48 } }
        if (arrows[e.key]) { e.preventDefault(); setCamera({ ...camera, x: camera.x + arrows[e.key].x / camera.zoom, y: camera.y + arrows[e.key].y / camera.zoom }) }
        if (e.key === '+' || e.key === '=') { e.preventDefault(); zoom(1.25) }
        if (e.key === '-') { e.preventDefault(); zoom(.8) }
      }}
      onPointerDown={down} onPointerMove={move} onPointerUp={up} onPointerCancel={() => { drag.current = null }}>
      <defs>
        {Object.entries(tones).map(([kind, tone]) => <radialGradient key={kind} id={marker + '-halo-' + kind} className={tone}><stop offset=".48" stopColor="currentColor" stopOpacity=".16" /><stop offset="1" stopColor="currentColor" stopOpacity="0" /></radialGradient>)}
        <pattern id={marker + '-grid'} width="24" height="24" patternUnits="userSpaceOnUse"><circle cx="1" cy="1" r="1" className="fill-grid" /></pattern>
        <marker id={marker} viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto"><path d="M 0 0 L 10 5 L 0 10 z" fill="context-stroke" /></marker>
      </defs>
      <rect x={camera.x - size.width / (2 * camera.zoom)} y={camera.y - size.height / (2 * camera.zoom)} width={size.width / camera.zoom} height={size.height / camera.zoom} fill={`url(#${marker}-grid)`} opacity=".55" />
      {headers.map(({ x, y, label }) => <g key={x} transform={`translate(${x},${y})`} pointerEvents="none">
        <text textAnchor="middle" className="fill-text-secondary" fontSize="13" fontWeight="600">{label}</text>
        <path d="M-78 12 H78" className="stroke-grid" />
      </g>)}
      {graph.edges.map(edge => {
        const a = points[edge.from], b = points[edge.to]
        const adjacent = edge.from === selected || edge.to === selected
        const active = pathSelection && (edge.originals ?? [edge.id]).some(id => pathSelection.edges.has(id))
        const { path, labelX, labelY } = routeCurve(a, b, offsets.get(edge.id) ?? 0, edge.from === edge.to, bottom)
        const warm = ['entry', 'nat'].includes(nodeById.get(edge.from)?.kind ?? '')
        const services = edge.services ?? []
        const showLabel = adjacent || edge.kind === 'radar' && (showRouteLabels || !selected && graph.edges.length < 16)
        const showRoute = showLabel && (!services.length || showRouteLabels && nodeById.get(edge.from)?.kind !== 'entry')
        const muted = !!pathSelection && !active
        return <g key={edge.id} pointerEvents="none" data-edge-id={edge.id} data-highlighted={!!active} opacity={muted ? .14 : edge.reference && !active ? .6 : 1}>
          <path d={path} fill="none" markerEnd={`url(#${marker})`} className={active ? 'stroke-focus-ring' : warm ? 'stroke-kind-2/70' : edge.kind === 'radar' ? 'stroke-focus-ring/55' : 'stroke-border/75'} strokeDasharray={edge.reference ? '5 5' : undefined} strokeWidth={active ? 2.8 : 1.6} />
          {services.length > 0 && !muted && <foreignObject x={labelX - 175} y={labelY - 15} width="350" height="24" pointerEvents="none">
            <div className="flex h-full items-center justify-center">
              <span data-edge-services={edge.id} className="rounded bg-app-bg/95 px-1 font-mono text-[11px] leading-5 text-text">{serviceSummary(services.slice(0, 3))}</span>
              {services.length > 3 && <button type="button" data-edge-more={edge.id} aria-haspopup="dialog"
                aria-label={`Все протоколы и порты (${services.length}): ${nodeById.get(edge.from)?.title} → ${nodeById.get(edge.to)?.title}`}
                className="pointer-events-auto min-h-6 min-w-7 cursor-pointer rounded border border-border bg-surface px-1 text-sm leading-4 text-primary hover:border-focus-ring focus-visible:outline-2 focus-visible:outline-focus-ring"
                onClick={event => { serviceTrigger.current = event.currentTarget; setServiceEdgeId(edge.id) }}>…</button>}
            </div>
          </foreignObject>}
          {showRoute && edge.label &&
            <text data-edge-label={edge.id} x={labelX} y={services.length ? labelY + 21 : labelY} textAnchor="middle" pointerEvents="visiblePainted" className="fill-text-secondary stroke-app-bg" paintOrder="stroke" strokeWidth="5" fontSize="11">
              <title>{edge.label}</title>{short(edge.label, 32)}
            </text>}
        </g>
      })}
      {graph.nodes.map(node => {
        const p = points[node.id], active = node.id === selected, iconKind = node.category?.objectKind ?? node.kind
        const risk = riskOf(node)
        const caption = !node.roles && routeCaption(node)
        const displayTitle = node.kind === 'nat' && !node.bundle ? ruleLabel(node) : node.title
        const heading = node.bundle ? `${node.title} · ${node.bundle.length}` : displayTitle
        const hint = node.bundle ? 'Нажмите, чтобы раскрыть'
          : node.kind === 'firewall' ? `Firewall · публикаций: ${node.roles?.length}`
          : node.kind === 'nat' ? node.row?.facts.find(f => f.label === 'Сервис')?.value || node.title.split(' · ')[0] : null
        const roleCount = node.roles?.length ? `Объектов Радара: ${node.roles.length}` : ''
        const localUser = node.entity?.kind === 'user' && node.entity.facts.some(f => f.label === 'Тип' && f.value === 'Локальная')
        const secondary = hint || caption || (risk ? riskCaption(risk) : localUser ? 'Локальная учётная запись' : roleCount || (node.id === graph.rootId ? 'Объект поиска' : LABELS[node.kind]))
        const tertiary = node.kind === 'nat' && !node.bundle ? node.row?.facts.find(f => f.label === 'Роль')
          ? node.title.split(' · ')[0] : node.row?.facts.find(f => f.label === 'Правило')?.value
          : node.category?.objectKind === 'software' ? `Находок: ${node.category.findingCount}${node.category.hasMore ? '+' : ''}`
          : caption && risk ? riskCaption(risk) : risk && roleCount ? roleCount : ''
        const riskColor = risk?.state === 'open' && risk.level && risk.level !== 'info' ? `var(--color-risk-${risk.level})` : undefined
        const title = [node.bundle ? heading : node.title, node.entity?.domain,
          node.category && `показано ${node.category.visible} из ${node.category.count}${node.category.hasMore ? '+' : ''}`,
          caption || roleCount, risk && riskDescription(risk)].filter(Boolean).join(' · ')
        return <g key={node.id} data-node-id={node.id} data-node-kind={node.kind} data-bundle-size={node.bundle?.length} opacity={onPath(node) ? 1 : .35} data-risk-state={risk?.state} data-risk-level={risk?.level ?? undefined} role="button" tabIndex={0} aria-label={`${LABELS[node.kind]}: ${node.bundle ? 'Раскрыть ' + heading : node.title}${node.category ? ` (${node.category.count}${node.category.hasMore ? '+' : ''})` : ''}${caption || roleCount ? ` · ${caption || roleCount}` : ''}${risk ? ` · ${riskDescription(risk)}` : ''}`} aria-pressed={active} aria-haspopup="menu"
          transform={`translate(${p.x},${p.y})`} className={`cursor-grab outline-none focus-visible:[&>.node-focus]:opacity-100 ${tones[iconKind]}`} onClick={e => { if (e.detail === 0) onSelect(node.id) }}
          onContextMenu={e => { e.preventDefault(); onMenu(node, { x: e.clientX, y: e.clientY }, e.currentTarget) }}
          onKeyDown={e => {
            if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); onSelect(node.id) }
            if (e.key === 'ContextMenu' || e.shiftKey && e.key === 'F10') { e.preventDefault(); const r = e.currentTarget.getBoundingClientRect(); onMenu(node, { x: r.left + r.width / 2, y: r.top + r.height / 2 }, e.currentTarget) }
            const delta: Record<string, Point> = { ArrowLeft: { x: -15, y: 0 }, ArrowRight: { x: 15, y: 0 }, ArrowUp: { x: 0, y: -15 }, ArrowDown: { x: 0, y: 15 } }
            if (delta[e.key]) { e.preventDefault(); setPlaced(m => ({ ...m, points: { ...m.points, [node.id]: { x: p.x + delta[e.key].x, y: p.y + delta[e.key].y } } })) }
          }}>
          <title>{title}</title>
          <circle r={active || node.id === graph.rootId ? 49 : 42} fill={`url(#${marker}-halo-${iconKind})`} pointerEvents="none" />
          <circle r={active || node.id === graph.rootId ? 35 : 29} fill="currentColor" opacity={active ? .2 : .08} />
          <circle r="25" className="node-outline fill-surface" stroke={riskColor ?? (risk ? 'var(--color-border)' : 'currentColor')} strokeDasharray={node.category || node.bundle ? '4 3' : undefined} strokeWidth={risk?.state === 'open' ? 3.5 : 1.6} />
          <circle r="32" fill="none" className="node-focus stroke-focus-ring" strokeWidth="2" strokeDasharray={active ? undefined : '4 3'} opacity={active ? 1 : node.id === graph.rootId ? .65 : 0} pointerEvents="none" />
          <g transform="translate(-11,-11)" data-object-icon={iconKind}><ObjectIcon kind={iconKind} size={22} /></g>
          {node.bundle && <g transform="translate(24,-23)"><rect x="-16" y="-10" width="32" height="20" rx="8" className="fill-surface stroke-focus-ring" /><text y="4" textAnchor="middle" className="fill-text" fontSize="12" fontWeight="bold">{node.bundle.length}</text></g>}
          <text y="48" textAnchor="middle" fontSize="14" fontWeight={active || node.id === graph.rootId ? 700 : 550} className="fill-text stroke-app-bg" strokeWidth="4" paintOrder="stroke">{short(displayTitle, 26)}</text>
          <text y="64" textAnchor="middle" fontSize="12" className="fill-text-secondary stroke-app-bg" strokeWidth="3" paintOrder="stroke">{node.category ? `${node.category.visible} из ${node.category.count}${node.category.hasMore ? '+' : ''}` : short(secondary, 32)}</text>
          {tertiary && tertiary !== secondary && <text y="79" textAnchor="middle" fontSize="11" className="fill-text-secondary stroke-app-bg" strokeWidth="3" paintOrder="stroke">{short(tertiary, 23)}</text>}
        </g>
      })}
    </svg>
    {serviceEdge && <EdgeServicesDialog edge={serviceEdge} from={nodeById.get(serviceEdge.from)!.title} to={nodeById.get(serviceEdge.to)!.title}
      onClose={() => { setServiceEdgeId(null); serviceTrigger.current?.focus({ preventScroll: true }) }} />}
    <p className="border-t border-grid px-3 py-2 text-xs text-text-secondary">{graph.edges.some(e => e.reference) && 'Пунктирная стрелка — упоминание адреса в правиле NAT. Она не подтверждает публикацию. '}Меню узла открывается правой кнопкой, Shift+F10 или кнопкой «Действия узла». Клик по фону закрывает сведения.</p>
  </div>
})
