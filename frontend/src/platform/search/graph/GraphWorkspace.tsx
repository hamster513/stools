import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { Search, X } from 'lucide-react'
import { api } from '@/api/client'
import { Button } from '@/components/ui/Button'
import { FIELD } from '@/components/ui/Field'
import { DossierSections } from '../DossierSections'
import { ObjectIcon } from '../ObjectIcon'
import type { Dossier, Entity, SearchResult } from '../api'
import { exposureView, exposureHits, routeCaption, type ExposureMode } from './exposureView'
import { GraphCanvas, type CanvasHandle } from './GraphCanvas'
import { networkView } from './networkGraph'
import { NodeDetails } from './NodeDetails'
import { NodeMenu, type MenuState } from './NodeMenu'
import { buildGraph, categories, collapseNode, collapseRoutes, expandNode, filterGraph, initialState, KIND_LABELS, MAX_EDGES, MAX_NODES, revealHit, searchGraph, sources, type FindingMode, type GraphNode, type SearchHit } from './model'

const EXPOSURE_PREFERENCE = 'stools.search.graph.exposureMode'
type Action = 'expand' | 'preview' | 'users'
function hostFor(node: GraphNode | undefined) {
  const subject = node?.entity ?? node?.row?.target
  return subject?.kind === 'host' && subject.id.startsWith('host:') ? subject : undefined
}
export function GraphWorkspace({ dossier, packageId }: { dossier: Dossier; packageId?: string }) {
  const rootId = dossier.entity.id
  const [loaded, setDossiers] = useState<Record<string, Dossier>>({})
  const dossiers = useMemo(() => ({ [rootId]: dossier, ...loaded }), [rootId, dossier, loaded])
  const [state, setState] = useState(() => initialState(rootId))
  const [mode, setMode] = useState<ExposureMode>(() => {
    try {
      const saved = localStorage.getItem(EXPOSURE_PREFERENCE)
      return saved === 'routes' || saved === 'ip' ? saved : 'hosts'
    } catch { return 'hosts' }
  })
  const [selectedId, setSelected] = useState<string | null>(null)
  const [menu, setMenu] = useState<MenuState | null>(null)
  const [query, setQuery] = useState('')
  const [searchOpen, setSearchOpen] = useState(false)
  const [hiddenKinds, setHiddenKinds] = useState<string[]>([])
  const [hiddenSources, setHiddenSources] = useState<string[]>([])
  const [preview, setPreview] = useState<string | null>(null)
  const [previewUsers, setPreviewUsers] = useState(false)
  const [pending, setPending] = useState<string | null>(null)
  const [failure, setFailure] = useState<{ message: string; entity: Entity; action: Action } | null>(null)
  const [notice, setNotice] = useState('')
  const alive = useRef(true), busy = useRef(false), canvas = useRef<CanvasHandle>(null)
  useEffect(() => { alive.current = true; return () => { alive.current = false } }, [])
  const closeMenu = useCallback(() => setMenu(null), [])
  const graph = useMemo(() => buildGraph(rootId, dossiers, state), [rootId, dossiers, state])
  const sourceNames = useMemo(() => [...new Set(graph.edges.flatMap(e => e.evidence.flatMap(item => sources(item.source))))].sort(), [graph])
  const filtered = useMemo(() => filterGraph(graph, new Set(Object.keys(KIND_LABELS).filter(k => !hiddenKinds.includes(k))), new Set(sourceNames.filter(s => !hiddenSources.includes(s)))), [graph, sourceNames, hiddenKinds, hiddenSources])
  const hasExposure = !!dossier.external_access?.nodes.length
  const projection = hasExposure ? mode : 'routes'
  const [foldedRoutes, setFoldedRoutes] = useState<Set<string>>(() => new Set())
  const projected = useMemo(() => exposureView(filtered, projection), [filtered, projection])
  const routes = useMemo(() => collapseRoutes(projected, foldedRoutes), [projected, foldedRoutes])
  const [opened, setOpened] = useState<Set<string>>(() => new Set())
  const visible = useMemo(() => networkView(routes, opened, selectedId), [routes, opened, selectedId])
  const selected = visible.nodes.find(n => n.id === selectedId)
  const detailsNode = selected && !selected.category && (selected.entity || selected.row) ? selected : null
  const hits = useMemo(() => {
    const matches = searchGraph(rootId, dossiers, query)
    return exposureHits(matches, projection, dossier.entity)
  }, [rootId, dossiers, query, projection, dossier.entity])
  const menuNode = menu ? visible.nodes.find(n => n.id === menu.node.id) : undefined
  const menuEntity = menuNode?.entity ?? menuNode?.row?.target
  const canExpand = !!menuNode && !pending && (!!menuNode.bundle || foldedRoutes.has(menuNode.id) || (menuNode.category ? !state.expanded[menuNode.id] || menuNode.category.visible < menuNode.category.count : !!menuEntity && !state.expanded[menuEntity.id] && (!dossiers[menuEntity.id] || categories(dossiers[menuEntity.id]).length > 0 || (menuEntity.id === rootId && !!dossier.external_access))))
  const canCollapse = !!menuNode && !menuNode.bundle && menuNode.kind !== 'firewall' && !pending && (visible.edges.some(e => e.from === menuNode.id) || (menuNode.id === rootId && visible.nodes.length > 1))
  async function load(entity: Entity, action: Action) {
    if (busy.current) return
    busy.current = true; setPending(entity.id); setFailure(null); setNotice('')
    try {
      let next = dossiers[entity.id]
      if (!next || (action === 'users' && next.sections.some(s => s.id === 'users' && s.has_more))) {
        const result = await api.post<SearchResult>('/api/search', { query: entity.title.slice(0, 255) || entity.id, kind: entity.kind, entity_id: entity.id, radar_package: packageId, all_host_users: action === 'users' })
        if (!alive.current) return
        if (!result.dossier || result.dossier.entity.id !== entity.id || (result.radar_package ?? undefined) !== packageId) throw new Error('Объект больше не доступен в собранных данных или по вашим правам.')
        next = result.dossier
        setDossiers(cache => ({ ...cache, [entity.id]: next }))
      }
      if (action === 'preview') { setPreviewUsers(false); setPreview(entity.id) }
      else if (action === 'users') {
        const users = next.sections.find(s => s.id === 'users')
        setHiddenKinds([]); setHiddenSources([])
        setState(current => {
          const owner = expandNode(current, { ...entity, entity })
          const branch = categories(next).find(c => c.node.category?.sectionId === 'users')
          if (!branch || !users || users.items.length > MAX_NODES) return owner
          return expandNode(owner, branch.node)
        })
        setPreviewUsers(true); setPreview(entity.id); setSelected(entity.id)
        setNotice(users?.items.length ? `Пользователи на хосте · ${users.items.length}` : users?.note || 'Сведения о пользователях отсутствуют.')
      } else {
        setState(current => expandNode(current, { ...entity, entity }))
        if (!categories(next).length && !(entity.id === rootId && next.external_access)) setNotice(`${entity.title}: доступных связей в досье нет.`)
      }
    } catch (error) {
      if (alive.current) setFailure({ message: error instanceof Error ? error.message : 'Не удалось загрузить связи.', entity, action })
    } finally {
      busy.current = false
      if (alive.current) setPending(null)
    }
  }
  function expand(node: GraphNode, findingMode?: FindingMode) {
    closeMenu()
    if (node.bundle) {
      setOpened(current => new Set([...current, node.id]))
      setSelected(null)
      return
    }
    if (foldedRoutes.has(node.id)) setFoldedRoutes(previous => new Set([...previous].filter(id => id !== node.id)))
    if (node.category) { setState(s => expandNode(s, node, findingMode)); setNotice('') }
    else {
      const target = node.entity ?? node.row?.target
      if (target) void load(target, 'expand')
    }
  }
  function collapse(node: GraphNode) {
    closeMenu(); setState(s => collapseNode(s, node, rootId)); setNotice('')
    if (node.id === rootId) setFoldedRoutes(new Set())
    else if (visible.edges.some(e => e.kind === 'radar' && e.from === node.id)) setFoldedRoutes(previous => new Set([...previous, node.id]))
  }
  function select(id: string | null) {
    closeMenu(); setSearchOpen(false)
    const group = visible.nodes.find(n => n.id === id && n.bundle)
    if (group) expand(group)
    else setSelected(id)
  }
  function showHit(hit: SearchHit) {
    const next = revealHit(state, hit, graph.blockedCategories)
    const raw = buildGraph(rootId, dossiers, next)
    const candidate = exposureView(raw, projection)
    if (!candidate.nodes.some(n => n.id === hit.node.id)) { setNotice('Недостаточно места для этой ветки. Сверните другие ветки и повторите поиск.'); return }
    if (!collapseRoutes(candidate, foldedRoutes).nodes.some(n => n.id === hit.node.id)) setFoldedRoutes(new Set())
    setState(next); setSelected(hit.node.id); setSearchOpen(false); closeMenu()
    setNotice(hiddenKinds.length || hiddenSources.length ? 'Фильтры сброшены, чтобы показать найденный объект и путь к нему.' : '')
    setHiddenKinds([]); setHiddenSources([])
    requestAnimationFrame(() => { if (alive.current) canvas.current?.focus(hit.node.id) })
  }
  function changeMode(next: ExposureMode) {
    if (mode === next) return
    if (selected) {
      const nextNodes = exposureView(filtered, next).nodes
      const members = new Set([selected.id, ...(selected.roles ?? []).map(role => role.id)])
      const match = nextNodes.find(node => node.id === selected.id)
        ?? nextNodes.find(node => members.has(node.id) || node.roles?.some(role => members.has(role.id)))
      setSelected(match?.id ?? null)
    }
    setMode(next)
    setOpened(new Set())
    setFoldedRoutes(new Set())
    closeMenu()
    try { localStorage.setItem(EXPOSURE_PREFERENCE, next) } catch { /* The choice still applies to this graph. */ }
  }
  const toggle = (items: string[], value: string) => items.includes(value) ? items.filter(i => i !== value) : [...items, value]
  const previewDossier = preview ? dossiers[preview] : null
  const detailsHost = hostFor(detailsNode ?? undefined), menuHost = hostFor(menuNode)
  const exposure = dossier.sections.find(s => s.id === 'external_access')
  function users(host: Entity) { closeMenu(); void load(host, 'users') }
  function navigate(id: string) {
    select(id)
    requestAnimationFrame(() => canvas.current?.focus(id))
  }
  return <section aria-label="Рабочее поле графа" className="space-y-3">
    {exposure && dossier.external_access && <div className="flex flex-wrap items-baseline gap-x-3 gap-y-1"><h3 className="font-semibold">Внешний доступ</h3><span className="text-sm text-text-secondary">Публикации · {exposure.items.filter(r => r.source === 'Радар').length}{exposure.items.some(r => r.source === 'ScanFactory') && ` · Наблюдения ScanFactory: ${exposure.items.filter(r => r.source === 'ScanFactory').length}`}</span></div>}
    <div className="flex flex-wrap items-center justify-between gap-2 text-sm"><p role="status">Объекты: {routes.nodes.filter(n => !n.category).length} · Категории: {visible.nodes.filter(n => n.category).length}</p>
      {hasExposure && <div role="group" aria-label="Представление внешнего доступа" className="inline-flex rounded border border-grid bg-app-bg p-0.5">
        {(['hosts', 'ip', 'routes'] as const).map(value => <button key={value} type="button" aria-pressed={mode === value} onClick={() => changeMode(value)}
          className="min-h-9 rounded px-3 text-sm text-text-secondary hover:bg-row-hover focus-visible:outline-focus-ring aria-pressed:bg-row-selected aria-pressed:font-semibold aria-pressed:text-text">
          {{ hosts: 'По хостам', ip: 'По IP', routes: 'По маршрутам' }[value]}
        </button>)}
      </div>}
    </div>
    <div className="grid items-start gap-2 sm:grid-cols-[minmax(0,1fr)_auto]">
    <div className="min-w-0 space-y-2">
      <label className="block text-sm"><span className="sr-only">Поиск в графе</span><span className="relative block"><Search size={16} aria-hidden className="absolute left-3 top-2.5 text-text-secondary" /><input className={`${FIELD} pl-9`} value={query} onFocus={() => setSearchOpen(true)} onChange={e => { setQuery(e.target.value); setSearchOpen(true) }} placeholder="Найти адрес, хост или другой узел в графе" onKeyDown={e => { if (e.key === 'Escape') setSearchOpen(false) }} /></span></label>
      {query.trim() && searchOpen && <div className="rounded border border-grid"><p role="status" className="border-b border-grid px-3 py-2 text-xs text-text-secondary">Найдено: {hits.length}{hits.length > 100 ? '. Показаны первые 100 — уточните запрос.' : ''}</p><ul aria-label="Результаты поиска в графе" className="max-h-64 overflow-y-auto">{hits.slice(0, 100).map(hit => <li key={hit.node.id}><button className="flex min-h-11 w-full items-center gap-3 px-3 py-2 text-left hover:bg-row-hover focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-primary" onClick={() => showHit(hit)} aria-label={`Показать ${hit.node.title}`}><ObjectIcon kind={hit.node.category?.objectKind ?? hit.node.kind} /><span className="min-w-0"><span className="block break-words text-sm font-medium">{hit.node.title}</span><span className="block text-xs text-text-secondary">{projection === 'routes' && routeCaption(hit.node) || hit.context}</span></span></button></li>)}</ul></div>}
    </div>
    <details className="rounded border border-grid px-3 py-2 text-sm sm:max-w-80"><summary className="cursor-pointer font-medium">Фильтры типов и источников{hiddenKinds.length || hiddenSources.length ? ' · активны' : ''}</summary><div className="mt-3 space-y-3">
      <fieldset className="flex flex-wrap gap-x-4 gap-y-2"><legend className="mb-2 font-medium">Типы объектов</legend>{Object.entries(KIND_LABELS).map(([id, label]) => <label key={id} className="flex items-center gap-1.5"><input type="checkbox" checked={!hiddenKinds.includes(id)} onChange={() => setHiddenKinds(k => toggle(k, id))} className="accent-primary" />{label}</label>)}</fieldset>
      <fieldset className="flex flex-wrap gap-x-4 gap-y-2"><legend className="mb-2 font-medium">Источники связей</legend>{sourceNames.length ? sourceNames.map(source => <label key={source} className="flex items-center gap-1.5"><input type="checkbox" checked={!hiddenSources.includes(source)} onChange={() => setHiddenSources(s => toggle(s, source))} className="accent-primary" />{source}</label>) : <span className="text-text-secondary">Нет доступных связей</span>}</fieldset>
      {(hiddenKinds.length > 0 || hiddenSources.length > 0) && <button className="text-primary hover:underline" onClick={() => { setHiddenKinds([]); setHiddenSources([]) }}>Сбросить фильтры</button>}
    </div></details>
    </div>
    {graph.limited && <p role="status" className="text-sm text-text-secondary">Для дополнительных веток досье доступно {MAX_NODES} узлов и {MAX_EDGES} связей. Категория превышает этот предел. Сверните другие ветки или найдите и покажите отдельный объект. Частичный список вместо полного не выводится.</p>}
    {graph.sourceTruncated.length > 0 && <p className="text-xs text-text-secondary">В исходном досье есть ограниченные списки. Число с «+» означает, что получены не все записи; поиск работает по полученным данным.</p>}
    {pending && <p role="status" className="text-sm text-text-secondary">Загружаем досье и категории связей…</p>}
    {notice && <p role="status" className="text-sm text-text-secondary">{notice}</p>}
    {failure && <div role="alert" className="flex flex-wrap items-center gap-3 rounded border border-kind-1/50 p-3 text-sm"><span>{failure.entity.title}: {failure.message}</span><Button disabled={!!pending} onClick={() => void load(failure.entity, failure.action)}>Повторить загрузку</Button></div>}
    <div className={`grid min-w-0 overflow-hidden rounded border border-grid ${detailsNode ? 'xl:grid-cols-[minmax(0,1fr)_320px]' : ''}`}>
      <GraphCanvas key={projection} ref={canvas} graph={visible} routes={routes} onCompact={opened.size ? () => { setOpened(new Set()); select(null) } : undefined} showRouteLabels={hasExposure && mode === 'routes'} selected={selected?.id ?? null} onSelect={select} onMenu={(node, point, trigger) => { setSearchOpen(false); setMenu({ node, point, trigger }) }} />
      {detailsNode && <NodeDetails key={detailsNode.id} node={detailsNode} graph={visible} pending={!!pending} onPreview={() => { const object = detailsNode.entity ?? detailsNode.row?.target; if (object) void load(object, 'preview') }} onUsers={detailsHost ? () => users(detailsHost) : undefined} onNavigate={navigate} onClose={() => setSelected(null)} />}
    </div>
    {menu && menuNode && <NodeMenu menu={menu} canExpand={canExpand} canCollapse={canCollapse} onUsers={menuHost && !pending ? () => users(menuHost) : undefined} onClose={closeMenu} onExpand={mode => expand(menuNode, mode)} onCollapse={() => collapse(menuNode)} />}
    {previewDossier && <section aria-label="Досье выбранного узла" className="space-y-4 border-t border-grid pt-4"><div className="flex items-start justify-between gap-3"><h3 className="break-words text-lg font-semibold">{previewUsers ? 'Пользователи хоста' : 'Досье'} · {previewDossier.entity.title}</h3><Button aria-label="Закрыть досье узла" onClick={() => setPreview(null)}><X size={16} /></Button></div><DossierSections key={`${previewDossier.entity.id}:${previewUsers}`} openSection={previewUsers ? 'users' : undefined} dossier={previewUsers ? { ...previewDossier, sections: previewDossier.sections.filter(s => s.id === 'users'), notes: [] } : previewDossier} onOpen={entity => void load(entity, 'preview')} /></section>}
  </section>
}
