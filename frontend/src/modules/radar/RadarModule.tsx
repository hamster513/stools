import { useState } from 'react'
import { DossierGraphLink } from './DossierGraphLink'
import { RadarDataset } from './RadarDataset'
import { AppWindow, Cable, Globe, Layers, List, Network, Radar, Server, Settings, type LucideIcon } from 'lucide-react'
import { AppShell } from '@/components/layout/AppShell'
import { Button } from '@/components/ui/Button'
import { FIELD } from '@/components/ui/Field'
import { Link, Redirect, useRouter } from '@/lib/router'
import { isDiagnosticRadar } from '@/lib/radarScope'
import { useCan } from '@/lib/can'
import { dateText, useServers } from './api'
import { DomainsPage } from './DomainsPage'
import { TechnologiesPage } from './external-domains/TechnologiesPage'
import { ApplicationsPage } from './applications/ApplicationsPage'
import { PathsPage } from './PathsPage'
import { InternetPublication } from './InternetPublication'
import { ScanFactoryPage } from './ScanFactory'
import { NettracePage } from './NettracePage'
import { SnapshotPage } from './SnapshotPage'

function ServersPage() {
  const { navigate } = useRouter()
  const [q, setQ] = useState('')
  const [offset, setOffset] = useState(0)
  const query = useServers(q, offset)
  return <div className="space-y-4">
    <p className="text-sm text-text-secondary">Все импортированные серверы nginx: внешние и внутренние. Найдите сервер, домен, адрес или backend и откройте его маршруты.</p>
    <input className={`${FIELD} w-full`} aria-label="Поиск серверов nginx" placeholder="Сервер, домен, адрес или backend" value={q} onChange={e => { setQ(e.target.value); setOffset(0) }} />
    {query.isPending && <p role="status">Загрузка серверов…</p>}
    {query.error && <div role="alert"><p>{query.error.message}</p><Button onClick={() => query.refetch()}>Повторить</Button></div>}
    {query.data && <>
      <p className="text-sm text-text-secondary">Найдено серверов: {query.data.total}</p>
      {!query.data.total && <p className="rounded border border-border p-4 text-sm">{q ? 'Совпадений нет.' : 'Конфигурации ещё не загружены. Добавьте файлы в «Настройки → Радар».'}</p>}
      {!!query.data.items.length && <div className="overflow-x-auto"><table className="w-full text-left text-sm"><thead><tr className="border-b border-border">{['Сервер', 'Домены / адреса', 'Маршруты', 'Доступ извне', 'Импорт'].map(t => <th className="p-3" key={t}>{t}</th>)}</tr></thead><tbody>{query.data.items.map(s => <tr key={s.id} className="border-b border-border align-top hover:bg-row-hover"><td className="p-3"><button className="break-all text-left text-primary underline" onClick={() => navigate(`/radar/nginx/${s.id}`)}>{s.hostname}</button><div><DossierGraphLink value={s.hostname} /></div>{s.warnings > 0 && <p className="mt-1 text-xs text-kind-2">Ограничений: {s.warnings}</p>}</td><td className="max-w-sm p-3"><details><summary className="cursor-pointer break-all">{s.domains[0] || 'Без server_name'} · адресов: {s.listen.length}</summary><p className="mt-2 break-all">{s.domains.join(', ')}</p><p className="break-all text-text-secondary">{s.listen.join(', ') || 'listen не задан явно'}</p></details></td><td className="p-3">{s.routes}</td><td className="p-3 text-text-secondary">Не установлен</td><td className="whitespace-nowrap p-3">{dateText(s.imported_at)}</td></tr>)}</tbody></table></div>}
      <div className="flex items-center gap-3"><Button disabled={!offset} onClick={() => setOffset(Math.max(0, offset - 50))}>Назад</Button><span className="text-sm">Страница {offset / 50 + 1}</span><Button disabled={offset + 50 >= query.data.total} onClick={() => setOffset(offset + 50)}>Далее</Button></div>
    </>}
  </div>
}

const sections: { to: string; label: string; icon: LucideIcon }[] = [
  { to: '/radar', label: 'Обзор', icon: List },
  { to: '/radar/access', label: 'Доступ из интернета', icon: Globe },
  { to: '/radar/domains', label: 'External domains', icon: Globe },
  { to: '/radar/applications', label: 'Приложения', icon: AppWindow },
  { to: '/radar/technologies', label: 'Технологии', icon: Layers },
  { to: '/radar/paths', label: 'Пути к приложениям', icon: Network },
  { to: '/radar/nginx', label: 'Конфиги reverse proxy (nginx)', icon: Server },
  { to: '/radar/nettrace', label: 'NetTrace', icon: Cable },
]

export function RadarModule() {
  const { path, search } = useRouter()
  const { write } = useCan('radar')
  const offline = isDiagnosticRadar(search)
  const nginx = /^\/radar\/nginx\/(\d+)$/.exec(path)
  const check = /^\/radar\/access\/(\d+)\/(\d+)$/.exec(path)
  const section = sections.slice(1).find(s => path === s.to || path.startsWith(s.to + '/')) ?? sections[0]
  const scanHosts = path === '/radar/scanfactory'
  if (path === '/radar/search') return <Redirect to={'/radar' + search} />
  return <AppShell sidebar={<aside className="flex w-12 shrink-0 flex-col overflow-y-auto border-r border-grid bg-surface sm:w-56">
    <div className="flex items-center gap-2 p-3 font-semibold"><Radar className="shrink-0 text-primary" size={20} /><span className="hidden sm:inline">Радар</span></div>
    <nav aria-label="Разделы Радара" className="space-y-0.5 px-1 sm:px-2">{sections.map(({ to, label, icon: Icon }) => {
      if (offline && to === '/radar/applications') return null
      const current = !scanHosts && to === section.to
      return <Link key={to} to={to} title={label} aria-label={label} aria-current={current ? 'page' : undefined}
        className={'flex items-center gap-2.5 rounded px-2.5 py-2 text-sm focus-visible:ring-2 focus-visible:ring-focus-ring ' + (current ? 'bg-row-selected font-medium text-primary' : 'text-text-secondary hover:bg-row-hover hover:text-text')}>
        <Icon size={16} className="shrink-0" aria-hidden /><span className="hidden sm:inline">{label}</span>
      </Link>
    })}</nav>
    {write && <Link to="/settings/radar" title="Настройки Радара" aria-label="Настройки Радара" className="m-1 mt-3 flex items-center gap-2 border-t border-grid px-2.5 py-3 text-sm text-text-secondary hover:text-text"><Settings size={16} /><span className="hidden sm:inline">Настройки</span></Link>}
  </aside>}>
    <RadarDataset><div className="h-full min-h-0 overflow-auto p-4 md:p-6"><div className={section.to === '/radar/domains' ? 'space-y-4' : 'mx-auto max-w-7xl space-y-4'}>
      {!nginx && section.to !== '/radar/domains' && <h1 className="text-xl font-semibold">{scanHosts ? 'Хосты ScanFactory' : section.label}</h1>}
      {scanHosts ? <ScanFactoryPage /> : nginx ? <SnapshotPage key={nginx[1]} id={Number(nginx[1])} />
        : check ? <InternetPublication key={path} device={Number(check[1])} index={Number(check[2])} />
        : section.to === '/radar/domains' ? <DomainsPage />
        : section.to === '/radar/applications' ? (offline ? <p>Приложения недоступны в диагностическом срезе.</p> : <ApplicationsPage />)
        : section.to === '/radar/technologies' ? <TechnologiesPage />
        : section.to === '/radar/nginx' ? <ServersPage /> : section.to === '/radar/nettrace' ? <NettracePage />
        : <PathsPage key={section.to} section={section.to} />}
    </div></div></RadarDataset>
  </AppShell>
}
