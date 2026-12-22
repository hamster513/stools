import { useState } from 'react'
import { X } from 'lucide-react'
import { Button } from '@/components/ui/Button'
import { ErrorState } from '@/components/ui/ErrorState'
import { useCan } from '@/lib/can'
import { Link } from '@/lib/router'
import { ScanStatus } from '../external-domains/ScanStatus'
import { domainHref, technologyHref, when } from '../external-domains/model'
import { useDetail } from './api'
import { AppLinks, ReportLink, ScoreDetails } from './common'
import { ApplicationForm } from './ApplicationForm'
import { Issues } from './Findings'
import { CRITICALITY, MATCH, bindingLabel, url, type Detail, type Evidence, type Fact } from './model'

const statuses: Record<string, string> = {
  local: 'На этом же сервере', backend: 'Сервер приложения', ambiguous: 'Неоднозначная связь',
  dynamic: 'Зависит от переменной', cycle: 'Циклический маршрут', unknown: 'Не определено',
}
const kinds: Record<string, string> = { dns: 'DNS', routes: 'Маршруты nginx', publications: 'Публикации NetTrace' }
const link = 'text-primary hover:underline'

function Facts({ facts }: { facts: Fact[] }) {
  if (!facts.length) return <p className="text-xs text-text-secondary">Нет наблюдений по доступным источникам.</p>
  return <dl className="divide-y divide-grid text-xs">
    {facts.map((f, i) => <div key={i} className="grid gap-1 break-words py-2 sm:grid-cols-[minmax(0,1.1fr)_minmax(0,2fr)_minmax(0,1fr)]">
      <dt className="font-medium">{f.label}</dt>
      <dd className="whitespace-pre-wrap">{f.value}</dd>
      <dd className="text-text-secondary">
        <p>{f.source} {f.confirmed === false && <span className="text-kind-2">· Уточнить</span>}
          {f.confirmed === true && '· Подтверждено'}</p>
        <p>{f.at ? when(f.at) : 'Дата неизвестна'}</p>
      </dd>
    </div>)}
  </dl>
}

function Observation({ item, vm }: { item: Evidence; vm: boolean }) {
  return <section className="space-y-3 border-t border-grid pt-4">
    <div className="flex flex-wrap items-baseline gap-x-4 gap-y-1">
      <h3 className="break-all font-semibold">{item.domain}</h3>
      <Link to={domainHref('', item.domain)} className={link}>Отчёты домена</Link>
      <Link to={'/changes?source=external_domains&domain=' + encodeURIComponent(item.domain)} className={link}>Изменения</Link>
      <Link to={domainHref('?view=registry', item.domain) + '&tab=routes'} className={link}>Маршруты nginx</Link>
    </div>
    <ScanStatus item={item} name={item.domain} />
    <Facts facts={item.facts} />
    <details>
      <summary className="cursor-pointer rounded py-1 font-medium">Технологии · {item.technologies.length}</summary>
      {!!item.technologies.length && <ul className="divide-y divide-grid text-xs">
        {item.technologies.map((t, i) => <li key={i} className="flex flex-wrap items-baseline gap-x-4 gap-y-1 py-2">
          <Link className={link + ' break-all'} to={technologyHref(item.domain, t.name)}>{t.name} · {t.version || 'Версия неизвестна'}</Link>
          <span className="break-all font-mono">{t.port ? ':' + t.port : ''}{t.path}</span>
          {t.eol && <span className="text-kind-2">Поддержка завершена</span>}
          {vm && <Link className={link} to={url({ view: 'threats', for_domain: item.domain, technology: t.name })}>{MATCH[t.status]}</Link>}
          <ReportLink origin={t} />
        </li>)}
      </ul>}
    </details>
    <div>
      <h4 className="font-medium">Маршруты и серверы · {item.routes.length}</h4>
      {!item.routes.length && <p className="mt-1 text-xs text-text-secondary">Сопоставленных маршрутов нет.</p>}
      {item.routes.map((r, i) => <details className="mt-1 rounded border border-grid p-2" key={i}>
        <summary className="cursor-pointer break-all text-xs">
          <span className="font-mono">{r.port ? ':' + r.port : 'Порт неизвестен'} {r.path} → {r.address || 'Адрес не определён'}</span>
          <span className="ml-3 text-text-secondary">{statuses[r.status] || r.status}</span>
        </summary>
        <Facts facts={r.facts} />
      </details>)}
    </div>
  </section>
}

function Report({ data, vm }: { data: Detail; vm: boolean }) {
  const { app, domain, sample } = data
  const filter = { for_app: app?.id, for_domain: domain }
  const { write } = useCan('radar')
  return <div className="space-y-4 p-4 text-sm">
    {sample && <section className="space-y-1 rounded border border-primary p-3">
      <h3 className="font-semibold">{kinds[sample.kind] || sample.kind} · Снимок №{sample.id}</h3>
      <p className="text-xs text-text-secondary">{when(sample.at)} · Из истории изменений</p>
      <ul className="list-disc break-words pl-4">{sample.values.map((value, i) => <li key={i}>{value}</li>)}</ul>
      <p className="text-xs text-text-secondary">Ниже приведено текущее досье.</p>
    </section>}
    {app ? <section className="space-y-2">
      <dl className="grid grid-cols-2 gap-3 break-words md:grid-cols-4">
        {[['Владелец', app.owner], ['Инфраструктура', app.infrastructure_owner], ['Подразделение', app.department],
          ['Критичность системы', CRITICALITY[app.criticality]]].map(([label, value]) => <div key={label}>
          <dt className="text-xs text-text-secondary">{label}</dt><dd>{value || '—'}</dd>
        </div>)}
      </dl>
      <div className="flex flex-wrap gap-x-3 gap-y-1">
        {app.bindings.map(b => <Link key={bindingLabel(b)} className={link + ' break-all'} to={url({ view: 'domains', domain: b.domain })}>{bindingLabel(b)}</Link>)}
        {!app.bindings.length && <p className="text-text-secondary">Домены пока не привязаны.</p>}
      </div>
      <p className="text-xs text-text-secondary">Карточку изменил {app.updated_by} · {when(app.updated_at)}</p>
    </section> : <section className="space-y-2">
      <AppLinks apps={data.apps} />
      {write && domain && <div className="flex flex-wrap gap-3">
        <Link className={link} to={url({ create: domain })}>Создать приложение</Link>
        <Link className={link} to={url({ bind: domain })}>Привязать к существующему</Link>
      </div>}
    </section>}
    <ScoreDetails data={data} />
    <div className="flex flex-wrap gap-4">
      <Link className={link} to={url({ view: 'issues', ...filter })}>Открыть в очереди замечаний</Link>
      {vm && <Link className={link} to={url({ view: 'threats', ...filter })}>Влияние угроз</Link>}
    </div>
    {!!data.issues.length && <details>
      <summary className="cursor-pointer py-1 font-semibold">Расхождения и замечания · {data.issues.length}</summary>
      <Issues items={data.issues} />
    </details>}
    {data.domains.map(item => <Observation key={item.domain} item={item} vm={vm} />)}
  </div>
}

type Actions = { close: () => void; saved: (id: number) => void }
function Header({ title, close, edit }: { title: string; close: () => void; edit?: () => void }) {
  return <header className="sticky top-0 z-10 flex items-center gap-2 border-b border-grid bg-surface px-4 py-3">
    <h2 className="mr-auto min-w-0 break-words text-lg font-semibold">{title}</h2>
    {edit && <Button onClick={edit}>Изменить</Button>}
    <Button variant="ghost" aria-label="Закрыть досье" onClick={close}><X size={17} aria-hidden /></Button>
  </header>
}

export function CreateApplication({ close, saved, domain }: Actions & { domain: string }) {
  return <>
    <Header title="Новое приложение" close={close} />
    <ApplicationForm saved={saved} cancel={close} bind={domain} />
  </>
}

export function Dossier({ id, domain, vm, at, close, saved, bind, sample }: Actions & {
  id: number | null; domain: string; vm: boolean; at?: string | null; bind?: string; sample?: string | null
}) {
  const { write } = useCan('radar')
  const [editing, setEditing] = useState(!!bind)
  const { data, isPending, error, refetch } = useDetail(id, domain, at, sample)
  const edit = write && data?.app && editing
  const title = edit ? 'Редактирование приложения' : data?.app?.name || domain || 'Досье приложения'
  return <>
    <Header title={title} close={close} edit={write && data?.app && !editing ? () => setEditing(true) : undefined} />
    {isPending && <p role="status" className="p-4">Загрузка досье…</p>}
    {error && <ErrorState message={error.message} onRetry={() => refetch()} />}
    {data && (edit && data.app ? <ApplicationForm app={data.app} bind={bind} cancel={bind ? close : () => setEditing(false)}
      saved={app => { setEditing(false); saved(app) }} /> : <>
      <p className="px-4 pt-3 text-xs text-text-secondary">{data.at ? 'Расчёт от ' + when(data.at) : 'Нет расчёта'}</p>
      <Report data={data} vm={vm} />
    </>)}
  </>
}
