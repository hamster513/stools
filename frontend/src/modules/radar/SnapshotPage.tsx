import { useState } from 'react'
import { DossierGraphLink } from './DossierGraphLink'
import { Button } from '@/components/ui/Button'
import { useRouter } from '@/lib/router'
import { NginxDescription } from './NginxDescription'
import { NginxGraphs } from './NginxGraphs'
import { NginxSources } from './NginxSources'
import { dateText, useHistory, useSnapshot } from './api'

const tabs = [['graph', 'Связи'], ['config', 'Описание конфигурации'], ['sources', 'Источники'], ['history', 'История']] as const
type Tab = typeof tabs[number][0]

export function SnapshotPage({ id }: { id: number }) {
  const query = useSnapshot(id)
  const { navigate } = useRouter()
  const [tab, setTab] = useState<Tab>('graph')
  const [file, setFile] = useState('')
  const history = useHistory(tab === 'history' ? query.data?.server_id ?? 0 : 0)
  if (query.isPending) return <p role="status">Загрузка снимка…</p>
  if (query.error) return <div role="alert"><p>{query.error.message}</p><Button onClick={() => query.refetch()}>Повторить</Button></div>
  const data = query.data, doc = data.document
  function showSource(path: string) { setFile(path); setTab('sources') }
  return <div className="min-w-0 space-y-4">
    <header className="flex flex-wrap items-start justify-between gap-2">
      <h1 className="text-xl font-semibold">Конфиги reverse proxy (nginx)</h1>
      <div className="ml-auto min-w-0 text-right"><h2 className="break-all text-lg font-semibold">{data.hostname}</h2><DossierGraphLink value={data.hostname} />
        <p className="text-xs text-text-secondary">Импорт {dateText(data.imported_at)}</p></div>
    </header>
    <Button onClick={() => navigate('/radar/nginx')}>← Все серверы</Button>
    <div className="flex flex-wrap gap-2">{tabs.map(([key, title]) =>
      <Button key={key} aria-pressed={tab === key} variant={tab === key ? 'primary' : 'secondary'} onClick={() => { setTab(key); setFile('') }}>{title}</Button>)}</div>
    {tab === 'graph' && <NginxGraphs doc={doc} showSource={showSource} />}
    {tab === 'config' && <NginxDescription doc={doc} showSource={showSource} />}
    {(tab === 'config' || tab === 'graph') && !!doc.warnings.length && <details className="rounded border border-border p-3 text-sm"><summary className="cursor-pointer">Ограничения разбора: {doc.warnings.length}</summary><ul className="mt-2 list-disc space-y-1 pl-5">{doc.warnings.map(w => <li key={w}>{w}</li>)}</ul></details>}
    {tab === 'sources' && <NginxSources key={file} snapshot={data} initialFile={file} />}
    {tab === 'history' && <div className="space-y-2"><p className="text-sm text-text-secondary">Последние 50 снимков.</p>{history.isPending && <p role="status">Загрузка истории…</p>}{history.error && <p role="alert">{history.error.message}</p>}{history.data?.items.map(s => <div key={s.id}><Button disabled={s.id === id} onClick={() => navigate(`/radar/nginx/${s.id}`)}>{dateText(s.imported_at)} · {s.sha256.slice(0, 12) || 'без исходника'}{s.id === id ? ' · открыт' : ''}</Button></div>)}</div>}
  </div>
}
