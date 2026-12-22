import { lazy,Suspense,useState } from 'react'
import {useMe} from '@/api/auth'
import {Link} from '@/lib/router'
import {bench,useDesk} from './lib/desk'
import {DeskProvider} from './components/DeskProvider'
const WorkbenchPage=lazy(()=>import('./pages/WorkbenchPage').then(m=>({default:m.WorkbenchPage})))
import { FileInspectorPage } from './components/FileInspector'
import { WindowsEventsPage } from './pages/WindowsEventsPage'
import { InvestigationPage } from './pages/InvestigationPage'
import { matchPath, Redirect, useRouter } from '@/lib/router'
import { AppShell } from '@/components/layout/AppShell'
import { ErrorBoundary } from '@/components/ErrorBoundary'
import { SectionHeader } from './components/SectionHeader'
import { sectionFor } from './nav'
import { ToolboxSidebar } from './ToolboxSidebar'
import { AliasesPage } from './pages/AliasesPage'
import { Base64Page } from './pages/Base64Page'
import { CronPage } from './pages/CronPage'
import { IpCalcPage } from './pages/IpCalcPage'
import { NewJobForm } from './pages/NewJobForm'
import { ReversePage } from './pages/ReversePage'
import { ScrubJobPage } from './pages/ScrubJobPage'
import { ScrubJobsPage } from './pages/ScrubJobsPage'
import { PdqlPage } from './pages/PdqlPage'
import { ComparePage } from './pages/ComparePage'
import { ValidatorPage } from './pages/ValidatorPage'
import { StructuredPage } from './pages/StructuredPage'
import { DecoderPage } from './pages/DecoderPage'
import { RegexPage } from './pages/RegexPage'
import { CertificatesPage } from './pages/CertificatesPage'
import { UnixTimePage } from './pages/UnixTimePage'

/** Маршруты модуля ToolBox — всё под /toolbox. Blindspot (очистка файлов) — на прежних адресах. */
export function ToolboxModule() {
  const {data:me}=useMe()
  return me?<ByOwner key={me.login+'-'+JSON.stringify(me.access)} login={me.login}/>:null
}
function ByOwner({login}:{login:string}){
  const [handoff,setHandoff]=useState<File>()
  const {path}=useRouter()
  if(handoff&&path!=='/toolbox/scrub/new')setHandoff(undefined)
  return <DeskProvider login={login} onScrub={setHandoff}><Inner handoff={handoff} setHandoff={setHandoff}/></DeskProvider>
}
function Inner({handoff,setHandoff}:{handoff?:File;setHandoff:(f:File|undefined)=>void}){
  const { path, navigate } = useRouter()
  const desk=useDesk()
  const related:Record<string,string[]>={linux:['linux-host','linux-permissions','linux-ssh','linux-audit','data-time'],ip:['net-ip','net-routes','net-pcap','net-firewall'],mail:['mail-route','bulletin'],files:['file-metadata','file-hash','file-checksums'],ioc:['ioc-context','bulletin','cve-list'],url:['url-tree'],'windows-events':['win-correlation','win-events','win-access'],data:['logs-extra','linux-journal','linux-audit'],validator:['data-yaml','data-toml','data-schema','xsd'],compare:['data-compare','data-config','sbom'],certificates:['file-chain','file-csr','file-cert-compare'],decoder:['file-jwt','base64'],base64:['decoder'],pdql:['cve-list','ldap','siem']}
  const more=desk.entries.filter(t=>related[path.slice(9)]?.includes(t.id))

  const job = matchPath('/toolbox/scrub/:id', path)
  const jobId = job && /^\d+$/.test(job.id) ? Number(job.id) : null

  let page: React.ReactNode
  if(path.startsWith(bench))page=<Suspense fallback={<p>Загрузка…</p>}><WorkbenchPage key={path} id={path.slice(bench.length)}/></Suspense>
  else if (path === '/toolbox') page = <ScrubJobsPage />
  else if (path === '/toolbox/scrub/new') page = <NewJobForm initialFile={handoff} onAccepted={() => setHandoff(undefined)} />
  else if (path === '/toolbox/mail') page = <InvestigationPage kind="mail" onScrub={file => { setHandoff(file); navigate('/toolbox/scrub/new') }} />
  else if (path === '/toolbox/windows-events') page = <WindowsEventsPage />
  else if (path === '/toolbox/files') page = <FileInspectorPage />
  else if (path === '/toolbox/ioc') page = <InvestigationPage kind="ioc" initialText={desk.incoming}/>
  else if (path === '/toolbox/url') page = <InvestigationPage kind="url" />
  else if (jobId !== null) page = <ScrubJobPage id={jobId} />
  else if (path === '/toolbox/reverse') page = <ReversePage />
  else if (path === '/toolbox/aliases') page = <AliasesPage />
  else if (path === '/toolbox/lookup') page = <Redirect to="/search" />
  else if (path === '/toolbox/pdql') page = <PdqlPage initialCves={desk.incoming?desk.incoming.split('\n'):undefined} />
  else if (path === '/toolbox/compare') page = <ComparePage />
  else if (path === '/toolbox/validator') page = <ValidatorPage />
  else if (path === '/toolbox/data') page = <StructuredPage initialText={desk.incoming}/>
  else if (path === '/toolbox/decoder') page = <DecoderPage initialText={desk.incoming}/>
  else if (path === '/toolbox/regex') page = <RegexPage />
  else if (path === '/toolbox/certificates') page = <CertificatesPage />
  else if (path === '/toolbox/base64') page = <Base64Page />
  else if (path === '/toolbox/ip') page = <IpCalcPage />
  else if (path === '/toolbox/linux') page = <UnixTimePage />
  else if (path === '/toolbox/linux/cron') page = <CronPage />
  else return <Redirect to="/toolbox" />
  const section = sectionFor(path)

  return (
    <AppShell sidebar={<ToolboxSidebar/>}>
      <div className="flex h-full min-h-0 flex-col">
        {section && <SectionHeader section={section} path={path} />}
        {!!more.length&&<div className="flex shrink-0 gap-4 overflow-x-auto whitespace-nowrap border-b border-grid px-4 py-2 text-xs text-text-secondary">{more.map(t=><Link className="hover:text-text hover:underline" key={t.id} to={t.to}>{t.title}</Link>)}</div>}
        <div className="min-h-0 flex-1">
          <ErrorBoundary key={path} resetLabel="Показать снова" onReset={() => navigate('/toolbox')}>
            {page}
          </ErrorBoundary>
        </div>
      </div>
    </AppShell>
  )
}
