import { useState } from 'react'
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
  const { path, navigate } = useRouter()
  const [handoff, setHandoff] = useState<File>()
  if (handoff && path !== '/toolbox/scrub/new' && path !== '/toolbox/mail') setHandoff(undefined)
  const job = matchPath('/toolbox/scrub/:id', path)
  const jobId = job && /^\d+$/.test(job.id) ? Number(job.id) : null

  let page: React.ReactNode
  if (path === '/toolbox') page = <ScrubJobsPage />
  else if (path === '/toolbox/scrub/new') page = <NewJobForm initialFile={handoff} onAccepted={() => setHandoff(undefined)} />
  else if (path === '/toolbox/mail') page = <InvestigationPage kind="mail" onScrub={file => { setHandoff(file); navigate('/toolbox/scrub/new') }} />
  else if (path === '/toolbox/windows-events') page = <WindowsEventsPage />
  else if (path === '/toolbox/files') page = <FileInspectorPage />
  else if (path === '/toolbox/ioc') page = <InvestigationPage kind="ioc" />
  else if (path === '/toolbox/url') page = <InvestigationPage kind="url" />
  else if (jobId !== null) page = <ScrubJobPage id={jobId} />
  else if (path === '/toolbox/reverse') page = <ReversePage />
  else if (path === '/toolbox/aliases') page = <AliasesPage />
  else if (path === '/toolbox/lookup') page = <Redirect to="/search" />
  else if (path === '/toolbox/pdql') page = <PdqlPage />
  else if (path === '/toolbox/compare') page = <ComparePage />
  else if (path === '/toolbox/validator') page = <ValidatorPage />
  else if (path === '/toolbox/data') page = <StructuredPage />
  else if (path === '/toolbox/decoder') page = <DecoderPage />
  else if (path === '/toolbox/regex') page = <RegexPage />
  else if (path === '/toolbox/certificates') page = <CertificatesPage />
  else if (path === '/toolbox/base64') page = <Base64Page />
  else if (path === '/toolbox/ip') page = <IpCalcPage />
  else if (path === '/toolbox/linux') page = <UnixTimePage />
  else if (path === '/toolbox/linux/cron') page = <CronPage />
  else return <Redirect to="/toolbox" />
  const section = sectionFor(path)

  return (
    <AppShell sidebar={<ToolboxSidebar compactOnMobile={['/toolbox/pdql', '/toolbox/compare', '/toolbox/data', '/toolbox/validator', '/toolbox/windows-events', '/toolbox/mail', '/toolbox/files', '/toolbox/ioc', '/toolbox/url'].includes(path)} />}>
      <div className="flex h-full min-h-0 flex-col">
        {section && <SectionHeader section={section} path={path} />}
        <div className="min-h-0 flex-1">
          <ErrorBoundary key={path} resetLabel="Показать снова" onReset={() => navigate('/toolbox')}>
            {page}
          </ErrorBoundary>
        </div>
      </div>
    </AppShell>
  )
}
