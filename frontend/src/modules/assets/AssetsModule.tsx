import { Redirect, useRouter } from '@/lib/router'
import { AppShell } from '@/components/layout/AppShell'
import { ErrorBoundary } from '@/components/ErrorBoundary'
import { ExternalDomainsPage } from './pages/ExternalDomainsPage'
import { AssetsSidebar } from './AssetsSidebar'
import { AssetsPage } from './pages/AssetsPage'
import { GroupsPage } from './pages/GroupsPage'
import { JobsPage } from './pages/JobsPage'
import { NetworksPage } from './pages/NetworksPage'
import { OverviewPage } from './pages/OverviewPage'
import { UsersPage } from './pages/UsersPage'
import { SoftwarePage } from './pages/SoftwarePage'
import { ContainerImagesPage } from './pages/ContainerImagesPage'

/** Маршруты модуля Assets — всё под /assets. Реестр один на платформу, поэтому в адресе нет сервера или домена. */
export function AssetsModule() {
  const { path, navigate } = useRouter()

  let page: React.ReactNode
  if (path === '/assets') page = <OverviewPage />
  else if (path === '/assets/list') page = <AssetsPage />
  else if (path === '/assets/external-domains') page = <ExternalDomainsPage />
  else if (path === '/assets/software') page = <SoftwarePage />
  else if (path === '/assets/users') page = <UsersPage />
  else if (path === '/assets/groups') page = <GroupsPage />
  else if (path === '/assets/networks') page = <NetworksPage />
  else if (path === '/assets/container-images') page = <ContainerImagesPage />
  else if (path === '/assets/jobs') page = <JobsPage />
  else return <Redirect to="/assets" />

  return (
    <AppShell sidebar={<AssetsSidebar />}>
      <ErrorBoundary key={path} resetLabel="Показать снова" onReset={() => navigate('/assets')}>
        {page}
      </ErrorBoundary>
    </AppShell>
  )
}
