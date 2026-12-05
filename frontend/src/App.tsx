import { useEffect, useMemo } from 'react'
import { useMe, type MeResponse } from '@/api/auth'
import { sessionKey } from '@/api/listCache'
import { Redirect, RouterProvider, useRouter } from '@/lib/router'
import { applyTheme, readStoredTheme } from '@/lib/theme'
import { AppShell } from '@/components/layout/AppShell'
import { ErrorBoundary } from '@/components/ErrorBoundary'
import { FullPageSpinner } from '@/components/ui/Spinner'
import { ErrorState } from '@/components/ui/ErrorState'
import { LoginPage } from '@/pages/LoginPage'
import { ChangeAnalysisPage } from '@/platform/changes/ChangeHistory'
import { SearchPage } from '@/platform/search/SearchPage'
import { atLeast, type Area } from '@/platform/access/types'
import { HelpPage } from '@/help/pages/HelpPage'
import { findModule } from '@/platform/modules'
import { Forbidden } from '@/platform/settings/Forbidden'
import { ModuleStubPage } from '@/platform/ModuleStubPage'
import { SettingsShell } from '@/platform/settings/SettingsShell'
import { MyFindingsPage } from '@/platform/findings/MyFindingsPage'
import { AttackModule } from '@/modules/attack/AttackModule'
import { SiemModule } from '@/modules/siem/SiemModule'
import { VmModule } from '@/modules/vm/VmModule'
import { AdModule } from '@/modules/ad/AdModule'
import { KscModule } from '@/modules/ksc/KscModule'
import { AssetsModule } from '@/modules/assets/AssetsModule'
import { RadarModule } from '@/modules/radar/RadarModule'
import { ToolboxModule } from '@/modules/toolbox/ToolboxModule'

/** Модули, чьи настройки жили на /<модуль>/settings до переезда в общие настройки. */
const MOVED_SETTINGS = new Set(['attack', 'siem', 'vm', 'ad', 'ksc', 'assets', 'toolbox', 'radar'])

/**
 * Прежние адреса: /snapshots/…, /upload (до появления модулей), /siem/upload
 * и /<модуль>/settings (до переезда настроек в /settings/<модуль>), а также
 * /settings/users|groups|roles|security|oidc (до объединения в «Доступ»). На них ведут
 * закладки и ссылки в чужих инструкциях — переводим на новые, а не ломаем.
 */
function legacyPath(path: string, tail: string): string | null {
  if (['/settings/siem', '/settings/siem/', '/siem/settings'].includes(path) && tail.split('#')[1] === 'hunting') {
    return `/settings/siem-hunting${tail}`
  }
  if (path === '/fw') return '/radar'
  if (path === '/toolbox/lookup') return '/search'
  if (path.startsWith('/snapshots/')) return `/siem${path}${tail}`
  if (path === '/upload' || path === '/siem/upload') return `/settings/siem${tail}`
  const m = /^\/([a-z]+)\/settings$/.exec(path)
  if (m && MOVED_SETTINGS.has(m[1])) return `/settings/${m[1]}${tail}`
  const access = /^\/settings\/(users|groups|roles)(\/.*)?$/.exec(path)
  if (access) return `/settings/access/${access[1]}${access[2] ?? ''}${tail}`
  if (/^\/settings\/security\/?$/.test(path)) return `/settings/access/login${tail}`
  // Свой якорь заменяет прежний: OIDC теперь блок вкладки «Вход», а не отдельная страница.
  if (/^\/settings\/oidc\/?$/.test(path)) return `/settings/access/login${tail.split('#')[0]}#oidc`
  return null
}

function Root() {
  const { path, navigate } = useRouter()
  const { data: me, dataUpdatedAt, isLoading, isError, refetch } = useMe()
  const enteredAt = useMemo(() => Date.now(), [path])
  const needsSessionCheck = !!me && dataUpdatedAt < enteredAt - 15_000
  useEffect(() => {
    if (needsSessionCheck && !isError) void refetch()
  }, [needsSessionCheck, isError, refetch])

  useEffect(() => {
    if (isLoading || isError) return
    if (!me && path !== '/login') {
      navigate('/login', { replace: true })
    }
  }, [isLoading, isError, me, path, navigate])

  // Тема из профиля главнее той, что применена до рендера по localStorage:
  // так выбор доезжает до браузера, где его не делали.
  useEffect(() => {
    if (me && me.theme !== readStoredTheme()) applyTheme(me.theme)
  }, [me])

  if (path === '/login') {
    return <LoginPage />
  }

  if (isError) {
    return (
      <div className="flex min-h-screen items-center justify-center p-6">
        <ErrorState
          message="Не удалось проверить сессию. Проверьте соединение и повторите попытку."
          onRetry={() => { void refetch() }}
        />
      </div>
    )
  }

  if (isLoading || !me || needsSessionCheck) {
    // useEffect выше уже планирует переход на /login — не рендерим пусто.
    return <FullPageSpinner />
  }

  return <AuthorizedRoutes key={sessionKey(me)} me={me} />
}

function AuthorizedRoutes({ me }: { me: MeResponse }) {
  const { path, search } = useRouter()
  // Хвост — строка запроса и якорь: /vm/settings#zones ведёт к той же секции.
  const legacy = legacyPath(path, search + window.location.hash)
  if (legacy) return <Redirect to={legacy} />

  if (path === '/changes') return <AppShell><ChangeAnalysisPage /></AppShell>
  if (path === '/search' || path === '/search/') return <AppShell><SearchPage /></AppShell>

  // Общие настройки — не модуль: они над модулями и живут в своей оболочке.
  if (path === '/settings' || path.startsWith('/settings/')) return <SettingsShell />

  // «Мои находки» — тоже над модулями: находки всех модулей, назначенные мне.
  if (path === '/findings')
    return (
      <AppShell>
        <MyFindingsPage />
      </AppShell>
    )

  // Справка — тоже над модулями: оглавление вместо сайдбара модуля.
  if (path === '/help' || path.startsWith('/help/'))
    return (
      <AppShell>
        <HelpPage />
      </AppShell>
    )

  // Первый сегмент пути — модуль. Корень и неизвестные пути ведут в первый
  // открытый пользователю модуль, а без модулей — в профиль: пустой экран
  // хуже любого выбора.
  const module = findModule(path.split('/')[1] ?? '')
  if (!module) {
    return <Redirect to="/search" />
  }

  // Закрытый модуль по прямой ссылке — отказ в оболочке, а не 403 на каждом
  // запросе. У заглушек «в разработке» области прав нет — их видят все.
  if (module.status === 'available' && !atLeast(me.access, module.id as Area, 'read'))
    return (
      <AppShell>
        <Forbidden kind="module" />
      </AppShell>
    )

  if (module.id === 'attack') return <AttackModule />
  if (module.id === 'siem') return <SiemModule />
  if (module.id === 'vm') return <VmModule />
  if (module.id === 'ad') return <AdModule />
  if (module.id === 'ksc') return <KscModule />
  if (module.id === 'assets') return <AssetsModule />
  if (module.id === 'radar') return <RadarModule />
  if (module.id === 'toolbox') return <ToolboxModule />

  return (
    <AppShell>
      <ModuleStubPage module={module} />
    </AppShell>
  )
}

export default function App() {
  return (
    <RouterProvider>
      {/* Внешняя ловушка на случай ошибки в самой оболочке или роутере. */}
      <ErrorBoundary resetLabel="Перезагрузить" onReset={() => window.location.reload()}>
        <Root />
      </ErrorBoundary>
    </RouterProvider>
  )
}
