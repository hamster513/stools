import { accessLabels, type FirewallStatus } from './firewall'
import { overviewFields } from './pathApi'
import { FIELD } from '@/components/ui/Field'
import { FilterChips, FiltersButton } from '@/platform/filters/FiltersBar'
import { useFiltersPanel } from '@/platform/filters/useFiltersPanel'

const severityOptions: Record<string, string> = { critical: 'Критическая', high: 'Высокая', medium: 'Средняя', low: 'Низкая', clean: 'Без открытых уязвимостей', unknown: 'Нет данных VM' }

export function OverviewFilters({ params, setParam, assetsReadable, vmReadable }: { params: URLSearchParams; assetsReadable: boolean; vmReadable: boolean; setParam: (key: string, value: string) => void }) {
  const panel = useFiltersPanel('radar-overview')
  const fields = overviewFields.filter(([key]) => key !== 'severity_filter' || assetsReadable)
  const visibleSeverity = vmReadable || params.get('severity_filter') === 'critical' ? params.get('severity_filter') : ''
  const chips = fields.flatMap(([key, label]) => {
    const value = key === 'severity_filter' ? visibleSeverity : params.get(key)
    return value ? [{ label: label + ' · ' + (key === 'severity_filter' ? severityOptions[value] : key === 'firewall_access' ? accessLabels[value as FirewallStatus] ?? value : value), clear: () => setParam(key, '') }] : []
  })
  return <div className="border-b border-grid bg-surface">
    <div className="flex flex-wrap items-center gap-3 px-3 py-2.5">
      <FiltersButton open={panel.open} onToggle={panel.toggle} count={chips.length} />
      <input aria-label="Поиск по IP или сервису" placeholder="IP, сервер, сервис или firewall" className={FIELD + ' min-w-40 flex-1'}
        value={params.get('q') ?? ''} onChange={e => setParam('q', e.target.value)} />
      <label className="flex items-center gap-2 text-sm">Группировать
        <select className={FIELD} value={params.get('group_by') === 'server' ? 'server' : 'internal'}
          onChange={e => setParam('group_by', e.target.value)}>
          <option value="internal">По внутреннему адресу</option><option value="server">По имени сервера</option>
        </select>
      </label>
      {!panel.open && <FilterChips chips={chips} />}
    </div>
    {panel.open && <div className="grid gap-2 border-t border-grid p-3 sm:grid-cols-2 xl:grid-cols-6">
      {fields.map(([key, label]) => <label key={key} className="grid gap-1 text-xs text-text-secondary">{label}
        {key === 'firewall_access' ? <select className={FIELD} value={params.get(key) ?? ''} onChange={e => setParam(key, e.target.value)}>
          <option value="">Все</option>{Object.entries(accessLabels).map(([v, name]) => <option key={v} value={v}>{name}</option>)}
        </select> : key === 'severity_filter' ? <select className={FIELD} value={visibleSeverity ?? ''} onChange={e => setParam(key, e.target.value)}>
          <option value="">Все</option>{Object.entries(severityOptions).filter(([v]) => vmReadable || v === 'critical')
            .map(([v, name]) => <option key={v} value={v}>{name}</option>)}
        </select> : key === 'protocol_filter' ? <select className={FIELD} value={params.get(key) ?? ''} onChange={e => setParam(key, e.target.value)}>
          <option value="">Все</option>{['tcp', 'udp', 'icmp', 'any'].map(v => <option key={v} value={v}>{v.toUpperCase()}</option>)}
        </select> : <input className={FIELD} value={params.get(key) ?? ''} inputMode={key === 'port_filter' ? 'numeric' : 'text'}
          onChange={e => {
            const value = e.target.value
            if (key !== 'port_filter' || value === '' || (/^\d{1,5}$/.test(value) && Number(value) >= 1 && Number(value) <= 65535)) setParam(key, value)
          }} />}
      </label>)}
    </div>}
  </div>
}
