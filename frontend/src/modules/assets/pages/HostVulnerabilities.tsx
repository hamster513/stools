import { Link } from '@/lib/router'
import { useCan } from '@/lib/can'
import { LEVEL_LABELS } from '@/modules/vm/api/types'
import { LEVEL_TEXT } from '@/modules/vm/components/RiskBadge'
import { useHostVulnerabilities } from '../api/hostReport'

export function HostVulnerabilityBadge({ assetId }: { assetId: number }) {
  const { read } = useCan('vm')
  const query = useHostVulnerabilities(assetId)
  if (!read) return null
  const data = query.data
  return <div aria-label="Критичность уязвимостей хоста" className="mt-1 text-[11px] text-text-secondary">
    {query.isPending ? 'Уязвимости VM: загрузка…' : query.error ? 'Не удалось получить критичность VM' : data && <>
      Критичность уязвимостей: {data.state === 'no_data' ? 'нет данных VM' : data.summary.level && data.summary.score !== null ?
        <Link to={`/vm/vulns?asset_id=${assetId}`} className={`font-medium underline ${LEVEL_TEXT[data.summary.level]}`} title="Максимальный уровень открытой уязвимости, по шкале VM">
          {LEVEL_LABELS[data.summary.level]} · {data.summary.score}
        </Link> : 'нет открытых в VM'}
    </>}
  </div>
}
