import { errorText } from '@/api/client'
import { Link } from '@/lib/router'
import { date, number, period, route, useReport } from '@/modules/siem/monitoring/api'

export function HostSiemPanel({ assetId }: { assetId: number }) {
  const { data, error, isPending } = useReport({ asset_id: assetId, limit: 10 })
  const run = data?.run
  const included = run?.all_sources || run?.targets.some(asset => asset.id === assetId)
  return (
    <section className="space-y-3 text-sm">
      <h3 className="font-semibold">События SIEM</h3>
      {isPending && <p role="status">Загружаем источники…</p>}
      {error && <p role="alert">{errorText(error, 'Не удалось получить данные SIEM')}</p>}
      {data && !run && <p>Пока нет успешного сбора из SIEM.</p>}
      {data && run && (
        <>
          <p>Последний успешный сбор #{run.id} · {period(run)}</p>
          <p className="text-xs text-text-secondary">Завершён {run.finished_at && date(Date.parse(run.finished_at))} · EPS по хранилищу</p>
          {data.total === 0 ? (
            <p>{included ? 'За период нет событий от привязанных источников.' : 'Актив не входил в пилот этого запуска.'}</p>
          ) : (
            <>
              <p>Источников {number(data.total)} · Событий {number(data.summary.events)} · Средний EPS {number(data.summary.eps)}</p>
              <ul className="divide-y divide-grid">
                {data.items.map(row => (
                  <li key={row.key} className="py-2">
                    <div className="break-all font-medium">{[row.host || row.ip, row.vendor, row.product, row.subsystem].filter(Boolean).join(' · ')}</div>
                    <div className="text-xs text-text-secondary">
                      Событий {number(row.count)} · Средний EPS {number(row.eps)} · Пиковый EPS {number(row.peak)}
                    </div>
                    <div className="text-xs text-text-secondary">Последнее событие {date(row.last_ms)}</div>
                  </li>
                ))}
              </ul>
              {data.total > data.items.length && <p className="text-xs">Показано {data.items.length} из {data.total}</p>}
            </>
          )}
        </>
      )}
      <Link className="inline-block underline" to={route + '?asset_id=' + assetId + (run ? '&run_id=' + run.id : '')}>
        Открыть контроль сбора
      </Link>
    </section>
  )
}
