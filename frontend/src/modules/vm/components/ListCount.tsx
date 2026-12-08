/** Строки уже можно просматривать и догружать, пока сервер считает общий итог. */
export function ListCount({ loaded, total, failed, onRetry }: {
  loaded: number | undefined
  total: number | undefined
  failed: boolean
  onRetry: () => void
}) {
  return (
    <div role="status" className="text-xs tabular-nums text-text-secondary">
      {failed ? (
        <>Счётчики недоступны · <button type="button" className="text-primary underline" onClick={onRetry}>Повторить</button></>
      ) : total === undefined ? (
        <>{loaded ? `Загружено ${loaded.toLocaleString('ru-RU')} · ` : ''}Идёт подсчёт…</>
      ) : (
        <span className="font-mono">{loaded !== undefined && loaded < total ? `${loaded.toLocaleString('ru-RU')} из ` : ''}{total.toLocaleString('ru-RU')}</span>
      )}
    </div>
  )
}
