import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { AlertTriangle, X } from 'lucide-react'
import { api, buildQuery, errorText } from '@/api/client'
import { useDebouncedValue } from '@/hooks/useDebouncedValue'
import { Button } from '@/components/ui/Button'
import { FIELD, Field } from '@/components/ui/Field'
import { base, nameOf, period, type Asset, type Config, type Preview, type Settings } from './api'
import { Queries, Targets } from './Review'

function Pilot({ selected, onChange }: { selected: Asset[]; onChange: (value: Asset[]) => void }) {
  const [search, setSearch] = useState('')
  const q = useDebouncedValue(search.trim(), 250)
  const assets = useQuery({
    queryKey: ['monitoring', 'assets', q],
    queryFn: ({ signal }) => api.get<{ items: Asset[] }>(base + '/assets' + buildQuery({ q }), { signal }),
  })
  return (
    <div className="space-y-2">
      <Field label={'Активы пилота · ' + selected.length + ' из 100'}>
        <input className={FIELD} maxLength={200} value={search} onChange={event => setSearch(event.target.value)} placeholder="Имя, FQDN или IP" />
      </Field>
      {selected.length > 0 && (
        <div className="flex max-h-24 flex-wrap gap-1 overflow-y-auto">
          {selected.map(asset => (
            <Button className="break-all text-xs" key={asset.id} aria-label={'Убрать ' + nameOf(asset)}
              onClick={() => onChange(selected.filter(item => item.id !== asset.id))}>
              {nameOf(asset)} <X size={14} aria-hidden />
            </Button>
          ))}
        </div>
      )}
      <div className="max-h-44 overflow-y-auto rounded border border-grid text-xs">
        {assets.isPending && <p className="p-2" role="status">Ищем активы…</p>}
        {assets.error && <p className="p-2" role="alert">{errorText(assets.error, 'Не удалось загрузить активы')}</p>}
        {assets.data?.items.length === 0 && <p className="p-2">Активы не найдены</p>}
        {assets.data?.items.map(asset => {
          const checked = selected.some(item => item.id === asset.id)
          return (
            <label key={asset.id} className="flex cursor-pointer items-center gap-2 px-2 py-2 hover:bg-row-hover">
              <input type="checkbox" checked={checked} disabled={!checked && selected.length >= 100}
                onChange={() => onChange(checked ? selected.filter(item => item.id !== asset.id) : [...selected, asset])} />
              <span className="min-w-0 flex-1 break-all">{nameOf(asset)} {asset.dc && '· Контроллер домена'}
                <span className="block text-text-secondary">{[asset.ip, asset.os, asset.uuid].filter(Boolean).join(' · ')}</span>
              </span>
            </label>
          )
        })}
      </div>
    </div>
  )
}

export function Setup({ settings, canReadAssets, close }: { settings: Settings; canReadAssets: boolean; close: () => void }) {
  const client = useQueryClient()
  const [selected, setSelected] = useState(settings.targets)
  const [config, setConfig] = useState(settings.config)
  const preview = useMutation({ mutationFn: (body: Config) => api.post<Preview>(base + '/preview', body) })
  const save = useMutation({
    mutationFn: (body: Config) => api.put(base + '/settings', body),
    onSuccess: async () => {
      await client.invalidateQueries({ queryKey: ['monitoring', 'settings'] })
      close()
    },
  })
  function update(patch: Partial<Config>) {
    setConfig({ ...config, ...patch })
    preview.reset()
    save.reset()
  }
  const plan = preview.data
  const body = { ...config, asset_ids: config.all_sources ? [] : config.asset_ids }
  const pilotUnavailable = !config.all_sources && (!canReadAssets || config.asset_ids.length === 0)
  return (
    <form className="space-y-3 rounded border border-grid bg-surface p-4" onSubmit={event => {
      event.preventDefault()
      if (!pilotUnavailable && !preview.isPending && !save.isPending) preview.mutate(body)
    }}>
      <fieldset disabled={save.isPending} className="space-y-3">
        <legend className="text-sm font-semibold">План сбора</legend>
        <div className="flex flex-wrap gap-4 text-sm">
          <label className="flex items-center gap-2">
            <input type="radio" name="scope" checked={!config.all_sources} onChange={() => update({ all_sources: false })} />
            Пилот по активам
          </label>
          <label className="flex items-center gap-2">
            <input type="radio" name="scope" checked={config.all_sources} onChange={() => update({ all_sources: true })} />
            Все источники
          </label>
        </div>
        {config.all_sources
          ? <p className="flex items-start gap-2 text-sm"><AlertTriangle size={16} aria-hidden className="shrink-0" />
              Сбор охватит весь доступный поток SIEM. Нагрузка может существенно вырасти. Сохранение заменит список пилота.</p>
          : canReadAssets
            ? <Pilot selected={selected} onChange={assets => {
                setSelected(assets)
                update({ asset_ids: assets.map(asset => asset.id) })
              }} />
            : <p className="text-sm">Для выбора пилота нужен доступ на чтение активов.</p>}
        <div className="grid gap-3 sm:grid-cols-3">
          <Field label="Период, ч (1–24)">
            <input type="number" min={1} max={24} required className={FIELD} value={config.hours || ''}
              onChange={event => update({ hours: event.target.valueAsNumber })} />
          </Field>
          <Field label="Отступ, мин (0–1440)">
            <input type="number" min={0} max={1440} required className={FIELD}
              value={Number.isNaN(config.delay_minutes) ? '' : config.delay_minutes}
              onChange={event => update({ delay_minutes: event.target.valueAsNumber })} />
          </Field>
          <Field label="Окно, мин">
            <select className={FIELD} value={config.window_minutes} onChange={event => update({ window_minutes: Number(event.target.value) })}>
              {[5, 10, 15, 30, 60].map(size => <option key={size}>{size}</option>)}
            </select>
          </Field>
        </div>
        <div className="flex flex-wrap gap-2">
          <Button type="submit" disabled={pilotUnavailable} loading={preview.isPending}>Рассчитать план</Button>
          <Button variant="primary" loading={save.isPending} disabled={!plan || preview.isPending} onClick={() => save.mutate(body)}>
            {config.all_sources ? 'Сохранить сбор всех источников' : 'Сохранить пилот'}
          </Button>
          <Button variant="ghost" onClick={close}>Закрыть</Button>
        </div>
      </fieldset>
      {(preview.error || save.error) && <p role="alert">{errorText(preview.error || save.error, 'Не удалось подготовить сбор')}</p>}
      {plan && (
        <div className="space-y-1 border-t border-grid pt-2 text-sm">
          <p role="status">{period(plan)} · Окон {plan.windows} · Запросов не менее {plan.requests_min}</p>
          {plan.note && <p className="text-xs text-text-secondary">{plan.note}</p>}
          <Targets items={plan.targets} />
          <Queries plan={plan} />
        </div>
      )}
    </form>
  )
}
