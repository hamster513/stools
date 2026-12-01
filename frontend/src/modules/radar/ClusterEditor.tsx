import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { api } from '@/api/client'
import { Button } from '@/components/ui/Button'
import { FIELD } from '@/components/ui/Field'
import { NETTRACE } from './nettraceApi'

interface Group { name: string; members: string[] }
interface Directory { revision: number; snapshot_id: number | null; groups: Group[]; devices: { id: string; name: string }[] }

export function ClusterEditor({ close }: { close: () => void }) {
  const data = useQuery({ queryKey: ['radar', 'nettrace', 'clusters'], queryFn: () => api.get<Directory>(NETTRACE + '/clusters'), staleTime: 0, refetchOnWindowFocus: false })
  return <section className="space-y-3 rounded border border-border p-4" aria-label="Кластеры NetTrace">
    <div className="flex flex-wrap items-center justify-between gap-2"><h2 className="font-semibold">Кластеры NetTrace</h2><Button onClick={close}>Закрыть</Button></div>
    {data.isPending && <p role="status">Загрузка устройств…</p>}{data.error && <p role="alert">{data.error.message}</p>}
    {data.data && !data.isFetching && <Edit key={data.data.revision + '/' + data.data.snapshot_id} directory={data.data} close={close} />}
  </section>
}

function Edit({ directory, close }: { directory: Directory; close: () => void }) {
  const qc = useQueryClient()
  const [current, setCurrent] = useState('')
  const [name, setName] = useState('')
  const [checked, setChecked] = useState<string[]>([])
  const [search, setSearch] = useState('')
  function choose(value: string) {
    const g = directory.groups.find(group => group.name === value)
    setCurrent(value); setName(value); setChecked(g?.members ?? []); setSearch('')
  }
  const others = directory.groups.filter(g => g.name !== current)
  const taken = new Map(others.flatMap(g => g.members.map(id => [id, g.name] as const)))
  const devices = [...directory.devices, ...checked.filter(id => !directory.devices.some(d => d.id === id))
    .map(id => ({ id, name: id + ' (нет в снимке)' }))]
  const save = useMutation({
    mutationFn: (groups: Group[]) => api.put(NETTRACE + '/clusters', { groups, revision: directory.revision, snapshot_id: directory.snapshot_id }),
    onSuccess: () => {
      close()
      void qc.invalidateQueries({ queryKey: ['radar'] })
      void qc.invalidateQueries({ queryKey: ['assets-nat'] })
    },
  })
  return <div className="space-y-3">
    <label className="block space-y-1"><span>Кластер</span><select className={FIELD + ' w-full'} value={current} onChange={e => choose(e.target.value)}>
      <option value="">Новый кластер</option>{directory.groups.map(g => <option key={g.name}>{g.name}</option>)}</select></label>
    <label className="block space-y-1"><span>Название кластера</span><input className={FIELD + ' w-full'} value={name} maxLength={255} onChange={e => setName(e.target.value)} /></label>
    <label className="block space-y-1"><span>Найти устройство</span><input className={FIELD + ' w-full'} value={search} onChange={e => setSearch(e.target.value)} /></label>
    <fieldset><legend className="mb-1">Участники · выбрано {checked.length}</legend>
      <div className="max-h-56 overflow-auto rounded border border-border p-2">{devices.filter(d => d.name.toLowerCase().includes(search.toLowerCase())).map(d =>
        <label key={d.id} className="flex items-center gap-2 p-1"><input type="checkbox" checked={checked.includes(d.id)} disabled={taken.has(d.id)}
          onChange={e => setChecked(e.target.checked ? [...checked, d.id] : checked.filter(id => id !== d.id))} />
          {d.name}{taken.has(d.id) && <span className="text-xs text-text-secondary">{taken.get(d.id)}</span>}</label>)}</div>
    </fieldset>
    <div className="flex flex-wrap gap-2"><Button variant="primary" loading={save.isPending} disabled={!name.trim() || checked.length < 2}
      onClick={() => save.mutate([...others, { name: name.trim(), members: checked }])}>Сохранить кластер</Button>
      {current && <Button variant="danger" disabled={save.isPending} onClick={() => save.mutate(others)}>Разгруппировать</Button>}</div>
    {save.error && <p role="alert">{save.error.message}</p>}
  </div>
}
