import { useMemo, useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { api } from '@/api/client'
import { FIELD } from '@/components/ui/Field'
import { useCan } from '@/lib/can'
import { BASE, type Detail } from './api'

function sectionPath(path: string) {
  const parts: string[] = []
  for (const part of path.split('/')) {
    if (part === '..' && parts.length && parts.at(-1) !== '..') parts.pop()
    else if (part && part !== '.' && (part !== '..' || !path.startsWith('/'))) parts.push(part)
  }
  return (path.startsWith('/') ? '/' : '') + parts.join('/')
}

function originalSection(text: string, file: string) {
  if (!file) return text
  const headers = [...text.matchAll(/^# configuration file ([^\n]+):[ \t]*(?:\n|$)/gm)]
  if (!headers.length) return text
  const i = headers.findIndex(h => sectionPath(h[1]) === file)
  return i === -1 ? '' : text.slice(headers[i].index! + headers[i][0].length, headers[i + 1]?.index)
}

export function NginxSources({ snapshot, initialFile }: { snapshot: Detail; initialFile: string }) {
  const { write } = useCan('radar')
  const [file, setFile] = useState(initialFile)
  const [search, setSearch] = useState('')
  const original = useQuery({ queryKey: ['radar', 'nginx-original', snapshot.id], enabled: write,
    queryFn: ({ signal }) => api.get<{ text: string }>(`${BASE}/snapshots/${snapshot.id}/original`, { signal }),
    gcTime: 0, retry: false, refetchOnWindowFocus: false })
  const raw = write ? original.data?.text : undefined
  const text = useMemo(() => {
    if (raw !== undefined) return originalSection(raw.replace(/\r\r?\n|\r/g, '\n'), file)
    return snapshot.document.sources.filter(s => !file || s.path === file).map(s =>
      [`# ${s.path}`, ...s.directives.map(d => `${d.line}  ${'  '.repeat(d.depth ?? 0)}${d.name} ${d.value}${d.block ? ' {' : ';'}`)].join('\n')
    ).join('\n\n')
  }, [raw, file, snapshot.document.sources])
  const needle = search.toLowerCase()
  const visible = useMemo(() => needle ? text.split('\n').flatMap((line, i) => line.toLowerCase().includes(needle)
    ? [raw !== undefined ? `${i + 1}  ${line}` : line] : []).join('\n') : text, [text, needle, raw])
  return <section className="min-w-0 space-y-3">
    <div className="flex flex-wrap gap-2">
      <select aria-label="Исходный файл" className={FIELD + ' max-w-full'} value={file} onChange={e => setFile(e.target.value)}>
        <option value="">Вся выгрузка</option>{snapshot.document.sources.map(s => <option key={s.path}>{s.path}</option>)}
      </select>
      <input aria-label="Поиск в снимке" placeholder="Поиск по тексту" className={FIELD + ' min-w-0 flex-1'} value={search} onChange={e => setSearch(e.target.value)} />
    </div>
    {write && original.isPending ? <p role="status">Загрузка оригинала…</p> : <>
      {raw === undefined && <p className="text-sm text-text-secondary">{original.error && write ? original.error.message + ' ' : ''}
        Показаны разобранные директивы со скрытыми значениями.</p>}
      {search && !visible ? <p className="text-sm text-text-secondary">Совпадений нет.</p> :
        <pre className="max-h-[65vh] overflow-auto rounded border border-border bg-panel p-3 font-mono text-xs" tabIndex={0}>{visible}</pre>}
    </>}
  </section>
}
