import {useEffect,useState} from 'react'
import {ChevronDown,PanelLeft,Star,Search} from 'lucide-react'
import {Link,useRouter} from '@/lib/router'
import {useDesk,saved,persist,type Entry} from './lib/desk'
export function ToolboxSidebar(){
 const {path}=useRouter()
 const {entries,login,rows,error}=useDesk()
 const favKey='tbx:favorites:'+login,recKey='tbx:recent:'+login
 const [favorites,setFavorites]=useState(()=>saved(favKey)),[recent,setRecent]=useState(()=>saved(recKey))
 const [q,setQ]=useState(''),[mobile,setMobile]=useState(false)
 const active=entries.find(x=>x.to===path)??(path.includes('/scrub/')||path.endsWith('/aliases')||path.endsWith('/reverse')?entries.find(x=>x.id==='blindspot'):undefined)
 const [open,setOpen]=useState<Record<string,boolean>>({})
 const current=active?.id
 useEffect(()=>{
 if(!current)return
 const list=[current,...saved(recKey).filter(id=>id!==current)].slice(0,6)
 persist(recKey,list)
 },[current,recKey])
 const find=(ids:string[])=>ids.flatMap(id=>entries.filter(e=>e.id===id))
 const groups=new Map<string,Entry[]>()
 if(!q){
 if(favorites.length)groups.set('Избранное',find(favorites))
 if(recent.length)groups.set('Недавние',find(recent))
 }
 for(const item of entries){
 if(item.id==='session')continue
 if(q&&!([item.title,item.section,item.hint,item.id].join(' ').toLowerCase().includes(q.trim().toLowerCase())))continue
 if(!groups.has(item.section))groups.set(item.section,[])
 groups.get(item.section)!.push(item)
 }
 const leave=()=>{setMobile(false);setQ('');setRecent(saved(recKey))}
 return <aside className={'flex shrink-0 flex-col overflow-y-auto border-r border-grid bg-surface '+(mobile?'absolute inset-y-0 left-0 z-30 w-64':'w-10 md:w-64')}>
 <button aria-label="Меню TBX" className="p-2 md:hidden" onClick={()=>setMobile(!mobile)}><PanelLeft size={18}/></button>
 <div className={(mobile?'block':'hidden md:block')+' p-2 text-sm'}>
 <div className="px-2 py-2 font-semibold">ToolBox</div>
 <label className="mb-2 flex items-center gap-2 rounded border border-border bg-app-bg px-2"><Search size={16}/><input aria-label="Поиск инструментов" className="min-w-0 flex-1 bg-transparent py-2" placeholder="Поиск инструментов" type="search" value={q} onChange={e=>setQ(e.target.value)}/></label>
 <Link to={entries[0].to} onNavigate={leave} className="mb-2 flex justify-between rounded bg-row-selected p-2 font-semibold">Расследование <span>{rows.length}</span></Link>
 {error&&<p role="alert">{error}</p>}
 <nav aria-label="Разделы">{[...groups].map(([group,items])=>{
 const expanded=!!q||(open[group]??(group==='Избранное'||group===active?.section||group==='Расследования'))
 return <div key={group} className="border-t border-grid py-1">
 <button className="flex w-full items-center gap-1 px-1 py-2 text-left font-semibold hover:bg-row-hover" aria-expanded={expanded} onClick={()=>setOpen({...open,[group]:!expanded})}><ChevronDown size={14} className={expanded?'':'-rotate-90'}/><span className="flex-1">{group}</span><span className="text-xs text-text-secondary">{items.length}</span></button>
 {expanded&&items.map(t=><div key={t.id} className={'flex items-center rounded hover:bg-row-hover '+(active?.id===t.id?'bg-row-selected':'text-text-secondary')}>
 <Link className="flex-1 py-2 pl-4" to={t.to} onNavigate={leave} aria-current={active?.id===t.id?'page':undefined}>{t.id==='linux'?'Unix time':t.title}</Link>
 <button className="p-2" aria-label={'Избранное · '+t.title} aria-pressed={favorites.includes(t.id)} onClick={()=>{
 const next=favorites.includes(t.id)?favorites.filter(id=>id!==t.id):[...favorites,t.id]
 persist(favKey,next);setFavorites(next)
 }}><Star size={14} fill={favorites.includes(t.id)?'currentColor':'none'}/></button>
 </div>)}
 </div>
 })}{!groups.size&&<p>Инструменты не найдены</p>}</nav></div></aside>
}
