import { FIELD } from '@/components/ui/Field'
export function CsvDelimiter({ value, change }: { value: string; change: (v: string) => void }) {
  return (
    <label className="block text-sm">
      Разделитель CSV
      <select value={value} onChange={(e) => change(e.target.value)} className={FIELD}>
        <option value=",">Запятая (,)</option>
        <option value=";">Точка с запятой (;)</option>
        <option value={'\t'}>Табуляция</option>
        <option value="|">Вертикальная черта (|)</option>
      </select>
    </label>
  )
}
