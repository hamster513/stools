import type { Utility, Row } from './workbench.ts'
import { bulletin } from './evidence.ts'
import { yaraTools } from './yaraTools.ts'
export const extras: Utility[] = [
  ...yaraTools,
  {
    id: 'ioc-context',
    title: 'IOC по источникам',
    hint: 'Загрузите текстовые файлы. Поддерживаются IP, почта, URL, хеши, домены, CVE и ATT&CK. Экспорт выбранных индикаторов в STIX 2.1.',
    multiple: true,
    example: 'user@example.org\n192.0.2.10\nT1059.001',
    run: (files) => ({
      rows: files.flatMap((f) =>
        bulletin(f.text, f.name).filter(
          (r) => !['Версия', 'Рекомендация', 'Продукт и версия'].includes(r.Тип),
        ),
      ),
    }),
  },
  {
    id: 'attack-map',
    title: 'Карта ATT&CK',
    hint: 'Номера техник из текста и подкатегории. Скачайте слой для Navigator или откройте общую матрицу.',
    multiple: true,
    example: 'T1059.001 T1059.003 T1204 T1059.001',
    run: (files) => {
      const table = new Map<string, Row>()
      for (const f of files)
        for (const r of bulletin(f.text, f.name)) {
          if (r.Тип !== 'ATT&CK') continue
          const id = r.Значение
          const old = table.get(id)
          if (old) {
            old.Строк = String(Number(old.Строк) + 1)
            old.Источник += ', ' + f.name + ' · ' + r.Строка
          } else
            table.set(id, {
              Техника: id.split('.')[0],
              Значение: id,
              Строк: '1',
              Источник: f.name + ' · ' + r.Строка,
              Фрагмент: r.Фрагмент,
            })
        }
      return { rows: [...table.values()].sort((a, b) => a.Значение.localeCompare(b.Значение)) }
    },
  },
]
