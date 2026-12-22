import type { Utility, Artifact, Row } from './workbench.ts'
import { linuxTools } from './linuxTools.ts'
import { windowsTools } from './windowsTools.ts'
import { networkTools } from './networkTools.ts'
import { fileTools } from './fileTools.ts'
import { dataTools } from './dataTools.ts'
import { investigations } from './investigate.ts'
import { extras } from './extras.ts'

const tools: Utility[] = [
  ...linuxTools,
  ...windowsTools,
  ...networkTools,
  ...investigations,
  ...dataTools,
  ...fileTools,
  ...extras,
]
self.onmessage = async ({ data }: { data: { id: string; files: File[]; input: string } }) => {
  try {
    if (!data.id) {
      self.postMessage({
        catalog: tools.map((t) => ({
          id: t.id,
          title: t.title,
          hint: t.hint,
          example: t.example,
          binary: t.binary,
          multiple: t.multiple,
        })),
      })
      return
    }
    const tool = tools.find((t) => t.id === data.id)
    if (!tool) throw Error('Инструмент не найден')
    const files: Artifact[] = []
    if (
      data.input.length > 67108864 ||
      new Blob([data.input]).size > 67108864 ||
      data.files.length > 32 ||
      data.files.reduce((a, f) => a + f.size, 0) > 64 * 1024 * 1024
    )
      throw Error('До 32 файлов и 64 МиБ суммарно')
    for (const file of data.files.length ? data.files : [new File([data.input], 'Ввод')]) {
      const bytes = new Uint8Array(await file.arrayBuffer())
      const binary = tool.binary || /\.(evtx|msg|docx|pcap|pcapng|jpe?g|pdf|png|exe|dll)$/i.test(file.name)
      const text =
        !binary || file.name === 'Ввод' || /\.(eml|pem|crt|csr|txt|jwt|json)$/i.test(file.name)
          ? new TextDecoder(bytes[0] === 255 && bytes[1] === 254 ? 'utf-16le' : 'utf-8').decode(bytes)
          : ''
      files.push({ name: file.name, text, bytes })
    }
    const result = await tool.run(files)
    if (result.rows.length > 50000) throw Error('Более 50 000 строк. Разделите исходные файлы.')
    let size = 0
    result.rows = result.rows.map((r: Row) => {
      const out = Object.fromEntries(Object.entries(r).map(([k, v]) => [k, String(v ?? '')]))
      size += JSON.stringify(out).length
      if (size > 24000000) throw Error('Результат слишком большой. Разделите исходные файлы.')
      return out
    })
    self.postMessage({ result })
  } catch (e) {
    self.postMessage({ error: e instanceof Error ? e.message : 'Ошибка анализа' })
  }
}
