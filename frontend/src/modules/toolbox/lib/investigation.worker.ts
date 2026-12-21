import { inspectFile } from './fileInspector'
import { parseMail, inspectAttachment, type MailFile } from './mail'
import { extract } from './indicators'

self.onmessage = async ({
  data,
}: {
  data: {
    kind: string
    input: string | ArrayBuffer
    msg: boolean
    file?: MailFile
    name?: string
    type?: string
  }
}) => {
  try {
    let result
    if (data.kind === 'attachment' && data.file)
      result = await inspectAttachment(data.input, data.msg, data.file)
    else if (data.kind === 'file' && typeof data.input !== 'string')
      result = inspectFile(data.name ?? '', data.type ?? '', new Uint8Array(data.input))
    else if (data.kind === 'mail') result = await parseMail(data.input, data.msg)
    else result = extract(String(data.input))
    self.postMessage({ result })
  } catch (e) {
    const message =
      e instanceof Error && /^[А-ЯЁ]/.test(e.message)
        ? e.message
        : 'Не удалось прочитать данные. Проверьте формат и целостность файла.'
    self.postMessage({ error: message })
  }
}
