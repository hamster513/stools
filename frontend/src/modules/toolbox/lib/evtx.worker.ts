import { readEvtx, type EvtxMessage, type EvtxRequest } from './evtx.ts'

const send = (message: EvtxMessage) => self.postMessage(message)
self.onmessage = async ({ data }: MessageEvent<EvtxRequest>) => {
  try {
    const result = await readEvtx(data, (progress) => send({ kind: 'progress', progress }))
    send({ kind: 'done', ...result })
  } catch (error) {
    send({ kind: 'error', error: error instanceof Error ? error.message : 'Не удалось прочитать EVTX.' })
  }
}
