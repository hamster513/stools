import { useState } from 'react'
import { Button } from '@/components/ui/Button'
import type { Row } from '../lib/workbench'
import { useDesk } from '../lib/desk'

export function AddToCase({ count, collect }: { count: number; collect: () => Row[] }) {
  const desk = useDesk()
  const [message, setMessage] = useState('')
  function add() {
    try {
      desk.add(collect())
      setMessage('Добавлено · ' + count)
    } catch (e) {
      setMessage(e instanceof Error ? e.message : 'Уменьшите выборку.')
    }
  }
  return (
    <>
      <Button disabled={!count} onClick={add}>
        В расследование · {count}
      </Button>
      {message && <span role="status">{message}</span>}
    </>
  )
}
