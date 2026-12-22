export type DiffLine = {
  a?: number
  b?: number
  before?: string
  after?: string
  kind: 'added' | 'removed' | 'changed' | 'same'
}

// Myers shortest edit path. Cap the trace and the number of equality checks
// so large unrelated documents cannot grow a quadratic matrix in the browser.
function matches(a: string[], b: string[], start: number, endA: number, endB: number) {
  const n = endA - start,
    m = endB - start
  if (!n || !m) return []
  const max = 768,
    mid = max + 1
  const x = new Int32Array(2 * max + 3)
  const trace: Int32Array[] = []
  let budget = 2_000_000
  for (let d = 0; d <= max; d++) {
    trace.push(x.slice())
    for (let k = -d; k <= d; k += 2) {
      const p = mid + k
      let i = k === -d || (k !== d && x[p - 1] < x[p + 1]) ? x[p + 1] : x[p - 1] + 1
      let j = i - k
      while (i < n && j < m && a[start + i] === b[start + j]) {
        if (--budget <= 0) return null
        i++
        j++
      }
      x[p] = i
      if (i < n || j < m) continue
      const pairs: [number, number][] = []
      for (let depth = d; depth >= 0; depth--) {
        const v = trace[depth],
          diag = i - j,
          t = mid + diag
        const prev = diag === -depth || (diag !== depth && v[t - 1] < v[t + 1]) ? diag + 1 : diag - 1
        const oldI = v[mid + prev],
          oldJ = oldI - prev
        while (i > oldI && j > oldJ) pairs.push([start + --i, start + --j])
        i = oldI
        j = oldJ
      }
      return pairs.reverse()
    }
  }
  return null
}

function lines(text: string) {
  if (!text) return []
  const result = text.replace(/\r\n?/g, '\n').split('\n', 100001)
  if (result.length > 100000)
    throw new Error('Для построчного сравнения разделите документ на части до 100 000 строк.')
  return result
}
export function lineDiff(left: string, right: string) {
  const a = lines(left),
    b = lines(right)
  let start = 0,
    endA = a.length,
    endB = b.length
  while (start < endA && start < endB && a[start] === b[start]) start++
  while (endA > start && endB > start && a[endA - 1] === b[endB - 1]) {
    endA--
    endB--
  }
  const pairs = matches(a, b, start, endA, endB)
  const rows: DiffLine[] = []
  let i = 0,
    j = 0
  function equal() {
    rows.push({ a: i + 1, b: j + 1, before: a[i++], after: b[j++], kind: 'same' })
  }
  function block(x: number, y: number) {
    while (i < x || j < y) {
      const hasA = i < x,
        hasB = j < y
      rows.push({
        a: hasA ? i + 1 : undefined,
        b: hasB ? j + 1 : undefined,
        before: hasA ? a[i++] : undefined,
        after: hasB ? b[j++] : undefined,
        kind: !hasA ? 'added' : !hasB ? 'removed' : 'changed',
      })
    }
  }
  while (i < start) equal()
  if (pairs)
    for (const [x, y] of pairs) {
      block(x, y)
      equal()
    }
  if (pairs) block(endA, endB)
  else {
    block(endA, j)
    block(i, endB)
  }
  while (i < a.length) equal()
  return { rows, coarse: pairs === null }
}
