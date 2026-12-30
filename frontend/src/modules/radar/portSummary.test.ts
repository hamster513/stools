import assert from 'node:assert/strict'
import test from 'node:test'
import type { FirewallAccess, FirewallSegment } from './firewall'
import { allowedPorts, serviceList } from './portSummary.ts'

const seg: FirewallSegment = { protocol: 'tcp', ports: '443', status: 'all', sources: ['0.0.0.0/0'], exclusions: [], rule_ids: [], reasons: [] }
const access: FirewallAccess = { status: 'unknown', reason: '', segments: [] }

test('known ports remain visible when other services or sources are uncertain', () => {
  const result = allowedPorts({ ...access, segments: [
    seg, { ...seg, ports: '80' }, { ...seg, ports: '22', status: 'subset', sources: ['192.0.2.0/24'] },
    { ...seg, ports: '8443', status: 'unknown', sources: ['192.0.2.2'] },
    { ...seg, protocol: 'udp', ports: '53', status: 'unknown', sources: [] },
    { ...seg, protocol: 'other', ports: '—', status: 'unknown' },
  ] })
  assert.deepEqual(result, { all: 'TCP 80, 443', limited: 'TCP 22, 8443', unknown: true })
})

test('port names never inferred from any, deny, or missing decisions', () => {
  assert.deepEqual(allowedPorts(), { all: '', limited: '', unknown: true })
  assert.deepEqual(allowedPorts({ ...access, segments: [{ ...seg, status: 'blocked', sources: [] }] }),
    { all: '', limited: '', unknown: false })
  assert.equal(serviceList([{ protocol: 'tcp', ports: 'any' }]), '')
})

test('merge duplicate, adjacent and overlapping services separately per transport', () => {
  assert.equal(serviceList([
    { protocol: 'tcp', ports: '443,80-81' }, { protocol: 'tcp', ports: '81-89,90,443' },
    { protocol: 'udp', ports: '443,0,65536' },
  ]), 'TCP 80–90, 443 · UDP 443')
})
