import assert from 'node:assert/strict'
import test from 'node:test'
import { groupSegments, type FirewallSegment } from './firewall.ts'
import { diagnostic, type PolicyObject, type Rule } from './firewallDiagnostic.ts'

const segment: FirewallSegment = {
  status: 'unknown', protocol: 'tcp', ports: '22', sources: [], exclusions: [],
  rule_ids: ['first', 'next'], reasons: ['unsupported_condition, unsupported_object, other'],
}

test('combine nine ranges by decision, rule and cause, retaining all protocols', () => {
  const ranges = ['1-21', '22', '23-442', '443', '444-65535', '1-160', '161', '162-65535', '—']
  const groups = groupSegments(ranges.map((ports, i) => ({
    ...segment, protocol: i < 5 ? 'tcp' : i < 8 ? 'udp' : 'other', ports,
    rule_ids: ['cacaccbca'[i], 'next'], ...(i === 8 ? { reasons: ['сервис не определён'] } : {}),
  })))
  assert.deepEqual(groups.map(g => g.services), [
    ['TCP 1-21, 23-442, 444-65535', 'UDP 1-160, 162-65535'], ['TCP 22, 443'], ['UDP 161'], ['Другие IP-протоколы'],
  ])
  assert.deepEqual(groups[1].segment.rule_ids, ['a', 'next'])
  assert.doesNotMatch(groups[0].segment.reasons.join(), /unsupported|other/)
})

test('different address bounds, actions and evidence remain distinct', () => {
  assert.equal(groupSegments([
    segment, { ...segment, status: 'blocked' }, { ...segment, uncertain_exclusions: ['192.0.2.1'] },
    { ...segment, sources: ['192.0.2.2'] }, { ...segment, rule_ids: ['next', 'first'] },
  ]).length, 5)
})

test('diagnostic visits nested references once and only exports fixed categories', () => {
  const secret = 'private-192.0.2.123'
  const ref = { kind: 'ref', id: secret, raw: secret }
  const cell = { any: false, negated: true, items: [ref] }
  const rule: Rule = {
    rule_id: secret, name: secret, number: secret, policy_id: secret, enabled: true, action: secret,
    source: cell, destination: { ...cell, items: [{ kind: 'ref', id: 'missing', object_type: 'cluster' }] },
    service: { ...cell, items: [{ kind: secret, type: '__proto__', raw: secret }] },
    conditions: [{ type: 'other', raw: [secret] }, { type: secret }], incomplete_reasons: ['unsupported_object', secret, 'constructor'],
  }
  const obj: PolicyObject = { id: secret, name: secret, value: secret, type: 'group',
    members: [ref, { kind: 'unsupported', object_type: secret, value: secret }] }
  const report = diagnostic(rule, new Map([[secret, obj]]))
  assert.doesNotMatch(report, /private|192\.0|__proto__|constructor/)
  assert.match(report, /условие other × 1/)
  assert.match(report, /ограничение прочее × 2/)
  assert.match(report, /нет объекта по ссылке · cluster/)
  assert.match(report, /цикл × 1/)
  assert.match(report, /отрицание да/)
  assert.match(report, /не поддерживается · прочее/)
})
