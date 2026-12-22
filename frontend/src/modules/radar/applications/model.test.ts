import { strict as assert } from 'node:assert'
import { test } from 'node:test'
import { bindingError, bindingLabel, metricUrl, queryOf, url } from './model.ts'

test('dashboard links preserve a metric and switch to the exact list', () => {
  assert.equal(metricUrl({ view: 'domains', filter: 'unbound', label: '', count: 8 }), '/radar/applications?view=domains&filter=unbound')
  assert.equal(metricUrl({ view: 'technologies', filter: '', label: '', count: 9 }), '/radar/technologies')
})

test('opening a dossier does not re-filter the list or lose the current page', () => {
  const search = '?q=nginx&offset=112&filter=critical&for_app=3&finding=a%2Bb&scope=1'
  const next = new URL(url({ domain: 'other.example', app: 7 }, search), 'https://stools.invalid')
  assert.deepEqual([...queryOf(next.search, 'issues')], [...queryOf(search, 'issues')])
  assert.equal(queryOf(next.search, 'issues').get('offset'), '100')
  assert.equal(queryOf(next.search, 'issues').get('finding'), 'a+b')
  assert.equal(queryOf(next.search, 'issues').get('app'), '3')
  assert.equal(queryOf(next.search, 'domains').get('finding'), null)
  for (const bad of ['NaN', '-9', '1.2', '99999999999999999999']) assert.equal(queryOf('?offset=' + bad, 'apps').get('offset'), '0')
})

test('paths and ports stay distinct, invalid or repeated bindings are caught', () => {
  const row = { domain: 'Portal.Example.', path: '/api', port: 443 }
  assert.equal(bindingLabel({ ...row, domain: 'portal.example' }), 'portal.example:443/api')
  assert.equal(bindingError([]), null)
  assert.equal(bindingError([row, { ...row, path: '/' }, { ...row, port: null }]), null)
  assert.match(bindingError([row, { ...row, domain: ' portal.example ' }])!, /Повторяется/)
  for (const change of [{ domain: 'https://x.example' }, { path: '/x?token=redacted' }, { path: '//x.example' }, { port: 65536 }, { port: 0 }]) {
    assert.ok(bindingError([{ ...row, ...change }]))
  }
})

test('only explicit bulletin filters enter the API and unsafe characters are encoded', () => {
  const query = queryOf('?for_domain=portal.example&bulletin=GHSA-id&domain=another.example&technology=Test%26scope%3D5', 'threats')
  assert.equal(query.get('technology'), 'Test&scope=5')
  assert.equal(query.get('scope'), null)
  assert.equal(query.get('domain'), 'portal.example')
  assert.equal(query.get('bulletin'), 'GHSA-id')
  assert.equal(queryOf('?bulletin=GHSA-id', 'apps').get('bulletin'), null)
})
