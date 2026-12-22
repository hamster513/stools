import { strict as assert } from 'node:assert'
import { test } from 'node:test'
import { listParams, safeUrl, tabOf, viewOf, techEmpty, technologyText, domainHref, technologyHref, isHsts, reportReason, reportReasons, reportVersions } from './model.ts'
import type { Domain } from './types.ts'
test('list state preserves filters and sorting, excludes view/selected domain/tab and bounds pagination', () => {
  const p = listParams('?domain=one.example&view=review&tab=tls&q=nginx&technology=Nginx&issue=tls_error&sort=last_scan&direction=desc&offset=67')
  assert.equal(p.get('domain'), null); assert.equal(p.get('view'), null); assert.equal(p.get('tab'), null)
  assert.equal(p.get('technology'), 'Nginx'); assert.equal(p.get('issue'), 'tls_error'); assert.equal(p.get('sort'), 'last_scan'); assert.equal(p.get('direction'), 'desc'); assert.equal(p.get('offset'), '50')
  for (const offset of ['-1', 'Infinity', 'NaN', '99999999999999999999']) assert.equal(listParams(`?offset=${offset}`).get('offset'), '0')
  assert.equal(listParams('?sort=invalid').get('sort'), 'name')
})
test('untrusted links never become executable or credential-bearing anchors', () => {
  for (const value of ['javascript:alert(1)', 'data:text/html,test', 'https://user:password@host.test', '//host.test', null]) assert.equal(safeUrl(value), undefined)
  assert.equal(safeUrl('https://host.test/path'), 'https://host.test/path')
})
test('invalid persisted views and tabs safely fall back, all views retain names', () => {
  assert.equal(viewOf('issues'), 'issues'); assert.equal(viewOf('review'), 'review'); assert.equal(viewOf('__proto__'), 'registry')
  assert.equal(tabOf('tls'), 'tls'); assert.equal(tabOf('invalid'), 'overview')
})
test('absence is distinguished from incomplete scanning, versions are not discarded', () => {
  const item = { scan_state: 'none', technologies: [{ name: 'jQuery', versions: ['1.2', '3.7'], conflict: true }] } as Domain
  assert.equal(techEmpty(item), 'Нет данных сбора'); assert.equal(techEmpty({ ...item, scan_state: 'partial' }), 'Недостаточно данных')
  assert.deepEqual(technologyText(item), ['jQuery 1.2 / 3.7'])
})

test('cross-domain links preserve view, filters and page but reset detail tab', () => {
 const p = new URL('http://local' + domainHref('?view=review&q=nginx&offset=50&tab=history&report=35&domain=old.test', 'next.test')).searchParams
 assert.equal(p.get('domain'), 'next.test'); assert.equal(p.get('view'), 'review'); assert.equal(p.get('q'), 'nginx'); assert.equal(p.get('offset'), '50'); assert.equal(p.get('tab'), null)
 assert.equal(p.get('report'), null)
})

test('technology links keep the final domain and encode the label as a single parameter', () => {
  const url = new URL(technologyHref('auth.example', 'A+B & C/1.0?status=review'), 'http://local')
  assert.equal(url.pathname, '/radar/technologies')
  assert.deepEqual([...url.searchParams], [['domain', 'auth.example'], ['technology', 'A+B & C/1.0?status=review']])
  assert.equal(technologyHref('auth.example'), '/radar/technologies?domain=auth.example')
})

test('HSTS is recognized consistently despite case and surrounding whitespace', () => { assert.equal(isHsts({name: ' HsTs '}), true); assert.equal(isHsts({name: 'Nginx'}), false) })


test('collection limits explain cause and recovery, including old reports', () => {
 assert.match(reportReason('total_byte_limit'), /старом комплекте.*новый комплект/)
 assert.match(reportReason('site_byte_limit'), /для этого сайта/)
 assert.match(reportReason('redirect_out_of_scope'), /списка задания/)
 assert.deepEqual(reportReasons({skip_reason: 'site_byte_limit', errors: ['site_byte_limit']}), [reportReason('site_byte_limit')])
 assert.match(reportReason('unrecognized_error'), /диагностике/)
})

test('all observed versions survive including legacy reports and partial page reasons are readable', () => {
 assert.deepEqual(reportVersions({versions:['3.7.1','1.12.4'], version:'3.7.1'}), ['3.7.1','1.12.4'])
 assert.deepEqual(reportVersions({version:'1',version_conflicts:['2','1',null]}), ['1','2'])
 assert.match(reportReason('page_collection_partial'), /дополнительных страниц/)
 assert.match(reportReason('page_collection_limit'), /Уже проверенные страницы сохранены/)
})

test('DNS, availability and analysis are independent filters with explicit reasons', () => {
  const params = listParams('?dns_state=error&availability=denied&scan_state=skipped')
  assert.equal(params.get('dns_state'), 'error')
  assert.equal(params.get('availability'), 'denied')
  assert.equal(params.get('scan_state'), 'skipped')
  assert.match(reportReason('SSLEOFError'), /TLS/)
  assert.match(reportReason('other_domain'), /домене/)
  assert.doesNotMatch(reportReason('dns_error'), /NXDOMAIN/)
  assert.equal(typeof reportReason('__proto__'), 'string')
})
