import assert from 'node:assert/strict'
import { test } from 'node:test'
import { proxyAddress, splitProxyAddress, type Endpoint } from './proxyAddress.ts'

const base: Endpoint = { scheme: 'http', server: 'proxy.example', port: '3128' }

test('stored proxy addresses round-trip, including implicit ports and IPv6', () => {
  for (const address of ['http://proxy', 'https://secure.example', 'https://proxy.example:4433',
    'http://192.0.2.5:8080', 'https://[2001:db8::1]:8443']) {
    assert.equal(proxyAddress(splitProxyAddress(address)), address)
  }
  assert.equal(splitProxyAddress('http://proxy').port, '80')
  assert.equal(splitProxyAddress('https://proxy').port, '443')
  assert.equal(proxyAddress(splitProxyAddress('')), '')
})

test('normalizes hostnames, bare IPv6 and standard ports without embedding credentials', () => {
  assert.equal(proxyAddress({ ...base, server: '  ProXy.Example ' }), 'http://proxy.example:3128')
  assert.equal(proxyAddress({ ...base, server: '2001:db8::5' }), 'http://[2001:db8::5]:3128')
  assert.equal(proxyAddress({ ...base, server: '[::1]', port: '80' }), 'http://[::1]')
  assert.equal(proxyAddress({ ...base, scheme: 'https', port: '443' }), 'https://proxy.example')
  assert.equal(proxyAddress({ ...base, port: '65535' }), 'http://proxy.example:65535')
})

test('rejects paths, embedded ports or credentials, ambiguous IPs and invalid port numbers', () => {
  for (const server of ['', 'user:pass@host', 'http://proxy', 'proxy:3128', 'host/path', 'host\\x', '%40host',
    'proxy#foo', 'host?x', 'host name', '2001:::1', '[::1]:3128', '[foo]', '127.1', '10.0.0.999', 'foo..bar']) {
    assert.equal(proxyAddress({ ...base, server }), null, server)
  }
  for (const port of ['', '-1', '0', '65536', '3128.5', '1e2', '80/path']) {
    assert.equal(proxyAddress({ ...base, port }), null, port)
  }
})
