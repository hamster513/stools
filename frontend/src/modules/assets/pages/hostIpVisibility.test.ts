import assert from 'node:assert/strict'
import test from 'node:test'
import { isDockerHostIp, isVisibleHostIp } from './hostIpVisibility.ts'

test('loopback stays hidden independently of installed software', () => {
  for (const ip of ['127.0.0.1', '127.0.0.2', '127.255.255.255', '::1', '0:0:0:0:0:0:0:1', '  ::1  ']) {
    assert.equal(isVisibleHostIp(ip), false, ip)
  }
})

test('addresses in Docker ranges remain ordinary addresses without evidence', () => {
  for (let subnet = 17; subnet <= 31; subnet++) {
    const ip = `172.${subnet}.0.1`
    assert.equal(isVisibleHostIp(ip), true, ip)
    assert.equal(isDockerHostIp(ip, []), false, ip)
  }
})

test('only host-classified networks are marked Docker, including range boundaries', () => {
  const networks = [{ cidr: '172.17.0.0/16' }, { cidr: '172.31.0.0/16' }]
  for (const ip of ['172.17.0.0', '172.17.255.255', '172.31.0.0', '172.31.255.255']) {
    assert.equal(isDockerHostIp(ip, networks), true, ip)
  }
  for (const ip of ['172.16.255.255', '172.18.0.1', '172.32.0.0', '10.73.224.68', '2.63.205.76', '2001:db8::1']) {
    assert.equal(isVisibleHostIp(ip), true, ip)
    assert.equal(isDockerHostIp(ip, networks), false, ip)
  }
})

test('empty cells stay empty and unexpected source values remain inspectable', () => {
  assert.equal(isVisibleHostIp(''), false)
  assert.equal(isVisibleHostIp('  '), false)
  assert.equal(isVisibleHostIp('unexpected source value'), true)
  assert.equal(isDockerHostIp('unexpected source value', [{ cidr: '172.17.0.0/16' }]), false)
})
