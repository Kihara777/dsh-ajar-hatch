import { test } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { createPairing } from '../src/pairing.js'

const KEY = new Uint8Array([9, 9, 9, 9])

test('**码对了才绑得上**', () => {
  const p = createPairing({})
  const { code } = p.issue()
  assert.equal(p.redeem(code, KEY).ok, true)
  assert.equal(p.has(Buffer.from(KEY).toString('base64')), true)
})

test('**码错就绑不上，而且码不因此作废**', () => {
  const p = createPairing({})
  const { code } = p.issue()
  assert.equal(p.redeem('WRONGCOD', KEY).code, 'BAD_PAIRING_CODE')
  // 打错一次不该把机会用光
  assert.equal(p.redeem(code, KEY).ok, true)
})

test('**码只能用一次**', () => {
  const p = createPairing({})
  const { code } = p.issue()
  assert.equal(p.redeem(code, KEY).ok, true)
  // 换个公钥再来一次，同一个码不该还行
  assert.equal(p.redeem(code, new Uint8Array([1, 2])).code, 'NO_PAIRING_OPEN')
})

test('**没发过码时谁都不许绑** —— 不是"默认放行"', () => {
  const p = createPairing({})
  assert.equal(p.redeem('ANYTHING', KEY).code, 'NO_PAIRING_OPEN')
})

test('**过期的码不认**', async () => {
  const p = createPairing({ ttlMs: 20 })
  const { code } = p.issue()
  await new Promise((r) => setTimeout(r, 40))
  assert.equal(p.redeem(code, KEY).code, 'PAIRING_EXPIRED')
})

test('**名单要活过重启** —— 否则每次重启都得重绑', () => {
  const dir = mkdtempSync(join(tmpdir(), 'ajar-pair-'))
  const storePath = join(dir, 'keys.json')

  const first = createPairing({ storePath })
  const { code } = first.issue()
  assert.equal(first.redeem(code, KEY).ok, true)

  const second = createPairing({ storePath })
  assert.equal(second.has(Buffer.from(KEY).toString('base64')), true, '重启后名单丢了')
})

test('重复绑定是幂等的 —— 不会报错也不会多一条', () => {
  const p = createPairing({})
  const k = Buffer.from(KEY).toString('base64')
  p.redeem(p.issue().code, KEY)
  p.redeem(p.issue().code, KEY)
  assert.deepEqual(p.list(), [k])
})
