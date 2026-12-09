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

// ── 跨进程：插件发的码，hatch 认不认 ─────────────────────────────
//
// 面板（dsh 插件）和 hatch 是**两个进程**，它们不通信，只共享 `pendingPath` 那个文件。
// `pairing.js` 的注释允许这种用法，但在 2026-12-09 之前**没有人实测过** ——
// 而它对不上时的症状是「填了码没用」，看起来像码错了，实际是两边没接上。
test('**两个实例共用 pendingPath**：A 发的码 B 能认', async () => {
  const { mkdtempSync, rmSync } = await import('node:fs')
  const { tmpdir } = await import('node:os')
  const { join } = await import('node:path')
  const tmp = mkdtempSync(join(tmpdir(), 'ajar-pairing-x-'))
  try {
    const pending = join(tmp, 'pending.json')
    // A = 插件那一侧（只发码，没有名单）
    const a = createPairing({ pendingPath: pending })
    // B = hatch 那一侧（有名单，读同一个 pending）
    const b = createPairing({ storePath: join(tmp, 'keys.json'), pendingPath: pending })

    const { code } = a.issue()
    const r = b.redeem(code, 'PUBKEY_FROM_A')
    assert.equal(r.ok, true, 'hatch 没读到插件发的码')
    // **名单里存的是 base64 编码后的公钥** —— 断言要还原，否则看到的是
    // `UFVCS0VZX0ZST01fQQ==` 这种，像是"存错了"。
    assert.equal(b.list().length, 1)
    assert.equal(Buffer.from(b.list()[0], 'base64').toString(), 'PUBKEY_FROM_A')

    // **一次性**：同一个码再用一次必须失败
    const again = b.redeem(code, 'PUBKEY_SECOND')
    assert.equal(again.ok, false)
    assert.equal(again.code, 'NO_PAIRING_OPEN')
  } finally {
    rmSync(tmp, { recursive: true, force: true })
  }
})
