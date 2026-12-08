import { test } from 'node:test'
import assert from 'node:assert/strict'
import { generateKeyPairSync, sign } from 'node:crypto'
import { mkdtempSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { createAuthenticator } from '../src/auth.js'
import { signedPayload, encodeAuthProof, hash, utf8Encode } from '@kihara777/dsh-ajar-seam'

const H = hash(utf8Encode('channel'))

function newKey() {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519')
  const raw = new Uint8Array(publicKey.export({ format: 'der', type: 'spki' }).subarray(-32))
  return { privateKey, raw, b64: Buffer.from(raw).toString('base64') }
}

function proof(key, seq, h = H) {
  return encodeAuthProof({
    seq, publicKey: key.raw,
    signature: new Uint8Array(sign(null, signedPayload(h, seq), key.privateKey)),
  })
}

test('**名单上的钥匙能过**', () => {
  const key = newKey()
  const auth = createAuthenticator({ allowed: [key.b64] })
  assert.deepEqual(auth.verifyProof(H, proof(key, 1)), { ok: true, clientId: key.b64 })
})

test('**不在名单上的一律拒** —— 哪怕签名完全正确', () => {
  const key = newKey()
  const other = newKey()
  const auth = createAuthenticator({ allowed: [key.b64] })
  const r = auth.verifyProof(H, proof(other, 1))
  assert.equal(r.ok, false)
  assert.equal(r.code, 'UNKNOWN_CLIENT')
})

test('**名单是空的就是谁都不许** —— 不是"默认放行"', () => {
  const key = newKey()
  const auth = createAuthenticator({ allowed: [] })
  assert.equal(auth.verifyProof(H, proof(key, 1)).code, 'UNKNOWN_CLIENT')
})

test('**同一份证明第二次 → REPLAYED**', () => {
  const key = newKey()
  const auth = createAuthenticator({ allowed: [key.b64] })
  const p = proof(key, 1)
  assert.equal(auth.verifyProof(H, p).ok, true)
  assert.equal(auth.verifyProof(H, p).code, 'REPLAYED')
})

test('**序号往回退 → REPLAYED**', () => {
  const key = newKey()
  const auth = createAuthenticator({ allowed: [key.b64] })
  assert.equal(auth.verifyProof(H, proof(key, 5)).ok, true)
  assert.equal(auth.verifyProof(H, proof(key, 4)).code, 'REPLAYED')
  assert.equal(auth.verifyProof(H, proof(key, 6)).ok, true)
})

test('**换了通道的签名不算数**', () => {
  const key = newKey()
  const auth = createAuthenticator({ allowed: [key.b64] })
  const otherChannel = hash(utf8Encode('another'))
  // 用别的通道哈希签的，拿到这条通道上验
  assert.equal(auth.verifyProof(H, proof(key, 1, otherChannel)).code, 'BAD_SIGNATURE')
})

test('**没验过的不记账** —— 失败不能推进序号', () => {
  const key = newKey()
  const auth = createAuthenticator({ allowed: [key.b64] })
  assert.equal(auth.verifyProof(H, proof(key, 100, hash(utf8Encode('x')))).ok, false)
  // 如果失败也记了序号，下面这条就会被判重放
  assert.equal(auth.verifyProof(H, proof(key, 1)).ok, true)
})

test('**序号要活过重启** —— 否则重启后旧签名又能用', () => {
  const dir = mkdtempSync(join(tmpdir(), 'ajar-'))
  const statePath = join(dir, 'seq.json')
  const key = newKey()
  const p = proof(key, 9)

  const first = createAuthenticator({ allowed: [key.b64], statePath })
  assert.equal(first.verifyProof(H, p).ok, true)

  // 换一个实例 = 重启
  const second = createAuthenticator({ allowed: [key.b64], statePath })
  assert.equal(second.verifyProof(H, p).code, 'REPLAYED')
})

test('坏掉的证明：结构不对就拒，不抛', () => {
  const key = newKey()
  const auth = createAuthenticator({ allowed: [key.b64] })
  assert.equal(auth.verifyProof(H, new Uint8Array([1, 2, 3, 4, 5, 6])).ok, false)
})
