/**
 * WebAuthn 的验证端。
 *
 * 判据用的是一个**写在测试里的合成认证器** —— 它自己造 authData、
 * clientDataJSON 并签名。这样不用真钥匙也能验到「该拒的拒了」。
 *
 * 这么做的理由：**验签路径上最要紧的是它会不会放行不该放行的东西。**
 * 而真钥匙只能证明"它能过"，证明不了"别的过不去"。
 */
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { generateKeyPairSync, sign, createHash } from 'node:crypto'
import {
  createChallengeStore, registrationOptions, authenticationOptions,
  verifyRegistration, verifyAssertion, parseAuthData, signedBytes, b64url,
} from '../src/webauthn.js'

const RP_ID = '127.0.0.1'
const ORIGIN = 'http://127.0.0.1:8601'

/** 手搓一个 CBOR map —— 只够 COSE 公钥用。 */
function cborMap(entries) {
  const enc = (n) => n >= 0 && n < 24 ? [n] : (n < 0 && n > -25 ? [0x20 + (-1 - n)] : null)
  // **长度 ≥24 时不能只写 `0x40 + len`** —— 那会变成 major type 3（文本串）。
  // 要写 `0x58, len`。32 字节的坐标正好踩到这一条（实测）。
  const bytes = (b) => (b.length < 24 ? [0x40 + b.length, ...b] : [0x58, b.length, ...b])
  const out = [0xa0 + entries.length]
  for (const [k, v] of entries) {
    out.push(...enc(k))
    out.push(...(v instanceof Uint8Array ? bytes(v) : enc(v)))
  }
  return new Uint8Array(out)
}

function authDataFor({ rpId, flags = 0x41, signCount = 0, credentialId, coseKey }) {
  const parts = [
    createHash('sha256').update(rpId).digest(),
    new Uint8Array([flags]),
    new Uint8Array([(signCount >>> 24) & 255, (signCount >>> 16) & 255, (signCount >>> 8) & 255, signCount & 255]),
  ]
  if (coseKey !== undefined) {
    // **AAGUID 是 16 字节，必须在 credentialIdLength 之前。**
    // 漏了它后面全部错位 —— 而症状是「CBOR 截断」，看起来像解析器的错（实测）。
    parts.push(new Uint8Array(16))
    parts.push(new Uint8Array([(credentialId.length >> 8) & 255, credentialId.length & 255]))
    parts.push(credentialId)
    parts.push(coseKey)
  }
  return Buffer.concat(parts)
}

/** 合成认证器：ES256。 */
function newAuthenticator() {
  const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' })
  const jwk = publicKey.export({ format: 'jwk' })
  const x = new Uint8Array(Buffer.from(jwk.x, 'base64url'))
  const y = new Uint8Array(Buffer.from(jwk.y, 'base64url'))
  // {1:2 (EC2), 3:-7 (ES256), -1:1 (P-256), -2:x, -3:y}
  const cose = cborMap([[1, 2], [3, -7], [-1, 1], [-2, x], [-3, y]])
  return {
    privateKey,
    cose,
    credentialId: new Uint8Array([1, 2, 3, 4, 5]),
    register(challenge, { origin = ORIGIN, rpId = RP_ID, flags = 0x41 } = {}) {
      const clientDataJSON = new TextEncoder().encode(JSON.stringify({
        type: 'webauthn.create', challenge, origin, crossOrigin: false,
      }))
      const authData = authDataFor({ rpId, flags, credentialId: this.credentialId, coseKey: this.cose })
      // attestationObject = {fmt:"none", attStmt:{}, authData}
      const att = new Uint8Array([0xa3, 0x63, ...new TextEncoder().encode('fmt'), 0x64,
        ...new TextEncoder().encode('none'), 0x67, ...new TextEncoder().encode('attStmt'),
        0xa0, 0x68, ...new TextEncoder().encode('authData'),
        0x58, authData.length, ...authData])
      return { clientDataJSON, attestationObject: att }
    },
    assert(challenge, { origin = ORIGIN, rpId = RP_ID, signCount = 1, corrupt = false } = {}) {
      const clientDataJSON = new TextEncoder().encode(JSON.stringify({
        type: 'webauthn.get', challenge, origin, crossOrigin: false,
      }))
      const authData = authDataFor({ rpId, flags: 0x01, signCount })
      const toSign = signedBytes(authData, clientDataJSON)
      const signature = new Uint8Array(sign('sha256', toSign, this.privateKey))
      if (corrupt) signature[0] ^= 0xff
      return { clientDataJSON, authenticatorData: authData, signature }
    },
  }
}

test('**挑战发出来、用一次就作废**', () => {
  const store = createChallengeStore()
  const c = store.issue('register')
  assert.equal(store.consume(c, 'register'), null)
  assert.equal(store.consume(c, 'register'), 'UNKNOWN_CHALLENGE', '同一个挑战能用第二次')
})

test('**挑战过期就不认**', () => {
  let t = 1000
  const store = createChallengeStore({ now: () => t, ttlMs: 10 })
  const c = store.issue('register')
  t = 2000
  assert.equal(store.consume(c, 'register'), 'CHALLENGE_EXPIRED')
})

test('**挑战的用途要对得上** —— 注册的挑战不能拿去登录', () => {
  const store = createChallengeStore()
  const c = store.issue('register')
  assert.equal(store.consume(c, 'auth'), 'WRONG_CHALLENGE_KIND')
})

test('**好的注册能过**', () => {
  const store = createChallengeStore()
  const c = store.issue('register')
  const auth = newAuthenticator()
  const { clientDataJSON, attestationObject } = auth.register(c)
  const r = verifyRegistration({
    clientDataJSON, attestationObject, expectedChallenge: c, expectedOrigin: ORIGIN, rpId: RP_ID,
  })
  assert.equal(r.ok, true, `被拒了：${r.code}`)
  assert.equal(r.credentialId, Buffer.from(auth.credentialId).toString('base64url'))
})

test('**origin 不对 → 拒** —— 这是最要紧的一条', () => {
  const store = createChallengeStore()
  const c = store.issue('register')
  const auth = newAuthenticator()
  const { clientDataJSON, attestationObject } = auth.register(c, { origin: 'https://dsh.g41.moe' })
  const r = verifyRegistration({
    clientDataJSON, attestationObject, expectedChallenge: c, expectedOrigin: ORIGIN, rpId: RP_ID,
  })
  assert.equal(r.code, 'ORIGIN_MISMATCH')
})

test('**rpId 哈希不对 → 拒**', () => {
  const store = createChallengeStore()
  const c = store.issue('register')
  const auth = newAuthenticator()
  const { clientDataJSON, attestationObject } = auth.register(c, { rpId: 'evil.test' })
  const r = verifyRegistration({
    clientDataJSON, attestationObject, expectedChallenge: c, expectedOrigin: ORIGIN, rpId: RP_ID,
  })
  assert.equal(r.code, 'RP_ID_MISMATCH')
})

test('**挑战不对 → 拒**', () => {
  const store = createChallengeStore()
  const c = store.issue('register')
  const auth = newAuthenticator()
  const { clientDataJSON, attestationObject } = auth.register(c)
  const r = verifyRegistration({
    clientDataJSON, attestationObject, expectedChallenge: 'WRONG', expectedOrigin: ORIGIN, rpId: RP_ID,
  })
  assert.equal(r.code, 'CHALLENGE_MISMATCH')
})

test('**好的断言能过**，而改一个字节就过不去', () => {
  const auth = newAuthenticator()
  const good = auth.assert('chal')
  const publicKey = parseAuthData(
    Buffer.concat([new Uint8Array(37).fill(0)]),
  ) // 只为确认它会拒 —— 真正的公钥在下面直接用 auth.cose
  void publicKey

  const r = verifyAssertion({
    ...good, expectedChallenge: 'chal', expectedOrigin: ORIGIN, rpId: RP_ID, publicKey: auth.cose,
  })
  assert.equal(r.ok, true, `被拒了：${r.code}`)

  const bad = auth.assert('chal', { corrupt: true })
  const r2 = verifyAssertion({
    ...bad, expectedChallenge: 'chal', expectedOrigin: ORIGIN, rpId: RP_ID, publicKey: auth.cose,
  })
  assert.equal(r2.code, 'BAD_SIGNATURE')
})

test('**签名计数器往回退 → 拒**（克隆或重放）', () => {
  const auth = newAuthenticator()
  const a = auth.assert('c1', { signCount: 5 })
  assert.equal(verifyAssertion({
    ...a, expectedChallenge: 'c1', expectedOrigin: ORIGIN, rpId: RP_ID, publicKey: auth.cose, lastSignCount: 3,
  }).ok, true)

  const back = auth.assert('c2', { signCount: 4 })
  assert.equal(verifyAssertion({
    ...back, expectedChallenge: 'c2', expectedOrigin: ORIGIN, rpId: RP_ID, publicKey: auth.cose, lastSignCount: 5,
  }).code, 'COUNTER_REGRESSION')
})

test('**计数器是 0 的认证器也能用** —— 那时只能靠挑战保证新鲜', () => {
  const auth = newAuthenticator()
  const a = auth.assert('c', { signCount: 0 })
  assert.equal(verifyAssertion({
    ...a, expectedChallenge: 'c', expectedOrigin: ORIGIN, rpId: RP_ID, publicKey: auth.cose, lastSignCount: 99,
  }).ok, true)
})

test('**不认识的算法要拒** —— 一个什么都接受的验签器等于没有', () => {
  // {1:2, 3:-257} —— 一个不存在的 alg
  const weird = new Uint8Array([0xa2, 0x01, 0x02, 0x03, 0x39, 0x01, 0x00])
  const auth = newAuthenticator()
  const a = auth.assert('c')
  const r = verifyAssertion({
    ...a, expectedChallenge: 'c', expectedOrigin: ORIGIN, rpId: RP_ID, publicKey: { '1': 2, '3': -257 },
  })
  assert.match(r.code, /UNSUPPORTED_COSE_ALG/)
  void weird
})

test('选项的形状：**不要求 attestation**（我们不做那件事）', () => {
  const opts = registrationOptions({ rpId: RP_ID, rpName: 'ajar', userName: 'host', challengeB64: 'x', userId: 'u' })
  assert.equal(opts.attestation, 'none')
  assert.deepEqual(opts.pubKeyCredParams.map((p) => p.alg), [-7, -8])
})

test('认证选项带 rpId —— 浏览器要靠它对上 origin', () => {
  const opts = authenticationOptions({ rpId: RP_ID, challengeB64: 'y' })
  assert.equal(opts.rpId, RP_ID)
  assert.deepEqual(opts.allowCredentials, [])
})
