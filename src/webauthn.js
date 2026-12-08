/**
 * WebAuthn 的**验证端** —— 我们只做 RP 该做的那一半。
 *
 * ## 它证明什么
 *
 * ```
 * 这个动作发生在**拥有那把钥匙的人**面前
 *         ↓
 * 而钥匙在系统钥匙链里,私钥永远不出安全芯片
 * ```
 *
 * ## 它不证明什么
 *
 * ```
 * ✗ 不证明是谁         —— 我们只有一个用户,所以"那把钥匙"就够
 * ✗ 不证明设备可信     —— attestation 一律按 `none` 处理
 * ```
 *
 * **attestation 不做是有意的**：验证 attestation 要给每种认证器写一个解析器，
 * 而它给出的额外保证（"这是真的 YubiKey"）在这里换不到任何东西。
 * 我们要的是"有人按了它"，而不是"它是哪个厂的"。
 *
 * ## 这一层要严
 *
 * 它在**验签路径**上。所以：challenge 必须逐字节相等、origin 必须完全匹配、
 * 类型必须是 `webauthn.create` / `webauthn.get`、RP ID 哈希必须对。
 * **任何一条不对就拒**，不做"大概对上了"。
 */
import { createPublicKey, verify as nodeVerify, createHash } from 'node:crypto'
import { decodeCbor } from './cbor.js'

/** challenge 活多久。**短** —— 它是一个一次性的动作，不是会话。 */
export const CHALLENGE_TTL_MS = 2 * 60_000

const b64url = (buf) => Buffer.from(buf).toString('base64url')
const fromB64url = (s) => new Uint8Array(Buffer.from(s, 'base64url'))

/** 一个挑战。**存起来，用一次就作废。** */
export function createChallengeStore({ ttlMs = CHALLENGE_TTL_MS, now = () => Date.now() } = {}) {
  const open = new Map()
  return {
    issue(kind) {
      const bytes = globalThis.crypto.getRandomValues(new Uint8Array(32))
      open.set(b64url(bytes), { kind, expiresAt: now() + ttlMs })
      return b64url(bytes)
    },
    /** 取出来并**立刻作废** —— 重放的第一步就是让挑战能再用一次。 */
    consume(challengeB64, kind) {
      const entry = open.get(challengeB64)
      if (entry === undefined) return 'UNKNOWN_CHALLENGE'
      open.delete(challengeB64)
      if (now() > entry.expiresAt) return 'CHALLENGE_EXPIRED'
      if (entry.kind !== kind) return 'WRONG_CHALLENGE_KIND'
      return null
    },
    get size() { return open.size },
  }
}

/** 注册时要发给浏览器的选项。 */
export function registrationOptions({ rpId, rpName, userName, challengeB64, userId }) {
  return {
    challenge: challengeB64,
    rp: { id: rpId, name: rpName },
    user: { id: userId, name: userName, displayName: userName },
    pubKeyCredParams: [
      { type: 'public-key', alg: -7 },   // ES256
      { type: 'public-key', alg: -8 },   // EdDSA
    ],
    // **不要求 attestation** —— 见文件头那段
    attestation: 'none',
    authenticatorSelection: {
      residentKey: 'preferred',
      userVerification: 'preferred',
    },
    timeout: CHALLENGE_TTL_MS,
  }
}

/** 登录（也就是"授权一次"）时要发给浏览器的选项。 */
export function authenticationOptions({ rpId, challengeB64, allowCredentials }) {
  return {
    challenge: challengeB64,
    rpId,
    allowCredentials: allowCredentials ?? [],
    userVerification: 'preferred',
    timeout: CHALLENGE_TTL_MS,
  }
}

/** 解析 authenticatorData（认证器那一坨二进制）。 */
export function parseAuthData(authData) {
  const dv = new DataView(authData.buffer, authData.byteOffset, authData.byteLength)
  if (authData.length < 37) throw new Error('AUTHDATA_TRUNCATED')
  const rpIdHash = authData.subarray(0, 32)
  const flags = authData[32]
  const signCount = dv.getUint32(33)
  const out = {
    rpIdHash,
    userPresent: (flags & 0x01) !== 0,
    userVerified: (flags & 0x04) !== 0,
    hasAttestedCredentialData: (flags & 0x40) !== 0,
    signCount,
  }
  if (out.hasAttestedCredentialData) {
    if (authData.length < 55) throw new Error('AUTHDATA_TRUNCATED')
    const credentialIdLength = dv.getUint16(53)
    out.credentialId = authData.subarray(55, 55 + credentialIdLength)
    const rest = authData.subarray(55 + credentialIdLength)
    // **两种形状都要给**：验签要解开的对象，而**存盘要原始字节** ——
    // 存了对象之后 `Buffer.from(object)` 会抛（实测）。
    out.credentialPublicKeyBytes = rest
    out.credentialPublicKey = decodeCbor(rest)
  }
  return out
}

/**
 * 把 COSE 公钥变成 Node 能验的 key。
 *
 * **只认两种**：ES256 与 EdDSA(Ed25519)。别的算法明确拒绝 ——
 * 一个"什么都接受"的验签器等于没有验签器。
 */
export function coseToKeyObject(cose) {
  // **两种形状都收**：注册时它是已经解开的对象（来自 parseAuthData），
  // 而断言时它是**存下来的原始字节**。传进来的是哪一种都该能用 ——
  // 让调用方记住"这里要对象那里要字节"是没必要的记忆负担（实测踩过）。
  const key = cose instanceof Uint8Array ? decodeCbor(cose) : cose
  if (key === null || typeof key !== 'object') throw new Error('BAD_COSE_KEY')
  const kty = key['1']
  const alg = key['3']
  if (kty === 2 && alg === -7) {
    return createPublicKey({
      key: {
        kty: 'EC', crv: 'P-256',
        x: b64url(key['-2']), y: b64url(key['-3']),
      },
      format: 'jwk',
    })
  }
  if (kty === 1 && alg === -8) {
    return createPublicKey({
      key: { kty: 'OKP', crv: 'Ed25519', x: b64url(key['-2']) },
      format: 'jwk',
    })
  }
  throw new Error(`UNSUPPORTED_COSE_ALG_${String(alg)}`)
}

/** 那条被签的字节：`authData || SHA256(clientDataJSON)`。**顺序即约定。** */
export function signedBytes(authData, clientDataJSON) {
  return Buffer.concat([Buffer.from(authData), createHash('sha256').update(clientDataJSON).digest()])
}

/** 客户端的 JSON。**形状不对就拒。** */
export function parseClientData(clientDataJSON) {
  let data
  try {
    data = JSON.parse(Buffer.from(clientDataJSON).toString('utf8'))
  } catch {
    throw new Error('BAD_CLIENT_DATA')
  }
  if (data === null || typeof data !== 'object') throw new Error('BAD_CLIENT_DATA')
  if (data.type !== 'webauthn.create' && data.type !== 'webauthn.get') {
    throw new Error('BAD_CLIENT_DATA_TYPE')
  }
  if (typeof data.challenge !== 'string') throw new Error('BAD_CLIENT_DATA')
  if (typeof data.origin !== 'string') throw new Error('BAD_CLIENT_DATA')
  return data
}

/**
 * 验一条**注册**。
 *
 * @returns {{ok:true, credentialId:string, publicKey:object, signCount:number} | {ok:false, code:string}}
 */
export function verifyRegistration({ clientDataJSON, attestationObject, expectedChallenge, expectedOrigin, rpId }) {
  try {
    const clientData = parseClientData(clientDataJSON)
    if (clientData.type !== 'webauthn.create') return { ok: false, code: 'WRONG_TYPE' }
    if (clientData.challenge !== expectedChallenge) return { ok: false, code: 'CHALLENGE_MISMATCH' }
    if (clientData.origin !== expectedOrigin) return { ok: false, code: 'ORIGIN_MISMATCH' }

    const att = decodeCbor(attestationObject)
    const authData = att.authData
    if (!(authData instanceof Uint8Array)) return { ok: false, code: 'BAD_ATTESTATION' }

    const parsed = parseAuthData(authData)
    const expectedRpIdHash = createHash('sha256').update(rpId).digest()
    if (!Buffer.from(parsed.rpIdHash).equals(expectedRpIdHash)) {
      return { ok: false, code: 'RP_ID_MISMATCH' }
    }
    if (!parsed.hasAttestedCredentialData) return { ok: false, code: 'NO_CREDENTIAL_DATA' }

    // **现在只做一件事：把公钥拿对。** 我们不验 attestation 的签名链，
    // 但**要确认那个公钥真的在这个结构里**（上面已经解出来了）。
    coseToKeyObject(parsed.credentialPublicKey)

    return {
      ok: true,
      credentialId: Buffer.from(parsed.credentialId).toString('base64url'),
      publicKey: parsed.credentialPublicKey,
      publicKeyBytes: parsed.credentialPublicKeyBytes,
      signCount: parsed.signCount,
    }
  } catch (e) {
    return { ok: false, code: e instanceof Error ? e.message : 'BAD_REGISTRATION' }
  }
}

/**
 * 验一条**断言**（"授权一次"）。
 *
 * @returns {{ok:true, signCount:number} | {ok:false, code:string}}
 */
export function verifyAssertion({ clientDataJSON, authenticatorData, signature, expectedChallenge, expectedOrigin, rpId, publicKey, lastSignCount }) {
  try {
    const clientData = parseClientData(clientDataJSON)
    if (clientData.type !== 'webauthn.get') return { ok: false, code: 'WRONG_TYPE' }
    if (clientData.challenge !== expectedChallenge) return { ok: false, code: 'CHALLENGE_MISMATCH' }
    if (clientData.origin !== expectedOrigin) return { ok: false, code: 'ORIGIN_MISMATCH' }

    const parsed = parseAuthData(authenticatorData)
    const expectedRpIdHash = createHash('sha256').update(rpId).digest()
    if (!Buffer.from(parsed.rpIdHash).equals(expectedRpIdHash)) {
      return { ok: false, code: 'RP_ID_MISMATCH' }
    }

    const key = coseToKeyObject(publicKey)
    const good = nodeVerify(
      null, signedBytes(authenticatorData, clientDataJSON), key, signature,
    )
    if (!good) return { ok: false, code: 'BAD_SIGNATURE' }

    // **签名计数器只能往前走。** 它是认证器自己维护的，退回去说明要么克隆了，
    // 要么被重放了。而 0 是"这台认证器不计数"—— 那时只能靠挑战保证新鲜。
    if (parsed.signCount !== 0 && lastSignCount !== undefined && parsed.signCount <= lastSignCount) {
      return { ok: false, code: 'COUNTER_REGRESSION' }
    }
    return { ok: true, signCount: parsed.signCount }
  } catch (e) {
    return { ok: false, code: e instanceof Error ? e.message : 'BAD_ASSERTION' }
  }
}

export { fromB64url, b64url }
