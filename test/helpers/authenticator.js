/**
 * 一个**写在测试里的合成认证器** —— ES256，自己造 authData 并签名。
 *
 * 抽出来是因为**不止一处要用它**：webauthn 的判据与本地面板的判据都要。
 * 复制一份的话，改了一处另一处就会漂。
 */
import { generateKeyPairSync, sign, createHash } from 'node:crypto'
import { signedBytes } from '../../src/webauthn.js'

// **不是 127.0.0.1** —— WebAuthn 只认域名，而 IP 不是域名（实测）
export const RP_ID = 'localhost'
export const ORIGIN = 'http://127.0.0.1:8601'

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
export function newAuthenticator() {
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

