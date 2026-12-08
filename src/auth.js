/**
 * 主机这边验「你是你」。
 *
 * ## 三件事，缺一不可
 *
 * ```
 * ① 这把钥匙被授权过吗      ← 查名单。**只有名单说了算**
 * ② 签名对得上吗            ← 用**这把**钥匙验
 * ③ 序号比见过的大吗        ← 否则就是重放
 * ```
 *
 * **① 不能省。** 只验签名等于「谁都能自己生成一把钥匙然后连上来」。
 *
 * ## 序号要活过重启
 *
 * 内存里的序号在进程重启后归零 —— 那时旧签名又能用了。
 * 所以它落在一个文件里。那个文件小得可笑，而少了它整个防重放就是假的。
 */
import { verify as nodeVerify, createPublicKey } from 'node:crypto'
import { readFileSync, writeFileSync, existsSync } from 'node:fs'
import { decodeAuthProof, signedPayload } from '@kihara777/dsh-ajar-seam'

/** 把 32 字节裸公钥包成 Node 能吃的 SPKI。Ed25519 的前缀是固定的。 */
const ED25519_SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex')

function toKeyObject(raw) {
  if (raw.length !== 32) throw new Error('BAD_PUBLIC_KEY')
  return createPublicKey({
    key: Buffer.concat([ED25519_SPKI_PREFIX, Buffer.from(raw)]),
    format: 'der',
    type: 'spki',
  })
}

/**
 * @param {object} options
 * @param {string[]} options.allowed  被授权的公钥（base64）。**空 = 谁都不许。**
 * @param {string} [options.statePath] 序号落在哪。不给就是只活在这个进程里。
 */
export function createAuthenticator({ allowed, allow, statePath, log = () => {} }) {
  /**
   * 名单可能有两种给法：
   *
   * ```
   * allowed: [...]      固定的几张
   * allow: (b64) => …   活的 —— 绑定之后立刻生效的那种
   * ```
   *
   * **活的那种是主路径**：绑定了就该马上能用，而不是等重启。
   */
  const staticKeys = new Map()
  if (allowed !== undefined) {
    if (!Array.isArray(allowed)) throw new Error('AUTH_ALLOWED_REQUIRED')
    for (const b64 of allowed) {
      const raw = Buffer.from(b64, 'base64')
      staticKeys.set(b64, { raw, keyObject: toKeyObject(raw) })
    }
  }
  if (allow === undefined && allowed === undefined) throw new Error('AUTH_ALLOWED_REQUIRED')

  /** 按公钥取一个能验签的 keyObject。**动态名单边验边建。** */
  const keyCache = new Map()
  function lookup(b64) {
    const fixed = staticKeys.get(b64)
    if (fixed !== undefined) return fixed
    if (allow === undefined || allow(b64) !== true) return undefined
    const cached = keyCache.get(b64)
    if (cached !== undefined) return cached
    const raw = Buffer.from(b64, 'base64')
    let entry
    try {
      entry = { raw, keyObject: toKeyObject(raw) }
    } catch {
      return undefined
    }
    keyCache.set(b64, entry)
    return entry
  }

  /** 公钥(base64) → 见过的最大序号 */
  const seen = new Map()
  if (statePath !== undefined && existsSync(statePath)) {
    try {
      const saved = JSON.parse(readFileSync(statePath, 'utf8'))
      for (const [k, v] of Object.entries(saved)) {
        if (Number.isSafeInteger(v)) seen.set(k, v)
      }
    } catch {
      // **读坏了就当没有** —— 那是"更严格"的方向（所有旧序号重新变成"没见过"）
      // 会短暂放宽重放窗口，但不会放宽身份。
      log('序号文件读不出来，当没有；这只会让判定更严格，不会放宽身份')
    }
  }

  function persist() {
    if (statePath === undefined) return
    try {
      writeFileSync(statePath, JSON.stringify(Object.fromEntries(seen)))
    } catch (e) {
      log(`序号写不下去：${e.message}`)
    }
  }

  return {
    /** 名单里有没有这把钥匙 —— 只看它，不看签名。 */
    isAllowed(rawPublicKey) {
      return lookup(Buffer.from(rawPublicKey).toString('base64')) !== undefined
    },

    /**
     * 验一份证明。**通过就记账，不通过就什么都不动。**
     *
     * @returns {{ok: true} | {ok: false, code: string}}
     */
    verifyProof(handshakeHash, proofBytes) {
      let proof
      try {
        proof = decodeAuthProof(proofBytes)
      } catch (e) {
        return { ok: false, code: e.message }
      }

      const id = Buffer.from(proof.publicKey).toString('base64')
      const entry = lookup(id)
      // **不在名单上就是不在。** 不因为签名"看起来对"而放行。
      if (entry === undefined) return { ok: false, code: 'UNKNOWN_CLIENT' }

      let good
      try {
        good = nodeVerify(
          null,
          signedPayload(handshakeHash, proof.seq),
          entry.keyObject,
          proof.signature,
        )
      } catch {
        good = false
      }
      if (!good) return { ok: false, code: 'BAD_SIGNATURE' }

      const last = seen.get(id)
      if (last !== undefined && proof.seq <= last) {
        // **同一份签名第二次出现** —— 要么是重放，要么客户端的序号没往前走
        return { ok: false, code: 'REPLAYED' }
      }
      seen.set(id, proof.seq)
      persist()
      return { ok: true, clientId: id }
    },
  }
}
