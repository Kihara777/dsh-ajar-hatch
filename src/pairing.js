/**
 * 主机这边的绑定。
 *
 * ## 码的三个性质
 *
 * ```
 * 短命      默认 5 分钟。过期就不认。
 * 一次性    用过立刻作废 —— 截到它的人也只有一次机会
 * 只在本机出 它不是密码学保证，是**位置**保证
 * ```
 *
 * ## 名单是活的
 *
 * 绑定的效果就是「名单里多一把钥匙」，而那张名单**要活过重启** ——
 * 否则每次重启都得重新绑一次，那用户会去关掉它。
 */
import { generateCode } from '@kihara777/dsh-ajar-seam'
import { readFileSync, writeFileSync, existsSync } from 'node:fs'

/**
 * @param {object} options
 * @param {string[]} options.allowed   起手就有的公钥（base64）
 * @param {string} [options.storePath] 名单落在哪。不给就只活在进程里。
 * @param {number} [options.ttlMs]     码活多久
 */
export function createPairing({
  allowed = [], storePath, pendingPath, ttlMs = 5 * 60_000, log = () => {},
}) {
  /** base64 公钥 → { addedAt } */
  const keys = new Map()
  const load = (list) => {
    for (const b64 of list) keys.set(b64, { addedAt: Date.now() })
  }
  load(allowed)
  if (storePath !== undefined && existsSync(storePath)) {
    try {
      load(JSON.parse(readFileSync(storePath, 'utf8')).allowed ?? [])
    } catch {
      log('名单读不出来，当没有 —— 这只会更严格')
    }
  }

  function persist() {
    if (storePath === undefined) return
    try {
      writeFileSync(storePath, JSON.stringify({ allowed: [...keys.keys()] }))
    } catch (e) {
      log(`名单写不下去：${e.message}`)
    }
  }

  /**
   * 当前有效的码。**同时只有一个** —— 发新的就作废旧的那个。
   *
   * 给了 `pendingPath` 就落盘：那样 **发码的进程与验码的进程可以不是同一个**
   * （`ajar-hatch pair` 发，hatch 验）。不给就只在内存里。
   */
  let pending = null

  const readPending = () => {
    if (pendingPath === undefined) return pending
    if (!existsSync(pendingPath)) return null
    try {
      return JSON.parse(readFileSync(pendingPath, 'utf8'))
    } catch {
      return null
    }
  }

  const writePending = (value) => {
    pending = value
    if (pendingPath === undefined) return
    try {
      writeFileSync(pendingPath, JSON.stringify(value))
    } catch (e) {
      log(`码写不下去：${e.message}`)
    }
  }

  return {
    /** 发一个码。主机本机调用。 */
    issue() {
      const code = generateCode()
      const value = { code, expiresAt: Date.now() + ttlMs }
      writePending(value)
      return value
    },

    /** 名单里现在有哪些（给人看的）。 */
    list() { return [...keys.keys()] },

    /**
     * 用一个码换一个位置。
     *
     * @returns {{ok: true, publicKey: string} | {ok: false, code: string}}
     */
    redeem(code, publicKey) {
      const current = readPending()
      if (current === null) return { ok: false, code: 'NO_PAIRING_OPEN' }
      if (Date.now() > current.expiresAt) {
        writePending(null)
        return { ok: false, code: 'PAIRING_EXPIRED' }
      }
      // **大小写不敏感，但要完全相等** —— 不做"差不多对上了"这种事
      if (String(code).toUpperCase() !== current.code) return { ok: false, code: 'BAD_PAIRING_CODE' }

      const b64 = Buffer.from(publicKey).toString('base64')
      // **用过就作废** —— 不管这次成不成功都不该再用第二次
      writePending(null)
      if (keys.has(b64)) return { ok: true, publicKey: b64 } // 重复绑定是幂等的

      keys.set(b64, { addedAt: Date.now() })
      persist()
      log(`绑上了一把钥匙：${b64.slice(0, 8)}…`)
      return { ok: true, publicKey: b64 }
    },

    has(b64) { return keys.has(b64) },
  }
}
