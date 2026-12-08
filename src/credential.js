/**
 * 那把钥匙的记录 —— **它一个文件，而且必须是它。**
 *
 * ```
 * credentialId   浏览器给的编号
 * publicKey      COSE 公钥（原始字节，base64）—— 验签就靠它
 * signCount      见过的最大计数器
 * ```
 *
 * ## 只有一把
 *
 * 我们只有一个用户，所以"哪把钥匙"这个问题没有意义 ——
 * **只要有人按了手里那把，就够。** 多把只会引出"哪一把算数"的规则，
 * 而那是一件不值得在这里做的事。
 *
 * ## 它没了会怎样
 *
 * 删掉这个文件 = 回到「还没有根信任」的状态：下一次绑定只需要本机的码。
 * **那是一条真实的降级路径**，所以文件的权限与备份是运维的事，不是代码的事。
 */
import { readFileSync, writeFileSync, existsSync, mkdirSync } from 'node:fs'
import { dirname } from 'node:path'

export function createCredentialStore(path, log = () => {}) {
  let current = null

  if (path !== undefined && existsSync(path)) {
    try {
      const saved = JSON.parse(readFileSync(path, 'utf8'))
      if (typeof saved.credentialId === 'string' && typeof saved.publicKey === 'string') {
        current = saved
      }
    } catch {
      log('钥匙记录读不出来 —— 当没有；那意味着下次绑定只需要本机的码')
    }
  }

  return {
    get has() { return current !== null },
    get record() { return current },

    save({ credentialId, publicKey, signCount }) {
      current = {
        credentialId,
        publicKey: Buffer.from(publicKey instanceof Uint8Array ? publicKey : Buffer.from(publicKey)).toString('base64'),
        signCount,
        registeredAt: new Date().toISOString(),
      }
      if (path !== undefined) {
        mkdirSync(dirname(path), { recursive: true, mode: 0o700 })
        writeFileSync(path, JSON.stringify(current))
      }
      return current
    },

    /** 计数器只往前走。**记下来** —— 它是克隆检测的全部依据。 */
    updateSignCount(signCount) {
      if (current === null) return
      current.signCount = signCount
      if (path !== undefined) {
        try { writeFileSync(path, JSON.stringify(current)) } catch { /* 记不下就记不下 */ }
      }
    },

    /** 拿它去验签时用的形状：原始 COSE 字节。 */
    get publicKeyBytes() {
      return current === null ? null : new Uint8Array(Buffer.from(current.publicKey, 'base64'))
    },
  }
}
