/**
 * 主机的静态密钥 —— **它必须活过重启。**
 *
 * ## 为什么这件事这么要紧
 *
 * 客户端靠它认出"你是那台主机"（NK 握手的前提）。
 * 每次重启都换一把的话：
 *
 * ```
 * 客户端记住的公钥 → 对不上了
 *         ↓
 * 握手在**第一步**就解不开 —— 而症状是"连不上",不是"钥匙换了"
 *         ↓
 * 于是每一台绑过定的客户端都得重新配置
 * ```
 *
 * 所以它落成两个文件（DER）：公钥一份、私钥一份，权限 0600。
 *
 * ## 为什么不放进密钥库
 *
 * 它**不是秘密** —— 公钥本来就是公开的，而私钥的保护在这里靠的是文件权限。
 * 把它塞进系统的密钥服务只会让人以为它有额外的保护。
 */
import { readFileSync, writeFileSync, existsSync, mkdirSync } from 'node:fs'
import { createPrivateKey, createPublicKey } from 'node:crypto'
import { dirname } from 'node:path'
import { generateHybridKeyPair } from '@kihara777/dsh-ajar-seam'

const DH = 'dh.der'
const KEM = 'kem.der'

const der = (key, type) => key.export({ format: 'der', type })

/**
 * 读出来，或者造一把并写下去。
 *
 * @param {string} dir 放这两个文件的目录
 */
export function loadOrCreateHostKey(dir) {
  const dhPath = `${dir}/${DH}`
  const kemPath = `${dir}/${KEM}`

  if (existsSync(dhPath) && existsSync(kemPath)) {
    return {
      dh: {
        privateKey: createPrivateKey({ key: readFileSync(dhPath), format: 'der', type: 'pkcs8' }),
        publicKey: createPublicKey({ key: readFileSync(dhPath), format: 'der', type: 'pkcs8' }),
      },
      kem: {
        privateKey: createPrivateKey({ key: readFileSync(kemPath), format: 'der', type: 'pkcs8' }),
        publicKey: createPublicKey({ key: readFileSync(kemPath), format: 'der', type: 'pkcs8' }),
      },
    }
  }

  const pair = generateHybridKeyPair()
  mkdirSync(dir, { recursive: true, mode: 0o700 })
  // **私钥那一份用 0600** —— 它是这台主机的身份
  writeFileSync(dhPath, der(pair.dh.privateKey, 'pkcs8'), { mode: 0o600 })
  writeFileSync(kemPath, der(pair.kem.privateKey, 'pkcs8'), { mode: 0o600 })
  return pair
}
