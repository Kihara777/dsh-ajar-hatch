#!/usr/bin/env node
/**
 * 在主机上发一个绑定码。
 *
 * ```
 * ajar-hatch pair           发一个码，等着
 * ```
 *
 * 它把码写到 **stdout**，而码就是全部输出 —— 方便管道、方便人抄。
 *
 * 而它必须和 hatch **共用同一份名单与同一个码** —— 所以两者不是独立进程，
 * 是同一个 state 文件加上一个"发码"的入口。
 */
import { createPairing } from '../src/pairing.js'

const STORE = process.env.AJAR_KEYS_FILE ?? '/var/lib/ajar/keys.json'
const PENDING = process.env.AJAR_PENDING_FILE ?? '/var/lib/ajar/pending.json'

const pairing = createPairing({ storePath: STORE, pendingPath: PENDING })
// **发码与验码是两个进程** —— 靠那个文件对上。
// 里面只有码和过期时间，没有秘密。
const { code, expiresAt } = pairing.issue()

console.log(code)
console.error(`\n把这 8 个字符填进客户端的绑定页。${Math.round((expiresAt - Date.now()) / 60000)} 分钟内有效。`)
