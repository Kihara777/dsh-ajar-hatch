#!/usr/bin/env node
/**
 * 主机那一边的入口。
 *
 * ```
 * ajar-hatch            连上中继，开始接客
 * ajar-hatch-pair       发一个绑定码（另一个进程，共用同一份名单）
 * ```
 *
 * **配置全走环境变量** —— 它跑在一台主机的服务里，不该读配置文件。
 */
import { readFileSync } from 'node:fs'
import { connectHost } from '../src/host.js'
import { serveStream } from '../src/session.js'
import { createProxy } from '../src/proxy.js'
import { createAuthenticator } from '../src/auth.js'
import { createPairing } from '../src/pairing.js'
import { encodePublic, base64Encode } from '@kihara777/dsh-ajar-seam'
import { loadOrCreateHostKey } from '../src/hostkey.js'
import { startLocalPanel } from '../src/local.js'
import { reconnectLoop } from '../src/reconnect.js'
import { createCredentialStore } from '../src/credential.js'

const need = (name) => {
  const v = process.env[name]
  if (v === undefined || v === '') {
    console.error(`缺 ${name} —— hatch 不会猜中继地址或证书。`)
    process.exit(1)
  }
  return v
}

const log = (m) => console.log(`[hatch] ${m}`)

// **主机的静态密钥必须活过重启。** 换了它，所有绑过定的客户端都会连不上，
// 而症状只是"连不上"—— 看不出是钥匙换了。
const staticKeyPair = loadOrCreateHostKey(need('AJAR_STATE_DIR'))
log(`主机公钥：${base64Encode(encodePublic(staticKeyPair))}`)

// **钥匙的记录**：只有一个文件，而它没了就等于回到「只需要本机的码」。
const credentials = createCredentialStore(
  process.env.AJAR_CREDENTIAL_FILE ?? `${process.env.AJAR_STATE_DIR}/credential.json`,
  log,
)

const pairing = createPairing({
  // **2026-12-30**：默认回落到 `AJAR_STATE_DIR` 下的文件 —— dsh 插件起的 hatch
  // 只给 `AJAR_STATE_DIR`（不给 KEYS_FILE/PENDING_FILE），于是 pairing 退化成
  // 内存模式：面板发的码它读不到（见 dsh-ajar-plugin 的 spawn env）。
  // credential.json 本来就有同样的默认，这里补齐。
  storePath: process.env.AJAR_KEYS_FILE ?? `${process.env.AJAR_STATE_DIR}/keys.json`,
  pendingPath: process.env.AJAR_PENDING_FILE ?? `${process.env.AJAR_STATE_DIR}/pending.json`,
  log,
})

const authenticator = createAuthenticator({
  allow: (b64) => pairing.has(b64),
  statePath: process.env.AJAR_SEQ_FILE,
  log,
})

const proxy = createProxy({ target: need('AJAR_DSH') })

// **本地面板** —— 坐在这台机器前的人从这里发码。
// 它只听 127.0.0.1：那不是给局域网用的，是给「位置」这道门用的。
const panel = await startLocalPanel({
  pairing,
  // **那把钥匙的记录** —— 有它之后，发码要先按一下。
  credentials,
  hostPublic: base64Encode(encodePublic(staticKeyPair)),
  hostId: need('AJAR_HOST_ID'),
  port: Number(process.env.AJAR_PANEL_PORT ?? 0),
  log,
})
log(`本地面板：${panel.url}`)

// **面板先起，中继后连。** 中继连不上的时候恰恰最需要它 ——
// 那正是"要发个码看看是不是钥匙的问题"的时候（实测：先连后起会连面板都看不到）。
/**
 * **连中继要一直重试，而不是失败就死。**
 *
 * 先前这里是 `await connectHost(...)` —— 中继不在时它抛异常，整个进程退出，
 * **连本地面板都没了**。而那恰恰是最需要面板的时候：
 * 「看看主机公钥对不对、发个码试试」都在这时候做。
 *
 * 所以：面板先起（上面），连接退化成一条**会自己重试的后台循环**。
 */
let host = null
let stopping = false

const connectOptions = {
  lodgeUrl: need('AJAR_LODGE'),
  hostId: need('AJAR_HOST_ID'),
  ca: process.env.AJAR_CA === undefined ? undefined : readFileSync(process.env.AJAR_CA),
  rejectUnauthorized: process.env.AJAR_INSECURE !== '1',
  onStream: (stream) => {
    // **流上的 error 必须有监听** —— 否则对端 reset 一下就是
    // `Unhandled 'error' event` → 整个 hatch 进程崩（2026-12-25 实测：
    // `Error: stream reset: 0` → node:events:505）。
    stream.on('error', (e) => log(`流错误：${e.message}`))
    void serveStream(stream, { staticKeyPair, authenticator, pairing, proxy, log })
      .catch((e) => log(`连接结束：${e.message}`))
  },
  log,
}

// **重连在 src/reconnect.js 里**，判据在 test/reconnect.test.js。
// 原来这里是内联的 while 循环，而它连上之后 `return` —— 于是重连只覆盖
// 「第一次连不上」，**连上之后再断（中继重启、网络抖、合盖）就永远接不回来**。
void reconnectLoop({
  connect: async () => {
    host = await connectHost(connectOptions)
    log('在等客户端')
    return {
      // 断开有两条路：正常 close 与 error —— 两个都得算「这一条结束了」
      closed: new Promise((resolve) => {
        host.session.once('close', resolve)
        host.session.once('error', resolve)
      }),
    }
  },
  log,
  isStopped: () => stopping,
})

const bye = async () => {
  stopping = true
  await panel.close()
  try { await host?.close() } catch { /* 可能根本没连上 */ }
  process.exit(0)
}
process.on('SIGTERM', bye)
process.on('SIGINT', bye)
// **这个库会把断开变成流上的错误** —— 兜底，别让一次断开带走进程
process.on('unhandledRejection', (e) => {
  log(`未处理的 rejection：${e instanceof Error ? e.message : String(e)}`)
})
