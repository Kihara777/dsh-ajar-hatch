/**
 * hatch —— 舱口。**密封壳体上那个人为开的小口。**
 *
 * ## 它做什么
 *
 * ```
 * 连上 lodge        在一条 WebSocket（TCP）上「报到」：我是谁
 * 接住浏览器流      每条流是一次 clicker 连接（WS 上按 id 多路复用）
 * **自己验**         验签名,不听任何人的主张
 * ```
 *
 * ## 它不做什么
 *
 * ```
 * ✗ 不经过中继验证    中继连握手参数都看不到
 * ✗ 不替 clicker 保管钥匙
 * ```
 *
 * ## 2026-12-30：QUIC → WebSocket
 *
 * 到 VPS 的 QUIC（UDP）在这条链路上只有 ~1KB/s（每 ~2 个 RTT 才一个
 * 1226B 的包），而 TCP 是 4.25MB/s。所以 hatch↔lodge 那条裸 QUIC 换成
 * WebSocket（走 443 的 nginx 反代），多路复用由 seam 的 ws-mux 承担。
 */
import { createWsSession } from '@kihara777/dsh-ajar-seam'

/** 把 lodge 的 https 地址换成 host WebSocket 地址（/ajar-host-ws）。 */
function wsUrlFor(lodgeUrl) {
  const u = new URL(lodgeUrl)
  u.protocol = u.protocol === 'https:' ? 'wss:' : 'ws:'
  u.pathname = '/ajar-host-ws'
  u.search = ''
  return u.toString()
}

/**
 * 连上 lodge 并报到。
 *
 * @param {object} options
 * @param {string} options.lodgeUrl   例如 https://dsh.g41.moe
 * @param {string} options.hostId
 * @param {string} [options.publicKey] 静态身份公钥（base64url）—— lodge 只转存，不验
 * @param {boolean} [options.rejectUnauthorized]  保留参数（WS 用系统 CA）
 * @param {Buffer|string} [options.ca]
 * @param {(stream: object) => void} [options.onStream]
 *   每一条浏览器流进来时调它。**握手与请求都在这里发生。**
 */
export async function connectHost({
  lodgeUrl,
  hostId,
  publicKey,
  ca,
  rejectUnauthorized = true,
  /**
   * 空闲多久算断。
   *
   * **默认 30 秒太短了。** 主机这条连接是长期的：没人在用的时候它就闲着，
   * 而 30 秒一到就被断，下一个人来的时候会看到 `HANDSHAKE_TRUNCATED`
   * —— 实测踩过，而症状看起来像握手有 bug。
   */
  maxIdleTimeoutMs = Number(process.env.AJAR_IDLE_MS ?? 90_000),
  onStream,
  log = () => {},
}) {
  if (typeof hostId !== 'string' || hostId === '') throw new Error('HOST_ID_REQUIRED')

  // **2026-12-30：QUIC（UDP）→ WebSocket（TCP）。**
  // 一条 WS 上按 id 多路复用「流」（seam 的 ws-mux）。
  const ws = new WebSocket(wsUrlFor(lodgeUrl))
  ws.binaryType = 'arraybuffer'
  await new Promise((resolve, reject) => {
    ws.addEventListener('open', () => resolve(), { once: true })
    ws.addEventListener('error', () => reject(new Error('WS_CONNECT_FAILED')), { once: true })
  })
  log('已连上 lodge')

  let lastHeartbeat = Date.now()
  const session = createWsSession({
    send: (buf) => ws.send(buf),
    onMessage: (cb) => ws.addEventListener('message', (ev) => cb(Buffer.from(ev.data))),
    onClose: (cb) => ws.addEventListener('close', cb),
    log,
  })
  session.on('error', (e) => log(`连接错误：${e?.message ?? e}`))
  session.on('close', () => log(`连接关闭（距上次心跳 ${Math.round((Date.now() - lastHeartbeat) / 1000)}s）`))

  // 报到：HELLO 帧的 payload 是 JSON（{hostId, publicKey}）
  const hello = Buffer.from(JSON.stringify({ hostId, ...(publicKey === undefined ? {} : { publicKey }) }), 'utf8')
  session.sendHello(hello)
  log(`已报到：${hostId}`)

  // 心跳：每 maxIdleTimeoutMs/3 发一个 PING 帧（WS 上一条消息）
  const heartbeat = setInterval(() => {
    lastHeartbeat = Date.now()
    try { session.sendPing() } catch { /* 连接已经没了 —— 交给 close 事件去收拾 */ }
  }, Math.max(1000, Math.floor(maxIdleTimeoutMs / 3)))
  if (typeof heartbeat.unref === 'function') heartbeat.unref()

  // 每一条入站流 = 一次浏览器连接
  session.on('stream', (stream) => {
    log('入站流')
    // **每条入站流的 error 都要有人听** —— 对端 reset 一下就是
    // `Unhandled 'error' event` → 整个 hatch 进程崩（2026-12-25 实测）。
    // 挂在 onStream 里只盖住有处理器的那些；这里挂在最上游，所有流都盖住。
    stream.on('error', (e) => log(`流错误：${e.message}`))
    if (onStream === undefined) {
      // **没有处理器的流直接关掉** —— 不回声，不做"看起来能用"的事
      try { stream.end() } catch { /* 已经关了 */ }
      return
    }
    onStream(stream)
  })

  return {
    session,
    async close() {
      clearInterval(heartbeat)
      try { session.close() } catch { /* 已经关了 */ }
      try { ws.close() } catch { /* 已经关了 */ }
    },
  }
}
