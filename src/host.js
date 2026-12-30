/**
 * hatch —— 舱口。**密封壳体上那个人为开的小口。**
 *
 * ## 它做什么
 *
 * ```
 * 连上 lodge        在一条裸 QUIC 连接上「报到」：我是谁
 * 接住浏览器流      每条流是一次 clicker 连接
 * **自己验**         验签名,不听任何人的主张
 * ```
 *
 * ## 它不做什么
 *
 * ```
 * ✗ 不经过中继验证    中继连握手参数都看不到
 * ✗ 不替 clicker 保管钥匙
 * ```
 */
import { connectQuicAsync } from '@currentspace/http3'

/** 一帧：u32le 长度 + JSON。与 lodge 那边对称。 */
function encodeFrame(obj) {
  const body = Buffer.from(JSON.stringify(obj), 'utf8')
  const head = Buffer.alloc(4)
  head.writeUInt32LE(body.length, 0)
  return Buffer.concat([head, body])
}

/**
 * 连上 lodge 并报到。
 *
 * @param {object} options
 * @param {string} options.lodgeUrl   例如 https://127.0.0.1:9001
 * @param {string} options.hostId
 * @param {string} [options.publicKey] 静态身份公钥（base64url）—— lodge 只转存，不验
 * @param {boolean} [options.rejectUnauthorized]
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
  // **空闲多久算断。QUIC 两端取小的那个** —— 只改一边没有用（实测踩过）。
  // 原来两边都是 10 分钟：那意味着**中继被 -9 之后，主机要挂 10 分钟才发现**。
  // 一条连真正的用户手上的连接，90 秒没有任何字节就已经死了。
  maxIdleTimeoutMs = Number(process.env.AJAR_IDLE_MS ?? 90_000),
  onStream,
  log = () => {},
}) {
  if (typeof hostId !== 'string' || hostId === '') throw new Error('HOST_ID_REQUIRED')

  const session = await connectQuicAsync(lodgeUrl, {
    alpn: ['ajar-host/1'],
    ca,
    rejectUnauthorized,
    maxIdleTimeoutMs,
  })
  log('已连上 lodge')

  session.on('error', (e) => log(`连接错误：${e.message}`))
  session.on('close', () => log('连接关闭'))

  // **报到用一条专门的双向流** —— 之后它空着，不携带业务数据。
  const control = session.openStream()
  control.end(encodeFrame({ hostId, ...(publicKey === undefined ? {} : { publicKey }) }))
  log(`已报到：${hostId}`)

  // **心跳**：空闲的连接会被 QUIC 的 idle timeout 关掉（默认 90 秒），
  // 而隧道正常状态下可能几分钟没有一个字节 —— 那时它会被自己「正常地」掐断。
  // 每 30 秒发一个 ping 帧，走单向流：**不需要回音**，因为 idle 计时看的是
  // 连接上有没有字节，不是有没有回应。
  const heartbeat = setInterval(() => {
    try {
      const s = session.openStream()
      s.end(encodeFrame({ type: 'ping', hostId }))
    } catch { /* 连接已经没了 —— 交给 close 事件去收拾 */ }
  // **间隔跟着 idle 走**：心跳必须比 idle timeout 密，否则连接会在两个心跳之间
  // 被自己的 idle 计时掐断。取三分之一，留两次余量。
  }, Math.max(1000, Math.floor(maxIdleTimeoutMs / 3)))
  if (typeof heartbeat.unref === 'function') heartbeat.unref()

  // 每一条入站流 = 一次浏览器连接
  session.on('stream', (stream) => {
    log('入站流')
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
      await session.close()
    },
  }
}
