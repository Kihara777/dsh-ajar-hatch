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
  maxIdleTimeoutMs = 10 * 60_000,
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
    async close() { await session.close() },
  }
}
