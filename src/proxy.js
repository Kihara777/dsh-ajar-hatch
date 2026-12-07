/**
 * 把通道里的一条 HTTP 请求，交给**本机上的 dsh**，再把回应送回去。
 *
 * ## 这里是终点
 *
 * ```
 * clicker(浏览器) ──pqNoise──→ hatch ──HTTP──→ 127.0.0.1:8625
 *                     ↑
 *              **中继在中间,而它只搬密文帧**
 * ```
 *
 * 所以这一段是明文 —— 而那没问题：它从 hatch 到本机 dsh 之间，
 * 没有经过任何第三方。
 *
 * ## 不做的事
 *
 * ```
 * ✗ 不改 path      dsh webui 里全是绝对路径,改一条就有一片失效
 * ✗ 不剥 header    原样转 —— 少一个头可能就少一个功能
 * ✗ 不缓存         每一次都真的问过去
 * ```
 */
import { request as httpRequest } from 'node:http'

/** 逐跳头 —— 转过去没有意义，有些还会让对面拒收。 */
const HOP_BY_HOP = new Set([
  'connection', 'keep-alive', 'proxy-authenticate', 'proxy-authorization',
  'te', 'trailer', 'transfer-encoding', 'upgrade',
])

function forwardHeaders(headers) {
  const out = {}
  for (const [k, v] of Object.entries(headers)) {
    if (HOP_BY_HOP.has(k.toLowerCase())) continue
    if (v === undefined) continue
    out[k] = v
  }
  return out
}

/**
 * 建一个转发器。
 *
 * @param {object} options
 * @param {string} options.target   例如 http://127.0.0.1:8625
 * @param {number} [options.timeoutMs]
 */
export function createProxy({ target, timeoutMs = 30_000 }) {
  const url = new URL(target)
  const base = {
    host: url.hostname,
    port: url.port === '' ? 80 : Number(url.port),
  }

  return {
    /** @param {{method: string, path: string, headers: object, body: Uint8Array}} req */
    async forward(req) {
      return await new Promise((resolve, reject) => {
        const r = httpRequest({
          ...base,
          method: req.method,
          path: req.path,
          headers: forwardHeaders(req.headers),
          timeout: timeoutMs,
        }, (res) => {
          const chunks = []
          res.on('data', (c) => chunks.push(c))
          res.on('end', () => {
            resolve({
              status: res.statusCode ?? 502,
              headers: forwardHeaders(res.headers),
              body: new Uint8Array(Buffer.concat(chunks)),
            })
          })
          res.on('error', reject)
        })
        r.on('timeout', () => { r.destroy(new Error('UPSTREAM_TIMEOUT')) })
        r.on('error', reject)
        if (req.body !== undefined && req.body.length > 0) r.write(req.body)
        r.end()
      })
    },
  }
}
