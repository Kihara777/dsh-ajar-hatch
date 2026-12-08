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

/**
 * 转过去的头。
 *
 * ## `Origin` 与 `Referer` 要**改成上游自己**
 *
 * 浏览器对 `<script type="module">` 发的是 CORS 请求，会带
 * `Origin: https://<中继域名>`。而 dsh 会拿它和自己的 authority 比 ——
 * 对不上就 **403**，于是主 bundle 一个都下不来，页面永远是空的。
 *
 * 实测踩过：`/plugins/*` 全 200，而 `/assets/*` 全 403，正文是 `Forbidden`。
 *
 * 反向代理本来就该这么做：**让上游以为请求是直接发给它的。**
 */
function forwardHeaders(headers, selfOrigin) {
  const out = {}
  for (const [k, v] of Object.entries(headers)) {
    if (HOP_BY_HOP.has(k.toLowerCase())) continue
    if (v === undefined) continue
    out[k] = v
  }
  if (selfOrigin !== null) {
    if (out.origin !== undefined) out.origin = selfOrigin
    if (out.referer !== undefined) {
      // referer 是个 URL，只换掉它的 origin 部分
      try { out.referer = selfOrigin + new URL(out.referer).pathname } catch { /* 不是合法 URL：原样留着 */ }
    }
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
  const selfOrigin = url.origin

  return {
    /**
     * **流式转发** —— 头先回，之后一块一块地来，直到上游结束。
     *
     * dsh 的主事件流是 SSE：它**永不结束**。所以这条路径不能是
     * "收集完再返回" —— 那会让整个面板在第一次连接时就卡死。
     *
     * @param {{method: string, path: string, headers: object, body: Uint8Array}} req
     * @param {(head: {status: number, headers: object}) => Promise<void>} onHead
     * @param {(chunk: Uint8Array) => Promise<void>} onData
     */
    async forwardStream(req, onHead, onData) {
      return await new Promise((resolve, reject) => {
        const r = httpRequest({
          ...base,
          method: req.method,
          path: req.path,
          headers: forwardHeaders(req.headers, selfOrigin),
          timeout: timeoutMs,
        }, (res) => {
          void (async () => {
            try {
              await onHead({ status: res.statusCode ?? 502, headers: forwardHeaders(res.headers) })
              for await (const chunk of res) {
                await onData(new Uint8Array(chunk))
              }
              resolve()
            } catch (e) {
              reject(e)
            }
          })()
        })
        r.on('timeout', () => { r.destroy(new Error('UPSTREAM_TIMEOUT')) })
        r.on('error', reject)
        if (req.body !== undefined && req.body.length > 0) r.write(req.body)
        r.end()
      })
    },

    /** @param {{method: string, path: string, headers: object, body: Uint8Array}} req */
    async forward(req) {
      return await new Promise((resolve, reject) => {
        const r = httpRequest({
          ...base,
          method: req.method,
          path: req.path,
          headers: forwardHeaders(req.headers, selfOrigin),
          timeout: timeoutMs,
        }, (res) => {
          const chunks = []
          res.on('data', (c) => chunks.push(c))
          res.on('end', () => {
            resolve({
              status: res.statusCode ?? 502,
              headers: forwardHeaders(res.headers, null),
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
