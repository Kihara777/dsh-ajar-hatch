/**
 * **ajar 的本地面板 → dsh 侧栏里那个按钮的落点。**
 *
 * ## 它只做一件事：把 hatch 的面板搬进 dsh
 *
 * hatch 的面板本来是一个**只听 127.0.0.1** 的端口（`AJAR_PANEL_PORT`）。
 * 本机用它没问题，但远程访问时它就是错的地址 —— 浏览器打开的
 * `127.0.0.1:8610` 是**浏览器那台机器**上的端口，不是服务器上的。
 *
 * 所以这一层把面板反向代理到 dsh 自己的路由下：浏览器访问的是
 * dsh 的 origin，由**服务器**去敲自己的 127.0.0.1。
 *
 * ## 代理会把「位置」那道门抹掉 —— 这是必须补的
 *
 * hatch 的面板只听回环地址，那本身就是一道门：**只有坐在这台机器前的人能发码**。
 * 一旦经过代理，hatch 看到的源地址永远是本机（代理在服务器上），
 * 于是那道门对「谁在访问」失效。
 *
 * 所以这一层自己判两件事，**在把请求转出去之前**：
 *
 * ```
 * 源地址是回环   （它本来就会是自己 —— 这条只挡掉直接打到 dsh 的外网连接）
 * Host 头是本机  **这条才是真的门**：外网域名打进来的请求一律 403
 * ```
 *
 * 拒绝时给一句能读的话，而不是 404 —— 面板打不开时最需要知道是"位置不对"，
 * 不是"页面不存在"。
 *
 * ## 配置
 *
 * ```
 * panelUrl    hatch 的面板地址（默认 http://127.0.0.1:8610）
 * ```
 */
export const name = 'ajar'

// **数组形态**（对象形态在这个版本上会永远 pending，2026-11-28 踩过四次）。
// 而且必须带上 `connection` —— `webServer` 是由它那条链路带出来的。
export const inject = ['connection', 'webServer']

const LOOPBACK = new Set(['127.0.0.1', '::1', '::ffff:127.0.0.1'])

export function apply(ctx, config = {}) {
  const webServer = ctx.webServer
  const panelUrl = String(config.panelUrl ?? 'http://127.0.0.1:8610')

  /**
   * **位置的门。** 见文件头：代理之后 hatch 看不到真实来源，所以这里判。
   *
   * 只认两种 Host：`127.0.0.1` 与 `localhost`。dsh 绑在局域网名
   * （`harukax.lan`）上时也会被挡 —— **这是故意的**，那个名字从别的机器
   * 也解析得到，它证明不了"坐在这台机器前"。
   */
  function isLocal(req) {
    const ip = req.socket?.remoteAddress ?? ''
    if (!LOOPBACK.has(ip)) return false
    const hostName = String(req.headers.host ?? '').split(':')[0]
    return hostName === '127.0.0.1' || hostName === 'localhost'
  }

  /** 面板页：只给本机。理由见上。 */
  function denyIfRemote(req, res) {
    if (isLocal(req)) return false
    res.writeHead(403, { 'content-type': 'text/plain; charset=utf-8' })
    res.end('ajar 的面板只在这台机器上打开 —— 绑定要发生在主机本地（那是位置，不是密码）。\n')
    return true
  }

  /** 把一条请求转给 hatch 的面板。**逐字节转**，不改语义。 */
  async function forward(req, res, path, { rewriteFetch = false } = {}) {
    const target = new URL(path, panelUrl)
    const init = { method: req.method, headers: {} }
    const type = req.headers['content-type']
    if (type !== undefined) init.headers['content-type'] = type
    if (req.method !== 'GET' && req.method !== 'HEAD') {
      const chunks = []
      for await (const chunk of req) chunks.push(chunk)
      init.body = Buffer.concat(chunks)
    }
    const upstream = await fetch(target, init)
    let body = Buffer.from(await upstream.arrayBuffer())
    if (rewriteFetch) {
      // 面板的脚本写的是 `/api/…`（它本来自己就是端点）。搬进 dsh 之后
      // 那些路径落在 dsh 的 `/api` 下 —— 不改写就会打到 dsh 自己的接口。
      body = Buffer.from(body.toString('utf8').replaceAll("fetch('/api/", "fetch('/api/ajar/"), 'utf8')
    }
    res.writeHead(upstream.status, {
      'content-type': upstream.headers.get('content-type') ?? 'application/octet-stream',
      'cache-control': 'no-store',
    })
    res.end(body)
  }

  function fail(res, e) {
    // **面板不通时说清是哪一段不通** —— 「502」在浏览器里只是一片白。
    res.writeHead(502, { 'content-type': 'text/plain; charset=utf-8' })
    res.end(`ajar 的面板没在跑（${panelUrl}）：${e instanceof Error ? e.message : String(e)}\n`
      + '先把它起起来：AJAR_PANEL_PORT=8610 AJAR_STATE_DIR=… ajar-hatch\n')
  }

  const disposePanel = webServer.register({
    kind: 'exact',
    path: '/api/ajar/panel',
    // **匿名**：跨站跳回来时浏览器不一定带 cookie（SameSite），
    // 而这一页里没有秘密数据 —— 数据由页面再发请求拿。
    auth: 'anonymous',
    handler: (req, res) => {
      if (denyIfRemote(req, res)) return
      void forward(req, res, '/', { rewriteFetch: true }).catch((e) => fail(res, e))
    },
  })

  const disposeApi = webServer.register({
    kind: 'prefix',
    path: '/api/ajar/',
    // **要求登录**：这一层动的是「谁能进来」，不该匿名可达。
    auth: 'required',
    handler: (req, res) => {
      if (denyIfRemote(req, res)) return
      const sub = new URL(req.url ?? '/', 'http://x').pathname.replace(/^\/api\/ajar\//, '')
      void forward(req, res, `/api/${sub}`).catch((e) => fail(res, e))
    },
  })

  ctx.effect?.(() => () => {
    disposePanel?.()
    disposeApi?.()
  })
}
