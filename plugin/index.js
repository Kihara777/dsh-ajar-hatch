/**
 * **ajar 的面板 —— 挂在 dsh 自己的 API 上。**
 *
 * ## 为什么不代理 hatch 的 8610
 *
 * 第一版我把它写成反向代理：`/api/ajar/panel` 转给 `127.0.0.1:8610`。
 * 那是错的形状 ——
 *
 * ```
 * hatch 的面板是个独立 HTTP 服务器，听一个端口
 *         ↓ 插件把它代理进 dsh
 * 两套界面、两条路径、两个真相：状态在 hatch 内存里，面板经代理读它
 *         ↓ 而 hatch 与本插件读的是**同一批文件**
 * ```
 *
 * 正确做法是旧插件（`dsh-webauthn-host`）的形状：**面板就是 dsh 的一条路由**，
 * handler 自己干活。而它要的状态从来不是"hatch 进程的内存"，是
 * `AJAR_STATE_DIR` 里的几份文件 —— 那**本来就允许跨进程**
 * （`pairing.js` 的注释写着：给了 `pendingPath` 就落盘，发码的进程与验码的
 * 进程可以不是同一个）。
 *
 * 所以这一层：
 *
 * ```
 * GET  /api/ajar/panel   面板那一页（发码、看名单）
 * GET  /api/ajar/state   主机公钥 + 已绑定的钥匙
 * POST /api/ajar/issue   发一个码（写 pending 文件 —— hatch 那边会读到）
 * ```
 *
 * **没有代理，也没有第二个端口。**
 *
 * ## 「位置」那道门
 *
 * 发码这件事只该发生在这台机器前。旧插件靠 `requireLoopback`，这里同样：
 * 源地址是回环 **且** Host 头是本机，缺一条就 403。
 *
 * 为什么连 Host 头也要判：dsh 绑在 `harukax.lan` 上时，那个名字从别的机器
 * 也解析得到 —— **它证明不了"坐在这台机器前"**。
 */
import { loadOrCreateHostKey } from '../src/hostkey.js'
import { createPairing } from '../src/pairing.js'
import { encodePublic, base64Encode } from '@kihara777/dsh-ajar-seam'

export const name = 'ajar'

// **数组形态**（对象形态在这个版本上会永远 pending，2026-11-28 踩过四次）。
// 而且必须带上 `connection` —— `webServer` 是由它那条链路带出来的。
export const inject = ['connection', 'webServer']

const LOOPBACK = new Set(['127.0.0.1', '::1', '::ffff:127.0.0.1'])

const PANEL = `<!doctype html>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>ajar · 本机</title>
<style>
 :root{color-scheme:dark}
 body{font:16px/1.7 system-ui,sans-serif;max-width:34rem;margin:3rem auto;padding:0 1.25rem;background:#111;color:#eee}
 h1{font-size:1.4rem;margin-bottom:.25rem} .sub{color:#888;margin-top:0}
 .card{background:#191919;border:1px solid #2a2a2a;border-radius:.75rem;padding:1.25rem;margin:1.25rem 0}
 code{font:1.6rem/1 ui-monospace,monospace;letter-spacing:.3em;background:#000;padding:.6rem .8rem;border-radius:.5rem;display:inline-block}
 button{font:15px system-ui;padding:.5rem 1.1rem;border-radius:.5rem;border:1px solid #444;background:#222;color:#eee;cursor:pointer}
 .muted{color:#888;font-size:.9rem} .bad{color:#f66}
</style>
<h1>远程访问</h1>
<p class="sub">绑定只在这台机器上发生 —— 那是位置，不是密码。</p>
<div class="card">
  <p class="muted">这台主机的公钥</p>
  <div id="pub" class="muted" style="word-break:break-all;font:12px ui-monospace,monospace">…</div>
</div>
<div class="card">
  <p>要放一个新的客户端进来，发一个码：</p>
  <p><button id="issue">发码</button></p>
  <div id="code"></div>
  <p class="muted">码 5 分钟有效，一次性。把它填到那台设备的面板里。</p>
</div>
<div class="card">
  <p class="muted">已经在名单上的钥匙</p>
  <ul id="keys"></ul>
</div>
<script type="module">
const $ = (id) => document.getElementById(id)
const api = (p, init) => fetch('/api/ajar/' + p, init).then((r) => r.json())
try {
  const s = await api('state')
  $('pub').textContent = s.hostPublic
  $('keys').replaceChildren(...(s.keys.length === 0
    ? [Object.assign(document.createElement('li'), { textContent: '（还没有 —— 这正是要发码的时候）' })]
    : s.keys.map((k) => Object.assign(document.createElement('li'), { textContent: k.slice(0, 16) + '…' }))))
} catch (e) { $('pub').textContent = '读不到：' + e.message }
$('issue').addEventListener('click', async () => {
  try {
    const r = await api('issue', { method: 'POST' })
    if (r.code === undefined) throw new Error(r.error ?? '没拿到码')
    $('code').innerHTML = '<code>' + r.code + '</code><p class="muted">' + new Date(r.expiresAt).toLocaleTimeString() + ' 之前有效</p>'
  } catch (e) { $('code').innerHTML = '<p class="bad">' + e.message + '</p>' }
})
</script>`

export function apply(ctx, config = {}) {
  const webServer = ctx.webServer
  const stateDir = String(config.stateDir ?? '')
  if (stateDir === '') {
    // **不能静默用一个猜出来的目录** —— 读错目录的症状是「面板说还没有钥匙，
    // 而客户端明明绑过」，那比不加载更难查。
    console.error('[ajar] 缺 stateDir —— 插件不会加载。它在 dsh 配置的 config.stateDir 里。')
    return
  }

  const keyPair = loadOrCreateHostKey(stateDir)
  const hostPublic = base64Encode(encodePublic(keyPair))
  // **和 hatch 用同一份文件**：名单在 keys.json，码在 pending.json，
  // 而那正是 pairing.js 允许"发码与验码不是同一个进程"的地方。
  const pairing = createPairing({
    storePath: `${stateDir}/keys.json`,
    pendingPath: `${stateDir}/pending.json`,
  })

  function isLocal(req) {
    const ip = req.socket?.remoteAddress ?? ''
    if (!LOOPBACK.has(ip)) return false
    const hostName = String(req.headers.host ?? '').split(':')[0]
    return hostName === '127.0.0.1' || hostName === 'localhost'
  }

  const json = (res, status, body) => {
    res.writeHead(status, { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' })
    res.end(JSON.stringify(body))
  }

  const disposePanel = webServer.register({
    kind: 'exact',
    path: '/api/ajar/panel',
    // **匿名**：跨站跳回来时浏览器不一定带 cookie，而这一页里没有秘密数据。
    auth: 'anonymous',
    handler: (req, res) => {
      if (!isLocal(req)) { res.writeHead(403, { 'content-type': 'text/plain; charset=utf-8' }); return res.end('面板只在这台机器上打开。\n') }
      res.writeHead(200, { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store' })
      res.end(PANEL)
    },
  })

  const disposeApi = webServer.register({
    kind: 'prefix',
    path: '/api/ajar/',
    // **要求登录**：它能发码，等于能放一个新的客户端进来。
    auth: 'required',
    handler: (req, res) => {
      // **位置的门**：即使登录了，发码也只能在这台机器前。
      // 少了这条，从远程隧道里也能给自己放行 —— 那这道门就没了。
      if (!isLocal(req)) return json(res, 403, { error: '这一步只在这台机器上做' })
      const p = new URL(req.url ?? '/', 'http://x').pathname.replace(/^\/api\/ajar\//, '')
      if (p === 'state' && req.method === 'GET') {
        return json(res, 200, { hostPublic, keys: pairing.list() })
      }
      if (p === 'issue' && req.method === 'POST') {
        const { code, expiresAt } = pairing.issue()
        return json(res, 200, { code, expiresAt })
      }
      return json(res, 404, { error: `没有这条：${req.method} /api/ajar/${p}` })
    },
  })

  ctx.effect?.(() => () => {
    disposePanel?.()
    disposeApi?.()
  })
}
