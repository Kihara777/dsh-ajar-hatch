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
 * ## 安全边界就是 dsh 自己（2026-12-08 她定的）
 *
 * 第一版我在这里又加了一道「位置」：源地址回环 **且** Host 头是 `127.0.0.1`。
 * 结果把本机用 `harukax.lan` 访问的人挡在外面 —— 而**这道门本来就重复了**：
 *
 * ```
 * 这是 dsh 的 API 流 → 能打到这些路由的人，已经过了 dsh 自己的认证
 * 而 hatch 那条隧道也是转发到 dsh 的 → 远程用户同样要登录
 * ```
 *
 * 所以在插件层再加一道位置判断，不是安全，是**过度处置**：
 * 它挡住的是"我自己"，而真正的边界在上一层。**删掉。**
 */
import { spawn } from 'node:child_process'
import { hostname } from 'node:os'
import { loadOrCreateHostKey } from '../src/hostkey.js'
import { createPairing } from '../src/pairing.js'
import { encodePublic, base64Encode } from '@kihara777/dsh-ajar-seam'

export const name = 'ajar'

// **数组形态**（对象形态在这个版本上会永远 pending，2026-11-28 踩过四次）。
// 而且必须带上 `connection` —— `webServer` 是由它那条链路带出来的。
export const inject = ['connection', 'webServer']

const PANEL = `<!doctype html>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>ajar · 本机</title>
<style>
 :root{color-scheme:dark}
 body{font:16px/1.7 system-ui,sans-serif;max-width:34rem;margin:2.5rem auto;padding:0 1.25rem;background:#111;color:#eee}
 h1{font-size:1.4rem;margin-bottom:.25rem} .sub{color:#888;margin-top:0}
 .card{background:#191919;border:1px solid #2a2a2a;border-radius:.75rem;padding:1.1rem 1.25rem;margin:1rem 0}
 dl{display:grid;grid-template-columns:auto 1fr;gap:.35rem 1rem;margin:0}
 dt{color:#888;font-size:.9rem} dd{margin:0;word-break:break-word}
 code{font:1.5rem/1 ui-monospace,monospace;letter-spacing:.3em;background:#000;padding:.6rem .8rem;border-radius:.5rem;display:inline-block}
 button{font:15px system-ui;padding:.5rem 1.1rem;border-radius:.5rem;border:1px solid #444;background:#222;color:#eee;cursor:pointer}
 button.small{font-size:12px;padding:.25rem .6rem;margin-top:.5rem}
 .muted{color:#888;font-size:.9rem} .bad{color:#f66}
 details{margin-top:.75rem} summary{cursor:pointer;color:#888;font-size:.9rem}
 .mono{font:12px ui-monospace,monospace;word-break:break-all;color:#888}
 ul{padding-left:1.1rem;margin:.4rem 0}
</style>
<h1>远程访问</h1>
<p class="sub">绑定发生在这台机器上 —— 那是位置，不是密码。</p>

<div class="card">
  <dl>
    <dt>主机</dt><dd id="host">…</dd>
    <dt>中继</dt><dd id="lodge">…</dd>
    <dt>hatch</dt><dd id="hatch">…</dd>
    <dt>已绑定</dt><dd id="count">…</dd>
    <dt>指纹</dt><dd id="fp" class="mono">…</dd>
  </dl>
  <details>
    <summary>完整公钥（脚本要用时复制）</summary>
    <p class="mono" id="pub">…</p>
    <button class="small" id="copy">复制</button>
  </details>
</div>

<div class="card">
  <p>要放一个新的客户端进来：</p>
  <p><button id="issue">发一个码</button></p>
  <div id="code"></div>
  <p class="muted">码 5 分钟有效，一次性。</p>
</div>

<div class="card">
  <p class="muted">名单上的钥匙</p>
  <ul id="keys"></ul>
</div>
<script type="module">
const $ = (id) => document.getElementById(id)
const api = (p, init) => fetch('/api/ajar/' + p, init).then((r) => r.json())
try {
  const s = await api('state')
  $('host').textContent = s.hostName ?? '（这台机器）'
  $('lodge').textContent = s.lodgeUrl === '' ? '还没配' : s.lodgeUrl
  // **hatch 的状态现在读得到** —— 它是插件的子进程，日志就在手上。
  // 之前这一格只能写"不知道"（另一个进程不写状态文件）。
  const h = s.hatch ?? { running: false, lines: [] }
  const 报到 = h.lines.some((l) => l.includes('已报到'))
  const 重连 = h.lines.some((l) => l.includes('连不上') || l.includes('重连'))
  $('hatch').textContent = h.running
    ? (报到 ? '在跑，已连上中继' : 重连 ? '在跑，正在重连' : '在跑，还没报到')
    : (h.lines.length === 0 ? '没起（没配 hatchBin？）' : '已经退出')
  $('count').textContent = s.keys.length === 0 ? '还没有' : s.keys.length + ' 台设备'
  $('fp').textContent = s.fingerprint
  $('pub').textContent = s.hostPublic
  $('copy').addEventListener('click', async () => {
    try { await navigator.clipboard.writeText(s.hostPublic); $('copy').textContent = '已复制' } catch { $('copy').textContent = '复制失败' }
  })
  $('keys').replaceChildren(...(s.keys.length === 0
    ? [Object.assign(document.createElement('li'), { textContent: '（还没有 —— 这正是要发码的时候）' })]
    : s.keys.map((k) => Object.assign(document.createElement('li'), { textContent: k.slice(0, 16) + '…' }))))
} catch (e) { $('host').textContent = '读不到：' + e.message }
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
  // **面板上给人看的是这三样，不是那串 blob。**
  //
  // 完整公钥有 200 多个字符，人读不了、也不会去比 —— 它唯一的用途是拼进
  // boot URL，而那份值由 hatch 的面板给。所以这里只显示**指纹**（前 8 + 后 4，
  // 够核对"是不是这台机器"），完整值收在「展开」里，要复制就点一下。
  //
  // 「中继」与「主机名」是配置/系统里的现成事实；**连接有没有通，这一层不知道**
  // —— 那是 hatch 进程的状态，而它不写状态文件。不显示，也不假装知道。
  const hostName = String(config.hostName ?? hostname())
  const lodgeUrl = String(config.lodgeUrl ?? '')
  const fingerprint = hostPublic.slice(0, 8) + '…' + hostPublic.slice(-4)
  // **和 hatch 用同一份文件**：名单在 keys.json，码在 pending.json，
  // 而那正是 pairing.js 允许"发码与验码不是同一个进程"的地方。
  const pairing = createPairing({
    storePath: `${stateDir}/keys.json`,
    pendingPath: `${stateDir}/pending.json`,
  })

  // ── **hatch 跟着 dsh 一起起落** ────────────────────────────────
  //
  // 它不是一个独立服务：dsh 起来时它就在，dsh 停时它跟着走。
  // 好处不只是"少一个单元" —— 它的 stdout 现在在我们手上，于是面板
  // 终于能显示「中继连没连上」（之前那行只能写"还没配"，因为另一个进程不写状态文件）。
  let hatch = null
  const hatchLines = []
  if (typeof config.hatchBin === 'string' && config.hatchBin !== '') {
    try {
      hatch = spawn(config.hatchBin, [], {
        env: {
          ...process.env,
          AJAR_LODGE: String(config.lodgeUrl ?? ''),
          AJAR_STATE_DIR: stateDir,
          AJAR_HOST_ID: String(config.hostId ?? ''),
          AJAR_DSH: String(config.dshUrl ?? 'http://127.0.0.1:8625'),
          AJAR_PANEL_PORT: String(config.panelPort ?? 8610),
          ...(config.insecure === true ? { AJAR_INSECURE: '1' } : {}),
        },
        stdio: ['ignore', 'pipe', 'pipe'],
      })
      const collect = (buf) => {
        for (const line of String(buf).split('\n')) {
          if (line.trim() === '') continue
          hatchLines.push(line.trim())
          if (hatchLines.length > 50) hatchLines.shift()
        }
      }
      hatch.stdout.on('data', collect)
      hatch.stderr.on('data', collect)
      hatch.on('exit', (code) => collect(`（hatch 退出：${code}）`))
    } catch (e) {
      console.error('[ajar] 起不来 hatch：', e instanceof Error ? e.message : String(e))
      hatch = null
    }
  }

  const json = (res, status, body) => {
    res.writeHead(status, { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' })
    res.end(JSON.stringify(body))
  }

  const disposePanel = webServer.register({
    kind: 'exact',
    path: '/api/ajar/panel',
    // **要登录** —— 边界就是 dsh 的认证（见文件头）。
    auth: 'required',
    handler: (req, res) => {
      res.writeHead(200, { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store' })
      res.end(PANEL)
    },
  })

  // **两条都用 exact。**
  //
  // 上一版是一条 `kind: 'prefix'` + `/api/ajar/`，而 `/api/ajar/state` 根本没进
  // handler —— 浏览器拿到的是 dsh 自己的 `not found`，面板脚本把它当 JSON 解，
  // 报出来是 `Unexpected token 'o'`。**状态码是 200 吗？不是，那是 404 的正文。**
  // prefix 的匹配规则我没有把握，而 exact 这条已经被 `/api/ajar/panel` 证明通了。
  const route = (path, handler) => webServer.register({
    kind: 'exact',
    path,
    // **要求登录**：它能发码，等于能放一个新的客户端进来。
    auth: 'required',
    handler,
  })

  const disposeState = route('/api/ajar/state', (req, res) => {
    if (req.method !== 'GET') return json(res, 405, { error: '只接 GET' })
    return json(res, 200, {
      hostName, lodgeUrl, fingerprint, hostPublic,
      keys: pairing.list(),
      // **这两样只有在 hatch 是子进程时才存在** —— 而它现在是。
      hatch: {
        running: hatch !== null && hatch.exitCode === null,
        lines: hatchLines.slice(-6),
      },
    })
  })

  const disposeIssue = route('/api/ajar/issue', (req, res) => {
    if (req.method !== 'POST') return json(res, 405, { error: '只接 POST' })
    const { code, expiresAt } = pairing.issue()
    return json(res, 200, { code, expiresAt })
  })

  ctx.effect?.(() => () => {
    disposePanel?.()
    disposeState?.()
    disposeIssue?.()
    // **dsh 停下时 hatch 也该停** —— 这就是「无感」的那一半。
    if (hatch !== null) {
      try { hatch.kill('SIGTERM') } catch { /* 已经没了 */ }
    }
  })
}
