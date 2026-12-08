/**
 * 主机的**本地面板** —— 那个「本地服务端组件」。
 *
 * ## 为什么它必须是本地的
 *
 * ```
 * 绑定 = 给一个客户端放行
 *         ↓
 * 而放行的凭据不能从中继那边来 —— 中继不该能放行任何人
 *         ↓
 * 所以这件事只能发生在这台机器上：一个只听 127.0.0.1 的端口
 * ```
 *
 * ## 它同时是 WebAuthn 唯一能落地的地方
 *
 * ```
 * WebAuthn 要求 RP ID 与 origin 对得上
 *         ↓
 * 在中继域名上做，证明的是"我能通过中继"
 *         ↓
 * 而 `127.0.0.1` 本身就是可信来源 —— 浏览器认它，
 * 于是这里能跑真正的 passkey ceremony
 * ```
 *
 * **注意：面板不监听 0.0.0.0。** 它不是给局域网用的，是给坐在这台机器前的人用的。
 */
import { createServer } from 'node:http'
import {
  createChallengeStore, registrationOptions, authenticationOptions,
  verifyRegistration, verifyAssertion,
} from './webauthn.js'

export const LOCAL_PAGE = `<!doctype html>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>ajar · 本机</title>
<style>
 :root{color-scheme:dark}
 body{font:16px/1.7 system-ui,sans-serif;max-width:34rem;margin:3rem auto;padding:0 1.25rem;
      background:#111;color:#eee}
 h1{font-size:1.4rem;margin-bottom:.25rem}
 .sub{color:#888;margin-top:0}
 .card{background:#191919;border:1px solid #2a2a2a;border-radius:.75rem;padding:1.25rem;margin:1.25rem 0}
 code{font:1.6rem/1 ui-monospace,monospace;letter-spacing:.3em;background:#000;
      padding:.6rem .8rem;border-radius:.5rem;display:inline-block}
 button{font:15px system-ui;padding:.5rem 1.1rem;border-radius:.5rem;border:1px solid #444;
        background:#222;color:#eee;cursor:pointer}
 button:hover:not(:disabled){background:#2c2c2c}
 button:disabled{opacity:.4;cursor:not-allowed}
 .muted{color:#888;font-size:.9rem}
 ul{list-style:none;padding:0;margin:.5rem 0}
 li{padding:.35rem 0;border-bottom:1px solid #222;font-family:ui-monospace,monospace;font-size:.85rem}
 .bad{color:#f77}
 .good{color:#7d7}
</style>
<h1>ajar</h1>
<p class="sub">本机 —— 这台主机的门。</p>

<div class="card">
  <p><strong>钥匙</strong></p>
  <p class="muted" id="keyState">读不到</p>
  <p>
    <button id="register" hidden>注册一把</button>
    <button id="assert" hidden>按一下</button>
  </p>
</div>

<div class="card">
  <p><strong>绑定一个新客户端</strong></p>
  <p class="muted">在客户端那边打开绑定页,把下面这串填进去。</p>
  <p><button id="issue" disabled>发一个码</button> <code id="code">········</code></p>
  <p class="muted" id="ttl"></p>
</div>

<div class="card">
  <p><strong>已经放行的客户端</strong></p>
  <ul id="keys"><li class="muted">读不到</li></ul>
</div>

<script type="module">
const $ = (id) => document.getElementById(id)

// **WebAuthn 只认域名，不认 IP。** 而从 127.0.0.1 打进来是很自然的动作，
// 所以在这里说清楚，而不是让他在点按钮时看到一句 "invalid domain"。
if (location.hostname !== 'localhost') {
  const note = document.createElement('p')
  note.className = 'bad'
  note.textContent = '这把钥匙要用 http://localhost:' + location.port + '/ 打开 —— '
    + 'WebAuthn 不认 IP 地址作 RP ID。'
  document.body.prepend(note)
}
const b64 = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf)))
const unb64 = (str) => Uint8Array.from(atob(str.replace(/-/g, '+').replace(/_/g, '/')), (c) => c.charCodeAt(0))

// **注册或按钥匙之后，服务端会记 60 秒的授权** —— 这一页靠它决定按钮亮不亮。
let authorized = false

async function refresh() {
  const state = await (await fetch('/api/state')).json()
  authorized = state.authorized === true

  const keyState = $('keyState')
  if (state.hasPasskey !== true) {
    keyState.textContent = '还没有。注册一把之后,发码要先按它。'
    keyState.className = 'muted'
    $('register').hidden = false
    $('assert').hidden = true
  } else {
    keyState.textContent = authorized ? '刚按过 —— 60 秒内可以发码。' : '已注册。发码前要先按一下。'
    keyState.className = authorized ? 'good' : 'muted'
    $('register').hidden = true
    $('assert').hidden = false
    $('assert').textContent = authorized ? '再按一下' : '按一下'
  }
  // **发码的按钮跟着授权走** —— 服务端也会拒,但界面上不该先骗人
  $('issue').disabled = state.hasPasskey === true && !authorized

  const list = $('keys')
  list.replaceChildren()
  if ((state.keys ?? []).length === 0) {
    list.innerHTML = '<li class="muted">还没有</li>'
  } else {
    for (const k of state.keys) {
      const li = document.createElement('li')
      li.textContent = k
      list.append(li)
    }
  }
}

$('register').addEventListener('click', async () => {
  const fail = (m) => { $('keyState').textContent = m; $('keyState').className = 'bad' }
  try {
    const opts = await (await fetch('/api/register/options', { method: 'POST' })).json()
    if (opts.publicKey === undefined) return fail('发不出选项：' + (opts.error ?? '未知'))
    // **先把原始 challenge 存下来** —— 下面会把它换成字节，
    // 而要回传的是原始那串 base64url。原地改的话，opts.publicKey
    // 和 pk 是同一个对象，回传时拿到的就是字节了（实测：UNKNOWN_CHALLENGE）。
    //
    // 注意：这一段在模板串里，**注释中不能出现反引号** —— 它会截断整个页面。
    const challengeB64 = opts.publicKey.challenge
    const pk = opts.publicKey
    pk.challenge = unb64(challengeB64)
    pk.user.id = unb64(pk.user.id)

    const cred = await navigator.credentials.create({ publicKey: pk })
    if (cred === null) return fail('没有拿到钥匙')

    const res = await fetch('/api/register/verify', {
      method: 'POST',
      body: JSON.stringify({
        challenge: challengeB64,
        clientDataJSON: b64(cred.response.clientDataJSON),
        attestationObject: b64(cred.response.attestationObject),
      }),
    })
    const body = await res.json()
    if (body.ok !== true) return fail('注册没通过：' + (body.error ?? '未知'))
    await refresh()
  } catch (e) {
    fail('注册出错：' + (e.message ?? e))
  }
})

$('assert').addEventListener('click', async () => {
  const fail = (m) => { $('keyState').textContent = m; $('keyState').className = 'bad' }
  try {
    const opts = await (await fetch('/api/auth/options', { method: 'POST' })).json()
    if (opts.publicKey === undefined) return fail('发不出选项：' + (opts.error ?? '未知'))
    const challengeB64 = opts.publicKey.challenge
    const pk = opts.publicKey
    pk.challenge = unb64(challengeB64)
    pk.allowCredentials = (pk.allowCredentials ?? []).map((c) => ({ ...c, id: unb64(c.id) }))

    const cred = await navigator.credentials.get({ publicKey: pk })
    if (cred === null) return fail('没有按到')

    const res = await fetch('/api/auth/verify', {
      method: 'POST',
      body: JSON.stringify({
        challenge: challengeB64,
        clientDataJSON: b64(cred.response.clientDataJSON),
        authenticatorData: b64(cred.response.authenticatorData),
        signature: b64(cred.response.signature),
      }),
    })
    const body = await res.json()
    if (body.ok !== true) return fail('没通过：' + (body.error ?? '未知'))
    await refresh()
  } catch (e) {
    fail('验签出错：' + (e.message ?? e))
  }
})

$('issue').addEventListener('click', async () => {
  const res = await fetch('/api/issue', { method: 'POST' })
  const body = await res.json()
  if (body.code === undefined) {
    $('ttl').textContent = body.error === 'UNAUTHORIZED' ? '先按一下你的钥匙。' : '发不出来：' + (body.error ?? '未知')
    return
  }
  $('code').textContent = body.code
  const mins = Math.round((body.expiresAt - Date.now()) / 60000)
  $('ttl').textContent = mins + ' 分钟内有效,只能用一次。'
})

refresh()
</script>`

/**
 * 起一个本地面板。
 *
 * @param {object} options
 * @param {object} options.pairing   来自 `createPairing`：它管码与名单
 * @param {string} [options.hostPublic] 主机的公钥（base64）—— 客户端要记住它
 * @param {(line: string) => void} [options.log]
 */
export async function startLocalPanel({
  /**
   * **RP ID 必须是域名，不能是 IP。**
   *
   * WebAuthn 的 RP ID 要求是 origin 的有效域名后缀，而**IP 地址不是域名** ——
   * 浏览器直接回 `This is an invalid domain.`（实测）。
   *
   * 而 `localhost` 是例外：规范上它被当作域名，所以面板要用
   * `http://localhost:PORT` 打开，而不是 `http://127.0.0.1:PORT`。
   */
  pairing, hostPublic,
  /**
   * **客户端拿它拼连接路径**（`/api/ajar/connect/<hostId>`）。
   * 库按注册时的 path 分流会话，所以「连哪一台」只能写进 path。
   */
  hostId = null,
  rpId = 'localhost', port = 0,
  // **不给 credentials 就当没有钥匙** —— 那是一条真实的降级路径，
  // 而不是让调用方必须造一个空壳。
  credentials = { has: false, record: null, publicKeyBytes: null, save() {}, updateSignCount() {} },
  host = '127.0.0.1', log = () => {},
}) {
  const challenges = createChallengeStore()
  // **授权只活 60 秒**：它是一个动作，不是一段会话。
  let authorizedUntil = 0
  const isAuthorized = () => Date.now() < authorizedUntil
  // **期望的 origin 从请求本身来。** 用户可能从 localhost 或 127.0.0.1 打进来，
  // 而 clientData.origin 记的是他实际用的那个 —— 猜会猜错。
  const originOf = (req) => {
    const hostHeader = req.headers.host
    return hostHeader === undefined ? null : `http://${hostHeader}`
  }

  const readJson = async (req) => {
    const chunks = []
    for await (const c of req) chunks.push(c)
    try { return JSON.parse(Buffer.concat(chunks).toString('utf8')) } catch { return null }
  }

  const server = createServer(async (req, res) => {
    // **`send` 要在 try 外面。** 放进去的话 catch 里就够不到它 ——
    // 于是出错时响应永远不结束，客户端一直等（实测：整个判据挂住 120 秒）。
    const send = (code, body, type = 'application/json; charset=utf-8') => {
      if (res.headersSent) return
      res.writeHead(code, { 'content-type': type, 'cache-control': 'no-store' })
      res.end(typeof body === 'string' ? body : JSON.stringify(body))
    }
    try {

    if (req.method === 'GET' && (req.url === '/' || req.url === '/index.html')) {
      return send(200, LOCAL_PAGE, 'text/html; charset=utf-8')
    }

    // **只有这个端口能发码。** 中继那边没有这条路径，也不该有。
    if (req.method === 'POST' && req.url === '/api/issue') {
      // **发码就是放行一个人。** 有钥匙之后，它必须先被按一次 ——
      // 那是这一整套里「权威」与「位置」分开的地方。
      if (credentials.has && !isAuthorized()) {
        return send(403, { error: 'UNAUTHORIZED', detail: '先按一下你的钥匙' })
      }
      const { code, expiresAt } = pairing.issue()
      log('发了一个码')
      return send(200, { code, expiresAt })
    }

    if (req.method === 'GET' && req.url === '/api/keys') {
      return send(200, { keys: pairing.list(), hostPublic: hostPublic ?? null })
    }

    // ── 那把钥匙 ────────────────────────────────────────────
    if (req.method === 'GET' && req.url === '/api/state') {
      // **hostId 也要给** —— 客户端拿它拼连接路径（`/api/ajar/connect/<hostId>`）。
      return send(200, {
        hasPasskey: credentials.has,
        authorized: isAuthorized(),
        keys: pairing.list(),
        hostPublic: hostPublic ?? null,
        hostId,
      })
    }

    if (req.method === 'POST' && req.url === '/api/register/options') {
      // **注册只在还没有钥匙的时候开放。** 已经有了一把，再加一把等于
      // 绕开"授权"这件事 —— 而那正是我们不想让人绕的。
      if (credentials.has) return send(409, { error: '已经有一把钥匙了' })
      const challenge = challenges.issue('register')
      return send(200, {
        publicKey: registrationOptions({
          rpId, rpName: 'ajar', userName: 'host', challengeB64: challenge,
          userId: Buffer.from('ajar-host').toString('base64url'),
        }),
      })
    }

    if (req.method === 'POST' && req.url === '/api/register/verify') {
      const body = await readJson(req)
      if (body === null) return send(400, { error: 'bad json' })
      const verdict = verifyRegistration({
        clientDataJSON: new Uint8Array(Buffer.from(body.clientDataJSON, 'base64')),
        attestationObject: new Uint8Array(Buffer.from(body.attestationObject, 'base64')),
        expectedChallenge: body.challenge,
        expectedOrigin: originOf(req),
        rpId,
      })
      // **挑战只能被消费一次** —— 不管验没验过
      const challengeProblem = challenges.consume(body.challenge, 'register')
      if (challengeProblem !== null) { log(); return send(400, { error: challengeProblem }) }
      if (verdict.ok !== true) return send(400, { error: verdict.code })
      credentials.save({
        credentialId: verdict.credentialId,
        publicKey: verdict.publicKeyBytes,
        signCount: verdict.signCount,
      })
      log('注册了一把钥匙')
      authorizedUntil = Date.now() + 60_000
      return send(200, { ok: true })
    }

    if (req.method === 'POST' && req.url === '/api/auth/options') {
      if (!credentials.has) return send(409, { error: '还没有钥匙' })
      const challenge = challenges.issue('auth')
      return send(200, {
        publicKey: authenticationOptions({
          rpId, challengeB64: challenge,
          allowCredentials: [{ type: 'public-key', id: credentials.record.credentialId }],
        }),
      })
    }

    if (req.method === 'POST' && req.url === '/api/auth/verify') {
      const body = await readJson(req)
      if (body === null) return send(400, { error: 'bad json' })
      const challengeProblem = challenges.consume(body.challenge, 'auth')
      if (challengeProblem !== null) { log(); return send(400, { error: challengeProblem }) }
      const verdict = verifyAssertion({
        clientDataJSON: new Uint8Array(Buffer.from(body.clientDataJSON, 'base64')),
        authenticatorData: new Uint8Array(Buffer.from(body.authenticatorData, 'base64')),
        signature: new Uint8Array(Buffer.from(body.signature, 'base64')),
        expectedChallenge: body.challenge,
        expectedOrigin: originOf(req),
        rpId,
        publicKey: credentials.publicKeyBytes,
        lastSignCount: credentials.record.signCount,
      })
      if (verdict.ok !== true) return send(400, { error: verdict.code })
      credentials.updateSignCount(verdict.signCount)
      authorizedUntil = Date.now() + 60_000
      log('钥匙按了一次')
      return send(200, { ok: true })
    }

    send(404, { error: 'not found' })
    } catch (e) {
      log(`面板出错：${e.message}`)
      send(500, { error: 'internal' })
    }
  })

  await new Promise((resolve, reject) => {
    server.once('error', reject)
    server.listen(port, host, resolve)
  })

  return {
    port: server.address().port,
    url: `http://${host}:${server.address().port}/`,
    async close() { await new Promise((r) => server.close(r)) },
  }
}
