/**
 * 一点 CDP —— 够用就好。
 *
 * ## 为什么需要它
 *
 * 面板上那两个按钮的判据，卡在「浏览器真的调起认证器」这一步。
 * 而**无头 Chromium 里没有真的认证器** —— 除非用 CDP 挂一个虚拟的。
 *
 * ```
 * WebAuthn.enable
 * WebAuthn.addVirtualAuthenticator   ← 这一步之后，页面里就有"钥匙"了
 * ```
 *
 * 而 CDP 就是一条 WebSocket：发 `{id, method, params}`，收同 id 的回。
 * Node 24 有全局 `WebSocket`，所以不需要装任何东西。
 */

export async function openCdp(port, { timeoutMs = 10_000 } = {}) {
  const deadline = Date.now() + timeoutMs
  let target = null
  while (Date.now() < deadline) {
    try {
      const res = await fetch(`http://127.0.0.1:${port}/json`)
      const list = await res.json()
      // **要 page，不要 service worker / iframe** —— 只有 page 能跑 WebAuthn
      target = list.find((t) => t.type === 'page' && t.webSocketDebuggerUrl !== undefined)
      if (target !== null && target !== undefined) break
    } catch { /* 浏览器还没起 */ }
    await new Promise((r) => setTimeout(r, 100))
  }
  if (target === null || target === undefined) throw new Error('CDP_NO_PAGE')

  const ws = new WebSocket(target.webSocketDebuggerUrl)
  await new Promise((resolve, reject) => {
    ws.addEventListener('open', resolve, { once: true })
    ws.addEventListener('error', () => reject(new Error('CDP_WS_FAILED')), { once: true })
  })

  let nextId = 1
  const waiting = new Map()
  ws.addEventListener('message', (event) => {
    let msg
    try { msg = JSON.parse(event.data) } catch { return }
    const slot = waiting.get(msg.id)
    if (slot === undefined) return
    waiting.delete(msg.id)
    if (msg.error !== undefined) slot.reject(new Error(`${msg.error.code}: ${msg.error.message}`))
    else slot.resolve(msg.result)
  })

  return {
    send(method, params = {}) {
      const id = nextId++
      const answered = new Promise((resolve, reject) => waiting.set(id, { resolve, reject }))
      ws.send(JSON.stringify({ id, method, params }))
      return answered
    },
    /** 在页面里跑一段表达式，返回它的值。**同步返回**，所以用返回 JSON 的写法。 */
    async evaluate(expression) {
      const r = await this.send('Runtime.evaluate', {
        expression, awaitPromise: true, returnByValue: true,
      })
      if (r.exceptionDetails !== undefined) {
        throw new Error(`PAGE_THREW: ${r.exceptionDetails.text} ${r.exceptionDetails.exception?.description ?? ''}`)
      }
      return r.result?.value
    },
    async close() {
      try { ws.close() } catch { /* 已经关了 */ }
    },
  }
}

/** 挂一个虚拟认证器 —— **之后页面里就有真的 WebAuthn 可用了。** */
export async function addVirtualAuthenticator(cdp) {
  await cdp.send('WebAuthn.enable')
  const { authenticatorId } = await cdp.send('WebAuthn.addVirtualAuthenticator', {
    options: {
      protocol: 'ctap2',
      transport: 'usb',
      hasResidentKey: true,
      hasUserVerification: true,
      isUserVerified: true,
      // **自动响应"用户在场"** —— 无头浏览器里没人能按指纹
      automaticPresenceSimulation: true,
    },
  })
  return authenticatorId
}
