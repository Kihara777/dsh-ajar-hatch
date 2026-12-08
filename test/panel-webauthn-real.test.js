/**
 * **在无头浏览器里真的按一次钥匙。**
 *
 * 这一条补的是那个空着的中间段：
 *
 * ```
 * 验证端有 7 条判据（合成认证器）   ✓
 * 页面渲染出来了                    ✓
 * 而「浏览器真的调起认证器」         ← 一直是空的
 * ```
 *
 * 用 CDP 挂一个虚拟认证器之后，这一整条真的跑起来了：
 * 页面 → navigator.credentials.create → 认证器 → 验证端 → 存盘。
 */
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { spawn } from 'node:child_process'
import { mkdtempSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { createPairing } from '../src/pairing.js'
import { createCredentialStore } from '../src/credential.js'
import { startLocalPanel } from '../src/local.js'
import { openCdp, addVirtualAuthenticator } from './helpers/cdp.js'

const CHROMIUM = process.env.AJAR_CHROMIUM

test('**无头浏览器里真的注册一把钥匙，再按一下**', {
  skip: CHROMIUM === undefined ? '未设 AJAR_CHROMIUM' : false,
}, async (t) => {
  const dir = mkdtempSync(join(tmpdir(), 'ajar-real-'))
  const pairing = createPairing({})
  const credentials = createCredentialStore(join(dir, 'credential.json'))
  const panel = await startLocalPanel({ pairing, credentials, rpId: 'localhost', log: (m) => t.diagnostic('[panel] ' + m) })
  // **走 localhost** —— WebAuthn 不认 IP 作 RP ID（实测："This is an invalid domain."）
  const panelUrl = panel.url.replace('127.0.0.1', 'localhost')

  const port = 9223
  const browser = spawn(CHROMIUM, [
    '--headless=new', '--no-sandbox', '--disable-gpu',
    `--remote-debugging-port=${port}`,
    '--user-data-dir=' + join(dir, 'profile'),
    panelUrl,
  ], { stdio: 'ignore' })

  let cdp = null
  try {
    cdp = await openCdp(port)
    await addVirtualAuthenticator(cdp)

    // ① 页面自己先要知道"还没有钥匙"
    const before = await cdp.evaluate(`fetch('/api/state').then(r => r.json())`)
    assert.equal(before.hasPasskey, false)
    t.diagnostic(`页面报的状态：${JSON.stringify(before)}`)

    // ② **真的按「注册一把」** —— 浏览器会去问虚拟认证器
    await cdp.evaluate(`document.getElementById('register').click(), 'clicked'`)

    // ③ 等它转完
    let state = before
    for (let i = 0; i < 80; i++) {
      await new Promise((r) => setTimeout(r, 100))
      state = await cdp.evaluate(`fetch('/api/state').then(r => r.json())`)
      if (state.hasPasskey === true) break
    }
    if (state.hasPasskey !== true) {
      // **把页面自己说的话带出来** —— 否则只知道"没成"，不知道为什么
      const why = await cdp.evaluate(`document.getElementById('keyState').textContent`)
      assert.fail(`钥匙没注册上。页面上写的是：${why}`)
    }

    // ④ 页面上那句提示应当变了 —— **不只是接口变了，界面也变了**
    const text = await cdp.evaluate(`document.getElementById('keyState').textContent`)
    assert.match(text, /按一下|刚按过/, `界面上没更新：${text}`)
    t.diagnostic(`注册之后界面上写的是：${text}`)

    // ⑤ 再看一眼记录 ———— 真的落盘了
    assert.equal(credentials.has, true)
    assert.match(credentials.record.credentialId, /^[A-Za-z0-9_-]+$/)
  } finally {
    await cdp?.close()
    browser.kill('SIGKILL')
    await panel.close()
  }
})
