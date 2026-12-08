/**
 * 本地面板 —— 那个「本地服务端组件」。
 *
 * 验的是**位置**这道门：面板只在 127.0.0.1 上，而码只能从它发出来。
 */
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { createPairing } from '../src/pairing.js'
import { startLocalPanel } from '../src/local.js'

const KEY = new Uint8Array([7, 7, 7, 7])

test('**面板能发码，而那个码真的能绑上**', async () => {
  const pairing = createPairing({})
  const panel = await startLocalPanel({ pairing })
  try {
    const res = await fetch(`${panel.url}api/issue`, { method: 'POST' })
    const body = await res.json()
    assert.match(body.code, /^[2-9A-HJ-NP-Z]{8}$/)
    assert.ok(body.expiresAt > Date.now())

    // **用这个码，从另一条路（隧道那边）绑** —— 码是共享的
    assert.equal(pairing.redeem(body.code, KEY).ok, true)
  } finally {
    await panel.close()
  }
})

test('**发新的码会作废旧的那个** —— 同时只有一个', async () => {
  const pairing = createPairing({})
  const panel = await startLocalPanel({ pairing })
  try {
    const first = await (await fetch(`${panel.url}api/issue`, { method: 'POST' })).json()
    const second = await (await fetch(`${panel.url}api/issue`, { method: 'POST' })).json()
    assert.equal(pairing.redeem(first.code, KEY).code, 'BAD_PAIRING_CODE', '旧码还活着')
    assert.equal(pairing.redeem(second.code, KEY).ok, true)
  } finally {
    await panel.close()
  }
})

test('**名单读得到** —— 那是给人看的，不是给机器看的', async () => {
  const pairing = createPairing({})
  pairing.redeem(pairing.issue().code, KEY)
  const panel = await startLocalPanel({ pairing, hostPublic: 'PUB' })
  try {
    const body = await (await fetch(`${panel.url}api/keys`)).json()
    assert.deepEqual(body.keys, [Buffer.from(KEY).toString('base64')])
    assert.equal(body.hostPublic, 'PUB')
  } finally {
    await panel.close()
  }
})

test('页面本身拿得到，而且**不带任何秘密**', async () => {
  const pairing = createPairing({})
  const panel = await startLocalPanel({ pairing })
  try {
    const html = await (await fetch(panel.url)).text()
    assert.match(html, /ajar/)
    // **面板上不该出现码** —— 它由 /api 现取。
    // 但要剥掉脚本：脚本里出现错误码（UNKNOWN_CHALLENGE）是正常的，
    // 不剥会把「我自己写的注释」判成「泄露了一个码」（实测）。
    const visible = html
      .replace(/<script[\s\S]*?<\/script>/g, '')
      .replace(/<style[\s\S]*?<\/style>/g, '')
    assert.doesNotMatch(visible, /[2-9A-HJ-NP-Z]{8}/)
  } finally {
    await panel.close()
  }
})

test('**只听 127.0.0.1** —— 它不是给局域网用的', async () => {
  const pairing = createPairing({})
  const panel = await startLocalPanel({ pairing })
  try {
    // 面板自己报的 URL 必须是回环地址
    assert.match(panel.url, /^http:\/\/127\.0\.0\.1:\d+\/$/)
  } finally {
    await panel.close()
  }
})

test('不存在的路径 → 404，而且不泄露它有哪些路径', async () => {
  const pairing = createPairing({})
  const panel = await startLocalPanel({ pairing })
  try {
    const res = await fetch(`${panel.url}api/secret`)
    assert.equal(res.status, 404)
    const body = await res.json()
    assert.deepEqual(Object.keys(body), ['error'])
  } finally {
    await panel.close()
  }
})

test('**页面里的脚本必须能解析** —— 模板串里的语法错只会静默发生', async () => {
  // 这一条是补的：面板的 JS 写在模板串里，而**它坏了没有任何东西会红** ——
  // 页面照样 200，只是所有按钮都不响应。实测过太多次这类。
  const { LOCAL_PAGE } = await import('../src/local.js')
  const m = LOCAL_PAGE.match(/<script type="module">([\s\S]*?)<\/script>/)
  assert.ok(m !== null, '页面里没有 module 脚本')
  // `node --check` 只验语法，不执行 —— 正好是我们想要的
  const { execFileSync } = await import('node:child_process')
  const { writeFileSync, mkdtempSync } = await import('node:fs')
  const { tmpdir } = await import('node:os')
  const { join } = await import('node:path')
  const dir = mkdtempSync(join(tmpdir(), 'ajar-page-'))
  const file = join(dir, 'page.mjs')
  writeFileSync(file, m[1])
  execFileSync(process.execPath, ['--check', file], { stdio: 'pipe' })
})

test('**渲染出来的页面上不许有码或钥匙** —— 它们由 /api 现取', async () => {
  const { LOCAL_PAGE } = await import('../src/local.js')
  // **先剥掉脚本与注释**：判据说的是「页面上不许有」，
  // 而脚本里出现错误码（UNKNOWN_CHALLENGE）是正常的 ——
  // 不剥的话，这条判据会因为我自己写的一句注释而红（实测）。
  const visible = LOCAL_PAGE
    .replace(/<script[\s\S]*?<\/script>/g, '')
    .replace(/<style[\s\S]*?<\/style>/g, '')
    .replace(/<!--[\s\S]*?-->/g, '')
  assert.doesNotMatch(visible, /[2-9A-HJ-NP-Z]{8}(?![2-9A-HJ-NP-Z])/)
})
