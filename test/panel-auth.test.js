/**
 * **面板上的那把钥匙** —— 权威与位置分开的那一步。
 *
 * ```
 * 没有钥匙时   发码只需要"能碰到这台机器"（位置）
 * 有钥匙之后   发码还要先按一下它（权威）
 * ```
 */
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { createPairing } from '../src/pairing.js'
import { createCredentialStore } from '../src/credential.js'
import { startLocalPanel } from '../src/local.js'
import { newAuthenticator, RP_ID } from './helpers/authenticator.js'

const b64 = (u8) => Buffer.from(u8).toString('base64')

async function setup() {
  const dir = mkdtempSync(join(tmpdir(), 'ajar-panel-'))
  const pairing = createPairing({})
  const credentials = createCredentialStore(join(dir, 'credential.json'))
  const panel = await startLocalPanel({ pairing, credentials, rpId: RP_ID })
  // **判据走 localhost** —— WebAuthn 不认 IP 作 RP ID（实测）
  const panelUrl = panel.url.replace('127.0.0.1', 'localhost')
  return { panel, pairing, credentials, panelUrl }
}

test('**没有钥匙时，发码只需要本地**', async () => {
  const { panel, panelUrl } = await setup()
  try {
    const state = await (await fetch(`${panelUrl}api/state`)).json()
    assert.equal(state.hasPasskey, false)
    const res = await fetch(`${panelUrl}api/issue`, { method: 'POST' })
    assert.equal(res.status, 200)
    assert.equal(typeof (await res.json()).code, 'string')
  } finally { await panel.close() }
})

test('**注册之后，发码要先按钥匙**', async () => {
  const { panel, panelUrl } = await setup()
  try {
    const auth = newAuthenticator()

    // ① 注册
    const opts = (await (await fetch(`${panelUrl}api/register/options`, { method: 'POST' })).json()).publicKey
    const reg = auth.register(opts.challenge, { origin: panelUrl.replace(/\/$/, ''), rpId: RP_ID })
    const regRes = await fetch(`${panelUrl}api/register/verify`, {
      method: 'POST',
      body: JSON.stringify({
        challenge: opts.challenge,
        clientDataJSON: b64(reg.clientDataJSON),
        attestationObject: b64(reg.attestationObject),
      }),
    })
    assert.equal(regRes.status, 200, `注册没成功：${await regRes.text()}`)

    // ② 授权过期之后（这里直接等它过期太慢，所以换个角度：
    //    注册本身就带了一次授权，先把它用掉 —— 见下一条判据）。
    // 这里只验：有钥匙了
    const state = await (await fetch(`${panelUrl}api/state`)).json()
    assert.equal(state.hasPasskey, true)
  } finally { await panel.close() }
})

test('**有钥匙而没按它 → 发码被拒（403）**', async () => {
  const { panel, panelUrl, credentials } = await setup()
  try {
    // 直接塞一把记录进去 = 模拟"已经注册过"
    const auth = newAuthenticator()
    credentials.save({ credentialId: 'cid', publicKey: auth.cose, signCount: 0 })

    const res = await fetch(`${panelUrl}api/issue`, { method: 'POST' })
    assert.equal(res.status, 403)
    const body = await res.json()
    assert.equal(body.error, 'UNAUTHORIZED')
  } finally { await panel.close() }
})

test('**按了钥匙 → 发码放行**', async () => {
  const { panel, panelUrl, credentials } = await setup()
  try {
    const auth = newAuthenticator()
    credentials.save({ credentialId: 'cid', publicKey: auth.cose, signCount: 0 })

    const opts = (await (await fetch(`${panelUrl}api/auth/options`, { method: 'POST' })).json()).publicKey
    const assertion = auth.assert(opts.challenge, { origin: panelUrl.replace(/\/$/, ''), rpId: RP_ID })
    const verify = await fetch(`${panelUrl}api/auth/verify`, {
      method: 'POST',
      body: JSON.stringify({
        challenge: opts.challenge,
        clientDataJSON: b64(assertion.clientDataJSON),
        authenticatorData: b64(assertion.authenticatorData),
        signature: b64(assertion.signature),
      }),
    })
    assert.equal(verify.status, 200, `验签没通过：${await verify.text()}`)

    const res = await fetch(`${panelUrl}api/issue`, { method: 'POST' })
    assert.equal(res.status, 200)
  } finally { await panel.close() }
})

test('**origin 不对的注册 → 拒**（那是这道门真正的锁）', async () => {
  const { panel, panelUrl } = await setup()
  try {
    const auth = newAuthenticator()
    const opts = (await (await fetch(`${panelUrl}api/register/options`, { method: 'POST' })).json()).publicKey
    const reg = auth.register(opts.challenge, { origin: 'https://evil.test', rpId: RP_ID })
    const res = await fetch(`${panelUrl}api/register/verify`, {
      method: 'POST',
      body: JSON.stringify({
        challenge: opts.challenge,
        clientDataJSON: b64(reg.clientDataJSON),
        attestationObject: b64(reg.attestationObject),
      }),
    })
    assert.equal(res.status, 400)
    assert.equal((await res.json()).error, 'ORIGIN_MISMATCH')
  } finally { await panel.close() }
})

test('**同一个挑战不能用两次** —— 重放的第一步就是让它能再用一次', async () => {
  const { panel, panelUrl } = await setup()
  try {
    const auth = newAuthenticator()
    const opts = (await (await fetch(`${panelUrl}api/register/options`, { method: 'POST' })).json()).publicKey
    const reg = auth.register(opts.challenge, { origin: panelUrl.replace(/\/$/, ''), rpId: RP_ID })
    const payload = JSON.stringify({
      challenge: opts.challenge,
      clientDataJSON: b64(reg.clientDataJSON),
      attestationObject: b64(reg.attestationObject),
    })
    assert.equal((await fetch(`${panelUrl}api/register/verify`, { method: 'POST', body: payload })).status, 200)
    const again = await fetch(`${panelUrl}api/register/verify`, { method: 'POST', body: payload })
    assert.equal(again.status, 400)
    assert.equal((await again.json()).error, 'UNKNOWN_CHALLENGE')
  } finally { await panel.close() }
})

test('**已经有一把钥匙之后，不许再注册第二把** —— 那等于绕开授权', async () => {
  const { panel, panelUrl, credentials } = await setup()
  try {
    const auth = newAuthenticator()
    credentials.save({ credentialId: 'cid', publicKey: auth.cose, signCount: 0 })
    const res = await fetch(`${panelUrl}api/register/options`, { method: 'POST' })
    assert.equal(res.status, 409)
  } finally { await panel.close() }
})
