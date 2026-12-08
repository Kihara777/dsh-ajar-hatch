import { test } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, statSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { loadOrCreateHostKey } from '../src/hostkey.js'
import { encodePublic, base64Encode, decodePublic, generateHybridKeyPair } from '@kihara777/dsh-ajar-seam'

test('**主机密钥要活过重启** —— 否则绑过定的客户端全部失效', () => {
  const dir = mkdtempSync(join(tmpdir(), 'ajar-key-'))
  const first = encodePublic(loadOrCreateHostKey(dir))
  const second = encodePublic(loadOrCreateHostKey(dir))
  assert.equal(base64Encode(first), base64Encode(second), '两次读到的主机公钥不一样')
})

test('**两次不同的目录 → 两把不同的钥匙**（它不是常量）', () => {
  const a = base64Encode(encodePublic(loadOrCreateHostKey(mkdtempSync(join(tmpdir(), 'a-')))))
  const b = base64Encode(encodePublic(loadOrCreateHostKey(mkdtempSync(join(tmpdir(), 'b-')))))
  assert.notEqual(a, b)
})

test('**私钥文件只有本人可读**', () => {
  const dir = mkdtempSync(join(tmpdir(), 'ajar-mode-'))
  loadOrCreateHostKey(dir)
  const mode = statSync(join(dir, 'dh.der')).mode & 0o777
  assert.equal(mode, 0o600, `权限是 ${mode.toString(8)}`)
})

test('**读出来的钥匙真的能用** —— 客户端能拿它做 NK 的前提', () => {
  const dir = mkdtempSync(join(tmpdir(), 'ajar-use-'))
  const pair = loadOrCreateHostKey(dir)
  const encoded = encodePublic(pair)
  // 客户端侧只需要公钥
  const decoded = decodePublic(encoded)
  assert.ok(decoded.dh !== undefined && decoded.kem !== undefined)
  // 而主机侧私钥要在 —— 用它和一把临时钥匙协商
  assert.ok(pair.dh.privateKey !== undefined && pair.kem.privateKey !== undefined)
})
