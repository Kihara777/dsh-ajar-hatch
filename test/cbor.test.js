import { test } from 'node:test'
import assert from 'node:assert/strict'
import { decodeCbor } from '../src/cbor.js'

/** 手搓几个最小的 CBOR 片段 —— 判据不该依赖被测代码来造输入。 */
const b = (...xs) => new Uint8Array(xs)

test('小整数', () => {
  assert.equal(decodeCbor(b(0x00)), 0)
  assert.equal(decodeCbor(b(0x17)), 23)
  assert.equal(decodeCbor(b(0x18, 0x64)), 100)
})

test('负数（COSE 里 alg 是负的）', () => {
  assert.equal(decodeCbor(b(0x20)), -1)
  assert.equal(decodeCbor(b(0x26)), -7)   // ES256
  assert.equal(decodeCbor(b(0x27)), -8)   // EdDSA
})

test('字节串', () => {
  assert.deepEqual([...decodeCbor(b(0x43, 1, 2, 3))], [1, 2, 3])
})

test('map（COSE 公钥就是它）', () => {
  // {1: 2, 3: -7}
  const out = decodeCbor(b(0xa2, 0x01, 0x02, 0x03, 0x26))
  assert.equal(out['1'], 2)
  assert.equal(out['3'], -7)
})

test('嵌套 map 里的字节串（x / y 坐标）', () => {
  // {-2: h'0102'}
  const out = decodeCbor(b(0xa1, 0x21, 0x42, 0x01, 0x02))
  assert.deepEqual([...out['-2']], [1, 2])
})

test('**截断要报清楚** —— 不能读出一个"大概对"的东西', () => {
  assert.throws(() => decodeCbor(b(0x43, 1, 2)), /CBOR_TRUNCATED/)
  assert.throws(() => decodeCbor(b()), /CBOR_TRUNCATED/)
})

test('**不支持的类型要拒，而不是当 0** —— 验签路径上不许猜', () => {
  assert.throws(() => decodeCbor(b(0x82, 0x01, 0x02)), /CBOR_UNSUPPORTED_MAJOR_4/)
})
