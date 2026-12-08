/**
 * 够用就好的 CBOR —— **只解 WebAuthn 会用到的那几种类型。**
 *
 * COSE 公钥是一个 CBOR map：整数键、整数/字节串的值。就这些。
 * 所以这里**不做编码器**，也不做流式解析：给一个 buffer，出一棵树。
 *
 * ## 为什么不用现成的库
 *
 * 这一层只解一个固定形状的结构，而引入一个通用 CBOR 库意味着
 * 一个我不读的依赖进到**验签路径**上。三十行能读完的代码比那好。
 */
export function decodeCbor(bytes) {
  const view = { buf: bytes, at: 0 }
  const value = readItem(view)
  return value
}

function need(view, n) {
  if (view.at + n > view.buf.length) throw new Error('CBOR_TRUNCATED')
}

function readItem(view) {
  need(view, 1)
  const head = view.buf[view.at++]
  const major = head >> 5
  const minor = head & 0x1f

  if (major === 0) return readUint(view, minor)               // 无符号整数
  if (major === 1) return -1 - readUint(view, minor)         // 负整数
  if (major === 2) {                                         // 字节串
    const len = readUint(view, minor)
    need(view, len)
    const out = view.buf.subarray(view.at, view.at + len)
    view.at += len
    return out
  }
  if (major === 3) {                                         // 文本串
    const len = readUint(view, minor)
    need(view, len)
    const out = view.buf.subarray(view.at, view.at + len)
    view.at += len
    return new TextDecoder().decode(out)
  }
  if (major === 5) {                                         // map
    const len = readUint(view, minor)
    const out = {}
    for (let i = 0; i < len; i++) {
      const key = readItem(view)
      out[String(key)] = readItem(view)
    }
    return out
  }
  if (major === 7) {
    if (minor === 20) return false
    if (minor === 21) return true
    throw new Error('CBOR_UNSUPPORTED_SIMPLE')
  }
  // 数组、tag、浮点 —— WebAuthn 这一段用不到，明确拒绝而不是猜
  throw new Error(`CBOR_UNSUPPORTED_MAJOR_${major}`)
}

/** **用 DataView，不用 `buf.readUInt16BE`** —— 那是 Buffer 的方法，
 *  而 `Uint8Array` 没有（实测踩过）。 */
function readUint(view, minor) {
  const dv = new DataView(view.buf.buffer, view.buf.byteOffset, view.buf.byteLength)
  if (minor < 24) return minor
  if (minor === 24) { need(view, 1); return view.buf[view.at++] }
  if (minor === 25) { need(view, 2); const v = dv.getUint16(view.at); view.at += 2; return v }
  if (minor === 26) { need(view, 4); const v = dv.getUint32(view.at); view.at += 4; return v }
  throw new Error('CBOR_UNSUPPORTED_LENGTH')
}
