/**
 * 主机这半边接一条真的 WebSocket。
 *
 * 判据用一个**本地起的最小 ws 服务端** —— 它自己就是那个"本机上的 dsh"。
 */
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import { createHash } from 'node:crypto'
import { openSocket, socketById, socketCount } from '../src/websocket.js'
import { utf8Decode, utf8Encode } from '@kihara777/dsh-ajar-seam'

/**
 * 一个够用的 ws 服务端 —— 只做「握手 + 单帧文本」。
 *
 * **不引依赖**：这条判据要验的是我们的转发，不是别人的协议实现。
 */
function startEchoServer() {
  return new Promise((resolve) => {
    const server = createServer()
    let handle = null
    server.on('upgrade', (req, socket) => {
      const key = req.headers['sec-websocket-key']
      // 手搓 Sec-WebSocket-Accept —— **ESM 里没有 require**（实测）
      const accept = createHash('sha1')
        .update(key + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11').digest('base64')
      socket.write(
        'HTTP/1.1 101 Switching Protocols\r\n'
        + 'Upgrade: websocket\r\nConnection: Upgrade\r\n'
        + `Sec-WebSocket-Accept: ${accept}\r\n\r\n`,
      )
      handle = { socket }
      socket.on('data', (buf) => {
        // 极简：解掩码、原样回过去（只处理 ≤125 字节的单帧）
        //
        // **客户端发来的帧一定是掩码的** —— 不解的话回过去是乱码，
        // 而症状看起来像"我们转发错了"（实测）。
        if (buf.length < 2) return
        const opcode = buf[0] & 0x0f
        const masked = (buf[1] & 0x80) !== 0
        const len = buf[1] & 0x7f
        if (len > 125) return
        const need = 2 + (masked ? 4 : 0) + len
        if (buf.length < need) return
        const maskAt = 2
        const payloadAt = masked ? 6 : 2
        const payload = Buffer.from(buf.subarray(payloadAt, payloadAt + len))
        if (masked) {
          for (let i = 0; i < payload.length; i++) payload[i] ^= buf[maskAt + (i % 4)]
        }
        // 回过去的是**服务端帧**，不加掩码
        socket.write(Buffer.concat([Buffer.from([0x80 | opcode, len]), payload]))
      })
      socket.on('error', () => {})
    })
    server.listen(0, '127.0.0.1', () => {
      resolve({
        port: server.address().port,
        get handle() { return handle },
        // **升级过的连接必须自己断掉。** `server.close()` 只关监听口，
        // 而 ws 那条 socket 已经被 upgrade 接管 —— 它开着，进程就不退出。
        // 症状特别坏：**四条判据全过，而 `npm test` 永远给不出结论**（实测挂了 100 秒）。
        stop() {
          handle?.socket?.destroy()
          server.closeAllConnections?.()
          server.close()
        },
      })
    })
  })
}

test('**连上、发一帧、收回一帧**', async () => {
  const { port, stop } = await startEchoServer()
  const frames = []
  const s = openSocket(`ws://127.0.0.1:${port}/echo`, {
    onMessage: (f) => frames.push(f),
    onClose: () => {},
  })
  try {
    await s.ready
    assert.equal(socketCount(), 1)
    s.send({ kind: 'text', data: utf8Encode('ping') })

    for (let i = 0; i < 60 && frames.length === 0; i++) {
      await new Promise((r) => setTimeout(r, 50))
    }
    assert.equal(frames.length, 1, '一帧都没收到')
    assert.equal(frames[0].kind, 'text')
    assert.equal(utf8Decode(frames[0].data), 'ping')
  } finally {
    s.close()
    stop()
  }
})

test('**按 id 找得到那条** —— ws-send 靠它', async () => {
  const { port, stop } = await startEchoServer()
  const s = openSocket(`ws://127.0.0.1:${port}/e`, { onMessage: () => {}, onClose: () => {} })
  try {
    await s.ready
    assert.equal(socketById(s.id)?.id, s.id)
  } finally {
    s.close(); stop()
  }
})

test('**关掉之后表里就没有了** —— 否则会漏', async () => {
  const { port, stop } = await startEchoServer()
  const s = openSocket(`ws://127.0.0.1:${port}/e`, { onMessage: () => {}, onClose: () => {} })
  await s.ready
  const before = socketCount()
  s.close()
  await new Promise((r) => setTimeout(r, 200))
  assert.equal(socketCount(), before - 1)
  assert.equal(socketById(s.id), undefined)
  stop()
})

test('**连不上要明确失败** —— 不是"等一会儿再说"', async () => {
  const s = openSocket('ws://127.0.0.1:1/nope', { onMessage: () => {}, onClose: () => {} })
  await assert.rejects(() => s.ready, /WS_CONNECT_FAILED/)
  // **连失败之后表里也不该留着它** —— 否则进程不会退
  assert.equal(socketById(s.id), undefined)
})
