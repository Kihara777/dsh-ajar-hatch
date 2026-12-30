/**
 * 一条**浏览器连接**的主机侧。
 *
 * ## 顺序
 *
 * ```
 * ① 握手        pqNoise NK —— hatch 是响应方,它在第一条回来的消息里被认证
 * ② 帧          之后每一块都是一帧,序号 + AEAD
 * ③ 消息        帧里装的是请求 / 回应
 * ```
 *
 * **这三层都在 hatch 与 clicker 之间,而 lodge 一层都看不见。**
 *
 * ## 谁证明什么
 *
 * ```
 * 握手      证明对端真的是那台主机(客户端侧) / 通道是新的(双方)
 * 应用层    证明"你是本人" —— 由签名负责,不在这一层
 * ```
 */
import {
  Handshake,
  RecordLayer,
  ChunkReader,
  encodeChunk,
  decodeMessage,
  encodeResponse,
  errorBody,
  decodePairing,
  decodeWsOpen, decodeWsFrame, decodeWsClose, encodeWsFrame,
  nodeBackend,
  decodeHttpRequest,
  encodeHttpResponse,
} from '@kihara777/dsh-ajar-seam'
import { openSocket, socketById } from './websocket.js'

/**
 * 服务一条进来的流。
 *
 * @param {object} stream            Node 双向流（QUIC 流）
 * @param {object} options
 * @param {{dh: object, kem: object}} options.staticKeyPair  主机静态密钥对
 * @param {(req: object) => Promise<object>|object} options.onRequest
 *   收到请求时调它。返回值会被包成一个成功的回应。
 * @param {(m: string) => void} [options.log]
 */
export async function serveStream(stream, {
  staticKeyPair, onRequest, proxy, authenticator, pairing, log = () => {},
}) {
  const reader = new ChunkReader(stream)

  // ── ① 握手 ────────────────────────────────────────────────
  const handshake = await new Handshake({ role: 'responder', staticKeyPair, backend: nodeBackend }).init()

  const first = await reader.readChunk()
  if (first === null) throw new Error('HANDSHAKE_TRUNCATED')
  const clientPayload = await handshake.read(first)
  log('握手第一步')

  const second = await handshake.write(Buffer.alloc(0))
  stream.write(encodeChunk(second))
  log('握手完成')

  // ── ② 帧 ──────────────────────────────────────────────────
  const layer = new RecordLayer({
    send: handshake.transport().send,
    receive: handshake.transport().receive,
    handshakeHash: handshake.handshakeHash,
    backend: nodeBackend,
  })

  // ── ③ 消息 ────────────────────────────────────────────────
  //
  // **第一件事必须是身份。** 没验过之前，什么都不做 ——
  // 否则「验了但晚了一步」等于没验。
  let clientId = null
  if (authenticator !== undefined) {
    let proof
    // **先看第一条是什么。** `pair` 是唯一允许在验身份之前出现的动作 ——
    // 而它本身要一个只有本机能给出的码。
    for (;;) {
      const firstMsg = await reader.readChunk()
      if (firstMsg === null) return
      let msg
      try {
        msg = decodeMessage(await layer.open(firstMsg))
      } catch (e) {
        log(`第一条解不开：${e.message}`)
        return
      }

      if (msg.op === 'pair' && pairing !== undefined) {
        let outcome
        try {
          const { code, publicKey } = decodePairing(msg.body ?? new Uint8Array(0))
          outcome = pairing.redeem(code, publicKey)
        } catch (e) {
          outcome = { ok: false, code: e.message }
        }
        log(outcome.ok ? '绑定成功' : `绑定失败：${outcome.code}`)
        stream.write(encodeChunk(await layer.seal(encodeResponse({
          id: msg.id, ok: outcome.ok, ...(outcome.ok ? {} : errorBody('REJECTED', outcome.code)),
          ...(outcome.ok ? { body: new Uint8Array(0) } : { raw: outcome.code }),
        }))))
        // **绑完之后这条连接不能继续用** —— 它自己还没验过身份。
        // 让客户端重新连一次，那时它就在名单上了。
        return
      }

      if (msg.op !== 'auth') {
        log('第一条不是身份 —— 断开')
        stream.write(encodeChunk(await layer.seal(encodeResponse({
          id: msg.id, ok: false, ...errorBody('UNAUTHENTICATED', 'AUTH_FIRST'),
        }))))
        return
      }
      proof = msg.body ?? new Uint8Array(0)
      break
    }
    const verdict = authenticator.verifyProof(handshake.handshakeHash, proof)
    if (verdict.ok !== true) {
      log(`身份没通过：${verdict.code}`)
      stream.write(encodeChunk(await layer.seal(encodeResponse({
        id: 0, ok: false, ...errorBody('UNAUTHENTICATED', verdict.code), raw: verdict.code,
      }))))
      return
    }
    clientId = verdict.clientId
    log(`身份通过：${clientId.slice(0, 8)}…`)
    // **回一条"通过了"** —— 客户端要能区分「主机没说话」与「主机认了我」
    stream.write(encodeChunk(await layer.seal(encodeResponse({
      id: 0, ok: true, body: new Uint8Array(0),
    }))))
  }

  for (;;) {
    const chunk = await reader.readChunk()
    if (chunk === null) return // 对端关掉了 —— 正常结束

    let msg
    try {
      msg = decodeMessage(await layer.open(chunk))
    } catch (e) {
      // **帧层或消息层不认，就断** —— 带着一条坏掉的通道继续跑，
      // 只会让后面的每一条都不可信。
      let seq = "?"
      try { seq = new DataView(chunk.buffer, chunk.byteOffset, chunk.byteLength).getBigUint64(0, true).toString() } catch {}
      log(`断开：${e.message}（seq=${seq} highest=${layer.highestReceived}）`)
      return
    }

    if (msg.kind !== 'request') {
      log('收到回应而不是请求 —— 忽略（这一层不主动发请求）')
      continue
    }

    // ── WebSocket ──────────────────────────────────────────
    // **Service Worker 拦不到它**，所以浏览器那边把 window.WebSocket 换掉了，
    // 帧从这儿走。见 docs/KNOWN-LEAK.md。
    if (msg.op === 'ws-open' && proxy !== undefined) {
      let target
      try {
        target = decodeWsOpen(msg.body ?? new Uint8Array(0))
      } catch (e) {
        stream.write(encodeChunk(await layer.seal(encodeResponse({
          id: msg.id, ok: false, ...errorBody('REJECTED', e.message),
        }))))
        continue
      }
      let sock
      try {
        sock = openSocket(target.url, {
          onMessage: (frame) => {
            // **一帧一条回应，都带 more:true** —— 直到它关
            void (async () => {
              stream.write(encodeChunk(await layer.seal(encodeResponse({
                id: msg.id, ok: true, more: true, body: encodeWsFrame({ socket: sock.id, ...frame }),
              }))))
            })()
          },
          onClose: (code, reason) => {
            void (async () => {
              stream.write(encodeChunk(await layer.seal(encodeResponse({
                id: msg.id, ok: true, body: new Uint8Array(0),
              }))))
              log(`ws 关了：${code} ${reason}`)
            })()
          },
          log,
        })
      } catch (e) {
        stream.write(encodeChunk(await layer.seal(encodeResponse({
          id: msg.id, ok: false, ...errorBody('INTERNAL', e.message),
        }))))
        continue
      }
      // **先把 id 回过去**，浏览器要拿它做后续的 ws-send
      stream.write(encodeChunk(await layer.seal(encodeResponse({
        id: msg.id, ok: true, more: true,
        body: encodeWsFrame({ socket: sock.id, kind: 'text', data: new Uint8Array(0) }),
      }))))
      try {
        await sock.ready
      } catch (e) {
        stream.write(encodeChunk(await layer.seal(encodeResponse({
          id: msg.id, ok: false, ...errorBody('UPSTREAM_UNREACHABLE', e.message),
        }))))
      }
      continue
    }

    if (msg.op === 'ws-send' && proxy !== undefined) {
      try {
        const { socket, kind, data } = decodeWsFrame(msg.body ?? new Uint8Array(0))
        const sock = socketById(socket)
        if (sock === undefined) throw new Error('NO_SUCH_SOCKET')
        sock.send({ kind, data })
        stream.write(encodeChunk(await layer.seal(encodeResponse({
          id: msg.id, ok: true, body: new Uint8Array(0),
        }))))
      } catch (e) {
        stream.write(encodeChunk(await layer.seal(encodeResponse({
          id: msg.id, ok: false, ...errorBody('REJECTED', e.message),
        }))))
      }
      continue
    }

    if (msg.op === 'ws-close' && proxy !== undefined) {
      try {
        const { socket, code, reason } = decodeWsClose(msg.body ?? new Uint8Array(0))
        socketById(socket)?.close(code, reason)
        stream.write(encodeChunk(await layer.seal(encodeResponse({
          id: msg.id, ok: true, body: new Uint8Array(0),
        }))))
      } catch (e) {
        stream.write(encodeChunk(await layer.seal(encodeResponse({
          id: msg.id, ok: false, ...errorBody('REJECTED', e.message),
        }))))
      }
      continue
    }

    // **`http` 走流式** —— dsh 的主事件流是 SSE，它永不结束。
    // 所以头一到就先发出去，之后一块一块地跟着。
    if (msg.op === 'http' && proxy !== undefined) {
      const httpReq = decodeHttpRequest(msg.body ?? new Uint8Array(0))
      try {
        let bodyBytes = 0
        let bodyChunks = 0
        await proxy.forwardStream(
          httpReq,
          async (head) => {
            // **诊断**：/plugins 那些响应头（content-type 决定浏览器要不要执行阻塞 <script>）
            log(`http head ${httpReq.method} ${String(httpReq.path).slice(0, 48)} → ${head.status} ct=${head.headers?.['content-type'] ?? '?'}`)
            // 第一块：头。**它带 more:true**，否则对面会以为到此为止
            stream.write(encodeChunk(await layer.seal(encodeResponse({
              id: msg.id, ok: true, more: true, body: encodeHttpResponse({ ...head, body: new Uint8Array(0) }),
            }))))
          },
          async (chunk) => {
            bodyBytes += chunk.length
            bodyChunks += 1
            stream.write(encodeChunk(await layer.seal(encodeResponse({
              id: msg.id, ok: true, more: true, body: chunk,
            }))))
          },
        )
        // **诊断**：`/` 的 HTML body 有没有完整到（对照 dsh 直接 curl 的 57243B）
        log(`http ${httpReq.method} ${String(httpReq.path).slice(0, 48)} → ${bodyBytes}B ${bodyChunks}块`)
        // 最后一块：**空 body 且 more:false** —— 到这里这条流才真的完了
        stream.write(encodeChunk(await layer.seal(encodeResponse({
          id: msg.id, ok: true, body: new Uint8Array(0),
        }))))
      } catch (e) {
        stream.write(encodeChunk(await layer.seal(encodeResponse({
          id: msg.id, ok: false,
          ...errorBody('INTERNAL', e instanceof Error ? e.message : String(e)),
        }))))
      }
      continue
    }

    let response
    try {
      // 其余 op 交给调用方：这一层不该规定上面有哪些动作。
      let body
      if (msg.op === 'http') {
        throw Object.assign(new Error('这台主机没有配转发目标'), { code: 'NO_PROXY' })
      } else {
        body = await onRequest(msg)
      }
      response = encodeResponse({ id: msg.id, ok: true, body })
    } catch (e) {
      // **错误要能说清下一步** —— 见 seam 的 errors.js
      const code = typeof e?.code === 'string' ? e.code : 'INTERNAL'
      response = encodeResponse({
        id: msg.id,
        ok: false,
        ...errorBody(code, e instanceof Error ? e.message : String(e)),
      })
    }
    stream.write(encodeChunk(await layer.seal(response)))
  }
}
