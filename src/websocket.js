/**
 * 主机这半边：把通道里的一条 **WebSocket** 接到本机上。
 *
 * ## 为什么要单独一条路
 *
 * ```
 * Service Worker 的 fetch 事件**不覆盖 WebSocket** —— 那是浏览器的设计
 *         ↓
 * 于是 dsh 的 /api/remote.mux 直接打到了中继
 *         ↓
 * 而那是它的**主 RPC 通道**
 * ```
 *
 * 所以浏览器那边会把 `window.WebSocket` 换掉（见 clicker 的 ws-shim），
 * 而这边要做的只是：**给一个 id，连上本机的 ws，然后把帧来回搬。**
 *
 * ## 三条小请求，不是一条双向流
 *
 * ```
 * ws-open    长回应（more:true 一直流），帧从这边往回走
 * ws-send    短请求，一次一帧地往前走
 * ws-close   短请求
 * ```
 *
 * 本来可以做成一条双向流，但**我们的帧层是单向序号** ——
 * 硬要双向就要在应用层再分一路。三条小请求更简单，而它复用了现成的一切。
 */
import { isBytes } from '@kihara777/dsh-ajar-seam'

/** 一条活着的 ws。**进程内一张表，掉线就清。** */
const sockets = new Map()
let nextSocketId = 1

/**
 * 开一条 —— 连上本机，之后的帧由调用方通过 `onMessage` 取。
 *
 * @param {string} url            例如 ws://127.0.0.1:8625/api/remote.mux
 * @param {object} hooks
 * @param {(frame: {kind:'text'|'binary', data: Uint8Array}) => void} hooks.onMessage
 * @param {(code: number, reason: string) => void} hooks.onClose
 */
export function openSocket(url, { onMessage, onClose, log = () => {} }) {
  const id = String(nextSocketId++)
  const ws = new globalThis.WebSocket(url)
  // Node 的 WebSocket 默认是 text 模式；要收二进制得显式要
  ws.binaryType = 'arraybuffer'

  const entry = { ws, id, closed: false }
  sockets.set(id, entry)

  ws.addEventListener('message', (event) => {
    const data = event.data
    if (typeof data === 'string') {
      onMessage({ kind: 'text', data: new TextEncoder().encode(data) })
    } else {
      onMessage({ kind: 'binary', data: new Uint8Array(data) })
    }
  })
  ws.addEventListener('close', (event) => {
    sockets.delete(id)
    entry.closed = true
    onClose(event.code ?? 1000, event.reason ?? '')
  })
  ws.addEventListener('error', () => {
    // **不吞** —— 让调用方知道它坏了，而不是让它以为还连着
    log('ws 出错')
  })

  return {
    id,
    ready: new Promise((resolve, reject) => {
      ws.addEventListener('open', () => resolve(), { once: true })
      ws.addEventListener('error', () => {
        // **连不上就把它从表里拿掉。** 留着的话进程不会退 ——
        // 一条一直在重连的 socket 会让测试/服务一直挂住（实测）。
        sockets.delete(id)
        entry.closed = true
        reject(new Error('WS_CONNECT_FAILED'))
      }, { once: true })
    }),
    send(frame) {
      if (entry.closed) throw new Error('WS_CLOSED')
      // **保住类型**：文本帧送 text，二进制送 bytes ——
      // 混了的话对端会以为收到的是另一种（而 dsh 的 mux 两种都用）
      ws.send(frame.kind === 'text' ? new TextDecoder().decode(frame.data) : frame.data)
    },
    close(code = 1000, reason = '') {
      if (entry.closed) return
      entry.closed = true
      sockets.delete(id)
      try { ws.close(code, reason) } catch { /* 已经关了 */ }
    },
  }
}

/** 从一张表里按 id 取 —— `ws-send` / `ws-close` 用。 */
export function socketById(id) {
  return sockets.get(String(id))
}

export function socketCount() { return sockets.size }

void isBytes
