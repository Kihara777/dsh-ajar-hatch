/**
 * **断线要能接回来** —— 这一格在 VPS 上是日常，不是边界。
 *
 * 中继升级一次、网络抖一下、笔记本合盖 —— 主机都会断。而在此之前，
 * `connectForever` 在连上之后就 `return` 了：重连只覆盖「第一次连不上」，
 * **连上之后再断就永远接不回来**，症状是 hatch 安静地挂着。
 *
 * 注意夹具的写法：**每个 `closed` 都会结束**（有的立刻、有的延迟一点）。
 * 一条永远不 resolve 的 `closed` 会把整个测试挂住 —— 那正是被测代码要避免的形状，
 * 判据自己不该犯（第一次写这三格时就犯了）。
 */
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { reconnectLoop } from '../src/reconnect.js'

const noSleep = () => Promise.resolve()
const quiet = () => {}
const ended = () => Promise.resolve()

test('**连失败会退避重试**，直到连上', async () => {
  const seen = []
  let n = 0
  await reconnectLoop({
    connect: async () => {
      n += 1
      seen.push(`try${n}`)
      if (n < 3) throw new Error('ECONNREFUSED')
      return { closed: ended() }
    },
    log: (m) => seen.push(m),
    isStopped: () => n >= 3,
    sleep: noSleep,
    backoff: (a) => a * 1000,
  })
  assert.equal(n, 3, '应该试三次')
  assert.ok(seen.some((c) => c.includes('第 1 次')), '失败要有日志')
})

test('**连上之后再断开，必须重连** —— 原来那个 `return` 就死在这一格', async () => {
  let connections = 0
  let closes = 0
  await reconnectLoop({
    connect: async () => {
      connections += 1
      const n = connections
      return {
        closed: new Promise((r) => setTimeout(() => { closes += 1; r() }, 10)),
      }
    },
    log: quiet,
    isStopped: () => connections >= 2 && closes >= 2,
    sleep: noSleep,
  })
  assert.equal(connections, 2, '断开之后应该再连一次')
  assert.equal(closes, 2, '两条连接都应该真的结束过')
})

test('**退避是递增的，而且封顶 30 秒**', async () => {
  const delays = []
  let n = 0
  await reconnectLoop({
    connect: async () => { n += 1; throw new Error('boom') },
    log: quiet,
    isStopped: () => n >= 7,
    sleep: (ms) => { delays.push(ms); return Promise.resolve() },
  })
  // 默认公式是 `min(30s, 1s * 2 ** min(attempt, 5))`，而 `attempt` 在退避**之前**
  // 就已经 +1 —— 所以第一次重试等的是 2 秒，不是 1 秒。这是原实现的形状，不改它。
  assert.deepEqual(delays.slice(0, 6), [2000, 4000, 8000, 16000, 30000, 30000])
  for (const d of delays) assert.ok(d <= 30_000, `退避超过 30 秒：${d}`)
})

test('**已停机就不再进循环**（不复位、不重连）', async () => {
  let called = 0
  await reconnectLoop({
    connect: async () => { called += 1; return { closed: ended() } },
    log: quiet,
    isStopped: () => true,
  })
  assert.equal(called, 0)
})
