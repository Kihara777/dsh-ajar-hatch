/**
 * **连上之后断了，要能接回来。**
 *
 * ## 为什么有这个文件（2026-12-08）
 *
 * 原来 `bin/hatch.mjs` 里的重连循环长这样：
 *
 * ```js
 * while (!stopping) {
 *   try { host = await connectHost(...); return }        // ← 连上就 return
 *   catch { 退避 }
 * }
 * ```
 *
 * 那个 `return` 让重连只覆盖**第一次连不上**。而实际上更常发生的是另一种：
 * **已经连上了，然后中继重启 / 网络抖一下 / 机器睡眠** —— 那时循环早退出了，
 * 于是 hatch 会一直挂着，日志里既不报错、也不重连。
 *
 * 在 VPS 上这不是理论问题：中继升级一次，所有主机就得手动重启一遍。
 *
 * ## 验到哪为止（2026-12-08 实测，两臂）
 *
 * ```
 * 中继收 SIGTERM（部署重启走这条路）  +0s 就发现 → 立刻重连   ✓
 * 中继被 SIGKILL（对端突然消失）      45 秒内零反应，也不重连  ✗
 * ```
 *
 * 后半不是这一层的错：QUIC 没有 idle-timeout 时，**对端消失不会被察觉** ——
 * 而 `@fails-components/webtransport` 没有把这个参数露出来（查过 node_modules）。
 * 要盖住它得加**应用层心跳**，那是一次协议变更，还没做。
 *
 * **所以：拔网、断电、进程被 -9 这三种故障下，hatch 会安静地挂着。**
 * 部署重启（systemctl restart / k8s rollout 都是 SIGTERM）不受影响。
 *
 * 顺带一条读数：中继不在时，一次重连要等 **30 秒**才超时
 * （`QUIC connect timed out after 30000 ms`）—— 加上退避，重新连上要约半分钟。
 */
export async function reconnectLoop({
  connect,
  log,
  isStopped = () => false,
  /** 退避：封顶 30 秒 —— 中继恢复时不该等很久才连上。 */
  backoff = (attempt) => Math.min(30_000, 1000 * 2 ** Math.min(attempt, 5)),
  sleep = (ms) => new Promise((r) => setTimeout(r, ms)),
}) {
  let attempt = 0
  while (!isStopped()) {
    try {
      const conn = await connect()
      attempt = 0
      log('连上了，等它断')
      // **等这一条连接结束。** 结束之后回到循环里重连 ——
      // 这里绝不能用 `return`（那正是原来那个缺陷）。
      await conn.closed
      log('连接断了，重连')
    } catch (e) {
      attempt += 1
      const delay = backoff(attempt)
      log(`连不上（第 ${attempt} 次）：${e instanceof Error ? e.message : String(e)} —— ${Math.round(delay / 1000)} 秒后重试`)
      await sleep(delay)
    }
  }
}
