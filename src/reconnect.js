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
