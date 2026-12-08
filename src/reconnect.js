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
 * 后半**不是「发现不了」，是「太慢」** —— QUIC 的 idle timeout 才是发现对端消失的机制，
 * 而两边都写着 **10 分钟**。我第一版注释写成「不会被察觉」，那是拿 45 秒的观察
 * 给一条 10 分钟的期限下了结论（形态 G：把读数当成性质）。
 *
 * 两侧都改成 90 秒（`AJAR_IDLE_MS`）之后实测：SIGKILL 之后 **4 秒** 就发现并重连。
 *
 * 而 90 秒又带出另一个必然：**空闲的隧道会自己被关掉**。所以 hatch 现在每 30 秒
 * 发一个 ping 帧（单向流，不需要回音 —— idle 计时看的是连接上有没有字节）。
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
