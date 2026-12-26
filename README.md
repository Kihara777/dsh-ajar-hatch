# dsh-ajar-hatch

> 从里面看的那个小口 —— 主机。**它验，它决定放不放行。**

一台密封的机器 —— 在 NAT 后面、没有公网端口、什么都不监听。
而它上面被人为开了一个小口，那口是它通向外面**唯一**的路径。

共用约定在 [dsh-ajar-seam](https://github.com/Kihara777/dsh-ajar-seam)。

| 仓库 | 一句话 |
|---|---|
| [dsh-ajar-seam](https://github.com/Kihara777/dsh-ajar-seam) | 接缝 —— 唯一不属于任何一侧的那一个 |
| [dsh-ajar-lodge](https://github.com/Kihara777/dsh-ajar-lodge) | 门口那间小屋 —— 中继 |
| **dsh-ajar-hatch** | 从里面看的那个小口 —— 主机 |
| [dsh-ajar-clicker](https://github.com/Kihara777/dsh-ajar-clicker) | 你手里那个东西 —— 客户端 |

## 它做什么

```
验签名          客户端的把手由它自己判 —— **它存着公钥**
服务 dsh 面板   它是那个 dsh 插件
管理凭据        绑定 · 启用 · 注销
```

## 它不做什么

```
✗ 不经过中继来验证    **它自己验,不听任何人的主张**
✗ 不替客户端保管钥匙
```

## 状态

**骨架期。** 旧的 `dsh-webauthn-host` 冻结不动，
迁过来的账记在 [seam 的 MIGRATION.md](https://github.com/Kihara777/dsh-ajar-seam/blob/main/docs/MIGRATION.md)。

## 许可

[![License: MITNC-1.1](https://img.shields.io/badge/License-MITNC--1.1-red.svg)](https://github.com/the-shop/mitnc/blob/v1.1/LICENSE)

[MITNC-1.1](LICENSE)（MIT + No Capture License）
