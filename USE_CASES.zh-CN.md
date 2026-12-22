# 典型使用场景与拓扑

[English](USE_CASES.md) | **简体中文**

`veryLink` 面向需要在**不抢系统 VPN 槽位、不依赖 TUN 虚拟网卡、无需 root 权限**的前提下，获得加密、低时延、多路径连接能力的应用场景。

---

## 1. 与 VPN 友好共存的私有服务网关（移动端/桌面端 → 家庭或边缘服务器）

在单一认证入口（`vlinkd`）后暴露多个内网 HTTP/TCP 服务，支持按「设备 × 服务」粒度的 ACL 与可选的自建 TCP 热备中继池（`vlink-relay`）。

```text
移动端 / 桌面端 App（VeryLink / VeryPass）
  ├─ 局域网 / IPv6 直连（优先）
  └─ vlink-relay（盲转密文热备池）
        └─▶ vlinkd（ACL、TTL 访客、SHORTCODE/CLAIM_CODE、SIGUSR1 VLDRAIN）
              ├─▶ 内网 HTTP 服务 A
              └─▶ 内网 TCP 服务 B
```

**优势：**
- 与现有系统 VPN 或代理非常友好地共存。
- 数据面密钥日常免生物识别静默重连；管理与 ACL 根钥隔离在硬件生物识别之后。
- 滚动升级使用 `SO_REUSEPORT` + `SIGUSR1` `VLDRAIN` + 客户端 `Make-Before-Break`，不中断在途连接。

---

## 2. 双端口 QoS：交互与批量流量并发不阻塞

在**同一条加密会话**上并行承载低时延 API 请求与大体积后台下载，消除队头阻塞：

- **高优回环端口**（`weight = 4`）：API 请求、播放列表、交互指令。
- **批量回环端口**（`weight = 1`，并发受限）：大文件下载、预加载、缩略图。
- **动态 BDP 与 DRR**：单流流控在 RTT 门控下自 `64 KiB` 动态扩至 `2 MiB`（单连接硬上限 `16 MiB`），`CHAN_ABORT` 可在 1 RTT 内取消过期请求。

---

## 3. 低时延实时控制、遥测与媒体

在单个会话内组合三类语义车道：
- **`Lane C`（控制）**：可靠有序的 RPC、配对与扩展信令（`vlink_ext`）。
- **`Lane R / T`（实时/遥测）**：不可靠数据报，`3×` 调度权重、`coalesceKey` 丢旧保新、`ttlMS` 过期丢弃。
- **`vlink_media_strategy`（可选 Layer 3）**：GOP 感知视频调度，保护 SPS/PPS 参数集、拥塞时丢弃过期 P/B 帧并限频发送 PLI 请求。
- **`vlink_sync`（可选 Layer 3）**：13 字节 `HAS_ACK` 64 位包级投递通知、RFC 3550 抖动与时钟偏移估算，以及单调 `event_id` 重放环用于 Wi-Fi ↔ 蜂窝无感续传。

---

## 4. 联邦用户态组网与 SOCKS5（零 TUN）

使用纯用户态 `vlink-ctrl` + `vlink-mesh` 连接多站点与开发机，无需安装内核驱动或修改系统路由表：

- 确定性 `100.64.x.y` CGNAT 虚拟 IP 与 `*.vlink` 命名（`vlink_mesh_ctrl`，带单调 `upsert_gen` 防回放的 MAC 鉴权节点表）。
- 本地回环 RFC 1928 SOCKS5 代理（`vlink_mesh_socks`），含严格 IPv4/IPv6 SSRF 防护与 DNS 解析后二次校验。
- 可选的白名单 UDP 转发桥（`vlink-mesh --udp-allow ... --udp-bridge ...`），基于每流已连接回环 socket（`vlink_udp_fwd`）。

---

## 5. 浏览器免客户端零信任访问（`@verylink/web`）

零 npm 依赖，直接在浏览器与 Node.js 中运行端到端 `Noise_XXpsk3`：

- **`WebSocketCarrier`**：通过标准 `wss://` 穿透企业防火墙/CDN，无需 TURN 或 UDP。
- **`WebRtcDataChannelCarrier`**：通过 `0x93` 信令建立浏览器 P2P 数据通道。
- **`VeryLinkFetchBridge`（`verylink-sw.mjs`）**：具备 CSRF 来源/模式校验、流式请求体限长与路径归一化的 Service Worker 拦截桥。

---

## 6. 同机跨权限 IPC

使用 `vlink_local_ipc`（Unix 域套接字 / Windows 命名管道，支持 AppContainer/LPAC 与静态 CRT `/MT` 构建）在宿主守护进程、辅助工具与沙箱插件之间建立内核态鉴权通道，支持对端镜像路径校验与无锁 SPSC 共享内存环。

---

## 7. 多路径绑定与无感容灾

通过 `vlink_multipath` 与 Swift `startDualPath(...)` 将局域网/IPv6 直连与备用中继路径组合起来：

| 模式 | 行为 | 适用场景 |
|---|---|---|
| `MAIN_BACKUP` | 择优选择最低 RTT 的健康层级，带按路径滞回防抖 | 最低流量成本、移动切网热备 |
| `REDUNDANT` | 双路冗余发送 + 256 包滑窗去重 | 关键控制 / 语音 / 输入数据报 |
| `ECF_STREAM` | 丢包感知的预计完成时间调度 | 异构链路大文件聚合传输 |

---

## 8. 智能硬件与本地设备 Companion App

凭借 `low_memory_profile`（`< 2 MB` RSS 预算）、纯 ISO C11 可选模块与 `vlink_shortcode` 一次性 6 位数字/Base32 短码配对，`veryLink` 非常适合嵌入式设备、本地网关及不便安装系统 VPN 描述文件的移动端配套应用。
