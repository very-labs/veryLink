# veryLink

[English](README.md) | **简体中文** | [文档站](https://very-labs.github.io/veryLink-docs/) | [very-labs/veryLink](https://github.com/very-labs/veryLink)

> **一条加密会话，三类语义车道，可插拔底层承载，零系统 VPN 冲突。**

`veryLink` 是一个轻量级、纯用户态的 C11 传输与接入 SDK，并提供 Apple（Swift）、C++、Android（JNI/Kotlin）以及浏览器/Node.js（`@verylink/web`）原生绑定。它可以嵌入到客户端与服务端应用中，在同机 IPC、局域网、近场链路、直连 IPv6/UDP、自建中继与联邦用户态组网之间提供端到端加密、多路径、感知 QoS 的连接能力 —— **无需系统 VPN 槽位、无需 TUN 虚拟网卡、无需 root 权限**。

---

## 核心特性

- **零系统 VPN 冲突与极低内存占用**：完全运行在用户态，可与现有系统代理或 VPN 稳定共存；内置 `low_memory_profile`（`< 2 MB` RSS 预算），适合受限沙箱进程。
- **端到端认证加密**：基于 `Noise_XXpsk3_25519_ChaChaPoly_BLAKE2b`（Monocypher），支持公钥钉死、二维码 / SAS / 160-bit 组令牌配对、6 位数字 / Crockford Base32 一次性短码配对（`vlink_shortcode`，限次防爆破即焚）以及前向兼容的 `VLCAPS` 能力协商。
- **单会话三类语义车道**：
  - **`Lane C`（控制车道）**：可靠有序的控制消息与 RPC，内置可扩展的上层协议注册表（`vlink_ext`）。
  - **`Lane R / T`（实时/遥测车道）**：不可靠低时延数据报（`3×` 调度权重、`coalesceKey` 丢旧保新、`ttlMS` 过期丢弃），适用于语音、指针输入、遥测以及受白名单约束的 UDP 端口转发（`vlink_udp_fwd`）。
  - **`vlink_stream`（多路复用流）**：`varint` 寻址的字节流（`64+` 并发槽位）、类 QUIC 的 RTT 门控动态 BDP 扩窗（`64 KiB → 2 MiB`，单连接硬上限 `16 MiB`）、双向 DRR 权重调度（`CHAN_PRIO` `1..8`）与秒级取消（`CHAN_ABORT`）。
- **拥塞控制与多路径绑定**：
  - 默认启用模块化 **BBRv2**（`vlink_bbr`）作为 UDP 拥塞控制算法（可通过 `VLINK_CC_MODE=sscp` 回退至 `SSCP`），配合按轮次丢包统计与归一化 Pacing。
  - 三模式**多路径调度器**（`vlink_multipath`）：`MAIN_BACKUP`（层级感知热备与滞回防抖）、`REDUNDANT`（双路冗余发送 + 256 包滑窗去重）以及丢包感知的 `ECF_STREAM` 聚合。
- **快连首达与动态路径晋升**：分层竞速（`vlink_path_race`）先连最快可达路径，随后通过 `Make-Before-Break` 无感晋升至更优层级（`LAN / USB → 直连 IPv6 / 打洞 → 主中继 → 备用批量中继`）。
- **分级双钥鉴权与零停机热替换**：
  - 将 **Level 1 数据钥**（硬件 Keychain/Keystore，日常建连与切网零生物识别打扰）与 **Level 3 管理员根钥**（严格生物识别门禁，仅用于 ACL 与设备管理）物理隔离，同时支持 `guest`（带 TTL）与 `operator` 角色。
  - 服务端 `SO_REUSEPORT` + SQLite WAL + `SIGUSR1` `VLDRAIN` 配合客户端 `Make-Before-Break` 双向排空，实现滚动升级且不断开在途连接。
- **可插拔承载与解耦策略**：
  - Layer 1 `vlink_carrier_ops` 统一抽象局域网 TCP、USB、近场 AWDL/BLE 原语、自建纯 TCP `vlink-relay`（支持热备池与半开连接 DoS 隔离）以及外部隧道。
  - Layer 3 `vlink_media_strategy` 提供独立的 GOP 感知半可靠视频调度器（不丢 SPS/PPS 头、拥塞时优先丢弃过期 P/B 帧、限频发送 PLI 请求），零膨胀侵入 `libvlink_core`。

---

## 实际应用场景

按核心价值与重要性排序：

1. **轻便、丝滑、灵活的网络访问能力（与 VPN 友好共存）**：纯用户态运行，与现有系统 VPN/代理非常友好地共存；内置 Wi-Fi ↔ 5G 无感切换、双端口 QoS 调度与动态 BDP 流控，接入零负担。
2. **`vlinkd` 按服务名对外 + `VeryPass` 精细化自管理**：`vlinkd` 将家中或内网服务按服务名安全发布到外网，支持「设备 × 服务」粒度 ACL 与带 TTL 的访客权限。`VeryPass` 提供扫码与短码（`SHORTCODE`/`CLAIM_CODE`）配对，并将免打扰的日常 `Data Key` 与生物识别门禁的 `Admin Root Key` 物理隔离。
3. **盲转热备中继与打洞模块协同（`vlink-relay` + `vlink_relay_punch`）**：`vlink-relay` 是纯 TCP 盲转密文热备中继，支持多路由维护与 `SIGHUP` 零丢包热重载；UDP/IPv6 会合与打洞协调能力由独立模块 `vlink_relay_punch` 与 `vlink_demo rv` 提供。在保持标准协议良好兼容性（TCP/IPv6/`wss://`）的同时，可通过 `vlink_ext` 承载自定义私有协议。
4. **同机 IPC 与近场能力支持（`vlink_local_ipc` + 近场原语）**：提供内核态鉴权的本地 IPC（UDS / Windows 命名管道、无锁 SPSC 共享内存环）与近场链路原语（AWDL/BLE），兼顾受限沙箱进程与 `< 2 MB` RSS 的低内存场景。
5. **支持上层各类应用与自定义扩展能力**：可灵活承载各类上层业务（HTTP/TCP 转发、白名单 UDP 桥接、实时控制/语音、状态与文件同步、移动端串流及免客户端浏览器应用）；无需改动 `libvlink_core`，即可通过 `vlink_ext`（配合 `VLCAPS` 能力协商）注册自定义私有协议、通过 `vlink_carrier_ops` 接入自定义承载，或按场景插拔调度策略（如 `vlink_media_strategy`、`vlink_sync`）。

---

## 架构总览

```text
┌────────────────────────────────────────────────────────────────────────────┐
│ Layer 4: 上层应用（流媒体、实时控制、用户态组网、Web 端到端、状态同步）     │
└────────────────────────────────────┬───────────────────────────────────────┘
┌────────────────────────────────────▼───────────────────────────────────────┐
│ Layer 3: 可插拔扩展模块（18 个独立零 OS 泄漏 C11 静态库）                   │
│  vlink_bbr · vlink_carrier · vlink_cookie · vlink_ext · vlink_handoff      │
│  vlink_lan_group · vlink_local_ipc (/MT) · vlink_media · vlink_mesh_ctrl   │
│  vlink_mesh_socks · vlink_multipath · vlink_path_race · vlink_phys_if      │
│  vlink_relay · vlink_rt_input · vlink_shortcode · vlink_sync · vlink_udp_fwd│
└────────────────────────────────────┬───────────────────────────────────────┘
┌────────────────────────────────────▼───────────────────────────────────────┐
│ Layer 2: 精简传输核心（libvlink_core，C11，冻结 ABI）                       │
│  Noise XXpsk3 · VLCAPS · Lane C/R/Stream · BDP & DRR QoS · low_memory      │
│  VLDRAIN / Make-Before-Break · BBRv2/SSCP · vlinkd ACL & VLH1/VLH2         │
└────────────────────────────────────┬───────────────────────────────────────┘
                    统一承载插件边界（vlink_carrier_ops）
┌──────────────────┬──────────────────┬──────────────────┬───────────────────┐
│ 同机 / 近场       │ 直连 / 自建中继   │ 浏览器 / Web      │ 外部隧道           │
│ UDS / NamedPipe  │ IPv6 / Cookie    │ WebSocket (wss)  │ 反向 TLS           │
│ SPSC SHM · USB   │ vlink-relay (*)  │ WebRTC DataChan  │ 用户态 Overlay     │
│ AWDL / BLE       │ SIGHUP 热加载    │ ServiceWorker SW │ TCP / UDP 桥接     │
└──────────────────┴──────────────────┴──────────────────┴───────────────────┘
```

---

## 典型使用场景

完整拓扑图与模块对照见 [USE_CASES.zh-CN.md](USE_CASES.zh-CN.md)：

1. **高低优双端口 QoS 转发**：通过独立的高优本地回环端口（`weight = 4`）承载低时延请求，同时以并发受限的批量端口（`weight = 1`）承载后台传输，避免弱网环境下大流量阻塞交互请求。
2. **低时延事件与数据报传输**：结合 `Lane C` 可靠有序消息与 `Lane R` 不可靠数据报（`vlink_rt_input` 老化队列、断流复位与停止对齐），并可搭配近场 AWDL/BLE 离线承载。
3. **与 VPN 友好共存的私有服务网关**：`vlinkd` 在单一认证入口后托管多个内部 HTTP/TCP 服务，支持按「设备 × 服务」粒度的 ACL、带 TTL 的访客权限、最小信息泄露（统一 `DENIED`/静默丢弃）及 `SIGUSR1` `VLDRAIN` 零停机热替换；`vlink-relay` 提供通配 `*` 热备池及 `SIGHUP` 无损路由热重载。
4. **控制面统一注册 → 数据面直连交接**：原生 SDK 服务端在 `vlinkd` 集中注册鉴权，获准客户端拿到短时签名的 `VLH1`（MAC）或 `VLH2`（EdDSA 离线验签）令牌后直接连接业务服务端。
5. **同机跨权限 IPC**：内核态鉴权的本地传输层（`vlink_local_ipc`：UDS / Windows 命名管道，支持 AppContainer/LPAC、静态 CRT `/MT` `vlink_local_ipc_mt`、对端镜像路径校验、无损断连轮询与无锁 SPSC 共享内存环）。
6. **联邦用户态组网与 SOCKS5**：`vlink_mesh_ctrl`（确定性 `100.64.x.y` CGNAT VIP、带单调 `upsert_gen` 防回放与会话公钥绑定的 MAC 鉴权节点表、`*.vlink` 命名）+ `vlink_mesh_socks`（RFC 1928 SOCKS5，含严格 IPv4/IPv6 SSRF 与 DNS 重绑定防护）+ 可执行的 `vlink-ctrl` / `vlink-mesh` 守护进程（支持白名单 `--udp-bridge`）。
7. **零信任浏览器与 WebRTC P2P 接入（`@verylink/web`）**：零依赖 ESM SDK（`bindings/web/`），在浏览器与 Node.js 中直接运行 `Noise_XXpsk3`，支持 `WebSocketCarrier`（`wss://`）、`WebRtcDataChannelCarrier`（经 `0x93` 信令协商 SDP）以及加固防 CSRF 的 Service Worker 拦截桥（`verylink-sw.mjs`）。
8. **实时 UDP 状态同步与断线续传（`vlink_sync`）**：纯扩展层 13 字节 `HAS_ACK` 64 位包级投递通知（`on_ack`/`on_loss` 支撑增量同步与非阻塞可靠无序 ARQ）、RFC 3550 抖动与时钟偏移估算、轮询 `UNRELIABLE_LATEST` 以及单调 `event_id` 重放环。
9. **多路径绑定与容灾切换**：利用 `vlink_multipath`（`MAIN_BACKUP`、`REDUNDANT`、`ECF_STREAM`）与 Swift `startDualPath(...)` 组合局域网/IPv6 直连、自建 `vlink-relay` 及备用承载。

---

## 仓库与模块结构

| 领域 | 路径 | 说明 |
|---|---|---|
| **传输核心** | `include/vlink/`, `src/core/`, `src/crypto/`, `src/identity/` | `libvlink_core`：Noise XXpsk3、SACK/RTO/Pacing、BBRv2/SSCP、FEC、DRR 多路复用、动态 BDP、`VLCAPS`、`VLDRAIN`、`low_memory_profile`、`vlink_shortcode` |
| **应用会话与核心设计** | [接入指南](modules/app_session/README.md) · [宿主驱动](modules/app_session/include/vlink_app_driver.h) · [重写验收](modules/app_session/VALIDATION.md) · [配置实测](modules/app_session/OPTIMIZATION.md) · [C 核心设计](wiki/C-Core-Redesign.zh-CN.md) | 用值句柄统一授权、背压、就绪和截止时间。加密连接与显式同 UID 本地 IPC 共用会话状态机，不混用身份证据。 |
| **网关/中继/组网守护进程** | `tools/{vlinkd,vlink_relay,vlink_ctrl,vlink_mesh,vlink_ctl,vlink_access}.c`, `tools/gateway/` | 多上行 ACL 网关（`roles_v2`、`SHORTCODE`/`CLAIM_CODE`、`SDK_HANDOFF`）、纯 TCP 热备中继（`SIGHUP` 热重载）、SQLite WAL 联邦控制面（`vlink-ctrl`）、多线程用户态 SOCKS5 与 UDP 桥接守护进程（`vlink-mesh`） |
| **解耦 C11 模块** | `modules/{bbr,carrier,cookie,ext,handoff,lan_group,local_ipc,media,mesh_ctrl,mesh_socks,multipath,path_race,phys_if,relay,rt_input,shortcode,sync,udp_fwd}/` | 18 个独立零 OS 泄漏静态库（`-Wall -Wextra -Werror -Wshadow`），覆盖拥塞控制、多路径绑定、同机 IPC、媒体策略、联邦组网/SOCKS5、UDP 转发与实时同步 |
| **浏览器 / Node.js SDK** | `bindings/web/` | 零依赖 `@verylink/web` ESM SDK（`Noise_XXpsk3`、`WebSocketCarrier`、`WebRtcDataChannelCarrier`、`VeryLinkFetchBridge` Service Worker） |
| **Apple SDK（SwiftPM）** | `Package.swift`, `bindings/swift/`, `bindings/VeryPassKit/`, `bindings/verypass/` | `VeryLink`（三车道通道、`NetworkObserver`、`Extensions`、后台保活）与无 UI 的 `VeryPass`（双钥身份管理、本地 QoS 转发器、`startBest` / `startDualPath`、`PathPromoter`、管理客户端） |
| **Android SDK（JNI/Kotlin）** | `bindings/android/` | JNI + Kotlin 绑定（`VeryLinkNode`、`VeryLinkLocalForwarder`、`AndroidNetworkObserver`、`AndroidKeyStoreIdentity`）及 NDK CMake 与 `build-aar.sh` |
| **C++ 绑定** | `bindings/cpp/` | 面向 C++ 宿主的头文件与转发封装（`verylink.hpp`、`forwarder.hpp`） |

---

## 快速开始与验证

分步示例（含 `vlink_demo` 本地加密回环演练）见 [GETTING_STARTED.zh-CN.md](GETTING_STARTED.zh-CN.md)。

### C11 核心、守护进程与回归测试（CMake + Ninja）
```bash
cmake -S . -B build -G Ninja -DVLINK_BUILD_TESTS=ON
cmake --build build
./build/vlink_unit
ctest --test-dir build --output-on-failure
```

### 浏览器 / Node.js SDK（`@verylink/web`）
```bash
node bindings/web/test.mjs
```

### Apple SDK（macOS 与 iOS Simulator）
```bash
swift test
xcodebuild -scheme VeryLink -destination 'generic/platform=iOS Simulator' CODE_SIGN_ALLOWED=NO build
xcodebuild -scheme VeryPass -destination 'generic/platform=iOS Simulator' CODE_SIGN_ALLOWED=NO build
```

### Android 原生库与 AAR 工具链
```bash
export ANDROID_NDK_HOME=/path/to/android-ndk
./bindings/android/build-aar.sh
```

---

## 安全说明

- **默认显式身份钉死**：C、Swift、Android 与 `@verylink/web` 默认拒绝未认证对端，除非调用方显式关闭校验。
- **纵深防护与边界收敛**：`vlink-mesh` 严格拦截 IPv4/IPv6 SSRF（回环、链路本地、云元数据地址、各类 IPv6 内嵌 IPv4 变形）并执行 DNS 解析后二次校验；`vlink-relay` 支持热备池隔离并在 `SIGHUP` 撤权后及时注销失效发布者。
- **最小权限密钥卫生**：数据面密钥与生物识别门禁的管理根钥在存储层严格分离，临时秘密与握手上下文使用后即刻擦除。

---

## 致谢与参考

### 引入与移植的代码
- **[Monocypher](third_party/monocypher/)**（`CC0-1.0` / `BSD-2-Clause`）：内嵌密码学原语库（X25519、ChaCha20-Poly1305、BLAKE2b）。
- **SSCP / SSCP-PROB**（`MIT`）：`src/core/cc.h`、`src/core/cc.c` 中的备用拥塞控制器移植自 SSCP。

### 标准与协议规范
- **Noise Protocol Framework**（`Noise_XXpsk3_25519_ChaChaPoly_BLAKE2b`）
- **IETF RFC**：`RFC 7693`（BLAKE2b）、`RFC 7748`（X25519）、`RFC 8439`（ChaCha20-Poly1305）、`RFC 9000` / `RFC 9002`（QUIC 传输与丢包恢复/PTO）、`RFC 8985`（RACK-TLP）、`RFC 8260`（SCTP I-DATA）、`RFC 9218`（HTTP 优先级）、`RFC 10069`（Multipath QUIC）、`RFC 1928`（SOCKS5）、`RFC 3550`（RTP 抖动估算）、`RFC 1982`（序号回绕算术）
- **BBRv2** 拥塞控制模型（`src/path/bbr.c` 独立 ISO C11 实现）

### 设计参考（仅借鉴思路，未复制源码）
- **前身设计**：`peerlink`（身份、Noise XXpsk3 配对、SAS 承诺-揭示）与 `home-link`（路径评分、Make-Before-Break）
- **开源项目**：[Valve GameNetworkingSockets](https://github.com/ValveSoftware/GameNetworkingSockets)（车道调度）、[Yamux](https://github.com/hashicorp/yamux) 与 [MsQuic](https://github.com/microsoft/msquic)（流控与优先级）、[iroh](https://github.com/n0-computer/iroh) / [Tailscale](https://github.com/tailscale/tailscale) / [ZeroTier](https://github.com/zerotier/ZeroTierOne) / [libp2p](https://github.com/libp2p)（中继/直连升级与分层模块化）、[OpenUU](https://github.com/onekb/OpenUU)（Fake-IP 检测、并发 STUN 竞速、中继先连后台升直连、阶梯码率爬坡），以及 [Syncthing](https://github.com/syncthing/syncthing) / [LocalSend](https://github.com/localsend/localsend) / [KDE Connect](https://invent.kde.org/network/kdeconnect-kde) / [RustDesk](https://github.com/rustdesk/rustdesk)。

---

## 开源协议

本项目基于 **[Apache License 2.0（`Apache-2.0`）](LICENSE)** 开源。你可在保留 [LICENSE](LICENSE) 与 [NOTICE](NOTICE) 的前提下，自由用于个人、开源及商业用途（含修改与闭源集成）。

第三方组件及移植代码声明（含 Monocypher，CC0-1.0 / BSD-2-Clause；SSCP-PROB，MIT）见 [NOTICE](NOTICE)。
