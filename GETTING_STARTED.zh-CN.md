# 快速开始

[English](GETTING_STARTED.md) | **简体中文**

本指南介绍如何构建 `veryLink`、在本地跑通一条端到端加密会话，以及验证 `@verylink/web`、Swift 和 Android SDK。

## 环境要求

- **C11 核心与守护进程**：CMake 3.16+、Ninja（或 Make）、支持 C11 的 Clang/GCC、Python 3（用于网关与集成测试）。
- **Apple SDK**：Swift 5.9+（macOS 14+ / iOS 17+）。
- **浏览器 / Node.js SDK**：Node.js 18+（零外部 npm 依赖）。
- **Android SDK**：Android NDK（通过 `ANDROID_NDK_HOME` 指定）。

## 1. 编译与回归测试

```bash
git clone https://github.com/very-labs/veryLink.git
cd veryLink
cmake -S . -B build -G Ninja -DVLINK_BUILD_TESTS=ON
cmake --build build
./build/vlink_unit
ctest --test-dir build --output-on-failure
```

这会编译 `libvlink_core`、全部 18 个解耦的 C11 静态模块库以及 `vlink-ctrl`、`vlink-mesh`、`vlink_demo`，并运行完整 CTest 套件。

如需同时编译 `vlinkd`、`vlink-relay` 与 `vlink-access`，请显式开启网关/中继开关：

```bash
cmake -S . -B build -G Ninja -DVLINK_BUILD_TESTS=ON \
  -DVLINK_BUILD_NAMED=ON -DVLINK_BUILD_SERVICE=ON \
  -DVLINK_BUILD_DIRECTORY=ON -DVLINK_BUILD_VLINKD=ON
cmake --build build
```

## 2. 体验本地端到端加密会话（`vlink_demo`）

在终端 1 启动服务端（支持仅回显，或暴露本地 HTTP 服务）：

```bash
./build/vlink_demo serve --port 24800 --identity /tmp/vlink-serve --name demo-srv
```

启动后会打印一次性配对文本（`PAIRTEXT ...`）。在终端 2 用该文本加入会话：

```bash
./build/vlink_demo join "<PAIRTEXT>" --host 127.0.0.1 --echo 5
```

在同一条加密会话上测试多路复用大流量传输（例如 10 MB）：

```bash
./build/vlink_demo join "<PAIRTEXT>" --host 127.0.0.1 --bench 10485760
```

将本地 TCP 端口转发到服务端发布的命名服务（`--service web=127.0.0.1:8080`）：

```bash
# 终端 1
./build/vlink_demo serve --port 24800 --identity /tmp/vlink-serve --service web=127.0.0.1:8080

# 终端 2
./build/vlink_demo join "<PAIRTEXT>" --host 127.0.0.1 --listen 127.0.0.1:18080=web
curl http://127.0.0.1:18080/
```

## 3. 核心 C11 集成模型

`veryLink` 采用单持有线程、调用方驱动的事件循环（`libvlink_core` 内部无隐藏线程）：

- 所有回调均仅在 `vlink_poll()` 内触发。
- 时钟与随机源均支持注入（`vlink_now_fn`、`vlink_rng_fn`），便于确定性单元测试与仿真。
- 公开头文件位于 `include/vlink/`（核心 SDK）和 `modules/<name>/include/`（独立可选模块）。
- 请勿在回调内关闭节点或递归调用 `vlink_poll()`。

## 4. 浏览器 / Node.js SDK（`@verylink/web`）

运行零依赖密码学、Noise XXpsk3 与 Service Worker 桥接测试：

```bash
node bindings/web/test.mjs
```

最小会话示例：

```js
import { VeryLinkWebSession } from './bindings/web/verylink-web.mjs';

const session = new VeryLinkWebSession({
  carrier,               // WebSocketCarrier 或 WebRtcDataChannelCarrier
  initiator: true,
  staticPriv,            // 32 字节 X25519 私钥
  psk,                   // 32 字节预共享密钥
  expectedPeerPubHex,    // 钉死的对端静态公钥（hex）
});

session.onMessage(({ lane, msgType, payload }) => {
  // 处理解密后的消息
});

await session.connect();
```

## 5. Apple SDK（SwiftPM）

运行单元测试或构建 iOS Simulator 目标：

```bash
swift test
xcodebuild -scheme VeryLink -destination 'generic/platform=iOS Simulator' CODE_SIGN_ALLOWED=NO build
xcodebuild -scheme VeryPass -destination 'generic/platform=iOS Simulator' CODE_SIGN_ALLOWED=NO build
```

`Package.swift` 导出产品：
- `VeryLink`：核心会话、三车道通道、`NetworkObserver`、后台保活与扩展。
- `VeryPass`：无 UI 身份保管库、ACL/管理客户端、本地 QoS 转发器、`startBest` 与 `startDualPath`。

## 6. Android SDK（JNI / Kotlin）

```bash
export ANDROID_NDK_HOME=/path/to/android-ndk
./bindings/android/build-aar.sh
```

## 下一步

- 查看典型拓扑与模块对照：[USE_CASES.zh-CN.md](USE_CASES.zh-CN.md)。
- 查看许可与第三方声明：[LICENSE](LICENSE) 与 [NOTICE](NOTICE)。
