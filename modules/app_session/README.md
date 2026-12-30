# Application Session v1

一个服务占用一条专用连接。新接入推荐用[宿主驱动](include/vlink_app_driver.h)：宿主管理时间和就绪，业务只持有值句柄和连接代次。单会话入口共用同一个状态机。加密连接和直接本地 IPC **不共用身份、线格式或安全等级**，没有自动降级。此次改动不改变 v1 线格式；既有非专用连接、carrier、Web 和 IPC 整帧协议无需迁移。

| 场景 | 目标 / 入口 | 身份证据 | 可靠单条上限 |
|---|---|---|---:|
| UDP、TCP、加密 UDS 或自定义可靠流 | `verylink::app_session` / `vlink_app_dial`、`vlink_app_bind_core` | 已配对且握手确认的设备 ID | 65,535 B |
| 主机内低权限服务，显式不加密 | `verylink::app_ipc` / `vlink_app_bind_ipc` | 内核核验的同一有效 UID | 1 MiB |
| 可信本地进程，独立预配两块共享内存 | `verylink::app_ipc` / `vlink_app_bind_ipc_shm` | 同上，另核对两个映射的方向和标识 | 两个环中较小容量减 6，且不超过 1 MiB |

实际取两端发送/接收预算与上述上限的最小值。默认接收上限 65,535 B，因此即使直接 IPC 也要显式提高两端预算才能发送 64 KiB。直接后端限 macOS/Linux；其他平台返回 `VLINK_E_UNSUPPORTED`，不把 Windows 管道 PID 当作 SID。原命名管道 API 不变。**任何加密、身份或权限失败都不会自动降级到直接本地连接。**

## 试运行

在仓库根执行（macOS/Linux，无需开放网络端口）：

```sh
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release -DVLINK_BUILD_TESTS=ON
cmake --build build
ctest --test-dir build -R '^app_' --output-on-failure
cmake --install build --prefix "$PWD/build/sdk"
cmake -S modules/app_session/example -B build/example -G Ninja -DCMAKE_PREFIX_PATH="$PWD/build/sdk"
cmake --build build/example
build/example/session_echo           # 加密 UDS，一次性配对，校验双方设备 ID
build/example/session_echo --local   # 单独选择同 UID 的直接 UDS
```

[示例](example/echo.c)用一个线程、一组 `poll` 等待条件和同一段业务代码交换 `hello` 并排空。加密模式使用临时身份目录，不打印配对内容。生产应用应从受信注册流程取得固定设备 ID。

`VLINK_BUILD_APP_SESSION` 默认打开，可设为 `OFF`。带节点的裁剪构建导出 `verylink::app_session`，含驱动；完整版额外导出 `verylink::local_ipc` 和 `verylink::app_ipc`。后者传递所需依赖，只需链接一个目标。直接 IPC 的静态消费者不调用网络接口时，不会因驱动而拉入网络对象。公共头：[驱动](include/vlink_app_driver.h)、[单会话和绑定](include/vlink_app_session.h)、[直接 IPC](include/vlink_app_ipc.h)。

## 用值句柄接入宿主事件循环

1. `vlink_app_driver_create(capacity, pump_ms, &d)` 分配固定的 1–4096 个槽位。用下文任一 `dial/bind` 入口构造 `s`；在节点回调外调用 `vlink_app_driver_adopt(d, &s, &h)`。成功后 `s` 置空，失败时仍由调用者负责。不要保存裸指针别名，也不要让两个线程同时访问驱动和它的节点。
2. 对每个句柄查询 `vlink_app_driver_get_wait`，把借用的描述符和节点的 `vlink_node_watches` 合并做**水平触发**等待，超时取 `vlink_app_driver_timeout_ms`、各 `vlink_next_timeout_ms` 和业务定时器的最小非负值。`-1` 表示该来源没有定时器，`0` 表示立即处理。宿主时间必须单调且使用同一毫秒时基。
3. 先 `vlink_poll(node, 0)`，再 `vlink_app_driver_notify(d, h)` 通知关联句柄。直接 IPC 在描述符就绪、错误或挂断时通知；环唤醒和外部权限变更也应通知，明确撤权直接 `revoke`。同一轮多个通知只排一次。同一驱动的策略回调内禁止再入，包括移除其他句柄或销毁驱动。
4. `vlink_app_driver_step(d, now_ms, quota, &stepped)` 至多扫描一圈，每个就绪或到期的会话至多推进一轮，总数不超过 `quota`。未处理的工作保留到下一次，预算用完后从下个槽继续。单个后端失败不会中断其他会话；用 `next_event` 取到 `WOULD_BLOCK`，遇 `STATE_CHANGED` 重新读 `get_status` 和 `last_result`。即使 `stepped == 0` 也可能有父节点关闭事件。
5. 用事件的 `handle` 和 `generation` 调用 `vlink_app_driver_send/recv`、`send_latest/recv_latest` 或 `drain`。操作后重新获取等待条件。`OFFLINE` 时用旧代次和同设备新连接调用 `vlink_app_driver_rebind_core`，协商成功才递增代次。`close/revoke` 作用于整个对象，保留最终状态；`remove` 释放单个槽和预算，`destroy` 释放其余槽。驱动销毁后不可再使用其指针。

| 等待标志 | 处理方式 |
|---|---|
| `WAIT_READ` / `WAIT_WRITE` | 只在所列方向等待，不自行读写或关闭 fd。取走一条直接 UDS 消息后重新查询；若同时有 `WAIT_RUN`，先推进，不要只等 fd。本地入队本身不代表对端有数据。 |
| `WAIT_NODE` | 驱动不持有也不轮询节点。宿主保留句柄到节点的映射，新连接重绑后同步更新。 |
| `WAIT_PUMP` | 环数据不会触发 UDS 可读。非零 `pump_ms` 提供定时复查；为 0 时必须有显式唤醒，并在登记唤醒后复查，避免错失通知。 |
| `WAIT_WAKE` | 另外监听[预配的通知描述符](#共享环事件唤醒)可读，控制连接仍按 `WAIT_READ` / `WAIT_WRITE` 监听。任一描述符就绪或出错都通知同一个句柄。此模式不使用 `pump_ms`。 |
| `WAIT_RUN` / `WAIT_EVENT` | 已有工作或待取事件，不要睡眠。`deadline_ms` 另给出绝对截止，0 表示无计时器。 |

以上标志均带 `VLINK_APP_` 前缀。驱动表按配置容量一次分配。查询超时、推进和取事件只扫描到最后一个仍被占用的槽，中间连续的可复用空槽整段跳过，不搬动句柄。满槽或交错占用时最坏开销仍与配置容量成正比。确认终态后及时 `remove`，仅 `close` 不释放槽位。`step` 配额限制的是双工轮次，不是传输字节、节点内部工作量或策略回调的运行时间。若只用一个会话，也可以不接管，直接使用下文单会话入口。

**句柄不是权限。** `instance + slot + version` 标识驱动内的对象，旧槽或跨实例操作返回 `NOT_FOUND`，版本号耗尽的槽退役。连接代次另算，旧代数据操作返回 `REJECTED`。不序列化句柄，不把它当成跨进程凭据。父节点关闭先失效其专用绑定；驱动仍可查询 `CLOSED`，直至移除。

## 绑定与授权

```c
#include <vlink_app_session.h>
#include <string.h>

static uint32_t allow(void *ctx, const vlink_app_peer_view *peer,
                      const char *service, uint32_t requested) {
    const char *pin = ctx; /* 受信、仍有效的设备注册信息 */
    if (!pin || peer->evidence != VLINK_APP_DEVICE_PIN || !peer->device_id ||
        strcmp(pin, peer->device_id) || strcmp(service, "editor/input")) return 0;
    return requested & (VLINK_APP_MESSAGE | VLINK_APP_LATEST);
}

vlink_result bind_editor(vlink_session *dedicated, char *pin, vlink_app_session **out) {
    vlink_app_options opt = VLINK_APP_OPTIONS_INIT;
    opt.service = "editor/input";
    opt.allow = allow;
    opt.policy_ctx = pin;
    opt.optional_features = VLINK_APP_LATEST;
    return vlink_app_bind_core(dedicated, &opt, out);
}
```

- 主动连接可用 `vlink_app_dial`：已配对设备 ID 和 `dial.pairing_text` 必须二选一。对新拨号在首次 `poll` 前绑定；被动端可在 accept 回调内绑定。若必须推迟绑定，先开启消息模式并按核心契约保护句柄。加密 UDS 用 `vlink_carrier_open`、`vlink_carrier_accept_fd/dial_fd`，成功后关闭原描述符，绝不再从该流读写直接 IPC 帧。
- `bind_core` 成功会固定句柄并独占应用收发；`bind_ipc` 成功会接管整个新连接。绑定失败由调用者负责清理。已被应用会话、托管 `vlink_link`、活动流、转发监听或传输任务占用的连接不能再次接管。绑定后，已有信道视图也不能继续读写；裸接口按各自惯例返回 `busy`、`WOULD_BLOCK` 或零字节。路径维护和底层断开信号仍可用。应用正常退出应走 `drain` 而不是直接断开。`retain` 不能延长父节点寿命。
- `service` 复制到会话，区分大小写，限 1–127 个 ASCII 字母、数字或 `._-/`，不是目录路径。策略上下文和可选预算池由宿主保留到销毁。**没有授权回调即拒绝**。回调在授权、每次推进和访问应用数据前同步运行，必须快速、不可重入。证据视图只在回调中有效；同 UID 不等于同一应用，PID 仅供诊断。高权限操作还须在业务层做逐操作授权和过期检查。
- `MESSAGE` 必需。`backend_features` 仅表示当前后端支持，`allowed_features` 是策略允许的请求子集，`peer_features` 是对端声明；只有 `READY` 时的 `features` 才是可用交集。任一端缺失必需能力即拒绝；策略扩大不在原代次自动升级，撤回已协商能力会关闭会话。`LATEST` 只在加密核心上可选，1–1,100 B、可丢失，非零键合并待发更新，TTL 只限制排队；不支持时不模拟成可靠 FIFO。

## 单会话入口、背压与生命周期

1. 单一宿主线程管理同一会话及预算池。网络先 `vlink_poll(node, timeout)`，回调外再 `vlink_app_step(s, monotonic_ms, quota)`；直接 IPC 只需 `step`。时间不得倒退，配额至少为 1，每轮各尝试一次收发。`OK` 包含空闲。默认从第一次 `step` 起给授权 10 秒，可传绝对单调截止时间；网络拨号若允许更久，也要调整此期限。不要在回调中递归轮询或销毁父节点。
2. `vlink_app_next_event` 返回合并提示，不是完整历史。读到 `WOULD_BLOCK`，以 `VLINK_APP_STATUS_INIT` 初始化状态结构并重新查询。只有 `READY` 接受新发送；写入和读取都传当前 `generation`。状态与事件不携带业务数据，重绑会清除旧提示。一次只缓存一条完整可靠消息，取走后继续 `step` 才能获得下一条。
3. `send` 要么复制整条，要么不消费输入。默认应用发送队列 256 KiB（含逐条元数据）、64 条；`WOULD_BLOCK` 表示稍后重试，超出协商单条上限则是参数错误。`queued_bytes` 不含已经交给传输的字节。可共享 `vlink_app_budget pool = {limit, 0}`，绑定时按最坏应用层占用预留、销毁时归还；不包含分配器开销、核心、内核缓冲或宿主映射。`recv` 的 `BUFFER_TOO_SMALL` 返回所需长度，保留原消息；成功且长度 0 表示空消息，不是 EOF。
4. 同一加密连接挂载可靠流、验证路径再切换，业务代次不变。已就绪网络连接意外断开进入 `OFFLINE`，未发队列和授权立即失效。用已重新建立的同设备 `OPEN` 专用连接调用 `vlink_app_rebind_core`，重新授权成功才增加代次。新的独立对象从代次 1 开始，不能仅靠代次跨对象标识请求。不会自动重拨或重放；非幂等业务须自行处理请求 ID、去重和交付结果未知。
5. `drain` 以绝对截止时间停止新发送，双方仍须推进并消费已有消息。双方交换 `END` 后才结束，核心还会等待控制流确认和输出排空。不保证最新值送达、业务执行或落盘。`revoke`、忘记配对和父节点销毁令专用绑定立即失效；已交给传输或写入共享环的数据不能收回。`close` 幂等，最后 `destroy` 一次。关闭、拒绝或超时的对象不能重绑。

### 缓冲归属

- 应用发送队列按整条准入，部分写期间队首地址不变。已交给传输的等长小帧可复用，每会话最多留 4 个，每个载荷不超过 256 B，缓存连同帧头合计不超过 320 B。不预分配；入队时等长就取用，否则在分配前清空缓存。缓存加排队帧仍受原字节和帧数上限约束，不扣减可用的入队额度。关闭、撤权和离线都清空。
- 专用加密会话在节点拆帧后直接暂存到已计费的接收槽；策略和类型检查通过后才可取，短读仍持有该槽。直接 IPC 的半帧也在同一槽内累积。未取走时不继续从流中拆新应用帧。延迟绑定前已经到达的普通消息先按序移交；普通非专用连接保留原有 16 槽队列。
- 每条加密连接仍有传输重组窗口和拆帧窗口，这些不是第二个应用队列。应用预算不包含驱动表、内核、传输引擎、分配器额外开销或宿主提供的共享映射。`queued_bytes` 是尚未交给传输的应用队列账目，不是 RSS。

驱动接管的普通 UDS 在握手后可以一次读入帧头和载荷。若同一次读取带回后续字节，它们留在同一接收槽，**每轮仍只拆一条**。短缓冲不会触发下一轮读取。成功取走后，驱动通过 `WAIT_RUN` 安排处理剩余字节；若仍缺数据则恢复等待 `WAIT_READ`。未接管的单会话入口继续精确读取，不会提前取走下一条的套接字数据。

## 直接 IPC 与调优

新旧 C 版的行为回放、内存、分配和尾延迟见[本次重写验收](VALIDATION.md)。选环容量、推进配额和套接字缓冲时，见[配置实测与优化路线](OPTIMIZATION.md)。设计与尚未实施的部分见[C 核心分区重写](../../wiki/C-Core-Redesign.zh-CN.md)。

- 先用 `vlink_ipc_accept/connect` 取得内核核验的新连接。可在两端各调用一次 `vlink_ipc_configure`。`SYSTEM` 保留系统缓冲，单次读写量级 64 KiB；`INTERACTIVE` 保留系统缓冲、4 KiB；`MIXED` 请求双向各 128 KiB、16 KiB；`BULK` 请求双向各 128 KiB、64 KiB。请求是建议值，读取 `send_bytes/receive_bytes` 确认内核实际设置。未配置时为系统默认。配置不会修改全局设置。
- `vlink_app_ipc_interest` 提供只用于就绪监听的借用 fd 及读写提示。每次推进、入队、取走消息或开始排空后刷新。使用水平触发，保留超时定时器。`vlink_app_step` 只做增量非阻塞操作，半帧在下轮继续；收到超长帧或 EOF 则关闭。写系统调用分段**不改变**应用消息边界，也不会让别的消息插入半帧。
- 旧式独立 [outbox](../local_ipc/include/vlink_ipc_outbox.h) 提供 `vlink_ipc_outbox_enqueue_chunks`，整批预检并入队，片间可以调度控制消息。每片都是单独的普通 bulk 帧，传输 ID 只作本地取消键，不在传输中自动重组。旧式整帧 API 在发生部分写后失败仍要求重连，不是新会话的非阻塞接口。不要把 outbox 绑定到已由应用会话接管的连接。
- 共享内存只适用于**相互信任**的本地进程。宿主建立两个全新、私有、非重叠的 SPSC 环，创建方在发布前对每个环调用一次 `vlink_app_ipc_prepare_ring`。双方设置必需或可选 `VLINK_APP_SHM`，以颠倒的 `tx/rx` 顺序 `vlink_app_bind_ipc_shm`。映射须保留到会话关闭，不能并发接入其他读写者或跨代复用。禁止按对端提供的名字直接附加映射。随机标识只用于核对配对方向，不是凭据。可选能力未达成时仍使用已验证的 UDS，容量仍受预配环约束；标识错配直接失败，不回退。
- 共享环只替换协商后的可靠消息路径，仍然有数据复制。UDS 保留握手、存活检查、结束帧；结束帧不会越过待取环数据。`VLINK_APP_IPC_PUMP` 表示需要宿主唤醒或周期性推进，不能只等 UDS 可读。小负载的延迟收益要和轮询 CPU、每会话两块映射的常驻内存一起评估。

### 共享环事件唤醒

适用于有空闲期、能预配通知通道的本地进程。宿主为每对会话创建一对私有 `socketpair(AF_UNIX, SOCK_DGRAM, 0, fd)`，两端都设为 `O_NONBLOCK`。各进程只保留自己的一端。在各自的 `vlink_app_bind_ipc_shm` 成功后、首次推进或接管前，调用 `vlink_app_ipc_set_wake_fd(s, fd[i])` 并检查返回值。宿主负责正确配对，不能跨会话共用；SDK 独占收发，宿主只监听，直到会话关闭后才由宿主关闭通知 fd。

- 双方均启用且 SHM 协商成功才进入 `WAIT_WAKE`。单方配置或对端不支持时仍为 `WAIT_PUMP`；建议为兼容路径设置非零 `pump_ms`。回退到普通 UDS 时两者都不置位。等待结构的 `fd` 始终指控制连接，宿主另存句柄与通知 fd 的对应关系。
- 通知只提示重新检查两个环，不传业务数据、权限或确认。一次提示可能对应多条消息。满环阻塞和等待发送 `END` 时，读端释放空间也能唤醒写端。通知失败会使活动会话报错，不会重投已入环的数据。保持单调截止时间，策略变化仍须显式通知或撤权。
- 低层接口用 `VLINK_APP_IPC_WAKE` 判断是否另等通知 fd。除描述符就绪外，每次发送、取走消息或发起排空后都要继续 `step`；不要等待下一条提示来取已合并的消息。值句柄驱动自动安排这些本地工作。参见[双进程测试中的宿主循环](../../tests/test_app_ipc.c)。

## v1 互操作边界

使用专用核心消息类型或本地 `[lane=1, type, u32be length, payload]`。`HELLO` (`0x62`) 的负载为 `VLAS`、版本字节 `1`、三个大端 `u32`（提供能力、必需能力、单条上限），随后是精确服务名；直接 IPC 提供 SHM 时再附 16 B 发送环标识和 16 B 接收环标识。可靠消息 (`0x60`) 直接携带业务字节，`END` (`0x63`) 负载为空。不要把这个能力掩码与核心 `VLCAPS`、Web 握手或 IPC lane 编号互换。现有端点没有协商本协议时，应沿用各自旧接口，不要探测性发送 HELLO。
