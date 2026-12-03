# FN Connect 远程桌面传输可行性评估报告（第三阶段）

> **报告日期**：2026-12-02  
> **评估对象**：通过飞牛 fnOS 统一网关与 FN Connect 为 CrossDesk 提供附加信令及媒体中继传输通道  
> **红线声明**：本报告严格区分 **【本机开发 VM 真实自测结果】** 与 **【需在项目发起人真机 NAS / 真实外网验证的项目】**。当前开发环境无法访问发起人内网的 Intel N150 NAS（`192.168.31.50`）与真实 FN Connect 会员账号，所有依赖真机与真实外网的项目均如实标注为 `BLOCKED` / `NOT TESTED`，**绝不伪造任何真机测试数据或越权宣称真机测试已完成**。

---

## 一、阶段性可行性结论

### 当前结论：**`CONDITIONAL GO`（有条件可行，待真机实测最终签字后启动 CrossDesk 正式改造）**

**判定依据：**
1. **技术路径与工程闭环已通过理论、开源生产实证与本机仿真验证（支持进入真机验证）**：
   - 飞牛官方统一网关（fnOS ≥ `1.1.3100`）正式支持原生 FPK 应用通过 Unix Socket 承载 HTTP 与 WebSocket，且开源生产项目 `rectcircle/fn-connect-private-network` 已实证 `wss://<fn-id>.fnos.net/app/<app>/...`（携带 `Cookie: mode=relay; fnos-token=...`）可稳定传输禁用压缩的二进制 WebSocket 帧（承载 WireGuard 实时 UDP 隧道）。
   - 认证链路不依赖飞牛云账号，通过 NAS 本地账号 + `/websocket?type=main`（RSA+AES-256-CBC 加密登录、支持 TOTP 2FA 及访问码 `os-access-code`）获取 `fnos-token`、`longToken` 与 `secret`，支持无明文密码的 `user.tokenLogin` 自动续签。
   - **FN Connect Lab** 原生 FPK（`amd64` + `arm64`，零 Docker / 零 SSH）与跨平台测试客户端（Windows/Linux/ARM64）均已开发、构建、通过官方 `fnpack 1.3.3` 打包与 FPK 官方契约审计，并在本机完成了全量竞态单元测试与端到端自测。
2. **尚未消除的关键真机风险（因此目前为 `CONDITIONAL GO` 而非直接 `GO`）**：
   - **实时远控 QoS 表现未知**：FN Connect 经 HTTPS/WSS（TCP）中继，在移动 4G/5G 弱网丢包下的 TCP 队头阻塞（HOL Blocking）、满负载 P99 延迟与视频帧积压必须由真机实测确认。
   - **双外网（场景 C）带宽与流量倍增未知**：高级版 12 Mbps 峰值在「外网 A → FN Connect → NAS → FN Connect → 外网 B」下可能被平分至 ~6 Mbps 且消耗双倍中继流量，需真机核实。
   - **长期无人值守会话寿命未知**：`fnos-token` 与 `longToken` 的服务端真实过期时间未见官方文档公布，需通过 `auth-watch` 至少连续观测 24 小时以上。
   - **服务协议（ToS）合规边界**：《FN Connect 用户协议》第 5.1 / 6.4.7 条对非官方客户端互联存在保留条款，因此 CrossDesk 改造必须坚持「仅个人自用、严禁开放代理、一键完全关闭飞牛能力、保留原有 P2P/TURN 兜底」。

---

## 二、已交付验证工具与构建校验（本机实测 PASS）

位于 `fn-connect-lab/dist/`（详见 `fn-connect-lab/dist/SHA256SUMS.txt`）：

| 产物 | 目标架构 | 构建工具 / 审计结果 | SHA-256 |
| :--- | :--- | :--- | :--- |
| `fnconnectlab-0.1.0-fnos-amd64.fpk` | **Intel N150 NAS (`x86_64`)** | `fnpack 1.3.3 --nosign` + `fpk.py inspect` **OK**（`EM_X86_64`、`app.tgz` MD5 匹配） | `45274ab6bd4a16ed5d5148b81416b5e5db3e30f0376d18a2b9b464deae6fe278` |
| `fnconnectlab-0.1.0-fnos-arm64.fpk` | ARM64 NAS（如 RK3588） | `fnpack 1.3.3 --nosign` + `fpk.py inspect` **OK**（`EM_AARCH64`、`app.tgz` MD5 匹配） | `899fed4716110e07a7b9fe2793bb91e5d51af37b29cba977bbd2be28c723ea4f` |
| `fn-connect-lab-client-windows-amd64.exe` | Windows x64 | Go 1.24 `CGO_ENABLED=0` 静态单文件 | `127a111aeceb901758331507488aaa5ccc4ba834f2cb866118506a0298cb3116` |
| `fn-connect-lab-client-linux-amd64` | Linux x64 | Go 1.24 `CGO_ENABLED=0` 静态单文件 | `cfd6eeebbd82197abc971295513eda08521d54c3833fcb6fb03028bfc382cae3` |
| `fn-connect-lab-client-linux-arm64` | Linux ARM64 / Android Termux | Go 1.24 `CGO_ENABLED=0` 静态单文件 | `70d3ea8279c27c486e4099aef49bf62168928027dca7b7f562307d46c8249c4a` |

> **Android 端说明**：尚未构建独立 Android `.apk`（标注 `NOT TESTED`）；当前 Android 控制端可直接通过手机浏览器打开统一网关 Web 控制台（`/app/fnconnectlab`）进行移动网络 HTTPS/WS Echo/双向流测试，或在 Termux 中运行 `fn-connect-lab-client-linux-arm64` 执行完整 CLI 压测与配对转发测试。

---

## 三、本机自测真实数据（开发 VM 仿真基准，非真机外网数据）

### 3.1 单元测试与安全边界测试（`go test -race -v ./...`）

- `TestNormalizeFNID`：**PASS**
- `TestDiscoverAndRateLimit`（含 `fn-sign`/`authx` 与 HTTP 429 分类）：**PASS**
- `TestAccessCodeFlow`（含 fnOS HTTP 200 `x-trim-safe-code-challenge: 1` 拦截检测与 `os-access-code` 验证）：**PASS**
- `TestWebLogin2FAAndPasswordlessRecover`（含 RSA-2048 + AES-256-CBC 加密登录、TOTP 2FA `user.2fa.loginVerify`、HMAC-SHA256 签名 `user.authToken` / `user.tokenLogin` 无密恢复、HTTP 200 `"invalid token"` 检测、`0600` AES-256-GCM 凭据加密与敏感日志脱敏）：**PASS**
- `TestSecurityBoundaryUnixVsLANTCP`（实测真实 Unix Socket 校验 `X-Trim-Userid`；实测 LAN TCP **拒绝**伪造 `X-Trim-Userid` 返回 `401`，仅放行有效 Bearer 令牌）：**PASS**
- `TestWSEchoStreamAndPairedRelay`（含房间令牌越权拦截 `403` 与双端二进制转发）：**PASS**

### 3.2 真实编译产物端到端基准（`docs/testing/vm-loopback-baseline.json` & `vm-relay-pair-baseline.json`）

测试环境：Ubuntu 24.04 x86_64 VM，使用实际编译的 `fn-connect-lab-server-linux-amd64`（经 `fpk/cmd/main` 拉起）+ `fn-connect-lab-client-linux-amd64` 本地环回实测（用于验证测试工具本身开销与精确限速，**不代表真实 FN Connect 外网延迟与带宽**）：

- **生命周期脚本**：`install_callback` → `cmd/main start` → `status` 返回 `0` → `stop` → `status` 返回 `3`（**PASS**）。
- **统一网关 Unix Socket 实测**：无鉴权请求 `401`、带 `X-Trim-Userid: 1000` 请求 `/api/health` 返回 `200`（空闲内存仅 **0.24 MB**，6 Goroutines）、Web 控制台 HTML 返回 `200`（**PASS**）。
- **1–12 Mbps 双向二进制推流（含 30 fps 视频关键帧突发模拟与并行满负载 RTT 探测）**：

| 目标码率 (双向) | 实测 Tx (Mbps) | 实测 Rx (Mbps) | 满负载 Avg RTT (ms) | 满负载 P95 RTT (ms) | 满负载 P99 RTT (ms) | 抖动 Jitter (ms) | 异常断连 |
| :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| 1.0 Mbps | 1.00 | 1.00 | 0.44 | 0.59 | 0.59 | 0.05 | 0 |
| 2.0 Mbps | 2.00 | 2.00 | 0.55 | 1.13 | 1.13 | 0.07 | 0 |
| 4.0 Mbps | 4.00 | 4.00 | 0.50 | 1.55 | 1.55 | 0.08 | 0 |
| 6.0 Mbps | 5.99 | 5.99 | 0.32 | 0.70 | 0.70 | 0.05 | 0 |
| 8.0 Mbps | 7.99 | 8.00 | 0.39 | 0.68 | 0.68 | 0.04 | 0 |
| 10.0 Mbps | 10.00 | 9.99 | 0.43 | 0.93 | 0.93 | 0.09 | 0 |
| 12.0 Mbps | 12.01 | 12.00 | 0.35 | 0.58 | 0.58 | 0.04 | 0 |

- **双客户端配对转发（`relay-pair`，6 Mbps，实时丢旧帧模式）**：实测 `Tx = 6.002 Mbps`、发送 `1,838` 帧、丢帧 `0`、Avg RTT `0.785 ms`、P99 RTT `1.509 ms`、Jitter `0.182 ms`、断连 `0`。

---

## 四、已验证与未验证能力总表

| 验证项 | 状态 | 证据 / 阻塞原因 |
| :--- | :---: | :--- |
| FPK 规范构建、签名/无签名机制、x86 & arm ELF 审计 | **PASS** | `fnpack 1.3.3` + `fpk.py inspect` 实测通过 |
| 统一网关 Unix Socket + `X-Trim-*` 鉴权 + TCP 伪造防御 | **PASS** | `server_test.go` + `curl --unix-socket` 实测通过 |
| fnOS 加密登录 / 2FA / 访问码 / `longToken` 恢复协议栈 | **PASS**（Mock） | `fnauth_test.go` 实测通过，待真机 NAS 联调确认 |
| 场景 A（纯局域网 `192.168.31.50` 基准） | **BLOCKED** | 需发起人在真实局域网执行（见 `FN_CONNECT_LAB_GUIDE.md`） |
| 场景 B（单外网经 FN Connect 1–12 Mbps + 30 分钟长测） | **BLOCKED** | 需发起人真实 FN ID 与移动外网执行 |
| 场景 C（双外网经 NAS 配对转发 + 带宽/双倍流量核验） | **BLOCKED** | 需两路独立外网 + 真实 NAS 执行 |
| 场景 D（局域网被控端 + 外网控制端经 NAS 转发） | **BLOCKED** | 需发起人局域网 Windows + 外网设备执行 |
| 场景 E（切网/断网/NAS 重启/应用重启故障恢复） | **BLOCKED** | 需真机 NAS 与多网络环境执行 |
| 任务书 3.5 认证可行性全部 10 项（含 24h 自然过期与开机无人值守） | **NOT TESTED** | 需在真机 Windows + 真机 NAS 上连续运行 `auth-watch` 验证 |
| 官方会员中心实际流量扣减核对 | **NOT TESTED** | 需发起人核对飞牛会员中心余额变化 |

---

## 五、真机实测后的最终决策门槛与 CrossDesk 改造路线

请项目发起人按 [docs/testing/FN_CONNECT_LAB_GUIDE.md](../testing/FN_CONNECT_LAB_GUIDE.md) 完成真机测试并回传导出报告后，按以下客观量化门槛最终拍板：

| 指标维度 | 正式 **`GO`** 门槛 | **`CONDITIONAL GO`**（限场景启用） | **`NO-GO`**（终止当前中继方案） |
| :--- | :--- | :--- | :--- |
| 场景 D（局域网被控 + 外网主控）持续码率 | 稳定达到 `>= 6 Mbps` | 仅稳定在 `2~6 Mbps`（720p/1080p 低码率办公可用） | `< 1.5 Mbps` 或频繁断流不可用 |
| 满负载 P95 / P99 RTT 与抖动 | 相对空载增幅 `< 60 ms`，抖动 `< 20 ms` | 增幅 `60~150 ms`（需严格限制发送队列并强降码率） | 满载持续积压 `> 300 ms` 且无法通过丢旧帧缓解 |
| 30 分钟长稳与断线恢复 | 0~1 次闪断且 5s 内自动无感恢复 | 偶发断连可恢复但需重连提示 | 边缘频繁强制踢断或触发不可控 429 |
| 无人值守 `longToken` 自动恢复 | 可跨小时/天自动续签且 NAS 重启后可自愈 | `longToken` 周期较短或偶发需人工 2FA/验证码（必须以 P2P/TURN 兜底） | 每次重启/短时间闲置均强制人工交互且无法刷新 |

### 推荐的 CrossDesk 第四阶段改造路线（待真机实测数据锁定）

1. **首版优先落地的核心拓扑**：优先打通 **场景二（局域网被控 Windows 直连 NAS 服务端，无需登录 FN Connect；外网控制端经 FN Connect 统一网关接入 NAS）** + **信令与媒体分离（双方可 P2P 时走 P2P 直连，绝不浪费 FN Connect 流量）**。
2. **媒体传输层首选方案评估**：
   - 若真机实测显示 **单路 WSS 在 4–8 Mbps 下满负载 RTT 可控**：推荐采用 **方案 B（在 `minirtc/src/transport/` 抽出薄型 `PacketTransport` 接口并实现 `FnConnectRelayTransport`）**，100% 保留原有 DTLS + SRTP AES-128-GCM 端到端加密、硬件编解码与 KCP 通道，同时调用 `SetRelayPath(true)` 调优 GCC 并可在满队列时优先丢弃旧视频帧、避免与可靠 WSS 叠加冗余 NACK/FEC 重传；或先以 **方案 A（独立本地桥接模块）** 做极低侵入原型验证。
   - 若真机实测显示 **场景 C（双外网）带宽被平分或流量双倍消耗严重**：在客户端明确仅在 P2P 失败时提示用户双外网中继流量与带宽限制，或将双外网场景作为可选高级开关。
