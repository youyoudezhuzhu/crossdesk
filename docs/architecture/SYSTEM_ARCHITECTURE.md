# CrossDesk × FN Connect 整体系统架构设计（第四至第十一阶段）

> **设计原则**：增量适配、零侵入上游 MiniRTC/CrossDesk 媒体与安全核心、信令与媒体解耦、一键完全关闭回归原版 CrossDesk、严禁绕过飞牛会员与认证边界。

---

## 一、总体分层架构

```mermaid
flowchart TB
    subgraph WindowsClient["Windows 客户端 (apps/desktop + network-adapters)"]
        GUI["CrossDesk Desktop GUI<br/>(保留全部上游功能)"]
        SVC["CrossDeskService + --unattended-host<br/>(Session 0 / Winlogon / UAC)"]
        CPP["apps/desktop/src/network/fnconnect/<br/>FnConnectRuntime + Win32 DPAPI Store"]
        BRIDGE["fnconnect-bridge 本地环回适配层<br/>FnSessionManager / TransportManager / UDP-over-WSS"]
    end

    subgraph AndroidClient["Android 控制端 (apps/android)"]
        AUI["FnConnectBindingDialog & 路径状态条"]
        ASM["FnSessionManager + AndroidKeyStore"]
        ANAT["NativeSession + MiniRTC (零改动)"]
    end

    subgraph Network["独立信令与媒体多路径"]
        LAN["局域网直连 (优先, 0 中继流量)"]
        P2P["P2P NAT 穿透 (MiniRTC libnice + Punch, 0 中继流量)"]
        FNC["FN Connect 统一网关<br/>wss://&lt;fn-id&gt;.fnos.net/app/crossdesk/{signal,relay}/ws"]
        TURN["原生 Coturn 中继 (兜底)"]
    end

    subgraph FNOS["CrossDesk for fnOS 原生 FPK (fnos/)"]
        GW["fnOS 统一网关<br/>(校验 Access Code + fnos-token, 注入 X-Trim-*)"]
        SOCK["Unix Socket: ${TRIM_APPDEST}/app.sock"]
        SRV["crossdesk-fnos-server (Go 零 Docker 单二进制)<br/>CrossDesk 兼容信令 + 鉴权媒体中继 + 设备/流量持久化"]
        WEB["MD3 简体中文管理后台 (5 页面)"]
    end

    GUI & SVC --> CPP --> BRIDGE
    AUI --> ASM --> ANAT
    BRIDGE & ANAT --> LAN & P2P & FNC & TURN
    FNC --> GW --> SOCK --> SRV
    LAN --> SRV
    SRV --> WEB
```

---

## 二、核心技术决策与理由

### 2.1 媒体中继路线选择：首版采用方案 A（环回 WSS 信令代理 + 优先级队列 UDP-over-WSS 中继桥）

| 维度 | 方案 A（当前实施） | 方案 B（MiniRTC 内新增 `PacketTransport`，列为 v2 演进） |
| :--- | :--- | :--- |
| 上游兼容性 | **零修改 `minirtc` 子模块与 `libnice` 8 个补丁**，随时无缝跟进 `kunkundi/crossdesk` 上游更新 | 需在 `minirtc/src/transport/` 长期维护抽象层补丁 |
| 端到端加密 | 100% 完整保留 MiniRTC 原生 **OpenSSL DTLS + libsrtp AES-128-GCM**，NAS 仅做密文帧转发 | 同左 |
| TCP 队头阻塞缓解 | `relay-transport/bridge.go` 实现**双通道优先级队列**：≤256 B 小包（STUN/DTLS/RTCP/KCP 键鼠指令）优先出队；大包视频帧入有界队列（64 帧），拥塞时直接**丢弃最旧视频帧**防止延迟雪崩 | 可进一步联动 `SetRelayPath(true)` 与动态关闭冗余 FEC |
| 许可证边界 | `fnconnect-bridge` 独立进程通过环回 Socket 通信，GPL-3.0-only 边界清晰 | 随 `minirtc` 遵循 `LGPL-3.0-only` |

### 2.2 信令与媒体严格解耦（Section 4.2 & 4.4）

- **信令路径**（`LAN_IP` / `PUBLIC_DIRECT` / `VIRTUAL_LAN` / `FN_CONNECT` / `UPSTREAM_CLOUD`）与 **媒体路径**（`LAN_DIRECT` / `PUBLIC_DIRECT` / `P2P_NAT_TRAVERSAL` / `FN_CONNECT_RELAY` / `NATIVE_TURN`）完全独立。
- **典型最优场景（场景二）**：局域网 Windows 被控端直接经 `192.168.31.50:9099` 注册至 NAS 服务端（无需登录 FN Connect）；外网手机/电脑经 FN Connect 统一网关接入 NAS 完成信令协商——若两端具备 P2P 条件直接走 P2P（**0 中继流量**），否则走 `NAS ↔ FN Connect` 单程中继。
- **服务器身份指纹一致性校验**：NAS 服务端持久化生成 `server_fingerprint`（`/api/identity`），客户端在局域网与 FN Connect 多地址探测时强制核验指纹一致，防止错误接入其他 NAS 或中间人伪造。

### 2.3 多策略管理与“原版回归开关”（Section 5.1）

支持全部 5 种策略：`AUTO`（默认）、`DIRECT_ONLY`、`FN_CONNECT_RELAY`、`NATIVE_TURN`、`UPSTREAM_ORIGINAL`。当用户选择 `UPSTREAM_ORIGINAL` 或关闭 FN Connect 开关时，`FnConnectRuntime::ResolveSignalingTarget()` 原样返回上游服务器地址，**100% 恢复原版 CrossDesk 行为**。

### 2.4 无人值守与凭据安全（Section 6）

- **Windows 无人值守**：`FnCredentialStore` 在 `--unattended-host` 模式下采用 Win32 DPAPI `CRYPTPROTECT_LOCAL_MACHINE`，配合 `FnSessionManager` 5 分钟智能巡检（先探测现有会话 → 复用 → 仅在过期时调用 `longToken` 无密续签 → 失败则标记 `REAUTH_REQUIRED` 并自动回退至 P2P/TURN）。
- **Android 节能策略**：按需触发（应用启动、网络切换、发起远控前检查），不常驻高耗电后台保活服务；凭据通过 `AndroidKeyStore` AES-256-GCM 硬件密钥加密存储。

---

## 三、第十一阶段后续功能演进规划（不在第一版阻塞范围内）

1. **11.1 超级虚拟屏幕（Super Virtual Display）**：
   - 复用 CrossDesk 已有虚拟显示器驱动（Windows `apps/desktop/src/platform/windows/virtual_display/usbmmidd_virtual_display.cpp` 内置 Amyuni `usbmmidd_v2`；macOS `CGVirtualDisplay`；Linux headless）。
   - 在 `libs/wire/include/remote_action.h` 新增协商消息 `virtual_display_request`（上报控制端宽高比：手机横/竖屏、平板、16:9/16:10/21:9）与 `virtual_display_release`，远控断开时由 `display_resolution_runtime` 自动销毁临时虚拟屏并与隐私屏保持联动兼容。
2. **11.2 独立远程终端（Interactive Remote Terminal）**：
   - 复用现有 Ed25519 设备认证与 DTLS-SRTP 可靠 KCP 通道（新增独立 `terminal` 可靠流），在被控端基于 Windows ConPTY（CMD/PowerShell）与 POSIX PTY（Linux Bash / macOS Zsh）提供真正交互式 UTF-8 + ANSI + `Ctrl+C` + `SIGWINCH` 尺寸调整终端。
   - **安全红线**：必须引入独立开关 `enable_remote_terminal`（默认关闭）与独立二次授权确认，**默认以当前交互用户最小权限运行，严禁无条件以 `NT AUTHORITY\SYSTEM` 最高权限执行任意命令**。
