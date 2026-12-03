# CrossDesk × FN Connect 整体系统架构设计（第四至第十一阶段）

> **设计原则**：增量适配、零侵入上游 MiniRTC/CrossDesk 媒体与安全核心、信令与媒体解耦、一键完全关闭回归原版 CrossDesk、严禁绕过飞牛会员与认证边界。

---

## 一、总体分层架构（v0.2.0：NAS 作为完整私有 CrossDesk 服务器）

> **核心定位**：任意网络（家中局域网、公司内网或 4G/5G 外网）下的 Windows PC 与 Android 手机均完全对等，**两端均可在 App 内直接登录飞牛远程（FN Connect）**，将 NAS 上的 `crossdeskfnos` FPK 作为完整私有 CrossDesk 服务器互联。

```mermaid
flowchart TB
    subgraph WindowsClient["任意网络 Windows PC (apps/desktop)"]
        GUI["CrossDesk Desktop GUI<br/>内置飞牛登录弹窗 (DPAPI 加密 Token)"]
        SVC["CrossDeskService + --unattended-host<br/>(保留 Session 0 / 锁屏 / 隐私屏 / 虚拟屏)"]
        WCPP["apps/desktop/src/network/fnconnect/<br/>FnConnectAuthClient + FnTurnTunnel(127.0.0.1:13478)"]
        WMIN["MiniRTC (youyoudezhuzhu/minirtc)<br/>原生 TLS *.fnos.net + 可选 Cookie 头"]
    end

    subgraph AndroidClient["任意 4G/5G/Wi-Fi Android 手机 (apps/android)"]
        AUI["FnConnectBindingDialog<br/>内置飞牛登录 (AndroidKeyStore 加密)"]
        ASM["FnSessionManager + FnAuthClient<br/>+ FnTurnTunnelServer(127.0.0.1:13478)"]
        ANAT["NativeSession + MiniRTC<br/>原生 TLS *.fnos.net + 可选 Cookie 头"]
    end

    subgraph Network["信令与媒体分离"]
        P2P["P2P NAT 穿透 (NAS 下发 STUN，打洞成功则 0 飞牛流量)"]
        FNC["FN Connect 统一网关 (TLS *.fnos.net)<br/>wss://&lt;fn-id&gt;.fnos.net/app/crossdesk/{signal,turn}/ws"]
        TURN["可选外部 Coturn 中继"]
    end

    subgraph FNOS["CrossDesk for fnOS 原生 FPK v0.2.0 (fnos/)"]
        GW["fnOS 统一网关<br/>(校验 Access Code + fnos-token, 注入 X-Trim-*)"]
        SOCK["Unix Socket: ${TRIM_APPDEST}/app.sock"]
        SRV["crossdesk-fnos-server (Go 零 Docker 单二进制)<br/>CrossDesk 信令 + 内存内 RFC 5766 TURN-over-WSS 中继 + 管理后台"]
    end

    GUI & SVC --> WCPP --> WMIN
    AUI --> ASM --> ANAT
    WMIN & ANAT --> P2P & FNC & TURN
    FNC --> GW --> SOCK --> SRV
```

---

## 二、核心技术决策与理由

### 2.1 v0.2.0 架构演进：直连原生 TLS 信令 + 内存内 RFC 5766 TURN-over-WSS 中继

1. **为什么对伴生子模块 `minirtc` 仅做 36 行增量（`youyoudezhuzhu/minirtc`，`LGPL-3.0-only`）**：
   - 上游 `minirtc` 的 `WsClient` 强制 `wss://` + 系统根证书校验，且 `ParseSignalServerAddress` 原生已支持 `https://<fn_id>.fnos.net:443/app/crossdesk/signal/ws`（天然拥有受 Windows 与 Android 系统信任的 `*.fnos.net` 公网证书）。
   - 仅在 `MiniRtcParams` 末尾增加可选 `signal_ws_cookie[1024]`（默认空，100% 兼容上游），即可让 Windows 与 Android **免自签证书、免外置 `fnconnect-bridge` 进程**直接走系统级 TLS 接入飞牛统一网关。
2. **双外网对称 NAT 媒体中继闭环（零 Docker、零 Coturn）**：
   - NAS 端 `crossdesk-fnos-server` 内置纯 Go RFC 5766 TURN-over-WSS 引擎（`/app/crossdesk/turn/ws`），在 NAS 内存中为各端分配虚拟中继地址（`10.250.x.y:<port>`），直接转发 MiniRTC 端到端 **DTLS + SRTP** 密文包，无需在 NAS 开放任何公网 UDP 端口。
   - Windows（`FnTurnTunnel`）与 Android（`FnTurnTunnelServer`）均在应用进程内提供轻量环回 `127.0.0.1:13478` TURN-TCP↔WSS 隧道，配合 NAS 下发的 `ice_server_config`（STUN 优先 + `turn:127.0.0.1:13478?transport=tcp` 兜底），实现**P2P 直连 0 流量优先、失败自动走 NAS 飞牛中继**。
3. **双端无局域网限制**：
   - 无论被控 Windows PC 在 NAS 局域网内、公司外网还是出差热点，只要登录同一飞牛 NAS，即可与外网 Android/Windows 控制端无缝互联。

### 2.2 信令与媒体严格解耦（Section 4.2 & 4.4）

- **信令路径**（`FN_CONNECT_DIRECT_WSS` / `LAN_IP` / `UPSTREAM_CLOUD`）与 **媒体路径**（`LAN_DIRECT` / `P2P_NAT_TRAVERSAL` / `FN_CONNECT_TURN_RELAY` / `NATIVE_TURN`）完全独立。
- **服务器身份指纹一致性校验**：NAS 服务端持久化生成 `server_fingerprint`（`/app/crossdesk/api/identity`），客户端首次登录自动锁定并在后续连接中校验一致，防止接入错误 NAS。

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
