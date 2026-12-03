# CrossDesk 全栈架构与源码深度调研报告

> **调研日期**：2026-12-02  
> **适用范围**：CrossDesk × FN Connect 远程桌面改造项目（第二阶段交付物）  
> **调研方式**：全部结论基于上游四大仓库实际源码、构建脚本与许可证文件逐一核对，未做任何主观臆断。

---

## 一、上游仓库清单、版本基线与开源许可证

### 1.1 仓库与基线 Commit 矩阵

| 仓库 | 上游 URL | 默认分支 | 本次基线 Commit SHA（日期） | 最新发布版本 | 实际许可证（原文核实） | 子模块 |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **crossdesk**（全平台客户端 Monorepo） | `https://github.com/kunkundi/crossdesk` | `mcp` | `1ace8b4421a8946d938f17dc010b0f618f6bf20d`（2026-12-03 +0800） | `v1.7.8-1-20261201` | **`GPL-3.0-only`**（`LICENSE` 头部显式声明 `SPDX-License-Identifier: GPL-3.0-only`，`xmake.lua:3` 同步声明；GitHub API 因前两行自定义标题识别为 `other`） | `deps/submodules/minirtc` → `aa3f9c96adb42975bc20dee6192aaf332d2a9525` |
| **crossdesk-server**（信令与管理服务端） | `https://github.com/kunkundi/crossdesk-server` | `cli` | `178048404cf9d2467e7ebf48380f64e898953517`（2026-12-02 +0800） | `v1.1.43` | **`LGPL-3.0`**（标准 FSF LGPL v3 全文） | 无 |
| **minirtc**（实时音视频与网络传输引擎） | `https://github.com/kunkundi/minirtc` | `mcp` | `aa3f9c96adb42975bc20dee6192aaf332d2a9525`（2026-12-03 +0800） | 随主仓库子模块固定 | **`LGPL-3.0-only`**（`LICENSE` + `xmake.lua:3` + `THIRD_PARTY_NOTICES.md`） | 无 |
| **crossdesk-web-client**（网页远控客户端） | `https://github.com/kunkundi/crossdesk-web-client` | `main` | `3ccbca1de05989e48e1229c353bbc137a0244b2d`（2026-12-01 +0800） | — | **`LGPL-3.0`**（标准 FSF LGPL v3 全文） | 无 |

### 1.2 核心依赖与工具链版本

- **构建系统**：**Xmake `3.1.1`**（C++17 核心 + C++20 UI/文件浏览器），Android 使用 **Gradle `9.9.0` + AGP `9.1.0` + Java 17 + NDK `28.2.13676358`**（`compileSdk/targetSdk 36`，`minSdk 26`，仅 `arm64-v8a`）。
- **Desktop 客户端**：`Slint 1.17.1`（含 5 个自研补丁）、`SDL3 3.2.26`、`OpenSSL 3.3.2`、`nlohmann_json 3.11.3`、`spdlog 1.14.1`、`cpp-httplib v0.26.0`、`miniaudio`。
- **CrossDesk Server**：`asio 1.32.0`（含 TLS 缓冲区优化补丁）、`websocketpp 0.8.2`、`OpenSSL 3.3.2`、`SQLite3 3.49.0`、`Coturn 4.17.2-r0-debian`。
- **MiniRTC**：`libnice 0.1.24`（含 **8 个深度定制补丁**）、`glib 2.84.1`、`gupnp-igd 1.6.0`（仅桌面端）、`libdatachannel v0.24.5`（编译参数 `nice=true, media=true, websocket=false`）、`usrsctp`、`libsrtp v2.7.0`、`OpenSSL 3.3.2`、`asio 1.32.0`、`websocketpp 0.8.2`、`openfec 1.4.2`、`kcp 1.7`、`libopus 1.5.1`、`openh264 2.6.0`、`svt-av1 v3.0.2`、`dav1d 1.4.3`、`libyuv 2025.8.14`。

### 1.3 关键许可证与二次分发约束

1. **`crossdesk`（`GPL-3.0-only`）强传染性**：若将 FN Connect 适配模块直接编译链接进 `crossdesk` 客户端并对外分发，组合作品整体须以 `GPL-3.0-only` 开放源码并保留原始版权声明。若未来需将某些组件保持独立许可，可采用独立进程（Local Sidecar）通过标准本地 Socket/WSS 通信解耦。
2. **`minirtc` / `crossdesk-server`（`LGPL-3.0`）**：对 `minirtc` 或 `crossdesk-server` 本身的修改若对外分发，须公开对应修改源码并保留版权声明；服务端的纯自托管部署本身不触发 AGPL 类型的网络分发义务，但分发 FPK 二进制安装包须满足 LGPL-3.0 源码可获取与版权声明要求。
3. **第三方依赖合规提醒**（核自 `minirtc/THIRD_PARTY_NOTICES.md`）：
   - `src/media/nvcodec` 包含 NVIDIA Video Codec SDK 示例衍生成分，若开启 `USE_CUDA=true` 分发，需核对对应 NVIDIA SDK EULA。
   - 需完整保留 `libnice`/`glib`（LGPL-2.1+）、`libdatachannel`（MPL-2.0）、`openfec`（CeCILL-C）、WebRTC 衍生 QoS 模块（BSD + PATENTS）及 H.264/H.265 专利提示。

---

## 二、CrossDesk 整体架构与源码模块映射

### 2.1 整体架构图

```mermaid
flowchart TB
    subgraph Clients["客户端生态 (kunkundi/crossdesk & crossdesk-web-client)"]
        WIN["Windows Desktop<br/>Slint UI + CrossDeskService(Session 0)<br/>+ --unattended-host + session_helper"]
        AND["Android Controller<br/>Java UI + NativeSession JNI<br/>+ MediaCodec Zero-Copy"]
        WEB["Web Client<br/>Vanilla JS + WebRTC<br/>(adapter-9.0.1)"]
        OTH["macOS / Linux / iOS / HarmonyOS / CLI / MCP"]
    end

    subgraph Engine["MiniRTC 实时引擎 (kunkundi/minirtc)"]
        SIG["信令抽象层<br/>SignalSender / WsClient / CallbackSignalSender"]
        PC["PeerConnection 会话调度<br/>ConnectionInterface: MiniRtcConnection | DataChannelConnection"]
        MEDIA["媒体与可靠数据管道<br/>HW Codec(NVENC/QSV/AMF/MediaCodec/VT)<br/>+ RTP/RTCP + WebRTC GCC + OpenFEC + NACK/RTX + KCP"]
        SEC["端到端安全层<br/>OpenSSL DTLS + libsrtp AES-128-GCM"]
        ICE["传输层<br/>IceAgent (libnice 0.1.24 + UPnP + Multi-STUN + TURN UDP/TCP + UDP Punch)"]
    end

    subgraph Server["自托管服务端 (kunkundi/crossdesk-server)"]
        WSS["SignalServer (WSS/HTTPS 单端口 TLS)<br/>Ed25519 登录 / Argon2id / Presence / SessionRecovery"]
        DB["SQLite WAL<br/>device_db_manager + admin_read_db"]
        ISSUER["IceServerConfigIssuer<br/>HMAC-SHA1 临时 TURN 凭据签发"]
        ADMIN["内置管理后台 SPA (/admin)"]
        TURN["Coturn (UDP/TCP 3478, Relay 50000-60000)"]
    end

    WIN & AND & OTH --> SIG
    WEB -- "WSS 信令" --> WSS
    SIG -- "WSS JSON (默认 9099)" --> WSS
    WSS --> DB
    WSS --> ISSUER
    WSS --> ADMIN
    SIG --> PC --> MEDIA --> SEC --> ICE
    ICE <-- "P2P UDP / LAN Direct" --> ICE
    ICE <-- "TURN UDP/TCP 中继" --> TURN
    WEB <-- "WebRTC ICE/DTLS-SRTP/SCTP" --> ICE
```

### 2.2 源码目录与模块映射表

| 模块 | 仓库与目录路径 | 核心职责 |
| :--- | :--- | :--- |
| 桌面主程序与启动分发 | `crossdesk/apps/desktop/src/app/main.cpp` | 处理 `--unattended-host`、`--service-*`、单实例锁、更新锁与 GUI 启动 |
| 配置与身份存储 | `crossdesk/apps/desktop/src/config_center/`、`gui/runtime/{device_identity_store,trusted_devices,device_login}.cpp` | `config.ini`、Ed25519 设备密钥对、可信设备存储、自托管服务器开关 |
| 双 Peer 运行时与会话管理 | `crossdesk/apps/desktop/src/gui/runtime/{gui_runtime,connection_runtime,lan_runtime,peer_transport}.cpp` | 主机 Peer（`peer_`）与主控克隆 Peer（`C-<id>`）、LAN 直连运行时、`LocalHostChannel` IPC 代理 |
| LAN / 直连 IP 模块 | `crossdesk/apps/desktop/src/network/lan/`、`libs/controller/src/mobile_direct_connection.cpp` | 内置 WSS/TLS 服务（自签指纹 TOFU + Argon2id）+ mDNS + `MiniRtcInitDirectPeer` |
| Windows 无人值守服务 | `crossdesk/apps/desktop/src/platform/windows/service/`、`platform/windows/gui/application/unattended_application.cpp` | Session 0 `CrossDeskService`、SYSTEM `--unattended-host`、Winlogon/UAC `crossdesk_session_helper`、`SendSAS` |
| Android 客户端与 JNI 桥 | `crossdesk/apps/android/{app/src,native/rtc_bridge.cpp,native/xmake.lua}` | Java UI、前台服务保活、`ConnectivityManager` 网络切换感知、C++ JNI 桥与 MediaCodec 零拷贝渲染 |
| 共享业务线协议 | `crossdesk/libs/wire/`、`crossdesk/libs/controller/` | `RemoteAction`（键鼠/多点触控/分辨率/隐私屏）、64 KB 文件传输分片、剪贴板协议 |
| 信令服务端核心 | `crossdesk-server/src/{signal_server,signal_negotiation,device_login,transmission_manager,presence_manager,session_recovery}.cpp` | WSS/HTTPS 路由、Ed25519 质询登录、Argon2id 密码核验、房间转发、断线会话 ticket 恢复 |
| ICE/TURN 凭据签发 | `crossdesk-server/src/{ice_server_config_issuer,turn_credentials}.cpp` | `CROSSDESK_ICE_SERVERS` 解析、Coturn `--use-auth-secret` HMAC-SHA1 动态凭据签发 |
| MiniRTC 信令与连接工厂 | `minirtc/src/ws/{signal_sender.h,ws_client.cpp}`、`minirtc/src/pc/{peer_connection,direct_peer,minirtc_connection,datachannel_connection}.cpp` | `SignalSender` 抽象、原生 `MiniRtcConnection` 与浏览器 `DataChannelConnection` 分发 |
| MiniRTC 传输与安全层 | `minirtc/src/ice/{ice_agent,ice_server_config,punch_*}.*`、`minirtc/src/transport/{ice_transport,ice_transport_controller}.*`、`minirtc/src/srtp/` | `libnice` ICE/STUN/TURN/UPnP/打洞升级、OpenSSL DTLS（`BIO_s_nice`）、libsrtp AES-128-GCM |
| MiniRTC 媒体、QoS 与可靠数据 | `minirtc/src/media/`、`minirtc/src/qos/`、`minirtc/src/fec/`、`minirtc/src/transport/channel/` | 硬件编解码、WebRTC GCC 拥塞控制（注：非 Razor）、OpenFEC/RS(255)、NACK/RTX、KCP 1.7 可靠通道 |

---

## 三、服务端与客户端通信协议及核心时序

### 3.1 服务端设备注册、鉴权与信令机制

- **设备 ID 分配**：首次注册通过 OpenSSL `RAND_bytes` 生成 9 位数字设备 ID（`100000000`–`999999999`）及 6 位随机访问密码（SQLite 中采用 OpenSSL 3 `Argon2id` `m=19456,t=2,p=1` 哈希存储，由独立 `CredentialQueue` 线程池计算，不阻塞信令主循环）。
- **Ed25519 设备密钥登录（v1 默认）**：客户端发送 `login`（含公钥）→ 服务端返回 10 秒有效 `login_challenge`（32 字节 hex `nonce`）→ 客户端对 `["crossdesk.device-login.v1", id, public_key, nonce]` 签名回传完成鉴权。
- **双 Peer 身份隔离**：桌面/移动端维持一个长期在线的**主机/身份 Peer**（`<9位ID>`）；发起主控连接时新建**克隆主控 Peer**（`C-<9位ID>`），不顶掉本机被控状态；Web/CLI 临时客户端分配 `web-*` / `cli-*` 并在断开后清理。
- **信令重连无感保活**：`SessionRecovery` 在加入房间时下发 `session_ticket`，若信令服务器重启或 WSS 闪断，重连后客户端上报 `session_report` 即可保持既有 RTC 媒体会话不断开。
- **ICE/TURN 配置下发**：支持 `ice_config_version: 1` 的客户端在 `user_join_transmission`（被控端）和 `offer`（主控端）消息中动态收到最新 `ice.servers[]` 及临时 HMAC-SHA1 TURN 凭据（默认 TTL 3600s）。
  - **关键限制**（`crossdesk-server/src/ice_server_config_issuer.cpp:41-43`）：当前服务端与 MiniRTC **显式拒绝 `turns:`（TURN over TLS）**，原因注释明确写明 `"TURN/TLS is not supported by the current libnice backend"`。

### 3.2 P2P 连接建立与直连打洞时序图

```mermaid
sequenceDiagram
    participant C as 主控端 (C-GuestID)
    participant S as CrossDesk Server (WSS)
    participant H as 被控端 (HostID)

    Note over H,S: 启动后已完成 Ed25519 login_challenge 登录，保持 WSS 心跳
    C->>S: login (Ed25519 challenge-response, ice_config_version=1)
    S-->>C: login (status=ok, reconnect_token, heartbeat_seconds)
    C->>S: join_transmission (transmission_id="HostID@Password")
    S->>S: CredentialQueue Argon2id 校验 Host 密码 + 生成动态 ICE/TURN 凭据
    S->>H: user_join_transmission (guest=C-GuestID, ice[], turn, session_ticket, delivery_id)
    H-->>S: join_receipt (确认收到，3s 未达探测、10s 超时 REMOTE_UNRESPONSIVE)
    H->>H: 创建 MiniRtcConnection + IceAgent (Host/UPnP/Multi-STUN/TURN) + 生成 DTLS 证书
    H->>S: offer (SDP + DTLS SHA-256 fingerprint)
    S->>C: offer (附加动态 ice[]/turn 与 route_generation)
    C->>C: 解析 SDP，创建 IceAgent，回发 answer
    C->>S: answer (SDP + DTLS fingerprint)
    S->>H: answer
    par Trickle ICE 候选交换
        H->>S: new_candidate (Host / Srflx / Relay)
        S->>C: new_candidate
        C->>S: new_candidate
        S->>H: new_candidate
    end
    H<-->C: libnice STUN 连通性检查 → 选中直连候选对 (P2P)
    H<-->C: OpenSSL DTLS 握手 (校验 SDP 指纹) → 导出 SRTP AES-128-GCM 密钥
    H-->>C: 硬件编码视频 RTP/SRTP + Opus 音频 + KCP 可靠通道 (键鼠/文件/剪贴板)
    C->>S: session_route (route="p2p") & join_first_frame
```

### 3.3 TURN 中继建立与中继转直连升级时序图

```mermaid
sequenceDiagram
    participant C as 主控端 (对称 NAT)
    participant S as CrossDesk Server
    participant T as Coturn (UDP/TCP 3478)
    participant H as 被控端 (对称 NAT)

    Note over C,H: 沿用统一 ICE 会话 (MiniRtcTurnAutoUdpTcp)，不重建连接
    H->>T: TURN Allocate (UDP/TCP + HMAC-SHA1 动态凭据)
    T-->>H: Relayed Transport Address (Relay Candidate)
    C->>T: TURN Allocate (UDP/TCP + HMAC-SHA1 动态凭据)
    T-->>C: Relayed Transport Address (Relay Candidate)
    H<-->S: 经信令交换 Relay Candidate
    S<-->C: 经信令交换 Relay Candidate
    H<-->T: STUN 连通性检查通过 (Relay 路径就绪)
    T<-->C: 中继转发 DTLS 握手与 SRTP 加密媒体流
    H->>H: IceTransportController::SetRelayPath(true) → 切换 relay_start_bitrate (1.5 Mbps)
    C->>S: session_route (route="relay")
    Note over H,C: 中继运行期间，MiniRTC PunchRuntime 利用 DTLS 密钥发起有界 UDP 打洞与端口预测
    H<-->C: 若打洞成功 (relay_upgrade_0.1.24.patch)，热切换至 P2P 直连并下调中继负载
```

### 3.4 信令与媒体传输的独立关系

- **信令与媒体天然解耦**：信令仅负责身份鉴权、在线状态、房间准入（密码核验）、SDP/DTLS 指纹交换、ICE 候选交换与动态 TURN 凭据下发；媒体面（音视频 + 控制指令 + 文件/剪贴板）全部在 Peer 之间经由 `IceTransportController` → DTLS/SRTP 端到端加密传输，**信令服务器无法解密远控画面或键鼠数据**。
- **局域网直连模式验证了这一解耦**：`lan::Transport`（`apps/desktop/src/network/lan/`）完全绕开云端信令服务器，直接通过局域网自建 WSS 交换 SDP 后调用 `MiniRtcInitDirectPeer`（`IcePolicy::HostOnly`）建立直连媒体会话。

---

## 四、Windows 后台服务与 Android 客户端构建机制

### 4.1 Windows 无人值守与锁屏/UAC 远控机制（三进程模型）

CrossDesk 在 Windows 上具备高度成熟的无人值守架构（位于 `apps/desktop/src/platform/windows/service/`）：
1. **`crossdesk_service.exe`（Session 0，`NT AUTHORITY\SYSTEM`）**：注册为 Windows SCM 服务 `CrossDeskService`，监听控制台会话切换（`WTSGetActiveConsoleSessionId`、`SERVICE_CONTROL_SESSIONCHANGE`、RDP 切换）以及 `LogonUI.exe`/`consent.exe`/`LockApp.exe`。
2. **`crossdesk.exe --unattended-host`（活动控制台会话，`SYSTEM`）**：由服务拉起，加载受 ACL 保护的机器级配置与 Ed25519 身份（`UnattendedDataPath()`），在用户未登录桌面、锁屏、注销及关闭主界面时持续持有 MiniRTC 信令连接与被控会话。用户打开主界面时，GUI 通过本地命名管道 `LocalHostChannel` 代理绑定到该后台 Host Peer，关闭 GUI 绝不中断远控。
3. **`crossdesk_session_helper.exe`（`WinSta0\Winlogon` / `Default`）**：解决安全桌面（锁屏/登录界面/UAC 提权弹窗）的画面采集（共享内存 `Global\CrossDeskSecureDesktopFrame-<sid>`）与输入注入（`\\.\pipe\CrossDeskSecureInputHelper-<sid>`）及 `SendSAS()` 发送 Ctrl+Alt+Del。

> **架构启示**：未来 Windows 端接入 FN Connect 的 `FnSessionManager` 与保活模块**必须驻留在 `--unattended-host` / Peer 运行时层（或与托管服务协同）**，绝不能只写在 Slint GUI 窗口层，否则锁屏/未登录桌面时将无法自动刷新飞牛会话！

### 4.2 Android 客户端架构与构建方式

- **定位**：当前上游 Android 客户端为**主控端（Controller-only）**，暂不包含 Android 被控推流。
- **构建方式**：Gradle `9.9.0` + AGP `9.1.0` + JDK 17 + NDK `28.2.13676358`；`preBuild` 自动执行 `apps/android/scripts/build_native.py` 调用 Xmake `3.1.1` 编译 `libcrossdesk_android.so`（静态链接 `minirtc`、`openssl3`、`libyuv`、`libs/wire`、`libs/controller`，启用 16 KB 页对齐，目标 ABI `arm64-v8a`）。
- **核心桥接**：`apps/android/native/rtc_bridge.cpp` ↔ `NativeSession.java`，通过 `MiniRtcSetAndroidJavaVm()` 启用 MediaCodec 硬解零拷贝上屏（`ANativeWindow`）；自动导出系统信任 CA 到 `trusted-roots.pem`（v1.7.8+ 已支持用户安装 CA 证书）；通过 `ConnectivityManager.registerDefaultNetworkCallback` 在 Wi-Fi/移动网切换时调用 `MiniRtcVerifySignal()`；通过 `RemoteSessionService`（`FOREGROUND_SERVICE_SPECIAL_USE` + `PARTIAL_WAKE_LOCK`）实现切后台与画中画会话保活。

---

## 五、原有功能保护矩阵（改造红线清单）

| 原有功能 | 实际源码实现位置 | 平台支持 | 改造保护要求 |
| :--- | :--- | :--- | :--- |
| 屏幕采集 | `apps/desktop/src/platform/{windows,macos,linux}/screen_capturer/`（DXGI/WGC/GDI、SCK、X11/Wayland/DRM） | Win / macOS / Linux | 零修改 |
| 音频传输与虚拟麦克风 | `speaker_capturer/`、`virtual_microphone/`、`AudioPlayer.java` | 全平台 | 零修改 |
| 硬件编解码 | `minirtc/src/media/video/{nvcodec,wmf,video_toolbox,mediacodec,harmony}/` | 全平台（Win QSV/NVENC/AMF、Android MediaCodec 等） | 零修改 |
| 键鼠控制与原生多点触控 | `device_controller/`、`libs/wire/include/remote_action.h`、`windows_input_injector.cpp`（`InjectTouchInput`） | 全平台（触控主机端为 Win） | 零修改 `libs/wire` |
| 隐私屏幕 | `apps/desktop/src/privacy/`、`platform/windows/privacy/` | Win / macOS / Linux | 零修改 |
| 虚拟显示器（VDD） | `platform/windows/virtual_display/`（Amyuni `usbmmidd_v2`）、macOS `CGVirtualDisplay`、Linux headless | Win / macOS / Linux | 零修改（十一阶段超级屏优先复用此模块） |
| 多显示器切换与分辨率调整 | `display_stream_id.h`、`display_resolution_runtime.cpp` | Win / macOS / Linux | 零修改 |
| 文件传输与远程文件浏览 | `libs/controller/include/file_*`、`libs/wire/src/file_transfer.cpp`（64 KB 分片走 KCP `file` 流） | Desktop / Mobile / Web | 零修改 |
| 剪贴板同步（文本与文件） | `apps/desktop/src/tools/clipboard*.cpp`（Linux 含 FUSE 延迟拉取）、`web_clipboard_protocol.h` | Desktop（文本+文件）、Mobile/Web（文本） | 零修改 |
| 无人值守与锁屏/UAC 远控 | `platform/windows/service/*`、`unattended_application.cpp` | Win 完整；Linux/macOS 守护进程 | 严禁破坏 Session 0 安全边界与 `LocalHostChannel` |
| 设备密码与可信设备 | `device_login.cpp`、`trusted_devices.cpp`、`mobile_device_trust.cpp` | Desktop / Mobile | 不可因接入飞牛而弱化或移除 |
| 网页远控 | `crossdesk-web-client/*` ↔ MiniRTC `DataChannelConnection` | 浏览器 → 桌面主机 | 保持 `DataChannelConnection` 与 WSS 兼容 |
| 原有 P2P、LAN 直连与 TURN | `network/lan/`、`minirtc/src/ice/`、`crossdesk-server/` | 全平台 | 默认完全保留，飞牛开关关闭后 100% 回归原版 |

---

## 六、可扩展网络传输接口与推荐改造路线分析

### 6.1 已有可扩展接缝（最小侵入点）

1. **信令层（已具备天然抽象）**：
   - MiniRTC 中 `MiniRtcConnection` 与 `DataChannelConnection` **均不直接依赖 `WsClient`**，而是依赖抽象接口 `SignalSender`（`minirtc/src/ws/signal_sender.h`：`virtual int Send(const std::string&) = 0`）与 `CallbackSignalSender`。
   - `MiniRtcParams::on_signal_exchange` 支持拦截登录与消息交互；`PeerConnection::InitDirect` / `ReceiveDirect` 已支持完全外部注入信令 JSON。
   - **推荐扩展方式**：在 `PeerConnection` 上复用 `InitDirect` 模式新增 `InitExternalSignaling` + `MiniRtcReceiveExternalSignal`，或扩展 `WsClient` 支持自定义请求头（`Cookie: mode=relay; fnos-token=...; os-access-code=...`）与路径（`/app/crossdesk/signal/ws`）。这样 **0 修改** CrossDesk 信令协议业务状态机！
2. **媒体传输层（三大备选路线对比）**：

| 维度 | 方案 A：UDP/TURN-over-WSS 本地隧道桥（Sidecar / Local Bridge） | 方案 B：MiniRTC 内新增薄型 `PacketTransport` + `FnConnectRelayTransport` | 方案 C：复用 `ConnectionInterface` 新增第三种连接实现 |
| :--- | :--- | :--- | :--- |
| **实现原理** | 本地桥接模块把 CrossDesk 发往本地环回 Coturn/UDP 的报文封装进 FN Connect 二进制 WSS，NAS 端解封装后转发至本机 Coturn 或直接对端配对 | 在 `minirtc/src/transport/` 抽出 ~6 个方法的 `PacketTransport` 接口（`IceAgent` 与 `FnConnectRelayTransport` 并列），直接将 DTLS/SRTP 原始数据报跑在二进制 WSS 上 | 在 `PeerConnection` 并列 `MiniRtcConnection`/`DataChannelConnection` 新增 `FnConnectConnection` |
| **上游代码侵入度** | **极低**（几乎零改动 MiniRTC 与 `libnice`） | **低**（仅在 `IceTransportController` 下方解耦 `IceAgent*` 为 `PacketTransport*`，不碰媒体/QoS/FEC/KCP） | 中（需复用或包装大量 `IceTransportController` 媒体生命周期代码） |
| **端到端加密保留** | 100% 保留原有 DTLS + SRTP AES-128-GCM | 100% 保留原有 DTLS + SRTP AES-128-GCM | 需确保完整接入 DTLS + SRTP |
| **协议开销与 TCP-in-TCP 调优** | 多一层 TURN 头部开销；较难按通道区分实时媒体与可靠控制流，且易与 NACK/FEC 叠加重传 | **无 TURN 额外头**；可直接调用 `SetRelayPath(true)` 启用中继 GCC 策略、按需降低过量 FEC/NACK、丢弃积压旧帧 | 可完全自定义帧优先级与多路 WSS，但工程量与维护分叉风险最大 |
| **Android 适配难度** | 需在 Android 进程内运行本地环回代理线程并处理 Socket 绑定 | 直接编入 `libcrossdesk_android.so` 与桌面端共享 C++ 实现 | 需双端维护新连接生命周期 |
| **GPL 边界隔离** | 若独立进程运行，天然隔离 GPL 传染 | 与 `minirtc` 同属 `LGPL-3.0-only` | 与 `minirtc` 同属 `LGPL-3.0-only` |

> **当前阶段策略结论**：在第三阶段 **FN Connect Lab 真机验证**完成前，**暂不锁定方案 A 或方案 B**。将根据实测的 WSS 吞吐、P99 延迟、丢包下的队头阻塞严重程度及双外网并发表现，在 `FN_CONNECT_FEASIBILITY_REPORT.md` 结论明确后选定最终路线（当前从长期维护成本与媒体质量看，**方案 B 的薄型 `PacketTransport` 抽象 + 信令 `SignalSender` 适配**或**方案 A 作为首版快速验证桥接**均高度可行）。

### 6.2 明确不建议修改的核心模块

- `minirtc/src/qos/*` 与 `src/transport/paced_sender/*`（高度调优的 WebRTC GCC + Pacer 算法）
- `minirtc/src/media/*`（全平台硬件编解码器与零拷贝管线）
- `minirtc/src/fec/*`、`minirtc/src/srtp/*`、`minirtc/src/transport/channel/data_channel_*`（线级协议兼容红线）
- `minirtc/thirdparty/libnice/patches/*`（8 个互相依赖的 NAT/打洞补丁）
- `crossdesk/libs/wire/*`（全平台及 Web 端共享控制/文件/剪贴板协议）
- `crossdesk/apps/desktop/src/platform/windows/service/*` 核心权限边界与 `device_login`/`trusted_devices` 安全校验逻辑
