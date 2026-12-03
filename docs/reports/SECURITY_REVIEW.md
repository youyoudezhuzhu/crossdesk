# 安全审查报告（Security Review Report）

> **审查日期**：2026-12-02  
> **审查范围**：`fn-connect-lab/`、`network-adapters/`、`fnos/`、`apps/desktop/src/network/fnconnect/`、`apps/android/.../fnconnect/`

---

## 一、核心安全控制核验清单（对应任务书 10.2）

| 审查项 | 实现方式与源码位置 | 验证状态 |
| :--- | :--- | :---: |
| **服务端身份一致性验证** | `fnos/backend/store.go` 持久化生成 `server_fingerprint` 并通过 `/api/identity` 暴露；`network-adapters/fn-connect/transport_manager.go` 与 Android `FnSessionManager.java` 在跨 LAN/公网/FN Connect 切换时强制比对指纹，失配即拒绝接入并上报 `REMOTE_AUTH_FAILED` | **PASS**（已通过 `adapters_test.go` 伪造指纹单测） |
| **设备认证与授权撤销** | `fnos/backend/server.go` 完整保留上游 Ed25519 `login_challenge` 质询签名与加盐密码核验；管理员撤销设备授权时立即踢断在线连接并拒绝后续登录与被控接入 | **PASS**（已通过 `fnos/backend/server_test.go` 实测） |
| **防开放代理（中继访问控制）** | `fnos/backend/server.go` `/relay/ws` 与 `fn-connect-lab` `/ws/relay` 均强制校验 48-hex 随机会话/房间令牌（`subtle.ConstantTimeCompare`）与 2 端角色隔离，非法令牌返回 `403` | **PASS**（已通过单测实测） |
| **统一网关与 TCP 监听权限隔离** | `fnos/backend/server.go` 与 `fn-connect-lab/internal/labserver/server.go` 严格分离 `GatewayHandler()`（Unix Socket 信任 `X-Trim-*`）与 `DirectSignalHandler()`/`LANTCPHandler()`（TCP **绝不信任 `X-Trim-*`**，且管理后台严格拒绝非统一网关访问 `403`） | **PASS**（已通过伪造 Header 单测） |
| **消息长度、并发与内存上限** | WebSocket `SetReadLimit` 严格限制单帧上限（信令 128 KB，媒体 64 KB）；有界发送队列（64~128 帧）拥塞时丢弃最旧视频帧，杜绝 OOM；支持并发会话上限与单会话带宽上限 | **PASS**（代码审查 + 单测） |
| **防重连风暴与频率保护** | `ReconnectManager` 强制 `healthyDuration >= 15s` 才重置指数退避（1s → 30s + 25% 抖动），避免触发 FN Connect `HTTP 429` | **PASS**（已通过单测） |
| **凭据安全存储（禁明文密码）** | 桌面端 Windows 使用 Win32 DPAPI（`CryptProtectData`，支持 `CRYPTPROTECT_LOCAL_MACHINE`）；Android 使用 `AndroidKeyStore` AES-256-GCM；Go 适配层与测试客户端使用 AES-256-GCM + `0600` 权限，全程不持久化明文密码 | **PASS**（POSIX/Go 已实测；Win32 DPAPI & Android Keystore 待真机验证） |
| **TLS 证书严格校验** | 所有外部 HTTPS/WSS 客户端均不设置 `InsecureSkipVerify: true`（仅 NAS 服务端 WS Accept 为兼容 FN Connect `Host` 改写豁免 Origin-vs-Host 校验，且鉴权前置在 HTTP 阶段完成） | **PASS**（代码全量扫描） |
| **日志敏感信息脱敏** | `RedactSensitive` / `Redact` / `RedactSensitiveLog` / `FnConnectConfig.redactSensitive` 统一对 `fnos-token=`、`os-access-code=`、`longToken`、`Bearer `、`password=` 自动脱敏为 `[REDACTED]` | **PASS**（已通过 Go & C++ 单测） |
| **端到端媒体加密保留** | 方案 A 桥接模式不修改 MiniRTC `IceAgent` / `SrtpEngine`，所有音视频与控制指令仍由 OpenSSL DTLS + libsrtp AES-128-GCM 端到端加密，NAS 中继无法解密明文画面 | **PASS**（零改动上游加密栈） |
| **不绕过验证码与 2FA** | 检测到访问码（`x-trim-safe-code-challenge: 1`）、TOTP 2FA（`user.2fa.loginVerify`）或验证码要求时严格转交用户合法认证并准确上报 `REAUTH_REQUIRED` | **PASS**（Mock 单测验证） |

---

## 二、残留风险与后续加固建议

1. **直接 LAN TCP 信令 TLS 证书自动签发**：当前 `fnos/backend/main.go` 直连监听支持局域网明文 WS（内层媒体仍为 DTLS-SRTP 端到端加密）；正式外网直连（开启 `EnablePublic` 时）建议自动加载自签或 ACME TLS 证书升级为 WSS。
2. **FN Connect 协议变更风险**：外部客户端依赖的 `/websocket?type=main` 与 `fnos.net/api/v1/fn/con` 属于非官方公开接口，若飞牛后续变更接口或收紧条款，系统会自动提示 `FN_CONNECT_UNAVAILABLE` 并回退至原版 P2P / TURN。
3. **正式上架签名**：当前交付的 `.fpk` 使用 `fnpack 1.3.3 --nosign` 仅用于个人手动安装测试，公开发布前须通过飞牛开发者中心申请开发者证书重新签名打包。
