# 飞牛 fnOS、FPK、统一网关与 FN Connect 技术调研报告

> **调研日期**：2026-12-02  
> **适用范围**：CrossDesk × FN Connect 远程桌面改造项目（第一阶段交付物）  
> **核实标准**：本报告严格区分 **【已确认事实（官方文档 / 源码实证）】**、**【尚未确认的推测】** 与 **【需要真机验证的项目】**。所有开源项目结论均通过直接阅读源码核实，不以 README、Issue 设想或第三方教程作为唯一依据。

---

## 一、参考来源与基线清单

| 来源类型 | 名称 / 链接 | 版本 / Commit / 抓取日期 | 用途与核实范围 |
| :--- | :--- | :--- | :--- |
| 官方文档（实时抓取） | [飞牛应用开放平台 llms-full.txt](https://developer.fnnas.com/llms-full.txt) / [llms.txt](https://developer.fnnas.com/llms.txt) | 2026-12-02（172,167 B） | 应用框架、Manifest、权限、资源、应用入口、统一网关、向导、签名、`fnpack 1.3.3`、Open API |
| 官方文档镜像 | [ckcoding/fnnas-docs](https://github.com/ckcoding/fnnas-docs) | `55565f67a90327792e2255957f789076d77fdb0c`（2026-11-19） | 历史更新日志（`update-log.md`）交叉比对 |
| 官方打包工具 | `fnpack-1.3.3-linux-amd64`（`https://static2.fnnas.com/fnpack/fnpack-1.3.3-linux-amd64`） | `v1.3.3`，SHA-256 `1464d6aa9b995ebecb263c5ec60f0f4a7cbf45e0ce887836755fd65abd647d1e`（2026-12-02 实测下载） | 实际 FPK 构建、`--nosign` 与签名机制核实 |
| 官方打包工具（历史基线） | `fnpack-1.2.3-linux-amd64`（`https://static2.fnnas.com/fnpack/fnpack-1.2.3-linux-amd64`） | `v1.2.3`，SHA-256 `54b97fa7b70968c4d05c79840f5daeff508957d0bb2062fdb0376d00d9615c93` | 实测下载并校验，与 `fn-fpk-builder-skill` 契约一致 |
| 官方产品页 & 帮助中心 | [FN Connect 产品与资费页](https://fnnas.com/fn-connect)、[如何远程访问](https://help.fnnas.com/articles/v1/access/how-access)、[本地账号与云端账号区别](https://help.fnnas.com/articles/v1/contact/account-diff)、[双重验证 2FA](https://help.fnnas.com/articles/v1/settings/setup-2fa)、[访问码](https://help.fnnas.com/articles/v1/safety/access-code) | 2026-12-02 抓取 | 套餐带宽/流量/计费周期、账号体系、2FA、访问码门禁 |
| 官方服务条款 | [FN Connect 用户协议](https://fnnas.com/terms-of-fn-connect) | 2026-12-02 抓取 | 权利限制、反编译/衍生互联条款、服务协议风险评估 |
| 开源项目（源码核实） | [rectcircle/fn-connect-private-network](https://github.com/rectcircle/fn-connect-private-network)（MIT） | `42f52bba9d7b179da4b0d4fad94ac6e17c4b9730`（2026-12-02） | 真实生产级 FN Connect 第三方客户端/服务端实现（Go + FPK + 统一网关二进制 WSS 隧道） |
| 开源项目（源码核实） | [donnel666/fnos-git-auth](https://github.com/donnel666/fnos-git-auth)（MIT） | `29b961351ea5cc9b37db8026829944b73c180aae`（2026-11-27） | Python CLI 登录 `/websocket?type=main`、RSA+AES 加密与 `entry-token` 交换对照 |
| 开源 FPK 工程契约 | [kci-lnk/fn-fpk-builder-skill](https://github.com/kci-lnk/fn-fpk-builder-skill) | `497d6a435d45051c9062655d151e6adb772e4bae`（2026-07-25） | 实机 `x86_64` fnOS 冒烟实证、FPK 归档校验、ELF 架构审查规则 |

---

## 二、飞牛 fnOS 应用开发机制总结

### 2.1 系统基础与安装目录规范

- **底层系统**：【已确认】fnOS 基于 **Debian GNU/Linux 12 (bookworm)** 用户态运行，支持 `x86_64`（manifest 标记 `x86`）与 `ARM64`（manifest 标记 `arm`）。
- **默认系统 Web 端口**：【已确认】官方帮助文档标注默认 HTTP 端口 `8000` / HTTPS 端口 `8001`（历史版本及部分设备配置亦常见 `5666`/`5667`，实际以 NAS 上 `/usr/trim/etc/network_gateway_setting.conf` 中的 `schema.http.port`、`schema.https.port`、`force_https` 为准，见 `fn-connect-private-network/internal/server/fnos_info.go`）。
- **已安装应用标准目录树**（来源：`developer.fnnas.com/docs/core-concepts/framework`）：

```text
/var/apps/{appname}/
├── cmd/          # 生命周期脚本（install_init / install_callback / main / upgrade_* / uninstall_* / config_*）
├── config/       # privilege（运行用户权限）、resource（共享目录 / docker / api-scope）
├── manifest      # 应用元数据（无扩展名）
├── ICON.PNG      # 64x64 图标
├── ICON_256.PNG  # 256x256 图标
├── target -> /vol{n}/@appcenter/{appname}   # 只读/安装程序文件（由 app.tgz 解压而来）
├── etc    -> /vol{n}/@appconf/{appname}     # 持久化配置文件（升级保留）
├── var    -> /vol{n}/@appdata/{appname}     # 持久化运行数据/日志/PID（重启与升级保留）
├── tmp    -> /vol{n}/@apptemp/{appname}     # 临时文件
├── home   -> /vol{n}/@apphome/{appname}     # 应用用户数据目录
├── meta                                     # 元数据目录
├── share(s)/                                # data-share 软链（文档存在 share/ 与 shares/ 混用，切勿硬编码）
└── wizard/                                  # 安装/升级/卸载/配置向导 JSON
```

> **工程规范**：严禁在脚本或程序中硬编码 `/vol1/@appcenter/...` 或 `/var/apps/...`，必须使用 fnOS 注入的 `TRIM_*` 环境变量（`TRIM_APPDEST`、`TRIM_PKGETC`、`TRIM_PKGVAR`、`TRIM_PKGTMP`、`TRIM_PKGHOME`、`TRIM_PKGMETA`、`TRIM_APPDEST_VOL`）。

### 2.2 环境变量与权限模型

- **核心运行时环境变量**（来源：`developer.fnnas.com/docs/core-concepts/environment-variables`）：
  - 应用信息：`TRIM_APPNAME`、`TRIM_APPVER`、`TRIM_OLD_APPVER`、`TRIM_APP_STATUS`（`INSTALL`/`START`/`UPGRADE`/`UNINSTALL`/`STOP`/`CONFIG`）。
  - 路径：`TRIM_APPDEST`（`target`）、`TRIM_PKGETC`（`etc`）、`TRIM_PKGVAR`（`var`）、`TRIM_PKGTMP`（`tmp`）、`TRIM_PKGHOME`（`home`）。
  - 用户上下文：`TRIM_USERNAME`/`TRIM_GROUPNAME`/`TRIM_UID`/`TRIM_GID`（专用包用户）与 `TRIM_RUN_USERNAME`/`TRIM_RUN_UID`（当前脚本执行用户，在 `run-as=root` 时二者不同）。
  - 网络与资源：`TRIM_SERVICE_PORT`、`TRIM_DATA_SHARE_PATHS`、`TRIM_DATA_ACCESSIBLE_PATHS`。
  - 开放 API 认证：`TRIM_API_TOKEN`（每次从进程环境变量实时读取，**严禁持久化或暴露给前端**）。
  - 用户可见错误输出：`TRIM_TEMP_LOGFILE`（脚本失败退出前向此文件写入简明错误提示，应用中心会直接展示给用户）。
  - 系统上下文：`TRIM_SYS_VERSION`、`TRIM_SYS_ARCH`、`TRIM_KERNEL_VERSION`、`TRIM_SYS_MACHINE_ID`、`TRIM_SYS_LANGUAGE`、`TRIM_SYS_TIMEZONE`（fnOS ≥ `1.2.1200`）。
  - 向导变量：直接使用 `wizard/*` 中的 `field` 名称（**不带 `TRIM_` 前缀**，官方建议以 `wizard_` 命名）。
- **权限模型（`config/privilege`）**：
  - 强烈默认使用 `"defaults": {"run-as": "package"}` 配合专用 `username` / `groupname`（最小权限隔离）。
  - 仅在必须配置内核网络/设备时使用 `"run-as": "root"`，且常驻对外服务应通过 `runuser -u "$TRIM_USERNAME"` 降权运行（如 `fn-connect-private-network` 拆分为非特权 `fncpn-server.service` 与特权 `fncpn-server-privileged.service`）。
  - 本项目 **FN Connect Lab** 及 **CrossDesk 服务端**均无需内核 TUN/iptables，使用 `run-as: package` 即可完全满足要求。

### 2.3 生命周期脚本与退出码契约

`cmd/main` 必须支持 `start`、`stop`、`status` 三个参数，遵循严格退出码规范（来源：`developer.fnnas.com/docs/core-concepts/framework`）：

| 命令 | 退出码 `0` | 退出码 `1` | 退出码 `3` |
| :--- | :--- | :--- | :--- |
| `start` | 启动成功（幂等：已在运行也返回 `0`） | 启动失败（写 `TRIM_TEMP_LOGFILE`） | — |
| `stop` | 停止成功（幂等：未运行也返回 `0`） | 停止失败 | — |
| `status` | **正在运行** | 异常 | **未运行** |

- **升级与数据保留**：【已确认】所有配置与状态应存入 `TRIM_PKGETC`（`etc`）与 `TRIM_PKGVAR`（`var`），绝不写入 `TRIM_APPDEST`（`target`）。升级时系统依次执行 `upgrade_init` → 替换 `target` → `upgrade_callback`。
- **实机重装注意事项**（来源：`fn-fpk-builder-skill/references/remote-testing.md` 实证）：在 `appcenter-cli 1.0.1` 命令行调试场景下，直接覆盖 `install-fpk` 已安装应用可能异常，命令行测试建议先 `stop` → `uninstall` → 确认 `status=noinstall` → 再 `install-fpk`；而正常版本升级走应用中心升级流程。

---

## 三、FPK 原生应用构建与签名流程

### 3.1 包源码结构与内部归档格式

- **源码工程目录**（`fnpack` 强制预检项，来源：`developer.fnnas.com/docs/cli/fnpack`）：
  ```text
  <app>/
  ├── manifest             # 必填 key=value（appname 建议 3~32 字符 ^[A-Za-z0-9][A-Za-z0-9._-]{2,31}$）
  ├── ICON.PNG             # 必填 64x64 PNG/JPG（sRGB, <=1MB, 圆角矩形风格）
  ├── ICON_256.PNG         # 必填 256x256 PNG/JPG
  ├── config/
  │   ├── privilege        # 必填合法 JSON
  │   └── resource         # 必填合法 JSON（无需求时为 {}）
  ├── cmd/                 # 必填目录（9 个生命周期脚本，建议 chmod 0755）
  ├── wizard/              # 必填目录（可选 install/upgrade/uninstall/config JSON）
  └── app/                 # 必填目录，会被打包为 app.tgz 解压至 target/
      ├── bin/             # 原生静态编译二进制（如 Go CGO_ENABLED=0）
      └── ui/              # manifest 声明 desktop_uidir=ui 时必填
          ├── config       # 桌面入口与统一网关注册 JSON
          └── images/      # icon_64.png, icon_256.png
  ```
- **实测 `.fpk` 内部结构**（`fnpack 1.2.3 / 1.3.3`）：
  - 外层为 **gzip 压缩 tar 归档**，包含 `manifest`、`app.tgz`、`cmd/`、`config/`、`wizard/`、`ICON.PNG`、`ICON_256.PNG`（签名包另含 `META-INF/signature.json`、`META-INF/checksums.json`、`META-INF/developer.crt`）。
  - `manifest` 中自动写入 `checksum=<md5>`，等于 **`app.tgz` 精确字节内容的 MD5 值**。
- **架构适配要求（x86_64 与 ARM64）**：
  - `manifest` 中已废弃旧字段 `arch`，统一使用 `platform`：
    - `platform=x86`：仅含 `EM_X86_64` ELF 二进制（适配发起人的 Intel N150 NAS）。
    - `platform=arm`：仅含 `EM_AARCH64` ELF 二进制。
    - `platform=all`：仅当包内**不含任何架构相关二进制**（如纯脚本/纯静态/Docker 镜像拉取）时方可使用。
  - **零 Docker / 零外部运行时优势**：使用 Go（`CGO_ENABLED=0`）或 C++ 静态编译生成原生单二进制，分别构建 `x86` 与 `arm` 两份 `.fpk`，无需用户安装 Docker、无需配置 Docker Compose、无需安装 `nodejs_v22`/`python312` 运行时依赖包，也无需 SSH 手工启停。

### 3.2 `fnpack 1.3.3` 构建与签名机制（2026-12-02 实测确认）

- **最新官方 CLI**：`fnpack 1.3.3`（本环境实测从 `https://static2.fnnas.com/fnpack/fnpack-1.3.3-linux-amd64` 下载成功，SHA-256 `1464d6aa9b995ebecb263c5ec60f0f4a7cbf45e0ce887836755fd65abd647d1e`）。
- **本地开发与手动安装**：执行 `fnpack build --nosign -d <staging_dir>` 生成无签名调试包。在飞牛应用中心「手动安装」时系统会弹出「未经验证应用安全提示」，用户确认来源后即可正常安装运行。
- **正式上架应用中心**：需在飞牛开发者中心申请开发者证书，通过 `fnpack cert import` 导入私钥与证书后执行 `fnpack build` 签名；带 `--nosign` 的包不允许提交应用商店审核。

---

## 四、统一网关（Unified Gateway）工作原理

> 官方文档：`https://developer.fnnas.com/docs/core-concepts/gateway-registration/`（2026-12-02 实时确认；旧方案 `index.cgi` 已被官方文档正式移除）

### 4.1 注册配置与请求路由

在 `app/ui/config` 中声明：

```json
{
  ".url": {
    "fnconnectlab.main": {
      "title": "FN Connect Lab",
      "icon": "images/icon_{0}.png",
      "type": "iframe",
      "protocol": "",
      "gatewayPrefix": "/app/fnconnectlab",
      "gatewaySocket": "app.sock",
      "url": "/app/fnconnectlab",
      "allUsers": true
    }
  }
}
```

关键契约规则（已确认）：
1. **最低系统版本**：国内版使用统一网关需在 `manifest` 声明 `os_min_version=1.1.3100`；若使用 Open API / JS SDK（`@trimjs/web-app`），需声明 `micro_app=true` 且要求 `fnOS >= 1.2.0401`。
2. **端口字段忽略**：统一网关模式下 `protocol` 与 `port` 被忽略，`manifest` 中可省略 `service_port` 并设置 `checkport=false`。
3. **路径前缀规则**：`gatewayPrefix` 必须为 `/app/{appname}` 或 `/app/{appname}/{customPath}`，避免使用点号 `.`；**网关转发请求时保留完整前缀路径（不自动 strip 前缀）**，应用后端需自行匹配或剥离 `gatewayPrefix`。
4. **Unix Socket 位置**：`gatewaySocket` 仅填相对 `${TRIM_APPDEST}`（即 `/var/apps/{appname}/target/`）的 Socket 文件名或子路径（如 `app.sock` 或 `run/app.sock`），权限需允许系统网关进程读写（常见 `0666` 或同组 `0660`）。
5. **HTTP 与 WebSocket 复用**：WebSocket Upgrade 请求直接复用同一 `gatewayPrefix` 与 Unix Socket（如 `/app/fnconnectlab/ws/relay`），在握手阶段同样注入可信身份 Header。
6. **网关注入的可信身份 Header**：
   - `X-Trim-Userid`：当前已登录 NAS 用户 UID（如 `1000`）
   - `X-Trim-Username`：当前 NAS 用户名（如 `admin`）
   - `X-Trim-Isadmin`：是否为管理员（`true` / `false`）
7. **未鉴权路径现状**：【已确认】官方文档**未提供**任何允许统一网关跳过 NAS 登录态校验的白名单配置字段。到达应用 Unix Socket 的统一网关请求默认**均须先通过 NAS 登录态（`fnos-token`）校验**。
8. **安全边界**：若应用同时监听局域网 TCP 端口与统一网关 Unix Socket，**绝对禁止在 TCP 监听器上信任 `X-Trim-*` Header**（客户端可伪造），TCP 端口必须使用独立的令牌/HMAC 鉴权。

### 4.2 系统开放 API（Open API）能力边界

核实 `https://developer.fnnas.com/api/overview`（2026-12-02）：第一期开放 API 仅涵盖：
- 文件共享授权 / 用户个人目录授权（`trim.file.sharedAccess`、`trim.file.userAccess`）
- 文件权限校验与路径转换（`trim.file.userAcl`、`trim.file.path`）
- 平台配置读取（`trim.system.getPlatformConfig`）与宿主页面路由/交互（`@trimjs/web-app`）

**重要结论**：【已确认】截至 2026-12-02，飞牛官方开放平台**尚未提供**面向外部原生客户端（Windows / Android）的 **FN Connect 第三方 OAuth 授权接口、独立 API Key 签发接口、会员流量查询接口或官方 SDK**。

---

## 五、FN Connect 飞牛远程架构与认证机制（源码级实证）

通过对官方帮助文档以及开源项目 `rectcircle/fn-connect-private-network`（Go）与 `donnel666/fnos-git-auth`（Python）的逐行源码审计，已查明 FN Connect 的实际工作机制如下：

### 5.1 六类身份与凭据概念严格区分

| 概念 | 实际角色 | 外部客户端（Windows/Android）是否需要 |
| :--- | :--- | :--- |
| **飞牛云账号（手机号）** | 绑定在 NAS 端用于激活 FN Connect、管理 FN ID 与购买/绑定付费会员权益 | **不需要**（已源码实证：`fncpn` 与 `fnos-git-auth` 均不登录飞牛云账号） |
| **FN ID** | NAS 设备在 FN Connect 中的全局唯一标识，对应公网中继域名 `<fn-id>.fnos.net` | **需要**（用于发现接口与中继连接地址） |
| **访问码（Access Code，fnOS ≥ 1.2.0203 可选）** | 设备入口前置门禁，验证通过后签发 `Cookie: os-access-code=<session>` | 若 NAS 开启了访问码，则**必须先通过访问码校验** |
| **NAS 本地账号（用户名/密码 + 可选 TOTP 2FA）** | fnOS 系统内创建的本地管理员或普通用户账号 | **需要**（用于通过 `/websocket?type=main` 建立 NAS 登录会话） |
| **NAS 登录会话（`fnos-token` / `longToken` / `secret`）** | 登录成功后由 NAS 签发：`fnos-token` 用于网关鉴权、`longToken` 用于无密续签、`secret` 用于 WS RPC HMAC-SHA256 签名 | **核心凭据**（可安全持久化，无需明文保存密码） |
| **第三方应用自身认证** | CrossDesk 自身的设备 ID、Ed25519 设备密钥、远程访问密码、可信设备及中继房间令牌 | **必须完整保留**（不得因已通过飞牛网关就取消 CrossDesk 自身鉴权） |

### 5.2 FN Connect 网络连接与地址发现机制

```mermaid
flowchart LR
    C["外部客户端<br/>(Windows / Android)"]
    D["FN ID 发现服务<br/>POST https://fnos.net/api/v1/fn/con"]
    EDGE["FN Connect 云端中继边缘<br/>https/wss://&lt;fn-id&gt;.fnos.net<br/>(Cookie: mode=relay)"]
    GW["fnOS 统一网关<br/>(校验 Access Code + fnos-token<br/>注入 X-Trim-* Header)"]
    SOCK["应用 Unix Socket<br/>/var/apps/&lt;app&gt;/target/app.sock"]
    APP["原生应用进程<br/>(FN Connect Lab / CrossDesk Server)"]

    C -- "1. 可选发现 (LAN IP / 公网 IPv6 / fn 域名)" --> D
    C -- "2. WSS/HTTPS + Cookie: mode=relay;<br/>os-access-code; fnos-token" --> EDGE
    EDGE -- "3. 加密隧道转发至 NAS" --> GW
    GW -- "4. Unix Domain Socket" --> SOCK
    SOCK --> APP
```

1. **官方连接优先级**（来源：`fnnas.com/fn-connect`、`help.fnnas.com/articles/v1/access/how-access`）：
   - 官方飞牛 App / Web 端按 **局域网直连 → 公网 IP 直连 → 客户端 P2P（两端 IPv6 可通时） → FN Connect 云端中继** 自动择优；**仅在使用云端中继时计入会员高速流量**。
   - **重要区分**：飞牛的「自动选路与 IPv6 P2P」是官方飞牛 App/前端实现的调度逻辑；**第三方原生客户端直接访问 `wss://<fn-id>.fnos.net/app/<appname>/...` 并携带 `Cookie: mode=relay` 时，走的是 FN Connect HTTPS/WSS 中继通道**。因此 CrossDesk 第三方客户端必须自行实现「局域网直连 → 公网/P2P 穿透 → FN Connect 中继 → 原生 TURN」的多路径探测。
2. **FN ID 发现接口（源码实证，非官方公开文档接口）**：
   - `fn-connect-private-network/internal/client/discovery.go` 实证调用 `POST https://fnos.net/api/v1/fn/con`，请求体 `{"fnId":"<fn-id>"}`，附加来自公开前端 JS 的 `fn-sign`（SHA-256）与 `authx`（MD5）签名头，无需用户登录，返回 `ipv4[]`（局域网 IP）、`ipv6[]`/`publicIpv6[]`、`publicIpv4[]`、`fn[]`（中继主机名）、`port.httpPort`/`port.httpsPort`、`forbbidPublicIpv6`。
   - **工程策略**：发现接口属于未公开前端协议，未来可能变更签名密钥；因此客户端**不得强依赖**该接口，应将其作为可选辅助探测，始终支持直接回退至 `https://<fn-id>.fnos.net` 与用户配置的局域网地址（如 `192.168.31.50`）。
   - **NAS 本机自查 FN ID**：NAS 端应用可通过本机 Unix Socket `/run/trim-connect.sock` 发送 `GET http://localhost/trimfn` 直接读取本机已绑定的 FN ID（源码实证：`fn-connect-private-network/internal/server/fnos_info.go`）。
3. **支持协议与已实证传输能力**：
   - 【已确认】支持 **HTTPS API**、**WebSocket（WSS）**、**二进制 WebSocket 帧（`websocket.MessageBinary`）** 以及**长期持续双向通信**（`fn-connect-private-network` 已在生产环境通过 `wss://<fn-id>.fnos.net/app/fncpn/relay/v1/wireguard` 将 WireGuard UDP 数据报 1:1 封装在二进制 WebSocket 帧中承载任意 TCP/UDP 流量）。
   - 【已确认】FN Connect **不直接开放任意原始 TCP/UDP 端口转发**（如直接 SSH 或原始 UDP TURN 端口无法直接穿透 `<fn-id>.fnos.net`），所有经 FN Connect 中继的流量必须经由 HTTPS/WSS 进入统一网关或系统 Web 路由。

### 5.3 认证、访问码、2FA 与无密会话恢复流程（源码实证）

1. **强制中继路由 Cookie**：请求 `<fn-id>.fnos.net` 时需携带 `Cookie: mode=relay`，否则边缘节点可能返回 FN Connect 引导跳转页而非穿透至 NAS 网关。
2. **访问码门禁检测与验证（fnOS ≥ 1.2.0203）**：
   - 探测应用版本/健康端点时（禁止重定向），若响应头出现 `x-trim-safe-code-challenge: 1`，或 `Location`/HTML 响应体包含 `/access_code_verify`（注意：常返回 **HTTP 200** 而非 401！），说明 NAS 启用了访问码。
   - 合法验证方式：`GET https://<fn-id>.fnos.net/access_code_verify`，携带 `x-access-code: base64(utf8(code))`、`x-access-source: web`、`Cookie: mode=relay`；返回 `204 No Content` 并下发 `Set-Cookie: os-access-code=<session>`（错误返回 `401/403`，频繁失败返回 `429` 触发临时封禁）。
3. **NAS 本地账号登录（`wss://<fn-id>.fnos.net/websocket?type=main`）**：
   - **Web 加密登录流程**（与浏览器一致，最安全，推荐默认采用）：
     1. 发送无签名 JSON：`{"req":"util.crypto.getRSAPub","reqid":"..."}` → 获取 RSA 公钥 `pub` 与会话标识 `si`（若缺省则调用 `util.getSI`）。
     2. 随机生成 32 字节 AES-256 密钥与 16 字节 IV，将 `user.login`（`user`、`password`、`stay: 1`、`deviceType: "Browser"`、`deviceName`、`did`、`si`）用 **AES-256-CBC + PKCS#7** 加密为 `aes`，用 **RSA PKCS#1 v1.5** 加密 AES 密钥为 `rsa`。
     3. 发送外层加密帧：`{"req":"encrypted","iv":"...","rsa":"...","aes":"..."}`。
     4. 若账号未开启 2FA，直接返回 `result: "succ"`、`token`（即 `fnos-token`）、`longToken`、AES 加密后的 `secret`（解密后 Base64 即为 HMAC-SHA256 签名密钥）、`uid`、`admin`。
   - **2FA（TOTP 双重验证）流程**：
     - 若返回 `token == ""` 且存在 `accessToken` 或 `isTwofaEnforced: true`：若未绑定 2FA 则提示用户前往 fnOS Web 绑定；否则在同一 WS 连接上由用户输入 6 位 TOTP 验证码，发送 `user.2fa.loginVerify`（可勾选 `isTrustedDevice: true` 标记信任设备，后续登录免二次 OTP，官方帮助中心已确认支持信任设备）。
4. **后续 WS RPC 签名格式**：`Base64(HMAC-SHA256(Base64Decode(secret), jsonBytes)) + jsonBytes`（直接拼接，无分隔符）。
5. **无密会话恢复（无人值守关键机制）**：
   - 客户端**无需保存明文密码**，仅安全持久化 `token`（`fnos-token`）、`longToken`、`secret`、`did`、`os-access-code`。
   - 当统一网关返回失效响应时（**关键实证坑点**：失效的 `fnos-token` 常返回 **HTTP 200** 且响应体为纯文本 `"invalid token"`，或 `401/403`/跳转 `/login`），客户端先通过 `util.getSI` + HMAC 签名的 `user.authToken` 校验；若已被拒绝，直接调用 HMAC 签名的 `user.tokenLogin`（传入 `longToken`、`si`、`did`）换取新的 `fnos-token`！
6. **已实证的协议坑点（必须内置防护）**：
   - **Host 头改写**：FN Connect 会改写回源请求 `Host` 头，NAS 端 WebSocket 服务端不得依赖 `Origin == Host` 严格校验，应依赖统一网关 `X-Trim-Userid` + 应用层令牌鉴权。
   - **不支持 RFC 6455 Ping**：fnOS `/websocket?type=main` 不回复协议层 Ping，需关闭自动 Ping，改用应用层 JSON `{"req":"ping"}` ↔ `{"res":"pong"}`（15s 间隔，45s 超时）与签名 `{"req":"user.active"}`（60s 间隔）。
   - **防重连风暴与 HTTP 429**：NAS 离线或被限流时，FN Connect 可能先完成 WSS 握手再瞬间断开；客户端必须要求连接稳定存活 `>= 15s`（`healthyDuration`）才重置指数退避（1s → 30s + 抖动），避免 1s 级高频重连触发边缘 `429`。
   - **关闭 WS 压缩**：二进制媒体/隧道帧必须关闭 `permessage-deflate`（`CompressionDisabled`），避免对已加密/已压缩音视频流做无意义压缩导致 CPU 飙升与额外延迟。

---

## 六、会员套餐、流量规则与服务协议风险

### 6.1 官方当前套餐与计费规则（2026-12-02 核实自 `https://fnnas.com/fn-connect`）

| 套餐等级 | 价格 | 终端设备数 | 理论峰值中继带宽 | 高速中继流量额度 | 流量耗尽后行为 |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **基础版** | 免费（¥0/年） | 不限制 | **2 Mbps** | — | — |
| **体验版** | ¥1/天（限购一次） | 不限制 | **12 Mbps** | 1 GB / 周期 | 降至基础版（2 Mbps） |
| **高级版（发起人当前套餐）** | **¥99/年**（原价 ¥398/年） | 不限制 | **12 Mbps** | **500 GB / 31天** | **降至基础版（2 Mbps）** |
| **专业版** | 首单 ¥249/年（原价 ¥698/年） | 不限制 | **40 Mbps** | 1000 GB / 31天 | 降至基础版（2 Mbps） |

- **已确认规则**：
  - **计费周期**：标准为 **31 天**（非自然月），自权益生效当天起算，31 天后重置。
  - **免流量场景**：仅在使用 **FN Connect 中继转发服务**时统计流量；局域网直连、公网直连、P2P 直连**不消耗**会员中继流量。
  - **实际带宽上限**：受限于 `min(权益峰值 12 Mbps, NAS 家庭宽带上行带宽)`。
  - **权益归属**：绑定在飞牛账号下，支持设备间解绑/换绑，重装系统不丢失权益。

### 6.2 潜在服务协议（ToS）与合规风险（必须明确披露）

核实 [FN Connect 用户协议](https://fnnas.com/terms-of-fn-connect)（2026-12-02 全文抓取）：
1. **个人非商业用途限制（第 1.6 条、第 5.3 条）**：授予个人、不可转让、非商业化目的使用许可；禁止用于商业销售、捆绑或对外提供开放中继代理服务。本项目发起人用于个人自有 NAS 与自有设备远控，**切忌做成对外开放代理**。
2. **禁止反向工程与未经授权互联条款（第 5.1 条、第 6.4.7 条）**：条款明文限制对本软件进行反向工程/反编译，以及未经书面同意借助本软件发展衍生互联插件/服务。
   - **现状与缓解**：NAS 服务端接入完全采用飞牛官方公开文档的 **FPK + 统一网关（`/app/{appname}` + Unix Socket）**，属于 100% 官方支持的第三方应用接入机制；但外部原生客户端（Windows/Android）自动完成 `fnos.net` 发现与 `/websocket?type=main` 登录使用的是非官方公开客户端协议（与 `fn-connect-private-network`、`fnos-git-auth` 相同），存在**协议变更失效风险**及**服务方按第 6.1/6.4.7 条调整限流或封禁非官方 UA/访问模式的风险**。
3. **合规红线**：严格遵守总原则——不绕过会员权限、不绕过 12 Mbps/500 GB 限速与流量计量、不绕过访问码/2FA/验证码、提供一键完全关闭飞牛功能恢复原版 CrossDesk。

---

## 七、事实、推测与真机验证矩阵

### 7.1 已确认的事实（Confirmed Facts）

- fnOS 原生 FPK 支持纯静态编译原生二进制（Go/C++），零 Docker、零 SSH、支持 `x86` 与 `arm`。
- 官方 `fnpack 1.3.3` 支持 `--nosign` 本地构建与开发者证书正式签名。
- 飞牛统一网关（fnOS ≥ `1.1.3100`）官方支持通过 Unix Socket 转发 HTTP 与 WebSocket，并注入 `X-Trim-Userid`/`X-Trim-Username`/`X-Trim-Isadmin`。
- FN Connect 实际支持通过 `<fn-id>.fnos.net/app/<appname>/...`（带 `Cookie: mode=relay; fnos-token=...`）承载高吞吐二进制 WebSocket 双向长连接。
- 客户端认证依赖的是 **NAS 本地账号**（而非飞牛云账号），并存在 `longToken` + `secret` 无密续签机制（已在 `fn-connect-private-network` 中验证）。
- 高级版套餐为 ¥99/年、12 Mbps 理论峰值、500 GB / 31 天高速流量，耗尽降速至 2 Mbps；直连不扣流量。

### 7.2 尚未确认的推测（Unverified Assumptions — 禁止直接当作既定事实）

1. **双外网经 NAS 转发的带宽与流量计量**：推测两条外网 WSS 经同一台 NAS 转发时，既受 12 Mbps 账户/设备总中继带宽共享限制（可能导致有效单向码率接近 ~6 Mbps），且可能产生**双倍中继流量消耗**（A→NAS 与 NAS→B 均走中继）——**未经官方确认，必须真机实测**。
2. **上下行是否合并计量**：官方未公布上传与下载是否双向合并计入 500 GB 额度。
3. **TCP 队头阻塞（HOL Blocking）对交互远控的影响**：虽然 `fn-connect-private-network` 证明二进制 WebSocket 可承载 VPN 流量，但远程桌面属于对 P99 延迟与抖动极度敏感的实时交互场景（30–60 fps + 键鼠），在丢包移动网络下 WSS/TLS（TCP）的队头阻塞与延迟积压表现**无法通过静态调研推断，必须通过 FN Connect Lab 实测**。
4. **`fnos-token`、`longToken` 与 `os-access-code` 的服务端真实 TTL**：fnOS 登录接口不返回过期时间戳，Web 端 1 小时空闲退出和 30 天 Cookie 有效期并不等同于服务端真实会话寿命。
5. **验证码与登录风控机制**：开源项目代码中未出现图片/滑块验证码逻辑，不确定在高频登录失败或跨省 IP 切换时是否触发人工验证码。

### 7.3 必须依赖真机（Intel N150 NAS `192.168.31.50` + 真实外网）验证的项目

- [ ] **单外网（场景 B）与局域网+外网（场景 D）实测**：1/2/4/6/8/10/12 Mbps 持续码率下的实际吞吐、Avg/P95/P99 RTT、抖动、队列积压与 N150 CPU/内存占用。
- [ ] **双外网经 NAS 配对转发（场景 C）实测**：确认 FN Connect 是否允许同一 FN ID 同时保持两条高负载 WSS 连接，以及带宽是否平分（~6 Mbps）与流量是否双倍扣除。
- [ ] **长时稳定性与断连限制**：30 分钟及数小时连续推流是否触发边缘连接时长上限、单帧长度上限或静默断连。
- [ ] **无人值守认证专项（任务书 3.5 全部 10 项）**：保存/恢复凭据、进程重启恢复、Windows 无桌面登录开机恢复、`fnos-token` 自然过期后 `longToken` 自动续签、NAS 重启后恢复、多设备同时登录是否互踢、长连接保活是否延长会话、登录失效时已有 WSS 是否被网关主动切断。
- [ ] **官方流量消耗核对**：对比 FN Connect Lab 统计的传输字节数与飞牛会员中心显示的实际扣除流量，确认第三方统一网关应用流量是否计入、上下行计量倍数。
