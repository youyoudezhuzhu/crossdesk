# CrossDesk × FN Connect 部署与使用指南（v0.2.0）

## 一、飞牛 NAS 服务端安装（CrossDesk for fnOS）

> **前置要求**：飞牛 fnOS ≥ `1.1.3100`（支持统一网关），无需安装 Docker，无需配置 Coturn，无需 SSH 手动配置反向代理。

1. 从 GitHub Release 下载对应架构 FPK（或本地执行 `FNPACK_BIN=/path/to/fnpack-1.3.3 bash fnos/package/build_fpk.sh`）：
   - Intel N150 / x86_64 NAS：`crossdeskfnos-0.2.0-fnos-amd64.fpk`
   - ARM64 NAS：`crossdeskfnos-0.2.0-fnos-arm64.fpk`
2. 打开飞牛 fnOS **应用中心 → 手动安装**，上传 `.fpk` 完成安装。应用会自动注册统一网关 `/app/crossdesk`（信令 `/signal/ws`、内置 RFC 5766 TURN 中继 `/turn/ws` 与管理后台 `/`），并在 NAS 重启后自动恢复运行。
3. 点击桌面 **CrossDesk 服务端** 图标（仅管理员可见）：
   - 在 **概览** 页查看设备在线状态、当前会话与 **服务器身份指纹**。
   - 在 **网络与中继** 页可调整中继带宽上限（如 FN Connect 高级版建议设 `8~10 Mbps`）及可选外部 Coturn 兜底。
   - 升级 FPK 时设备列表、授权状态与配置（存放在 `${TRIM_PKGVAR}/state.json`）均自动保留。

---

## 二、Windows 客户端配置（局域网或任意外网 PC 均可）

1. 安装 `crossdesk-win-x64-*.exe` 或解压 `crossdesk-win-x64-portable-*.zip`（**无需额外运行外部 bridge 工具**）。
2. 打开 **设置 → 网络 → 飞牛 NAS (FN Connect) → 编辑**：
   - 输入 **FN ID**（例如 `mynas`）、**NAS 本地账号用户名** 与 **NAS 密码**（密码仅用于本次加密登录换取 Token，绝不落盘；如开启访问码或二次验证，一并填入对应输入框）。
   - 选择连接策略（推荐默认 **`AUTO`**：先尝试 P2P 直连，**0 消耗飞牛流量**；若双方均在对称 NAT 下打洞失败，自动通过应用内置 `127.0.0.1:13478` 隧道走 NAS 飞牛 TURN 中继）。
   - 点击 **登录并保存**，凭据将通过 Windows DPAPI 加密保存并立即连接你的飞牛 NAS 私有 CrossDesk 服务器。
3. 随时点击弹窗内的 **退出并恢复原版**，或关闭外层开关，即可 100% 回归原版 CrossDesk。

---

## 三、Android 控制端配置（4G/5G 或任意 Wi-Fi 均可）

1. 安装 `crossdesk-android-arm64-debug-*.apk`（或自行签名 `unsigned` Release APK）。
2. 打开 **设置 → 飞牛 NAS (FN Connect)**：
   - 输入同一台 NAS 的 **FN ID**、**NAS 本地用户名** 与 **NAS 密码**（以及可选访问码 / 6 位二次验证码），点击 **登录并保存**（凭据经 Android Keystore 硬件加密存储，Token 过期或切网时自动通过 `longToken` 免密续期）。
   - 登录成功后返回首页，直接输入已连接到同一 NAS 的 Windows 电脑 9 位设备 ID 与密码即可远程控制。
3. 如需还原为官方服务器，进入设置弹窗点击 **退出并恢复原版** 即可。
