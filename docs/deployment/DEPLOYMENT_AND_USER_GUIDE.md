# CrossDesk × FN Connect 部署与使用指南

## 一、飞牛 NAS 服务端安装（CrossDesk for fnOS）

> **前置要求**：飞牛 fnOS ≥ `1.1.3100`（支持统一网关），无需安装 Docker，无需 SSH 手动配置反向代理。

1. 获取或本地构建安装包：
   ```bash
   FNPACK_BIN=/path/to/fnpack-1.3.3 bash fnos/package/build_fpk.sh
   ```
   产物位于 `fnos/dist/`：
   - Intel N150 / x86_64 NAS：`crossdeskfnos-0.1.0-fnos-amd64.fpk`
   - ARM64 NAS：`crossdeskfnos-0.1.0-fnos-arm64.fpk`
2. 打开飞牛 fnOS **应用中心 → 手动安装**，上传对应架构 `.fpk`（因本地构建使用 `--nosign`，确认安全提示后继续）。
3. 安装向导中确认局域网直连信令端口（默认 `9099`），完成安装后系统自动启动后台服务并支持 NAS 重启自恢复。
4. 点击桌面 **CrossDesk 服务端** 图标（仅管理员可见，走统一网关 `/app/crossdesk`）：
   - 在 **概览** 页查看本机 FN ID 与 **服务器身份指纹**。
   - 在 **网络与中继** 页按需配置局域网接入、中继带宽上限（如高级版可设 `8~10 Mbps`）及可选外部 Coturn 兜底。
   - 升级 FPK 时设备列表、授权状态、网络配置与历史流量记录（存放在 `${TRIM_PKGVAR}/state.json`）均自动保留。

---

## 二、Windows 被控端 / 控制端部署

1. **局域网被控电脑（推荐场景二：免登录 FN Connect，0 中继上行消耗）**：
   - 将 CrossDesk 自托管信令地址指向 NAS 局域网地址 `192.168.31.50:9099`，保持原有 Windows 无人值守服务（`CrossDeskService` + `--unattended-host`）开启，即可支持开机未登录桌面与锁屏/UAC 远控。
2. **外网 Windows 客户端（经 FN Connect 接入）**：
   - 运行跨平台适配桥接服务 `fnconnect-bridge-windows-amd64.exe`（位于 `network-adapters/dist/`），在 CrossDesk 飞牛设置中输入 FN ID、可选局域网地址 `http://192.168.31.50:9099` 及 NAS 本地账号完成首次授权（支持访问码与 TOTP 2FA）。
   - 连接策略默认 `AUTO`（自动优先局域网/公网/P2P，不可达时回退 FN Connect 中继）；随时可切换为 `UPSTREAM_ORIGINAL` 一键关闭飞牛能力恢复原版 CrossDesk。

---

## 三、Android 控制端配置

1. 打开 CrossDesk Android 客户端中的 **飞牛 NAS (FN Connect) 绑定设置**（`FnConnectBindingDialog`）：
   - 填写 **FN ID** 与可选 **NAS 局域网地址**（`http://192.168.31.50:9099`）。
   - 勾选 **局域网环境优先直连 NAS**、**自动恢复登录态**、**网络切换自动重连**。
   - 点击 **连通性测试** 核验统一网关、登录态及服务器身份指纹。
2. 远控工具栏将实时显示**实际信令路径、实际媒体路径（直连/中继）、延迟、码率、帧率与本次估算流量**（估算值明确标注，不冒充飞牛官方计费数据）。
