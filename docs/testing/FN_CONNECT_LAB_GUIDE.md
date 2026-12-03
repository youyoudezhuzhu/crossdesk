# FN Connect Lab 真机验证操作手册

> **适用环境**：项目发起人自有 Intel N150 飞牛 NAS（局域网地址 `192.168.31.50`，已开通 FN Connect 高级版 12 Mbps / 500 GB 套餐）+ Windows 电脑 + Android 手机（或另一外网设备）。  
> **目标**：在不对 CrossDesk 核心代码进行大规模改造前，完整验证 FN Connect 的真实吞吐、延迟/抖动、满负载表现、双外网转发能力及无人值守登录恢复机制，为最终 GO / CONDITIONAL GO / NO-GO 决策提供真实实测证据。

---

## 一、交付产物清单（位于 `fn-connect-lab/dist/`）

| 文件名 | 适用设备 | 说明 |
| :--- | :--- | :--- |
| `fnconnectlab-0.1.0-fnos-amd64.fpk` | **Intel N150 飞牛 NAS（x86_64）** | 使用官方 `fnpack 1.3.3 --nosign` 构建的原生无 Docker FPK 安装包 |
| `fnconnectlab-0.1.0-fnos-arm64.fpk` | ARM64 飞牛 NAS（如 RK3588） | 同源原生 ARM64 兼容安装包 |
| `fn-connect-lab-client-windows-amd64.exe` | Windows 电脑 | 单文件静态命令行测试客户端，无需安装任何运行库 |
| `fn-connect-lab-client-linux-amd64` | Linux x86_64 电脑 | 同源测试客户端 |
| `fn-connect-lab-client-linux-arm64` | Linux ARM64 / Android Termux | 可在 Android Termux 中直接运行 CLI 套件（亦可通过手机浏览器直接打开 Web 控制台） |
| `SHA256SUMS.txt` | 校验清单 | 所有安装包与二进制的 SHA-256 校验值 |

> **说明（Android 端）**：当前交付已提供原生浏览器 Web 控制台（手机访问 `https://<FN-ID>.fnos.net/app/fnconnectlab` 即可完成移动网络连通性、Echo 与推流验证）以及 `linux-arm64` 静态客户端（可在 Termux 中运行完整 `suite`/`relay-pair`/`auth-watch`）。若后续真机测试确认需要独立 Android APK 进行锁屏/后台网络切换压测，可在拿到首轮数据后再打包最小测试 APK。

---

## 二、第一步：在飞牛 NAS 上安装并启动 FN Connect Lab（零 SSH、零 Docker）

1. 打开飞牛 fnOS Web 桌面（局域网 `http://192.168.31.50:8000` 或 `5666`，或通过 `https://<你的FN-ID>.fnos.net`）。
2. 进入 **应用中心** → 点击右上角 **手动安装** → 上传 `fnconnectlab-0.1.0-fnos-amd64.fpk`。
3. 弹窗提示「未经验证应用安全提示」（因为本地测试包采用 `fnpack build --nosign`）→ 核对 `SHA256SUMS.txt` 后确认继续安装。
4. 安装向导页：
   - **局域网对比测试 TCP 端口**：保持默认 `19876`（仅用于场景 A/D 局域网直连基准对比，且强制校验独立 Bearer 令牌，**绝不信任 `X-Trim-*` Header**）；如仅测试统一网关可留空关闭。
5. 安装完成后，应用中心状态应显示 **运行中**，桌面出现 **FN Connect Lab** 图标。
6. 点击桌面图标打开中文 Web 控制台：
   - 确认右上角显示 **「已认证 (fnos-gateway)」**，且卡片正常显示你的 NAS 用户名、UID、本机读取到的 **FN ID** 以及 CPU/内存状态。
   - 点击 **「校验登录态 / 获取局域网测试令牌」**，记下返回的 `lan_token`（仅管理员可见，用于局域网 TCP 基准对比）。

---

## 三、第二步：在 Windows 客户端完成首次绑定与登录

打开 Windows PowerShell，进入存放 `fn-connect-lab-client-windows-amd64.exe` 的目录，运行：

```powershell
.\fn-connect-lab-client-windows-amd64.exe login `
  --fnid <你的FN_ID> `
  --lan http://192.168.31.50:8000 `
  --lan-tcp http://192.168.31.50:19876 `
  --lan-token <Web控制台获取的lan_token> `
  --user <你的NAS本地用户名>
```

> **注意**：
> - 请输入 **NAS 本地账号**（不是飞牛云手机号）。
> - 若 NAS 启用了 **访问码（Access Code）** 或 **2FA 双重验证（TOTP）**，程序会自动检测并交互提示输入，**不会绕过任何安全校验**。
> - 程序**不会保存明文密码**，仅将 `fnos-token`、`longToken`、`secret`、`os-access-code` 加密（AES-256-GCM，`0600`）存储在本地用户配置目录中。

---

## 四、五大必测网络场景操作步骤

### 场景 A：纯局域网基准（对照基线）

将 Windows 电脑连接至与 NAS（`192.168.31.50`）相同的局域网：

```powershell
# 1. 通过 fnOS 局域网统一网关（验证网关本身开销）
.\fn-connect-lab-client-windows-amd64.exe suite `
  --mode lan --scenario A-lan-gateway `
  --rates 1,2,4,6,8,10,12 --dir bi --duration 15 `
  --out result-A-lan-gateway.json

# 2. 通过局域网直连 TCP（验证零网关极限基准）
.\fn-connect-lab-client-windows-amd64.exe suite `
  --mode lan-tcp --scenario A-lan-tcp `
  --rates 1,2,4,6,8,10,12 --dir bi --duration 15 `
  --out result-A-lan-tcp.json
```

### 场景 B：单外网客户端经 FN Connect 访问 NAS

将 Windows 电脑切换至 **手机 4G/5G 热点** 或其他外部宽带（确保与 NAS 不在同一局域网）：

```powershell
# 1. 阶梯码率短时压测（1/2/4/6/8/10/12 Mbps，覆盖高级版 12 Mbps 理论峰值）
.\fn-connect-lab-client-windows-amd64.exe suite `
  --mode fn-connect --scenario B-single-wan `
  --rates 1,2,4,6,8,10,12 --dir bi --duration 20 `
  --out result-B-single-wan.json

# 2. 30 分钟持续稳定性测试（模拟 4 Mbps 实时视频流，观察断连、抖动、积压与 N150 资源）
.\fn-connect-lab-client-windows-amd64.exe stream `
  --mode fn-connect --dir down --mbps 4 --duration 1800 --video --fps 30 `
  --out result-B-30min-4mbps.json
```

> **记录官方流量对比**：在运行 `result-B-30min-4mbps.json` **前后**，分别在飞牛会员中心截图记录 FN Connect 剩余高速流量，与输出 JSON 中的 `estimated_total_mb` 对比，以确认：
> 1. 统一网关第三方应用流量是否计入会员流量；
> 2. 上传与下载是否合并计费。

### 场景 D：局域网被控端 + 外网控制端经 NAS 转发（第一版最高优先级目标场景）

> 拓扑：`局域网 Windows (Role A) → NAS 局域网 → NAS FN Connect Lab → FN Connect 中继 → 外网设备 (Role B)`

1. 在 **局域网 Windows** 上创建配对房间并作为 Role A（模拟被控端以 4 Mbps / 6 Mbps 推送桌面视频流）：
   ```powershell
   .\fn-connect-lab-client-windows-amd64.exe relay-pair `
     --mode lan-tcp --create-room --drop-oldest=true `
     --role a --mbps 4 --duration 120 `
     --out result-D-lan-sender-4mbps.json
   ```
   终端会输出 `room=<ROOM_ID>` 与 `token=<ROOM_TOKEN>`。
2. 在 **外网设备**（如连手机热点的另一台电脑或 Android Termux）立即执行 Role B 接入：
   ```bash
   ./fn-connect-lab-client relay-pair \
     --mode fn-connect --room <ROOM_ID> --token <ROOM_TOKEN> \
     --role b --duration 130 \
     --out result-D-wan-receiver-4mbps.json
   ```
3. 重复上述步骤测试 `2 Mbps`、`4 Mbps`、`6 Mbps`、`8 Mbps`、`10 Mbps`，并在 NAS Web 控制台的「配对转发房间」表中观察 `dropped_a_to_b`（队列满丢旧帧次数）与 NAS CPU/内存。

### 场景 C：两个不同外网客户端经 NAS 配对转发

> 拓扑：`外网设备 A (如移动热点) → FN Connect → NAS → FN Connect → 外网设备 B (如联通/电信宽带)`

1. 外网设备 A 运行：
   ```powershell
   .\fn-connect-lab-client-windows-amd64.exe relay-pair `
     --mode fn-connect --create-room --drop-oldest=true `
     --role a --mbps 4 --duration 120 `
     --out result-C-dual-wan-A-4mbps.json
   ```
2. 外网设备 B 运行：
   ```powershell
   .\fn-connect-lab-client-windows-amd64.exe relay-pair `
     --mode fn-connect --room <ROOM_ID> --token <ROOM_TOKEN> `
     --role b --duration 130 `
     --out result-C-dual-wan-B-4mbps.json
   ```
3. **重点核查**：
   - 两条外网 WSS 是否能同时稳定建立且互不踢掉？
   - 双外网下实际峰值码率是否被 12 Mbps 总带宽平分至约 `5~6 Mbps`？
   - 对比飞牛会员中心扣费流量是否为单程流量的 **2 倍**？

### 场景 E：网络切换与故障恢复测试

在持续运行 `stream --mode fn-connect --dir bi --mbps 2 --duration 600` 期间依次触发：
1. Wi-Fi 切换至手机 5G 热点（验证 `disconnects` 计数与 `reconnect_durations_ms` 耗时，确认无 429 重连风暴）。
2. 断开客户端网络 30 秒后恢复。
3. 在飞牛应用中心 **停止 → 重新启动** FN Connect Lab 应用。
4. **重启飞牛 NAS**，确认应用随 NAS 开机自动拉起，客户端在退避窗口内自动恢复连接。

---

## 五、认证可行性专项验证（严格对应任务书 3.5 全部 10 项）

| 序号 | 验证项目 | 执行命令 / 操作步骤 | 需记录的观察结果 |
| :--- | :--- | :--- | :--- |
| 1 | 首次登录后保存与恢复凭据 | 运行 `login` 后运行 `auth-check --mode fn-connect` | 是否无需再次输入密码即通过 `/api/health` |
| 2 | 关闭进程重新打开自动恢复 | 关闭终端窗口，10 分钟后重新打开执行 `auth-check --mode fn-connect` | 是否直接复原连接 |
| 3 | Windows 开机无桌面登录恢复 | 使用 Windows 任务计划程序（触发器：系统启动时，不管用户是否登录都要运行）执行 `auth-check --mode fn-connect` 并重定向输出到文件，重启电脑不登录桌面等待 3 分钟后检查日志 | 日志是否成功返回 `ok: true` 或触发 `longToken` 恢复 |
| 4 | 登录态自然过期后能否自动刷新 | 强制测试：`auth-check --mode fn-connect --force-recover`；自然过期测试：运行 `auth-watch --mode fn-connect --interval 300 --duration-min 1440 --out watch-24h.json`（至少观察至出现首次 `session_recover`） | 记录 `fnos-token` 实际存活时长及 `user.tokenLogin` 是否成功换新 |
| 5 | 无刷新机制时是否存在合法自动重认证 | 若 `longToken` 亦失效，记录返回错误码及是否必须人工重新登录/2FA | 确认最长无人值守免人工周期（例如 25~30 天或更短） |
| 6 | NAS 重启后自动恢复 | 在 `auth-watch` 运行期间重启 NAS，观察 5 分钟内日志 | `http_probe` 与 `hold_ws` 是否自动恢复，且 `fnos-token`/`longToken` 是否依然有效 |
| 7 | 多设备同时登录是否互踢 | Windows（`did` A）与另一设备（`did` B）用同一 NAS 账号先后登录，互相执行 `auth-check` | 旧设备会话是否仍有效（确认不同 `did` 是否共存） |
| 8 | 异常精准区分 | 分别用错误密码、错误 2FA 码、断网、错误访问码测试 `login` | 检查返回的 `[INVALID_CREDENTIALS]` / `[TWO_FACTOR_CODE_INVALID]` / `[ACCESS_CODE_INVALID]` / `[NETWORK_ERROR]` / `[CAPTCHA_OR_INTERACTIVE_REQUIRED]` 是否准确 |
| 9 | 长期保持连接是否延长会话 | 对比 `auth-watch --keepalive-main=true` 与 `--keepalive-main=false` 两组实测 | `fnos-token` 失效时间是否显著延长 |
| 10 | 登录态失效时已有 WS 是否被主动切断 | 运行 `auth-watch --hold-ws=true` 并在另一端飞牛安全设置中主动踢出该会话或等待自然过期 | 观察 `hold_ws_drop` 是否立刻触发 |

---

## 六、测试结果回传清单

完成上述真机实测后，请将以下文件汇总（**所有导出文件均已自动脱敏，不包含密码或 Token**）：
- `result-A-lan-gateway.json`、`result-A-lan-tcp.json`
- `result-B-single-wan.json`、`result-B-30min-4mbps.json`
- `result-C-dual-wan-A-*.json`、`result-C-dual-wan-B-*.json`
- `result-D-lan-sender-*.json`、`result-D-wan-receiver-*.json`
- `watch-24h.json` 及飞牛会员中心测试前/后流量扣减记录
- 服务端 Web 控制台「导出日志文件」下载的 `fn-connect-lab-*.log`

汇总后我们将更新 `docs/research/FN_CONNECT_FEASIBILITY_REPORT.md`，做出最终的 **GO / CONDITIONAL GO / NO-GO** 结论并锁定 CrossDesk 第四阶段正式改造技术路线。
