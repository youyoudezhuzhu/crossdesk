# 上游 CrossDesk 功能保护与回归检查清单（Section 13.5）

> **基线版本**：`kunkundi/crossdesk` (`1ace8b44`) + `kunkundi/minirtc` (`aa3f9c96`)  
> **核验原则**：通过 `git diff upstream --stat` 审计全部代码改动范围，确认零侵入上游核心模块；需真机 GUI/硬件运行的回归项如实标注 `NOT TESTED`，待真机安装构建产物后逐项勾选。

---

## 一、源码侵入度审计（已实测 PASS）

对 `upstream` 分支的改动严格限定于：
- 新增独立目录：`docs/`、`fn-connect-lab/`、`fnos/`、`network-adapters/`、`tests/cpp/`、`.github/workflows/fnconnect-ci.yml`
- 新增独立客户端扩展目录：`apps/desktop/src/network/fnconnect/`、`apps/android/app/src/main/java/cn/crossdesk/mobile/fnconnect/`
- 上游文件最小改动：仅在 `apps/desktop/xmake/targets.lua` 增加 4 行编译引用（且默认 `enabled=false`，关闭时 100% 回归原版）。
- **零改动上游目录确认**：`deps/submodules/minirtc`、`libs/wire`、`libs/controller`、`apps/desktop/src/platform/windows/service/`、`apps/desktop/src/privacy/`、`apps/desktop/src/screen_capturer/`、`apps/desktop/src/speaker_capturer/`、`apps/desktop/src/tools/`、`apps/android/native/` **全部 0 行修改**。

---

## 二、上游功能回归矩阵

| 上游功能 | 源码未受破坏（静态 Diff 核验） | 真机运行时回归状态 | 备注 |
| :--- | :---: | :---: | :--- |
| 屏幕采集（DXGI / WGC / GDI / SCK / X11 / Wayland） | **PASS**（0 改动） | **NOT TESTED** | 需 Windows/Android 真机验证 |
| 音视频同步与音频采集播放 | **PASS**（0 改动） | **NOT TESTED** | 需真机验证 |
| 硬件编解码（QSV / NVENC / AMF / MediaCodec / VT） | **PASS**（0 改动） | **NOT TESTED** | 需真机 GPU 环境验证 |
| 隐私屏幕 | **PASS**（0 改动） | **NOT TESTED** | 需 Windows 真机验证 |
| 虚拟显示器（Amyuni `usbmmidd_v2` / macOS） | **PASS**（0 改动） | **NOT TESTED** | 需 Windows 真机验证 |
| 多显示器切换与分辨率调整 | **PASS**（0 改动） | **NOT TESTED** | 需真机验证 |
| 剪贴板同步（文本与文件） | **PASS**（0 改动） | **NOT TESTED** | 需真机验证 |
| 文件传输与远程文件浏览器 | **PASS**（0 改动） | **NOT TESTED** | 需真机验证 |
| 键鼠控制与原生多点触控 | **PASS**（0 改动） | **NOT TESTED** | 需 Windows + Android 真机验证 |
| 无人值守与 Windows 锁屏/UAC 远控 | **PASS**（0 改动） | **NOT TESTED** | 需 Windows 真机重启/锁屏验证 |
| 原有 P2P、LAN 直连与原生 TURN 连接 | **PASS**（0 改动 + 单测验证默认关闭即原版） | **NOT TESTED** | `UPSTREAM_ORIGINAL` 单测已 PASS，真机联调待测 |
