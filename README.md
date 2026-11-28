<div align="center">

# CleanC

**轻量级单文件 Windows C 盘安全清理与空间分析工具**  
**Lightweight Single-Binary Windows C-Drive Cleaner & Space Analyzer**

[![Platform](https://img.shields.io/badge/Platform-Windows%2010%20%7C%2011%20(x64)-0078D6?logo=windows)](https://github.com/billet-doux-j/CleanC/releases)
[![Go](https://img.shields.io/badge/Go-1.26%2B-00ADD8?logo=go)](https://go.dev/)
[![Wails](https://img.shields.io/badge/Wails-v2-DF0000)](https://wails.io/)
[![License](https://img.shields.io/badge/License-MIT-2EA043)](./LICENSE)
[![Release](https://img.shields.io/github/v/release/billet-doux-j/CleanC?include_prereleases&label=Release)](https://github.com/billet-doux-j/CleanC/releases)

[简体中文](#简体中文) · [English](#english) · [下载 Releases](https://github.com/billet-doux-j/CleanC/releases)

</div>

---

## 简体中文

### 项目简介与核心亮点

**CleanC** 是一款基于 **Go + Wails v2 (WebView2)** 打造的轻量级、可审计、零捆绑 Windows C 盘清理与空间分析桌面工具。

- **纯粹单文件交付**：编译产物仅单个 `CleanC.exe`（体积 `< 15 MB`），零外部附带 `.dll`，依托 Windows 10/11 内置 Edge WebView2 运行，即开即用。
- **零后台常驻污染**：绝不写入注册表开机启动项、绝不常驻系统托盘；关闭窗口即彻底退出并自动终止所有子任务。
- **深色极简原生体验**：深色防眩光界面，内嵌 Windows UAC 管理员提权清单（`requireAdministrator`）、高分屏 `PerMonitorV2` DPI 自适应与超长路径（`longPathAware`）支持。
- **防御级安全设计**：底层硬编码系统核心目录与个人隐私白名单，支持符号链接/目录联接（Reparse Point）防穿透检测与完整 `.log` 审计日志。

### 核心功能

1. **首次启动引导向导与自定义配置**
   - 首次运行自动弹出轻量化引导向导（Onboarding），按需配置深度清理策略与自动清理计划。
   - 所有偏好以同级目录 `config.json` 原子持久化保存，具备配置损坏自动回退自愈能力。
2. **分级清理引擎（安全清理 vs 深度清理）**
   - **层级一 · 安全清理（默认勾选，零风险）**：精准扫描并清理用户临时目录（`%TEMP%`）、系统临时目录（`C:\Windows\Temp`）、C 盘回收站、主流浏览器纯缓存（Chrome / Edge / Firefox，严格隔离书签、密码与 Cookie）、缩略图缓存、Windows 错误报告（WER）与旧系统日志。
   - **层级二 · 深度清理（默认不勾选，需二次风险确认）**：高收益低频系统清理项独立分组展示，执行前强制弹出影响说明与二次确认护栏。
3. **系统级瘦身**
   - **Windows 更新与传递优化缓存**：安全启停相关服务并清理 `SoftwareDistribution\Download` 及传递优化残留包。
   - **DISM WinSxS 组件存储清理**：封装微软官方 `Dism.exe /Online /Cleanup-Image /StartComponentCleanup`，安全回收旧版本组件空间（支持超时保护与随时中止）。
   - **休眠文件 `hiberfil.sys` 管理**：实时探测休眠状态与占用体积，通过官方 `powercfg -h off/on` 一键释放或恢复数 GB 至数十 GB 空间。
4. **大文件与目录空间排行分析（类 WizTree / SpaceSniffer）**
   - 基于 Win32 原生 `FindFirstFileExW` 高速扫描引擎，支持 C 盘目录树空间占比层钻取与可视化比例条展示。
   - 内置无锁最小堆实时聚合 **Top 100 大文件排行榜**，支持按体积阈值筛选、一键在 Explorer 资源管理器中高亮定位或经安全校验后删除。
5. **定时自动清理（无后台常驻托盘）**
   - 基于 Windows 原生任务计划程序（`schtasks.exe`）注册按周/按天触发任务，通过 `CleanC.exe --silent-safe-clean` 静默执行安全清理后立即退出，零后台内存占用。

### 安全与防误删机制

- **硬编码核心白名单与防穿透拦截**：内置不可绕过的 `safety.Guard` 校验器，严禁删除盘符根目录、`C:\Windows\System32`、`SysWOW64`、`Boot`、`WinSxS`（禁止直接删文件，仅限官方 DISM）、`Program Files`、`Program Files (x86)`、所有用户的个人资料目录（`Documents`、`Desktop`、`Pictures`、`Videos`、`Music`、`OneDrive`、`.ssh` 等）及浏览器敏感数据库；同时解析重解析点（Symlink / Junction）真实目标路径，阻断软连接越界穿透与循环联接死锁。
- **双模式删除**：支持 **移入系统回收站（推荐兜底）** 与 **彻底删除（直接释放空间）** 两种模式自由切换。
- **文件占用自动跳过**：清理过程中遇到正在被系统或软件锁定的文件（`Sharing Violation` / `Access Denied`），自动静默跳过并纳入跳过统计，绝不报错中断整体流程。
- **可追溯 `.log` 审计日志**：每次手动或定时清理均在 `logs/` 目录下生成带时间戳的结构化 `.log` 审计日志，支持在软件内直接查阅明细或一键打开日志目录。

### 界面预览（Screenshots）

| 分级清理仪表盘 (Dashboard) | 空间排行分析器 (Space Analyzer) |
| :---: | :---: |
| <img width="707" height="259" alt="屏幕截图 2026-11-28 204249" src="https://github.com/user-attachments/assets/2d68cb6e-0ae5-4fa0-8bdc-720a015ea491" />
 | <img width="742" height="407" alt="屏幕截图 2026-11-28 204227" src="https://github.com/user-attachments/assets/abb16442-bfbf-42a1-8b4b-ed82f6e80d54" />
 |

### 下载使用与本地编译指南

#### 方式一：直接下载使用（推荐普通用户）

1. 前往 [**GitHub Releases**](https://github.com/billet-doux-j/CleanC/releases) 页面，下载最新版本的单文件 `CleanC.exe`。
2. 将 `CleanC.exe` 放置于任意独立文件夹（建议非 C 盘目录，如 `D:\Tools\CleanC\`），双击运行并在 UAC 弹窗中授予管理员权限即可使用。
3. 支持的命令行参数：
   ```powershell
   # 查看版本与构建元信息
   .\CleanC.exe --version

   # 执行单次无界面安全清理（供 Windows 任务计划程序自动调用）
   .\CleanC.exe --silent-safe-clean
   ```

#### 方式二：开发者本地源码编译

**环境要求**：
- Windows 10 / 11 (x64)
- [Go](https://go.dev/dl/) `1.26+`
- [Node.js](https://nodejs.org/) `20+`（用于编译离线 Tailwind CSS 样式）
- [Wails v2 CLI](https://wails.io/docs/gettingstarted/installation)

**构建步骤**：

```powershell
# 1. 克隆仓库
git clone https://github.com/billet-doux-j/CleanC.git
cd CleanC

# 2. 安装 Wails v2 CLI（若尚未安装）
go install github.com/wailsapp/wails/v2/cmd/wails@latest

# 3. 运行静态检查与单元测试（可选）
go vet ./...
go test -count=1 ./...

# 4. 编译单文件生产版本 CleanC.exe（开启符号表裁剪与路径脱敏）
wails build -clean -platform windows/amd64 -trimpath -ldflags "-s -w" -o CleanC.exe
```

编译完成后，单文件可执行程序位于 `build\bin\CleanC.exe`（也可直接运行 `powershell -ExecutionPolicy Bypass -File .\scripts\build.ps1` 执行构建与产物自动验收校验）。

---

## English

### Overview & Highlights

**CleanC** is a lightweight, auditable, single-binary Windows C-drive cleaner and disk space analyzer built with **Go + Wails v2 (WebView2)**.

- **Pure Single-File Executable**: Ships as a single standalone `CleanC.exe` (`< 15 MB`) with **zero external DLLs**, powered by the built-in Windows 10/11 Edge WebView2 runtime.
- **Zero Background Resident Bloat**: Never registers startup services or system tray daemons. Closing the window cleanly cancels active child processes and exits completely.
- **Dark Minimalist Native UX**: Crafted for Windows 10/11 with an embedded `requireAdministrator` UAC manifest, `PerMonitorV2` high-DPI scaling, and `longPathAware` support.
- **Defense-in-Depth Safety**: Hardcoded system and personal data protection rules, symlink/junction reparse-point traversal guards, and full `.log` audit trails.

### Key Features

1. **First-Run Onboarding Wizard & Custom Configuration**
   - Interactive first-launch setup wizard to customize deep-clean modules and scheduled maintenance preferences.
   - Atomic `config.json` persistence with automatic corruption recovery and safe defaults.
2. **Two-Tier Cleaning Engine (Safe Clean vs. Deep Clean)**
   - **Tier 1 · Safe Clean (Zero-Risk, Checked by Default)**: Cleans User Temp (`%TEMP%`), Windows Temp (`C:\Windows\Temp`), C-drive Recycle Bin, browser caches (Chrome / Edge / Firefox — strictly excluding bookmarks, passwords, and cookies), Explorer thumbnail caches, Windows Error Reporting (WER) dumps, and legacy logs.
   - **Tier 2 · Deep Clean (Opt-In, Explicit Confirmation Required)**: High-impact system cleanup items isolated behind clear impact explanations and a mandatory secondary confirmation dialog.
3. **System-Level Slimming**
   - **Windows Update & Delivery Optimization Cache**: Safely manages update services to purge residual packages under `SoftwareDistribution\Download`.
   - **DISM WinSxS Component Store Cleanup**: Wraps official `Dism.exe /Online /Cleanup-Image /StartComponentCleanup` with timeout protection and instant cancellation.
   - **Hibernation File (`hiberfil.sys`) Management**: Detects real-time hibernation status and file size, enabling one-click space reclamation or restoration via official `powercfg -h off/on`.
4. **Fast Disk Space & Large File Analyzer (WizTree / SpaceSniffer Style)**
   - High-throughput Win32 `FindFirstFileExW` directory scanner with interactive folder drill-down and proportional usage bars.
   - Lock-free min-heap aggregation for the **Top 100 Largest Files**, supporting size-threshold filtering, one-click reveal in Windows Explorer, and whitelist-guarded deletion.
5. **Scheduled Automatic Cleanup (Tray-Free)**
   - Integrates natively with Windows Task Scheduler (`schtasks.exe`) to run `CleanC.exe --silent-safe-clean` on schedule and exit immediately upon completion—zero background footprint.

### Safety & Anti-Misdeletion Architecture

- **Hardcoded Whitelist & Reparse-Point Guard**: Enforces an immutable `safety.Guard` blocking deletion of drive roots, `C:\Windows\System32`, `SysWOW64`, `Boot`, `WinSxS` (direct file deletion blocked; official DISM only), `Program Files`, `Program Files (x86)`, personal user folders (`Documents`, `Desktop`, `Pictures`, `Videos`, `Music`, `OneDrive`, `.ssh`), and browser credentials/bookmarks/cookies. Both literal paths and resolved symlink/junction targets (`FSCTL_GET_REPARSE_POINT`) are verified before any deletion.
- **Dual Deletion Modes**: Switch freely between **Move to Recycle Bin** and **Permanent Delete**.
- **Graceful Locked-File Skipping**: Files locked by active processes (`Sharing Violation` / `Access Denied`) are automatically skipped and counted without interrupting the cleanup session.
- **Traceable `.log` Audit Logs**: Every cleanup session writes structured, timestamped `.log` records under `logs/` with an in-app log viewer and quick folder access.

### Screenshots

| Cleanup Dashboard | Disk Space Analyzer |
| :---: | :---: |
| <img width="707" height="259" alt="屏幕截图 2026-11-28 204249" src="https://github.com/user-attachments/assets/2d68cb6e-0ae5-4fa0-8bdc-720a015ea491" />
 | <img width="742" height="407" alt="屏幕截图 2026-11-28 204227" src="https://github.com/user-attachments/assets/abb16442-bfbf-42a1-8b4b-ed82f6e80d54" />
 |

### Download & Build from Source

#### Option 1: Download Prebuilt Binary (Recommended)

1. Visit [**GitHub Releases**](https://github.com/billet-doux-j/CleanC/releases) and download the latest `CleanC.exe`.
2. Place `CleanC.exe` in a dedicated folder (e.g., `D:\Tools\CleanC\`) and launch it with Administrator privileges.
3. Supported CLI flags:
   ```powershell
   # Print application version and runtime metadata
   .\CleanC.exe --version

   # Run headless Tier-1 Safe Clean once and exit (used by Windows Task Scheduler)
   .\CleanC.exe --silent-safe-clean
   ```

#### Option 2: Build Locally from Source

**Prerequisites**:
- Windows 10 / 11 (x64)
- [Go](https://go.dev/dl/) `1.26+`
- [Node.js](https://nodejs.org/) `20+`
- [Wails v2 CLI](https://wails.io/docs/gettingstarted/installation)

**Build Commands**:

```powershell
# 1. Clone the repository
git clone https://github.com/billet-doux-j/CleanC.git
cd CleanC

# 2. Install Wails v2 CLI
go install github.com/wailsapp/wails/v2/cmd/wails@latest

# 3. Run static analysis and unit tests (optional)
go vet ./...
go test -count=1 ./...

# 4. Build compressed production single-file executable
wails build -clean -platform windows/amd64 -trimpath -ldflags "-s -w" -o CleanC.exe
```

The compiled single-file executable will be generated at `build\bin\CleanC.exe`.

---

## License

Released under the [MIT License](./LICENSE). Copyright © 2026 [billet-doux-j](https://github.com/billet-doux-j).
