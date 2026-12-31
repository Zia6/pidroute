<div align="center">
  <img src="./docs/images/logo.svg" alt="PidRoute" width="76" height="76" />

  <h1>PidRoute</h1>

  <p>
    <strong>只代理指定的应用，以及它的子进程</strong><br/>
    <sub>面向 Windows 10 / 11 (x64) 的开源进程级代理分流工具 · 无需系统代理与全局 TUN 虚拟网卡</sub>
  </p>

  <p>
    <a href="https://github.com/Zia6/pidroute/releases/latest"><img src="https://img.shields.io/github/v/release/Zia6/pidroute?style=flat-square&color=0b57d0&label=Release" alt="Latest Release" /></a>
    <a href="https://github.com/Zia6/pidroute/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/Zia6/pidroute/ci.yml?branch=main&style=flat-square&label=Build" alt="Build Status" /></a>
    <a href="./LICENSE"><img src="https://img.shields.io/badge/License-MIT-475569?style=flat-square" alt="MIT License" /></a>
  </p>

  <p>
    <a href="https://github.com/Zia6/pidroute/releases/latest"><strong>下载最新版</strong></a> &nbsp;·&nbsp;
    <a href="https://zia6.github.io/pidroute/">项目主页</a> &nbsp;·&nbsp;
    <a href="./README.md">English</a> &nbsp;·&nbsp;
    <strong>简体中文</strong> &nbsp;·&nbsp;
    <a href="https://github.com/Zia6/pidroute/issues">问题反馈</a>
  </p>
</div>

<br/>

<div align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="./docs/images/process_tree_dark_cn.png" />
    <img src="./docs/images/process_tree_cn.png" alt="PidRoute 行内可视化进程树" width="100%" />
  </picture>
</div>

---

## 简介

Windows 上的许多命令行工具与 IDE 后台进程不会遵循系统代理设置；而如果开启全局 TUN 虚拟网卡，又往往会改写系统路由表和 DNS，与企业内网 VPN、WSL 或本地容器产生冲突。

**PidRoute**（原名 Subflow）基于微软签名的 `WinDivert` 驱动在进程层按需分流，只把你选定的应用和它拉起的子进程转交给你已有的 `SOCKS5` 或 `HTTP` 代理服务器，其余软件与系统路由保持原样。

---

## 核心功能

- **子进程自动继承与行内进程树** — 向上回溯最多 6 层父子进程链并校验进程创建时间，即使中间终端已经退出仍可延续继承。展开任意规则即可查看活跃子进程、命中原因与实时流量；执行完即退出的短命命令行工具也会保留 60 秒记录，方便核对或单独设为直连。
- **按启动来源、网段与域名细分** — 同一程序可根据启动它的父进程走不同路线（例如让 IDE 拉起的 `git.exe` 走代理，终端直接运行的 `git.exe` 保持直连）；也支持按目标 IPv4/IPv6 CIDR 网段、连续地址段、端口或明文 TLS SNI / HTTP Host 域名匹配规则（免装根证书，域名直接交由上游代理解析）。
- **多协议节点、测速与主备切换** — 支持 `SOCKS5`、`SOCKS5 + TLS`、`HTTP CONNECT`、`HTTPS` 代理以及按规则开启的 `SOCKS5 UDP`。内置隧道分段 RTT 测速诊断与连接阶段备用节点切换；连接命中代理规则而节点不可用时直接阻断，不会回退为直连。
- **按应用流量与多方案热切换** — 实时展示最近 60 秒代理速率曲线与各程序累计代理流量；支持多套规则方案在托盘快速切换、导出不含节点密码的 `.pidroute.json` 规则集，以及浅色 / 深色 / 跟随系统界面主题。

<table>
  <tr>
    <td width="50%">
      <img src="./docs/images/proxies_cn.png" alt="代理节点与测速诊断" width="100%" />
    </td>
    <td width="50%">
      <img src="./docs/images/traffic_cn.png" alt="按程序统计代理流量" width="100%" />
    </td>
  </tr>
</table>

---

## 下载与快速开始

前往 **[GitHub Releases](https://github.com/Zia6/pidroute/releases/latest)** 或 **[项目主页](https://zia6.github.io/pidroute/)** 下载最新版本（单文件自包含运行时，无需额外安装 `.NET`）：

| 类型 | 文件 | 说明 |
| :--- | :--- | :--- |
| **安装程序** | `PidRoute-Setup-vX.Y.Z-x64.exe` | 安装至 `C:\Program Files\PidRoute`，支持开机启动到托盘与应用内 SHA-256 校验更新。 |
| **便携版 (ZIP)** | `PidRoute-Portable-vX.Y.Z-x64.zip` | 单文件 `PidRoute.exe` 与微软签名的 `WinDivert` 组件，解压后直接运行。 |

1. **添加代理节点**：在 **代理节点** 页点击 **扫描本机端口**（如 `7890`、`10808`）或手动填入代理服务器地址并保存。
2. **创建应用规则**：在 **应用规则** 页从 **运行中应用** 选择目标程序（默认开启「包含子进程」），指定代理、直连或阻止。
3. **开启分流**：打开左上角分流开关并确认提权，随后在目标应用中发起新连接即可生效。平时仅编辑规则无需管理员权限（可运行 `PidRoute.exe --manage`）。

---

## 使用说明与边界

- **需自备代理服务器**：PidRoute 是纯粹的本地路由客户端，不提供任何代理节点或订阅服务；搭配本机代理客户端使用时，建议关闭对方客户端的「系统代理」与「TUN 模式」，统一由 PidRoute 按进程接管。
- **UDP 默认直连**：规则默认仅处理 `TCP`；如需转发 UDP 流量，请将规则协议设为 `UDP` 或 `TCP + UDP`，并绑定支持 `UDP ASSOCIATE` 的 `SOCKS5` 节点。
- **存量连接与独立后台服务**：开启分流前已建立的 TCP 长连接需重连一次才会走新路径；由 `services.exe`、计划任务或 WSL 独立拉起的后台进程不在桌面应用的父子链下，需单独添加规则。
- **驱动权限与反作弊兼容**：加载 `WinDivert64.sys` 需要管理员权限；在启动带强内核反作弊的游戏（如 Vanguard、Easy Anti-Cheat）前，请先暂停或退出 PidRoute。
- **安装包校验**：在开源代码签名证书审批完成前，首次运行安装版若遇到 Windows SmartScreen 提示，可比对 GitHub Releases 公布的 `SHA-256` 校验值。

---

## 从源码构建

环境要求：**Windows 10 / 11 (x64)**、**[.NET 10 SDK](https://dotnet.microsoft.com/download/dotnet/10.0)** 与 **[Inno Setup 6](https://jrsoftware.org/isinfo.php)**（若仅构建便携版可传 `-SkipInstaller`）：

```powershell
git clone https://github.com/Zia6/pidroute.git
Set-Location pidroute
.\scripts\build-release.ps1
```

脚本会校验微软签名的 `WinDivert 2.2.2` 二进制摘要、编译单文件 `PidRoute.exe`、运行 `--selftest` 自检套件，并在 `artifacts\release\` 下生成安装程序与便携版压缩包。

---

## 隐私、代码签名与开源许可

- **本地隐私**：PidRoute 不安装根证书、不解密 TLS 流量，无任何遥测上报（启动自动检查更新默认关闭）；代理密码通过本机 Windows DPAPI（`CurrentUser`）加密存储在 `%APPDATA%\PidRoute\settings.json`。
  > *Privacy Policy:* This program will not transfer any information to other networked systems unless specifically requested by the user or the person installing or operating it.
- **代码签名声明（Code Signing Policy）**：Free code signing provided by [SignPath.io](https://signpath.io/), certificate by [SignPath Foundation](https://signpath.org/) *(pending approval)*. Committers & reviewers: [@Zia6](https://github.com/Zia6) · Approvers: [@Zia6](https://github.com/Zia6).
- **开源许可**：本项目基于 **[MIT License](./LICENSE)** 开源；第三方组件声明（含动态链接的原版 [WinDivert 2.2.2](https://github.com/basil00/WinDivert)）详见 **[THIRD_PARTY_NOTICES.md](./THIRD_PARTY_NOTICES.md)**。
