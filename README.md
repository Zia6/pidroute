# Subflow

<p align="center">
  <strong>Modern, Zero-TUN Per-App &amp; Subprocess Transparent Proxy for Windows 10 / 11</strong>
</p>

<p align="center">
  <a href="https://github.com/Zia6/subflow/actions"><img src="https://github.com/Zia6/subflow/actions/workflows/ci.yml/badge.svg" alt="Build Status" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-zinc.svg" alt="License: MIT" /></a>
  <img src="https://img.shields.io/badge/Platform-Windows%2010%20%2F%2011%20(x64)-18181b" alt="Windows 10/11 x64" />
  <img src="https://img.shields.io/badge/Driver-WinDivert%202.2%20(Signed)-10b981" alt="WinDivert 2.2" />
</p>

<p align="center">
  <a href="#features">English</a> · <a href="#简体中文">简体中文</a> · <a href="https://github.com/Zia6/subflow/releases">Releases</a>
</p>

---

![Subflow Rules View](docs/images/rules.png)

<details>
<summary><strong>More Screenshots (Proxy Servers &amp; Live TLS SNI Activity)</strong></summary>

<br/>

![Subflow Proxy Pool](docs/images/proxies.png)

<br/>

![Subflow Live Activity](docs/images/activity.png)

</details>

---

## Why Subflow?

Many modern developer tools, IDE background daemons, language servers, and CLI plugins on Windows **ignore both Windows System Proxy settings and `HTTP_PROXY` / `HTTPS_PROXY` environment variables**, dialing raw IPv4/IPv6 TCP sockets directly. Enabling a global virtual NIC (**TUN mode**) routes *everything* on your machine—often disrupting corporate intranets, local databases, VPNs, or latency-sensitive games.

**Subflow** solves this cleanly at the Windows packet filter layer without creating a virtual TUN adapter:

## Features

- **Zero-TUN Per-App Transparent Interception**: Captures outbound **IPv4 and IPv6** TCP traffic only for matched processes via Microsoft-signed `WinDivert 2.2`. Unmatched applications bypass in O(1) at the driver layer with zero packet modification.
- **Subprocess Tree Inheritance**: Automatically tracks up to 6 levels of spawned child processes (`NtQueryInformationProcess` + `CreationTime` verification against PID reuse). Routing a desktop IDE automatically covers every background daemon, terminal tool, and plugin binary it spawns.
- **Multi-Proxy Pool & Per-App Upstream Routing**: Configure multiple `HTTP CONNECT` and `SOCKS5` (with optional authentication) upstreams, scan active local proxy ports (`7890`, `7897`, `10808`, `2080`, `1080`) in one click, measure real end-to-end **Unified-Delay** (`TLS + HTTPS /generate_204`) RTT, and assign different apps to different proxy servers (`Proxy` / `Direct` / `Block`).
- **Multiple Routing Profiles**: Maintain and hot-switch distinct rule sets (e.g., *Workspace*, *Office Intranet*).
- **Fragment-Safe TLS 1.3 SNI & DNS Sniffing**: Extracts the real target hostname directly from TLS `ClientHello` (`server_name`, including multi-segment Post-Quantum `X25519MLKEM768` handshakes) or HTTP `Host` headers and delegates DNS resolution to the upstream proxy—defeating local DNS poisoning and unreachable IPv6 AAAA records without TLS MITM decryption.
- **Crafted Native Desktop Experience**: Frameless Windows 11 DWM rounded-corner window with Mica dark obsidian surfaces, custom SVG iconography, bilingual UI (`English / 简体中文`), and lightweight system tray daemon.

## Architecture

```text
Target App / Spawned Subprocess (raw IPv4 or IPv6 TCP dial, ignores HTTP_PROXY)
   │
   ▼
WinDivert SOCKET Layer (O(1) pre-SYN LocalPort → PID map)
   + ProcessTreeTracker (walks parent PID chain w/ CreationTime guard)
   │
   ▼ (Rule Action == Proxy)
WinDivert NETWORK Layer (4 high-priority packet threads, swap-and-inject-inbound)
   │
   ▼
Dual-Stack LocalRelayServer (0.0.0.0 & [::])
   ├── ProtocolSniffer (peeks TLS 1.3 ClientHello SNI / HTTP Host / DNS snoop fallback)
   └── Tunnels via rule's designated HTTP CONNECT or SOCKS5 upstream (remote DNS)
```

## Quick Start

1. Download `Subflow-v0.1.0-win-x64.zip` from [**Releases**](https://github.com/Zia6/subflow/releases), extract, and run `Subflow.exe`.
2. In **Proxies**, click **Scan Local Ports** (or add your `HTTP CONNECT` / `SOCKS5` proxy endpoint manually) and click **Ping** to verify end-to-end latency.
3. In **Rules**, click **Running Apps** or **Add App** to pick target executables, ensure **Subprocesses** is enabled, and toggle the top-left engine switch (grants UAC once to load `WinDivert64.sys`).

## Build from Source

Requires Windows 10/11 (x64) and **.NET 9.0 SDK**:

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\build-release.ps1
```

The build script automatically fetches the official Microsoft-signed `WinDivert 2.2.2` package, publishes a self-contained `win-x64` bundle into `release\Subflow-win-x64`, and executes `--selftest`.

---

## 简体中文

**Subflow** 是一款面向 Windows 10 / 11 的**零虚拟网卡（Zero-TUN）按应用及子进程树透明分流工具**。

### 核心特性

1. **按应用 + 派生子进程树透明接管**：无需开启全局 TUN 虚拟网卡。只要勾选目标主程序并开启「含子进程」，它拉起的所有后台服务、语言服务器与插件进程（即使完全忽略系统代理与 `HTTP_PROXY` 环境变量、甚至直接发起裸 IPv6 连接）都会在内核包过滤层被透明接管；其余软件与内网流量原包直连，互不干扰。
2. **多代理节点池 & 单应用独立出口**：支持添加多个 `HTTP CONNECT` 与 `SOCKS5`（含账密认证）节点，支持一键扫描本机活跃代理端口、真实端到端统一延迟测速（Unified-Delay TLS `/generate_204`），并支持**应用 A 走代理 1、应用 B 走代理 2、应用 C 强制直连、应用 D 阻止联网**，以及多套配置方案（Profiles）一键热切。
3. **无损 TLS 1.3 SNI 真实域名嗅探**：不解密 HTTPS 内容，直接从 TLS 握手首包（兼容后量子分片 `ClientHello`）中提取真实目标域名交由上游代理做远端解析，彻底规避本地 DNS 污染与 IPv6 裸连黑洞。
4. **一体式无边框黑曜石界面**：原生 Windows 11 硬件圆角阴影 + Mica 暗色质感、高分屏 DPI 自适应、中英双语一键切换与系统托盘常驻守护。

## License

- **Subflow** source code is licensed under the [MIT License](LICENSE).
- Dynamically loads unmodified official **WinDivert 2.2.2** binaries (`WinDivert.dll` / `WinDivert64.sys`), dual-licensed under LGPLv3 / GPLv2 by basil00.
