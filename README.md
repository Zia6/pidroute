<div align="center">
  <img src="./docs/images/logo.svg" alt="PidRoute" width="76" height="76" />

  <h1>PidRoute</h1>

  <p>
    <strong>Proxy only the apps you choose — and their child processes</strong><br/>
    <sub>Open-source per-app proxy router for Windows 10 / 11 (x64) · No system proxy or global TUN adapter required</sub>
  </p>

  <p>
    <a href="https://github.com/Zia6/pidroute/releases/latest"><img src="https://img.shields.io/github/v/release/Zia6/pidroute?style=flat-square&color=0b57d0&label=Release" alt="Latest Release" /></a>
    <a href="https://github.com/Zia6/pidroute/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/Zia6/pidroute/ci.yml?branch=main&style=flat-square&label=Build" alt="Build Status" /></a>
    <a href="./LICENSE"><img src="https://img.shields.io/badge/License-MIT-475569?style=flat-square" alt="MIT License" /></a>
  </p>

  <p>
    <a href="https://github.com/Zia6/pidroute/releases/latest"><strong>Download Latest</strong></a> &nbsp;·&nbsp;
    <a href="https://zia6.github.io/pidroute/">Website</a> &nbsp;·&nbsp;
    <strong>English</strong> &nbsp;·&nbsp;
    <a href="./README_CN.md">简体中文</a> &nbsp;·&nbsp;
    <a href="https://github.com/Zia6/pidroute/issues">Issues</a>
  </p>
</div>

<br/>

<div align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="./docs/images/process_tree_dark.png" />
    <img src="./docs/images/process_tree.png" alt="PidRoute inline visual process tree" width="100%" />
  </picture>
</div>

---

## Overview

Many Windows CLI tools and IDE background helpers ignore system proxy settings, while full-tunnel TUN adapters rewrite the OS routing table and DNS—often colliding with corporate VPNs, intranet routes, WSL, or local containers.

**PidRoute** (formerly Subflow) filters packets per process using Microsoft-signed `WinDivert`, routing only the executables you choose—and the child processes they spawn—through your existing `SOCKS5` or `HTTP` proxy while leaving every other app untouched.

---

## Features

- **Child inheritance & inline process tree** — Traces up to 6 ancestor levels with process creation-timestamp checks, preserving inheritance even after intermediate shell processes exit. Expand any rule to inspect active child processes, match reasons, and live traffic; short-lived CLI helpers remain visible for 60 seconds after exit with one-click Direct exemption.
- **Launcher, subnet & domain conditions** — Route the same executable differently depending on what started it (e.g., proxy `git.exe` spawned by an IDE while terminal `git.exe` stays direct), or filter by IPv4/IPv6 CIDR, IP range, port, and plaintext TLS SNI / HTTP Host names without installing a root CA (hostnames are resolved remotely by your proxy).
- **Modern upstreams, diagnostics & failover** — Supports `SOCKS5`, `SOCKS5 + TLS`, `HTTP CONNECT`, and `HTTPS` proxies plus opt-in per-rule `SOCKS5 UDP`. Includes stage-aware tunnel RTT checks, pre-tunnel backup proxy failover, and fail-closed protection when a matched proxy is unreachable.
- **Per-app traffic & profile switching** — Charts the last 60 seconds of proxied throughput alongside per-executable totals, with tray profile switching, credential-free `.pidroute.json` rule exports, and Light / Dark / System UI themes.

<table>
  <tr>
    <td width="50%">
      <img src="./docs/images/proxies.png" alt="Proxy servers and RTT diagnostics" width="100%" />
    </td>
    <td width="50%">
      <img src="./docs/images/traffic.png" alt="Per-app proxy traffic" width="100%" />
    </td>
  </tr>
</table>

---

## Download & Quick Start

Download the latest self-contained build from **[GitHub Releases](https://github.com/Zia6/pidroute/releases/latest)** or **[zia6.github.io/pidroute](https://zia6.github.io/pidroute/)** (no separate `.NET` runtime required):

| Type | Package | Notes |
| :--- | :--- | :--- |
| **Installer** | `PidRoute-Setup-vX.Y.Z-x64.exe` | Installs to `C:\Program Files\PidRoute` with optional tray startup and SHA-256 verified in-app updates. |
| **Portable (ZIP)** | `PidRoute-Portable-vX.Y.Z-x64.zip` | Single-file `PidRoute.exe` bundled with Microsoft-signed `WinDivert` binaries. |

1. **Add your proxy**: Open **Proxies → Scan Local Ports** (e.g., `7890`, `10808`) or enter a remote proxy server and click **Save**.
2. **Create app rules**: Open **Rules → Running Apps**, pick an executable (**Include children** is on by default), and choose Proxy, Direct, or Block.
3. **Start routing**: Flip the top-left routing switch and confirm elevation. Editing rules alone runs as a standard user (`PidRoute.exe --manage`).

---

## Notes & Boundaries

- **Bring your own proxy**: PidRoute is a local routing client and bundles no proxy servers or subscriptions. When pairing with a local proxy client, turn off its System Proxy and TUN modes so PidRoute manages per-app routing cleanly.
- **UDP is opt-in**: Rules handle `TCP` by default. Switch a rule to `UDP` or `TCP + UDP` to relay datagrams through a `SOCKS5` server supporting `UDP ASSOCIATE`.
- **Existing sockets & background services**: TCP connections opened before routing starts keep their original path until reconnected. Processes launched independently by `services.exe`, Task Scheduler, or WSL sit outside desktop parent chains and need their own rule.
- **Driver elevation & kernel anti-cheat**: Loading `WinDivert64.sys` requires Administrator privileges. Pause or exit PidRoute before starting games with strict kernel anti-cheat (such as Vanguard or Easy Anti-Cheat).
- **Installer verification**: Until open-source Authenticode signing approval is finalized, Windows SmartScreen may show an unknown-publisher prompt; verify downloads against the `SHA-256` digests on GitHub Releases.

---

## Build from Source

Prerequisites: **Windows 10 / 11 (x64)**, **[.NET 10 SDK](https://dotnet.microsoft.com/download/dotnet/10.0)**, and **[Inno Setup 6](https://jrsoftware.org/isinfo.php)** (pass `-SkipInstaller` for portable-only builds):

```powershell
git clone https://github.com/Zia6/pidroute.git
Set-Location pidroute
.\scripts\build-release.ps1
```

`build-release.ps1` verifies the SHA-256 digests of Microsoft-signed `WinDivert 2.2.2` binaries, builds single-file `PidRoute.exe`, runs the `--selftest` suite, and outputs release packages under `artifacts\release\`.

---

## Privacy, Code Signing & License

- **Local-only privacy**: PidRoute installs no root CA, never decrypts TLS, and sends zero telemetry (automatic update checks default to off). Proxy passwords are encrypted locally via Windows DPAPI (`CurrentUser`) in `%APPDATA%\PidRoute\settings.json`.
  > *Privacy Policy:* This program will not transfer any information to other networked systems unless specifically requested by the user or the person installing or operating it.
- **Code Signing Policy**: Free code signing provided by [SignPath.io](https://signpath.io/), certificate by [SignPath Foundation](https://signpath.org/) *(pending approval)*. Committers & reviewers: [@Zia6](https://github.com/Zia6) · Approvers: [@Zia6](https://github.com/Zia6).
- **License**: Released under the **[MIT License](./LICENSE)**. Third-party notices (including unmodified dynamically linked [WinDivert 2.2.2](https://github.com/basil00/WinDivert)) are documented in **[THIRD_PARTY_NOTICES.md](./THIRD_PARTY_NOTICES.md)**.
