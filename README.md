<div align="center">
  <img src="./docs/images/logo.svg" alt="PidRoute Logo" width="88" height="88" />

  <h1>PidRoute</h1>
  <p>Formerly Subflow.</p>

  <p>
    <strong>Per-app proxy for Windows that follows child processes</strong><br/>
    <sub>Open-source per-app proxy router for Windows 10 / 11 (x64) — a lightweight Proxifier alternative.<br/>TCP &amp; opt-in SOCKS5 UDP · Visual process tree · 6-level subprocess inheritance · Zero TUN adapter</sub>
  </p>

  <p>
    <a href="https://github.com/Zia6/pidroute/releases/latest"><img src="https://img.shields.io/github/v/release/Zia6/pidroute?style=flat-square&logo=github&color=18181b&label=Release" alt="Latest Release" /></a>
    <a href="https://github.com/Zia6/pidroute/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/Zia6/pidroute/ci.yml?branch=main&style=flat-square&logo=githubactions&logoColor=white&label=Build" alt="Build Status" /></a>
    <a href="https://github.com/Zia6/pidroute/releases"><img src="https://img.shields.io/github/downloads/Zia6/pidroute/total?style=flat-square&color=10b981&label=Downloads" alt="Downloads" /></a>
    <img src="https://img.shields.io/badge/Windows-10%20%7C%2011%20(x64)-18181b?style=flat-square&logo=windows11&logoColor=white" alt="Windows 10/11 x64" />
    <a href="./LICENSE"><img src="https://img.shields.io/badge/License-MIT-18181b?style=flat-square" alt="MIT License" /></a>
  </p>

  <p>
    <a href="https://github.com/Zia6/pidroute/releases/latest"><strong>Download for Windows</strong></a> &nbsp;·&nbsp;
    <a href="https://zia6.github.io/pidroute/">Website</a> &nbsp;·&nbsp;
    <strong>English</strong> &nbsp;·&nbsp;
    <a href="./README_CN.md">简体中文</a> &nbsp;·&nbsp;
    <a href="https://github.com/Zia6/pidroute/issues">Issues</a>
  </p>
</div>

<br/>

<div align="center">
  <img src="./docs/images/demo.gif" alt="PidRoute Walkthrough — Per-App Proxy &amp; Visual Process Tree" width="100%" />
</div>

---

## Overview

Many Windows desktop apps and CLI toolchains ignore System Proxy settings and `HTTP_PROXY` / `HTTPS_PROXY`, opening raw IPv4 or IPv6 sockets directly. Meanwhile, full-tunnel TUN clients rewrite the OS routing table and DNS, which often collides with corporate VPNs, intranet subnets, WSL, or local containers.

PidRoute routes only the processes you pick—and the child processes they spawn—through your existing `HTTP CONNECT` or `SOCKS5` proxy:

- **Follows child processes** — Traces up to **6 ancestor levels** (`IDE → shell → language_server / node / python / git`), checking process creation timestamps so reused Windows PIDs never inherit stale rules.
- **Visual process tree** — Expand any rule to see active subprocesses, why each process matched (`Follows Cursor` vs. its own rule), live traffic counters, and short-lived CLI processes for 60 seconds after exit.
- **Fine-grained conditions** — Split one executable's traffic by **launching program** (e.g., proxy `git.exe` inside VS Code while terminal `git.exe` stays direct), **destination IP / CIDR / range / port**, or **visible TLS SNI / HTTP Host**.
- **Zero TUN, zero root CA** — Built on Microsoft WHQL-signed `WinDivert 2.2`. Leaves your routing table, system DNS, and unmatched apps untouched, and never decrypts TLS.
- **Native Windows 11 dark UI** — Borderless DWM Mica interface, MIT licensed, zero telemetry.

> [!NOTE]
> **Requirements: Windows 10 / 11 (x64) · Bring your own HTTP CONNECT or SOCKS5 proxy.**
> PidRoute is a local proxy routing client, not a VPN provider or subscription client. Point it at your local proxy port, enterprise gateway, SSH tunnel (`ssh -D`), or debugging proxy (`mitmproxy` / `Fiddler` / `Charles`). Editing rules runs as a standard user; starting packet capture requires Administrator confirmation.

---

## Download &amp; Quick Start

### 1. Install or Extract

Download the latest release from **[GitHub Releases](https://github.com/Zia6/pidroute/releases/latest)** or **[zia6.github.io/pidroute](https://zia6.github.io/pidroute/)**:

| Edition | Package | Notes |
| :--- | :--- | :--- |
| **Installer (Recommended)** | [`PidRoute-Setup-vX.Y.Z-x64.exe`](https://github.com/Zia6/pidroute/releases/latest) | Installs to `C:\Program Files\PidRoute`, creates Start Menu / Desktop shortcuts, optional tray launch at sign-in, and SHA-256 verified in-app updates. |
| **Portable ZIP** | [`PidRoute-Portable-vX.Y.Z-x64.zip`](https://github.com/Zia6/pidroute/releases/latest) | Self-contained single-file `PidRoute.exe` + `WinDivert.dll` + `WinDivert64.sys`. No `.NET` runtime installation needed. |

- **On-demand elevation**: Fresh setups start paused. You can also launch **PidRoute - Manage rules** (`PidRoute.exe --manage`) to edit rules or pre-download updates without an elevation prompt.
- **Upgrading from Subflow (`≤ v0.4.8`)**: The installer upgrades in place and migrates settings to `%APPDATA%\PidRoute`. Portable users on `v0.4.8` or earlier should extract the new ZIP once manually due to the `Subflow.exe → PidRoute.exe` rename.

### 2. Add Your Proxy

Open **Proxies → Scan Local Ports** to detect common local listeners (`7890`, `7897`, `1080`, `10808`, `8080`, etc.), verify the protocol and port, and click **Save**—or click **New Proxy** to enter a remote gateway and credentials manually.

### 3. Pick an App &amp; Start Routing

Open **Rules → Running Apps** (or **Add App**), select an executable (**Include children** is enabled by default), turn on the top-left routing switch, and trigger a new connection in that app.

---

## Core Features

<div align="center">
  <img src="./docs/images/process_tree.png" alt="PidRoute Visual Process Tree" width="100%" />
</div>

<table>
  <thead>
    <tr>
      <th width="50%" align="center">Proxy Pool &amp; Tunnel RTT Diagnostics</th>
      <th width="50%" align="center">Ancestry Breadcrumbs &amp; TLS SNI Stream</th>
    </tr>
  </thead>
  <tbody>
    <tr>
      <td width="50%"><img src="./docs/images/proxies.png" alt="Proxy Servers" width="100%" /></td>
      <td width="50%"><img src="./docs/images/activity.png" alt="Live Activity" width="100%" /></td>
    </tr>
  </tbody>
</table>

### 1. Visual Process Tree &amp; Exited-Parent Inheritance

- **Clear rule attribution**: Expand a rule inline to inspect whether each child is routed via **Proxy**, **Direct**, or **Block**, whether it inherits from an ancestor or matches a higher-priority rule, and jump straight to overriding rules.
- **60-second ephemeral history**: Fast-exiting CLI helpers (`git-remote-https.exe`, `curl.exe`, package scripts) stay visible in grey for 60 seconds after exit so you can verify they hit the expected rule.
- **Quick child exception**: Click **Go direct** next to any inherited child process in the tree to create a targeted Direct rule (scoped to its launching app by default) without restarting the parent IDE.
- **Tombstone parent tracking**: In an `IDE → cmd → git` chain, `git` continues to inherit the IDE rule even if the intermediate `cmd` shell has already exited. Ancestry metadata is keyed by `(PID, CreationFileTime)` with a 4,096-entry tombstone cap and ~250 ms background polling (an intermediate process that spawns and exits completely between two polls without network activity can still be missed; add a direct rule for critical standalone tools if needed).
- **Explicit match scopes**: Choose `ExactPath` (single executable), `Directory` (install folder), or `ProcessName` so narrow rules do not capture unrelated binaries nearby.

### 2. Fine-Grained Rule Conditions

Rules are evaluated top to bottom for direct matches first; if none matches the connecting executable itself, PidRoute checks eligible `Include children` rules along its ancestor chain (nearest parent first), then defaults to **Direct**.

#### Match by Launching Program
Use the same `git.exe` or `python.exe` differently depending on what started it:
1. Duplicate or edit a rule, expand **Limit by launching program**, and specify an ancestor name or full path (e.g., `Code.exe`).
2. Place the launcher-specific rule above your general fallback rule. PidRoute checks up to 6 ancestors from the connecting process.

<details>
<summary>Screenshot — limit a Python Direct rule to VS Code</summary>

![Launcher condition scoped to VS Code](./docs/images/launcher.png)

</details>

#### Match by Destination IP, CIDR, Range &amp; Port
Route internal servers directly while proxying external traffic for the same app:
- Expand **Limit by destination** on a rule to match IPv4/IPv6 addresses, CIDRs (`10.0.0.0/8`), contiguous IP ranges (`192.168.1.10-192.168.1.25`, `2001:db8::10-2001:db8::2f`), and ports or port ranges (`443, 8000-8099`).
- Prefix exclusions with `!` (for example `10.0.0.0/8, !10.1.0.0/16`); exclusions take precedence and fall through to subsequent rules. Up to 64 entries per field. Loopback always stays direct.

#### Match by Visible Hostname (TLS SNI / HTTP Host)
Route an app's TCP connections by domain without decrypting TLS or relying on cached DNS:
- Enter domains, wildcards, and exclusions under **Limit by destination** (e.g., `example.com, *.example.com, !office.example.com`; `*.example.com` matches subdomains only).
- PidRoute reassembles up to 24 KiB of the initial TCP stream—including fragmented **2 KB+ post-quantum TLS 1.3 (`X25519MLKEM768`) `ClientHello`** packets—to read the plaintext SNI or HTTP/1.x `Host`, and passes that hostname to your upstream proxy (`CONNECT host:443` / SOCKS5 `ATYP=0x03`) for clean remote DNS resolution.
- Connections without a visible hostname (raw IP sockets, disabled SNI sniffing, UDP/QUIC, or ECH outer names) skip domain-constrained rules rather than guessing from DNS. Do not rely on client-supplied SNI for security enforcement.

### 3. Multi-Proxy Pool, TLS Upstreams, Failover &amp; Opt-In UDP

- **Plain &amp; TLS-encrypted upstreams**: Supports `HTTP CONNECT`, `HTTPS` (`HTTP CONNECT` over TLS), `SOCKS5`, and `SOCKS5 + TLS` with optional username/password authentication. TLS upstreams validate certificates against the Windows trust store before sending credentials.
- **Stage-aware latency &amp; diagnostics**: **Test** / **Test all** measures `HEAD /generate_204` round-trip latency to `cp.cloudflare.com` over an established tunnel, reporting the exact failure stage when a node fails (DNS/TCP connect, proxy TLS certificate, HTTP 407 auth, HTTP 403 policy, or target response).
- **Pre-tunnel TCP backup proxy**: Optionally assign a **Backup proxy** to any primary node. If TCP connection or proxy handshake fails or times out (5 s), PidRoute retries once via the backup node (10 s) before any payload is sent. Explicit auth/policy rejections do not trigger failover, and failed proxy connections never fall back silently to Direct.
- **Opt-in per-rule UDP (experimental)**: Rules default to **TCP**. Switching a rule's protocol to **UDP** or **TCP + UDP** relays unfragmented IPv4/IPv6 datagrams (including dual-stack sockets) through `SOCKS5` servers supporting [RFC 1928 `UDP ASSOCIATE`](https://www.rfc-editor.org/rfc/rfc1928.html#section-7). Use **Check UDP** in the proxy editor to test `UDP ASSOCIATE` negotiation.
- **Portable routing profiles**: Maintain separate profiles (e.g., Work / Dev) and switch from the sidebar or system tray. Export and import `.pidroute.json` rule sets cleanly—proxy endpoints and credentials are stripped on export and mapped to local nodes on import.

### 4. Per-App Traffic Chart &amp; Diagnostic Logging

![Per-app proxy traffic and 60-second throughput chart](./docs/images/traffic.png)

- **Live throughput &amp; usage breakdown**: The **Traffic** tab charts the last 60 seconds of proxied upload/download speed and ranks executables by total bytes, live rate, upload, or download. Click an app to isolate its curve or jump to its recent connections in **Activity** (`=git.exe`).
- **Zero-overhead Direct path**: Correlates `WINDIVERT_LAYER_SOCKET` connect events with `WINDIVERT_LAYER_NETWORK` packet threads in `O(1)`; unmatched Direct packets are reinjected unmodified without checksum recalculation, preserving NIC hardware offload.
- **Redacted rolling logs**: Persistent logs (`%LOCALAPPDATA%\PidRoute\logs\pidroute.log`, `2 MB × 3`) automatically scrub proxy credentials, local user paths, and destination IPs when copied to the clipboard.

---

## How PidRoute Compares

*Snapshot of public READMEs as of December 2026 (not runtime benchmarks; "Not documented" only means the linked README does not state it).*

| Project | Proxied Traffic | Child Inheritance | Focus |
| :--- | :--- | :--- | :--- |
| **PidRoute** | TCP (`HTTP CONNECT` / `SOCKS5`, optional TLS); opt-in UDP (`SOCKS5`) | Up to 6 ancestors + exited-parent tombstones (~250 ms poll bound) | Launcher/IP/domain conditions, inline visual process tree, TLS upstreams &amp; backup failover, per-app traffic chart (Windows x64) |
| [ProxyBridge](https://github.com/InterceptSuite/ProxyBridge) | TCP + UDP (`SOCKS5` / `HTTP`) | Not documented | Cross-platform (Windows, macOS, Linux, iOS, Android) |
| [ProxiFyre](https://github.com/wiresock/proxifyre) | IPv4/IPv6 TCP + UDP (`SOCKS5`) | Optional, up to 256 levels | SOCKS5-over-TLS, DNS proxy policy, Windows service mode |
| [ProxyLane](https://github.com/threatexpert/ProxyLane) | TCP + UDP (`SOCKS5`); TCP (`HTTP` / `SSH`) | Optional child rules | Proxy chains, traffic recording, user-mode injection (no kernel driver) |
| [Clew](https://github.com/ymonster/clew-proxy) | TCP + UDP (`SOCKS5`) | Process trees including spawned children | Command-line keyword rules, DNS forwarder, process-tree UI |
| [Antlane](https://github.com/lprensoft/antlane) | TCP + UDP (`SOCKS5` / `HTTP CONNECT`) | Tombstones + nested Job Objects | Persistent WFP kill switch, managed CLI commands, DNS interception |

---

## Known Limitations &amp; FAQ

- **UDP &amp; QUIC boundaries**: Unless a rule explicitly selects `UDP` or `TCP + UDP`, all UDP traffic (including browser QUIC / HTTP/3) goes Direct. When UDP is enabled, loopback, multicast, upstream proxy endpoints, and sockets without a unique owning PID still bypass the relay, and system DNS is not hijacked.
- **Fail-closed on matched Proxy rules, not a global kill switch**: When routing is active, a connection matching a **Proxy** rule fails closed if the upstream proxy is unreachable or deleted—it will not leak Direct. Unmatched apps and unidentified system sockets (`PID 0`) continue Direct, and pausing PidRoute restores normal direct connectivity.
- **Existing TCP connections**: Sockets already established before turning on routing keep their current path; open a new request or restart the target app once.
- **Detached background daemons**: Processes launched by `services.exe`, Task Scheduler, WSL, or an already-running background daemon outside your app's parent chain need their own rule.
- **Administrator driver &amp; kernel anti-cheat**: Loading `WinDivert64.sys` and managing the local relay firewall guard require Administrator privileges. Pause or exit PidRoute before launching games with strict kernel anti-cheat (e.g., Vanguard, Easy Anti-Cheat).
- **Profile downgrade compatibility**: `.pidroute.json` exports containing newer rule fields (launcher filters, domain filters, contiguous IP ranges, TLS proxy protocols, or UDP rules) require `v0.6.0+`; back up `%APPDATA%\PidRoute\settings.json` before rolling back to `v0.5.x`.
- **Windows SmartScreen**: Until Authenticode code-signing approval is finalized, Windows SmartScreen may show an unknown-publisher prompt. Verify release files against the SHA-256 digests published on GitHub Releases.

---

## Security, Privacy &amp; Acceptable Use

> [!IMPORTANT]
> - **Zero Telemetry &amp; Local DPAPI Encryption**: PidRoute sends no telemetry and performs no background network requests unless asked (startup update checks default to **OFF**). Proxy passwords are encrypted via **Windows DPAPI (`CurrentUser`)** in `%APPDATA%\PidRoute\settings.json` with atomic writes and `.bak` recovery.
> - **Acceptable Use**: PidRoute is a general-purpose RFC 7231 / RFC 1928 local proxy router for enterprise gateway access, multi-network development, and protocol debugging. Users are responsible for complying with applicable laws and organizational network policies.

### Code Signing Policy

Free code signing provided by [SignPath.io](https://signpath.io/), certificate by [SignPath Foundation](https://signpath.org/) *(pending program approval; official signed binaries will be built reproducibly via GitHub Actions)*.

- **Committers and reviewers**: [@Zia6](https://github.com/Zia6)
- **Approvers**: [@Zia6](https://github.com/Zia6)

### Privacy Policy

This program will not transfer any information to other networked systems unless specifically requested by the user or the person installing or operating it.

---

## Architecture &amp; Building from Source

```mermaid
flowchart TD
    App["Target App / Spawned Child Process"]
    Sock["WinDivert SOCKET Layer - O(1) Pre-SYN PID Table"]
    Tree["ProcessTreeTracker - 6-Level Ancestor & Timestamp Guard"]
    Net["WinDivert NETWORK Layer - 4 Pinned Packet Threads"]
    Direct["Direct Fast-Path - Unmodified Packet & NIC Offload"]
    Drop["Kernel Drop - Per-App Block"]
    Relay["Dual-Stack LocalRelayServer - IPv4 & IPv6"]
    Sniff["ProtocolSniffer & DnsSnooper - TLS 1.3 SNI / HTTP / DNS"]
    Upstream["Upstream Proxy - HTTP CONNECT / HTTPS / SOCKS5 / SOCKS5+TLS"]

    App -->|"Socket Connect Event"| Sock
    Sock --> Tree
    App -->|"Outbound TCP SYN"| Net
    Tree -->|"Rule Verdict"| Net

    Net -->|"Direct / Unmatched"| Direct
    Net -->|"Block"| Drop
    Net -->|"Proxy: Swap Addr & Inject Inbound"| Relay
    Relay --> Sniff
    Sniff -->|"Target Hostname : Port"| Upstream
```

### Build from Source

Prerequisites: **Windows 10 / 11 (x64)**, **[.NET 10 LTS SDK](https://dotnet.microsoft.com/download/dotnet/10.0)**, and **[Inno Setup 6](https://jrsoftware.org/isinfo.php)** (`winget install JRSoftware.InnoSetup`, or pass `-SkipInstaller` for portable-only builds):

```powershell
git clone https://github.com/Zia6/pidroute.git
Set-Location pidroute
.\scripts\build-release.ps1
```

`build-release.ps1` verifies the SHA-256 digests of official Microsoft-signed `WinDivert 2.2.2` binaries, publishes single-file `PidRoute.exe`, runs the `--selftest` regression suite, and writes `PidRoute-Setup-vX.Y.Z-x64.exe` and `PidRoute-Portable-vX.Y.Z-x64.zip` to `artifacts\release\`.

---

## License &amp; Third-Party Notices

- **PidRoute** is released under the **[MIT License](./LICENSE)**.
- Third-party notices—including unmodified **[WinDivert 2.2.2](https://github.com/basil00/WinDivert)** dynamically linked under LGPL-3.0 / GPL-2.0—are listed in **[THIRD_PARTY_NOTICES.md](./THIRD_PARTY_NOTICES.md)**.
