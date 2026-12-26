<div align="center">
  <img src="./docs/images/logo.svg" alt="Subflow Logo" width="92" height="92" />

  <h1>Subflow</h1>

  <p>
    <strong>Zero-TUN Per-App &amp; Subprocess Transparent Proxy for Windows 10 / 11</strong><br/>
    <sub>Route stubborn desktop apps, IDE language servers, and spawned CLI processes through HTTP CONNECT or SOCKS5—without a virtual network adapter.</sub>
  </p>

  <p>
    <a href="https://github.com/Zia6/subflow/releases/latest"><img src="https://img.shields.io/github/v/release/Zia6/subflow?style=flat-square&logo=github&color=18181b&label=Release" alt="Latest Release" /></a>
    <a href="https://github.com/Zia6/subflow/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/Zia6/subflow/ci.yml?branch=main&style=flat-square&logo=githubactions&logoColor=white&label=Build" alt="Build Status" /></a>
    <a href="https://github.com/Zia6/subflow/releases"><img src="https://img.shields.io/github/downloads/Zia6/subflow/total?style=flat-square&color=10b981&label=Downloads" alt="Downloads" /></a>
    <img src="https://img.shields.io/badge/Windows-10%20%7C%2011%20(x64)-18181b?style=flat-square&logo=windows11&logoColor=white" alt="Windows 10/11 x64" />
    <a href="./LICENSE"><img src="https://img.shields.io/badge/License-MIT-18181b?style=flat-square" alt="MIT License" /></a>
  </p>

  <p>
    <strong>English</strong> &nbsp;·&nbsp; <a href="./README_CN.md">简体中文</a> &nbsp;·&nbsp; <a href="https://zia6.github.io/subflow/">Official Website &amp; 1-Click Download</a> &nbsp;·&nbsp; <a href="https://github.com/Zia6/subflow/issues">Report Issue</a>
  </p>
</div>

<br/>

<div align="center">
  <img src="./docs/images/rules.png" alt="Subflow Application Rules Interface" width="100%" />
</div>

<table>
  <thead>
    <tr>
      <th width="50%" align="center">Multi-Proxy Pool &amp; Unified-Delay RTT</th>
      <th width="50%" align="center">Live Subprocess &amp; TLS SNI Telemetry</th>
    </tr>
  </thead>
  <tbody>
    <tr>
      <td width="50%"><img src="./docs/images/proxies.png" alt="Proxy Servers" width="100%" /></td>
      <td width="50%"><img src="./docs/images/activity.png" alt="Live Activity" width="100%" /></td>
    </tr>
  </tbody>
</table>

---

## Why Subflow?

On Windows, a growing number of developer tools, AI coding assistants, background Go/Rust daemons, and OAuth plugin shims **completely ignore both Windows System Proxy settings and `HTTP_PROXY` / `HTTPS_PROXY` environment variables**—opening raw IPv4 or IPv6 TCP sockets directly.

Traditionally, you were forced to pick between two painful trade-offs:
- **Global TUN / Virtual NIC Mode**: Takes over your entire OS routing table and DNS, frequently breaking corporate intranets, WireGuard/OpenVPN split-tunnels, WSL/Docker local networking, or online games.
- **Legacy Per-App Wrappers (e.g., Proxifier)**: Proprietary paid software (\$39.95+) built with dated Win32 table dialogs.

**Subflow** brings a clean, modern, open-source per-app routing experience to Windows 10/11—powered by Microsoft-signed `WinDivert 2.2` packet interception and a native dark Windows 11 Mica UI.

> [!NOTE]
> **Subflow is a local per-app routing policy engine, not a VPN service.** It does not sell or bundle proxy nodes—point it to your own existing local or remote `HTTP CONNECT` / `SOCKS5` proxy server (such as Clash / Mihomo, Sing-box, v2rayN, or an enterprise proxy gateway).

---

## How Subflow Compares

| Capability | System Proxy / `HTTP_PROXY` | Global TUN (Virtual NIC) | Legacy Win32 Proxifiers | **Subflow** |
| :--- | :---: | :---: | :---: | :---: |
| Captures raw TCP apps that ignore proxy settings | No | Yes | Yes | **Yes** |
| **Zero virtual NIC** (no routing table / intranet pollution) | Yes | No | Yes | **Yes** |
| **Subprocess tree inheritance** (`App → Daemon → CLI`) | Partial | N/A (Global) | Manual rules | **Automatic (6 levels)** |
| **Dual-stack IPv4 &amp; IPv6** transparent interception | App-dependent | Config-dependent | Yes | **Yes** |
| **Post-Quantum TLS 1.3 SNI** hostname recovery (no MITM) | No | Fake-IP DNS required | DNS hook | **Yes (Multi-segment)** |
| **Per-app distinct upstreams** (`App A → P1`, `App B → P2`) | No | Complex rules | Yes | **1-Click per App** |
| Modern Windows 11 Mica UI &amp; High-DPI scaling | — | Varies | Legacy Win32 | **Yes** |
| Free &amp; Open-Source | — | Yes | Paid (\$39.95) | **MIT License** |

---

## Key Highlights

### 1. Subprocess Tree Inheritance (*Spawned Processes*)
Modern desktop apps rarely make network calls from the main GUI process alone—an IDE spawns a `language_server.exe`, which spawns a shell, which spawns a `gh` or `gdrive` CLI plugin.
- Subflow queries `NtQueryInformationProcess` (`InheritedFromUniqueProcessId`) and verifies **process creation timestamps** (preventing stale PID-recycling mismatches) up to **6 ancestor levels**.
- Route the parent application once with **Subprocesses** enabled, and its entire process tree is covered automatically.

### 2. Multi-Proxy Pool &amp; Per-App Upstream Binding
- Manage multiple `HTTP CONNECT` and `SOCKS5` (with optional username/password authentication) proxy servers.
- **1-Click Local Port Scanner**: Automatically discovers active local proxy listeners (`7890`, `7897`, `7891`, `10808`, `10809`, `2080`, `1080`) in under 200 ms.
- **Unified-Delay End-to-End Ping**: Completes a real TLS handshake through the proxy tunnel before timing an encrypted `HEAD /generate_204` round-trip—measuring authentic remote node RTT instead of misleading `0 ms` local loopback ACKs.
- Bind each rule independently to **Default Proxy**, a **specific upstream node**, **Direct** bypass, or **Block** (per-app firewall).

### 3. Fragment-Safe TLS 1.3 SNI &amp; DNS Sniffing (No MITM Decryption)
Even when Windows `Dnscache` (`svchost.exe`) returns a poisoned IPv4 address or an unreachable IPv6 `AAAA` address (e.g. `[2001:4860:...]:443`), Subflow intercepts the outbound `SYN` locally before it leaves your machine:
1. Re-assembles initial client payload segments—including **2 KB+ Post-Quantum TLS 1.3 (`X25519MLKEM768`) `ClientHello` records** spanning multiple TCP segments;
2. Extracts the plaintext `server_name` (SNI) or HTTP `Host` header (falling back to passive UDP port 53 `A`/`AAAA` DNS response snooping for non-TLS protocols);
3. Passes the authentic **domain name** (`CONNECT host:443` / SOCKS5 `ATYP=0x03`) to your upstream proxy for clean remote DNS resolution—**without decrypting TLS or installing root certificates**.

### 4. O(1) Kernel Fast-Path &amp; Loop Prevention
- Correlates `WINDIVERT_LAYER_SOCKET` (`event == CONNECT`) events with `WINDIVERT_LAYER_NETWORK` packets in **O(1)** via separate IPv4/IPv6 port-indexed arrays, avoiding expensive `GetExtendedTcpTable` scans on hot packet threads.
- Unmatched `Direct` flows are cached per ephemeral port and re-injected **untouched without checksum recalculation** (preserving NIC hardware checksum offload).
- All configured upstream proxy endpoints and `Subflow.exe`'s own PID are automatically excluded to guarantee zero routing loops.

---

## Architecture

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
    Upstream["Designated Upstream Proxy - HTTP CONNECT or SOCKS5"]

    App -->|"Socket Connect Event"| Sock
    Sock --> Tree
    App -->|"Outbound TCP SYN"| Net
    Tree -->|"Rule Verdict"| Net

    Net -->|"Direct / Unmatched"| Direct
    Net -->|"Block"| Drop
    Net -->|"Proxy: Swap Addr & Inject Inbound"| Relay
    Relay --> Sniff
    Sniff -->|"Recovered Domain : Port"| Upstream
```

---

## Getting Started

### Option A — Standard Windows Installer (Recommended)

1. Visit **[zia6.github.io/subflow](https://zia6.github.io/subflow/)** or [**GitHub Releases**](https://github.com/Zia6/subflow/releases/latest):
   - **Installer (`Subflow-Setup-v0.3.1-x64.exe`)**: Standard Windows 10/11 setup wizard—installs cleanly to `C:\Program Files\Subflow`, registers Start Menu &amp; Desktop shortcuts, integrates with Windows **Installed Apps** uninstaller, and offers optional UAC-free system-tray autostart.
   - **Portable (`Subflow-Portable-v0.3.1-x64.zip`)**: Ultra-clean 3-file single-binary archive (`Subflow.exe`, `WinDivert.dll`, `WinDivert64.sys`) with zero `.dll` clutter and no `.NET` runtime prerequisites.
2. Open **Proxies** → click **Scan Local Ports** (or **New Proxy** to add a custom `HTTP CONNECT` / `SOCKS5` endpoint) → click **Ping** to verify real end-to-end RTT.
3. Open **Rules** → click **Running Apps** or **Add App** to pick an application → toggle the top-left engine switch.

### Option B — Build from Source

Prerequisites: **Windows 10 / 11 (x64)**, **[.NET 9.0 SDK](https://dotnet.microsoft.com/download/dotnet/9.0)**, and **[Inno Setup 6](https://jrsoftware.org/isinfo.php)** (`winget install JRSoftware.InnoSetup`, optional if passing `-SkipInstaller`).

```powershell
git clone https://github.com/Zia6/subflow.git
cd subflow
powershell -ExecutionPolicy Bypass -File .\scripts\build-release.ps1
```

The build pipeline automatically verifies `WinDivert 2.2.2` SHA-256 binary digests, compiles the single-file `Subflow.exe` with embedded UI &amp; icons, runs the 20-point `--selftest` regression suite, and emits both `Subflow-Setup-v0.3.1-x64.exe` and `Subflow-Portable-v0.3.1-x64.zip` into `artifacts\release\`.

---

## Repository Structure

```text
subflow/
├── assets/branding/          # Vector brand mark (logo.svg) & multi-size Windows icon (subflow.ico)
├── docs/                     # Official product & 1-click download website (GitHub Pages)
├── installer/                # Inno Setup 6 Windows installer script & localization (.iss / .isl)
├── scripts/                  # SHA-256 driver verification, single-file publish & installer packaging
├── src/Subflow/
│   ├── Core/
│   │   ├── Diagnostics/      # Automated loopback & boundary regression suite (--selftest)
│   │   ├── Driver/           # WinDivert dual-stack engine, pre-SYN PID attribution & flow GC
│   │   ├── Routing/          # IRuleMatcher (ExactPath / Directory / ProcessName) & policy integrity
│   │   ├── Security/         # ICredentialProtector & Windows CurrentUser DPAPI secret encryption
│   │   ├── Storage/          # Atomic temp-verify-replace JSON store & non-destructive recovery
│   │   └── Transport/        # IProxyConnector (HTTP CONNECT / SOCKS5), TLS SNI, TTL DNS & relay
│   ├── UI/                   # Embedded dark-mode desktop frontend (compiled into Subflow.exe)
│   ├── MainForm.cs           # Win11 DWM Mica frameless window & WebView2 RPC bridge
│   └── Program.cs            # Entrypoint & CLI harness
├── Directory.Build.props     # Centralized version & deterministic build metadata
└── Subflow.sln               # Visual Studio / .NET solution
```

---

## Security &amp; Privacy

> [!IMPORTANT]
> - **Zero Telemetry &amp; DPAPI Credential Protection**: Subflow makes **no** background network calls of its own (the only outbound probe is an on-demand `HEAD /generate_204` over TLS when you click **Ping**). Settings are written atomically to `%APPDATA%\Subflow\settings.json`, and proxy authentication passwords are encrypted at rest via **Windows DPAPI (`CurrentUser`)**—never persisted in plaintext or echoed to the UI DOM.
> - **Explicit TCP Protocol Scope**: Subflow transparently diverts outbound **IPv4 and IPv6 TCP** streams belonging to matched rules (plus passive inbound UDP port 53 DNS snooping for display telemetry). Outbound UDP/QUIC datagrams and packets whose owning process exited prior to kernel PID attribution pass through directly and are counted via `unknownPidFlows`.
> - **No TLS MITM / No Root CA**: Subflow only peeks the plaintext TLS `ClientHello` SNI extension before forwarding the raw byte stream verbatim. End-to-end TLS encryption and certificate verification remain 100% intact.
> - **Official Microsoft-Signed Driver**: Uses unmodified `WinDivert 2.2.2` binaries (`WinDivert.dll` + WHQL-signed `WinDivert64.sys`, verified by pinned SHA-256 digests at build time), compatible with Windows 10/11 Secure Boot out of the box.

---

## FAQ &amp; Troubleshooting

<details>
<summary><strong>Why does Subflow ask for Administrator privileges when starting the engine?</strong></summary>
<p>Windows requires Administrator privileges to open a Windows Filtering Platform (WFP) packet callout driver (<code>WinDivert64.sys</code>) and to register the local inbound firewall allow rule for redirected loopback sockets. You can browse and edit rules without elevation, and click <strong>Activate Driver as Admin</strong> when ready.</p>
</details>

<details>
<summary><strong>Does it conflict with kernel anti-cheat games (e.g., Valorant Vanguard / EAC)?</strong></summary>
<p>Some strict kernel-level anti-cheat drivers flag active packet-diversion drivers like <code>WinDivert64.sys</code> while a protected game is running. Because Subflow leaves zero virtual adapters behind, simply pause or quit Subflow from the system tray before launching strict kernel anti-cheat titles.</p>
</details>

<details>
<summary><strong>Does Subflow proxy UDP traffic (QUIC / HTTP/3)?</strong></summary>
<p>Subflow v0.1 focuses on rock-solid dual-stack IPv4/IPv6 TCP redirection (plus passive UDP port 53 DNS snooping). Most desktop apps, IDEs, browsers, and APIs automatically fall back from QUIC (UDP 443) to HTTP/2 over TCP 443 seamlessly when UDP is not proxied. Full SOCKS5 <code>UDP ASSOCIATE</code> support is on the roadmap.</p>
</details>

---

## Roadmap

- [x] Dual-stack IPv4 &amp; IPv6 zero-TUN TCP transparent redirection
- [x] 6-level subprocess tree inheritance with creation-time PID guard
- [x] Multi-proxy pool (`HTTP CONNECT` &amp; `SOCKS5`), per-app proxy binding &amp; multiple profiles
- [x] Multi-segment Post-Quantum TLS 1.3 SNI &amp; HTTP `Host` sniffing + Unified-Delay RTT testing
- [ ] SOCKS5 `UDP ASSOCIATE` transparent UDP relay
- [ ] Domain / CIDR / Port wildcard conditions per application rule
- [ ] Automatic profile switching by active Wi-Fi SSID / network adapter
- [ ] Export / Import shareable JSON profile bundles

---

## License &amp; Acknowledgements

- **Subflow** source code is distributed under the **[MIT License](./LICENSE)**.
- Packet interception is powered by unmodified official **[WinDivert 2.2.2](https://github.com/basil00/WinDivert)** binaries by *basil00*, dual-licensed under LGPLv3 / GPLv2.
