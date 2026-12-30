<div align="center">
  <img src="./docs/images/logo.svg" alt="PidRoute Logo" width="88" height="88" />

  <h1>PidRoute</h1>
  <p>Formerly Subflow.</p>

  <p>
    <strong>PidRoute — per-app proxy for Windows that follows child processes</strong><br/>
    <sub>A free, open-source per-app proxy for Windows 10 / 11 — a Proxifier alternative.<br/>Per-app TCP and optional UDP · Visual process tree · Subprocess inheritance · Zero TUN adapter</sub>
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
    <a href="https://zia6.github.io/pidroute/">Official Website</a> &nbsp;·&nbsp;
    <strong>English</strong> &nbsp;·&nbsp;
    <a href="./README_CN.md">简体中文</a> &nbsp;·&nbsp;
    <a href="https://github.com/Zia6/pidroute/issues">Report Issue</a>
  </p>
</div>

<br/>

<div align="center">
  <img src="./docs/images/demo.gif" alt="PidRoute Animated Walkthrough — Per-App Proxy &amp; Visual Process Tree" width="100%" />
</div>

---

## Why PidRoute?

**Send Git through a proxy in VS Code and connect directly in your terminal.** Both can use the same Git executable. Match the launcher, save the two expected routes and check which one a rule edit would affect. [Try three fictional scenarios](./examples/route-checks.settings.json).

When Cursor, Claude Code, or VS Code launches `git`, `node`, or `python`, which network path does that child take? PidRoute lets you inspect the process tree, see which rule applies to each process, and review the scope before setting a program to Direct. These are example workflows, **not a tested compatibility matrix**.

Windows applications and CLI toolchains can ignore System Proxy settings and `HTTP_PROXY` / `HTTPS_PROXY`, opening direct IPv4 or IPv6 TCP sockets instead.

- **Pick an app** — Route selected Windows executables through an existing HTTP CONNECT or SOCKS5 proxy, optionally over TLS.
- **Follow child processes** — Automatically inherit routing rules up to **6 ancestor levels** (`IDE → shell → language_server / python / git`), verified with process creation timestamps against Windows PID reuse.
- **See what's happening** — Expand any rule inline to inspect its live **multi-level process tree**, 60-second ephemeral CLI history, traffic counters, and TLS SNI hostnames. Follow a rule link to see why a child uses a different route.
- **No TUN required** — Powered by Microsoft WHQL-signed `WinDivert 2.2` packet filtering. Leaves your OS routing table, corporate VPNs, WSL/Docker subnets, and unmatched apps untouched.
- **Free and open source** — Native dark Windows 11 DWM Mica interface, MIT licensed, zero telemetry.

> [!NOTE]
> **Windows 10 / 11 (x64) · TCP by default, opt-in experimental UDP · Administrator privileges required for routing.**
> Launching again checks for an existing instance before requesting elevation. A normal shortcut asks the running window to open when permitted. Background launches return quietly. Installing the driver or starting routing for the first time may still require Windows confirmation.
> PidRoute is a **local per-app proxy routing client** (RFC 7231 `HTTP CONNECT` / RFC 1928 `SOCKS5`), not a VPN or proxy provider. Bring your own enterprise proxy gateway, SSH dynamic tunnel (`ssh -D`), local debug proxy (`mitmproxy` / `Fiddler` / `Charles`), or local SOCKS5/HTTP listener.

---

## Download &amp; 3-Step Quick Start

### 1. Download Latest Release

Grab the latest build from **[GitHub Releases](https://github.com/Zia6/pidroute/releases/latest)** or **[zia6.github.io/pidroute](https://zia6.github.io/pidroute/)**:

**Upgrading:** The installed edition upgrades in place (keeping its existing install directory), and settings are copied to `%APPDATA%\PidRoute` on first launch without removing the old files. Portable users of v0.4.8 or earlier must manually download and extract the new ZIP once, then launch `PidRoute.exe`; the old portable updater cannot handle the renamed executable.

| Edition | Package | Best For |
| :--- | :--- | :--- |
| **Windows Installer (Recommended)** | [`PidRoute-Setup-vX.Y.Z-x64.exe`](https://github.com/Zia6/pidroute/releases/latest) | Installs to `C:\Program Files\PidRoute`, adds Start Menu / Desktop shortcuts, optional startup at sign-in and in-app updates verified with SHA-256. |
| **Standalone Portable ZIP** | [`PidRoute-Portable-vX.Y.Z-x64.zip`](https://github.com/Zia6/pidroute/releases/latest) | Self-contained single-file `PidRoute.exe` + `WinDivert.dll` + `WinDivert64.sys` (no `.NET` runtime installation required). |

**Check now and install later.** From v0.17, choose **Check for updates → Download only** to verify a release with SHA-256 and cache it locally without installing or restarting. **Install & restart** verifies the package again and downloads it again if the cache was cleared. **Update now** still performs both steps.

- Windows can request consent when starting the routing engine or installing from a standard process. Startup checks do not install releases. Setup asks PidRoute to exit only when preparing to install. It stops the upgrade if the app remains busy and leaves the shared WinDivert service alone.
- Portable updates need a writable directory and matching driver files. The previous program is kept as `PidRoute.exe.previous`. If the replacement cannot be launched, the updater attempts to restore it. Extract the entire ZIP into a new directory when drivers change.

**Only need to manage rules or check for updates?** Open **PidRoute - Manage rules** from the Start menu or run `PidRoute.exe --manage`. This entry opens paused without requesting administrator access. If PidRoute is already running, it only tries to show the existing window and leaves active connections alone.

- New configurations start paused. Turning on routing may require Windows consent. Declining leaves the desktop available for rules, route previews and downloads.
- Your existing **Preferences → Start routing automatically** setting is preserved. With it enabled a normal shortcut can request permission on launch. Turn it off to open paused next time.
- The installer option to open the tray at Windows sign-in controls launching the app. Routing follows the app setting and available permissions. Background startup never requests interactive elevation.
- The installer itself can still request consent. Choose to install when you are available.

### 2. Configure Your Proxy Server

A new installation starts paused with an empty proxy list. Open **Proxies → Scan Local Ports**, pick a candidate you recognize, verify its port and protocol, then click **Save**. A listening port can also belong to a development server. Discovery checks common local ports only. It does not save a proxy or contact a test website. Existing entries open for editing. Use **New Proxy** to enter a gateway and credentials manually. After saving your first proxy, return to **Rules** to pick applications. Without a proxy, the routing switch takes you to setup without requesting elevation.

### 3. Select an Application &amp; Activate

Open **Rules** → click **Running Apps** (or **Add App**) to select an application (matches the selected file with **Include children** on by default) → toggle the top-left engine switch and trigger a new network request.

---

## Core Capabilities

<div align="center">
  <img src="./docs/images/process_tree.png" alt="PidRoute Inline Visual Process Tree" width="100%" />
</div>

<table>
  <thead>
    <tr>
      <th width="50%" align="center">Multi-Proxy Pool &amp; End-to-End Tunnel RTT</th>
      <th width="50%" align="center">Live Ancestry Breadcrumbs &amp; TLS SNI Stream</th>
    </tr>
  </thead>
  <tbody>
    <tr>
      <td width="50%"><img src="./docs/images/proxies.png" alt="Proxy Servers" width="100%" /></td>
      <td width="50%"><img src="./docs/images/activity.png" alt="Live Activity" width="100%" /></td>
    </tr>
  </tbody>
</table>

### 1. Inline Visual Process Tree &amp; 60-Second Ephemeral Retention
- **Read the decision.** Expand a rule to see Proxy, Direct, or Block. “Follows Cursor” uses the Cursor rule. A link such as “Rule · Git” opens the other rule that takes priority.
- **Preview vs. history.** The tree previews the policy for new connections, including when routing is paused. Activity only logs proxied or blocked connections. Direct traffic is not counted.
- **60-Second Ephemeral ("Ghost") Nodes**: Short-lived CLI subprocesses such as `git-remote-https.exe` or `curl.exe` that exit in under a second remain inspectable in the tree for 60 seconds after termination.
- **Go direct.** When a launcher is available, the default change only affects new TCP connections from that launcher. Choose **All launchers** to apply across the profile. If the path is missing, programs with the same name match within the chosen scope.
- **Change it back.** The rule moves to the top of the list. New rules include children by default. Existing rules keep their child setting and are enabled. Delete a newly added rule or restore the previous action and enabled state of an updated rule as appropriate.
- **Strict Rule Scopes**: Explicit `ExactPath`, `Directory`, and `ProcessName` boundaries prevent a single-EXE rule from accidentally capturing unrelated executables in the same directory.
- **Exited-parent inheritance**: Observed `IDE → cmd → git` chains can still inherit after `cmd` exits. Metadata is keyed by PID and creation time; lookups reject newer reused PIDs and known lifetime gaps. Referenced ancestors remain available to routing and the tree beyond the display's 60-second ghost window, with a 60-second unreferenced grace period and a hard **4,096-tombstone cap** (capacity pressure can discard ancestry).
- **Polling limit**: A synchronous startup snapshot and non-overlapping polls about every **250 ms** collect parents even without network activity. An intermediate that starts and exits entirely between polls can still be missed; this is not complete process-lifecycle tracking. Add a direct rule for important child executables when needed.

### Use a different route for Git started by VS Code

1. Duplicate a Git rule. Open **Limit by launching program**, pick the full path to `Code.exe` and choose **Direct**. Put the copy above the general Git proxy rule.
2. Choose **Preview route** and enter the Git path, address and port. Enter `cmd.exe` and the path to VS Code on separate parent lines, closest first. Run the same check with the parents cleared to compare.
3. Alternatively, choose **Go direct** on an inherited child in the process tree. The new launcher-specific rule does not include further descendants by default.

The condition accepts one exact executable path or process name and includes indirect launches up to six ancestors from the connecting process. If the path or launcher cannot be observed within that bound, the next eligible rule is considered. This applies to future launches, not just one PID. Launcher-scoped profiles require v0.13 or later. Back up local settings before downgrading, as older versions can ignore this condition.

<details>
<summary>Example — limit a Python direct rule to VS Code</summary>

![Review the launcher and program before changing a child rule](./docs/images/launcher.png)

</details>

### Route one application by destination

To connect directly to a company Git server and proxy other Git traffic, add your normal Git proxy rule. Choose **··· → Duplicate and edit**, select Direct, expand **Limit by destination** and enter your company network, e.g. `10.0.0.0/8`. Add port `443` to restrict it to HTTPS. Saving puts the copy above the original. Use **···** to reorder.

**Match part of a network.** Enter `192.168.1.10-192.168.1.25, !192.168.1.16-192.168.1.18` and port `443`. This includes both endpoints and skips .16 through .18. Excluded connections continue to the next rule. IPv6 works too, for example `2001:db8::10-2001:db8::2f`. Use the same address family at both ends and omit spaces around the hyphen. Try the boundaries and exclusions with **Preview route**.

Starting with v0.20, profiles containing address ranges export as version 5. Back up before downgrading and convert ranges to individual addresses or equivalent CIDRs for older builds.

The first matching rule for the program wins. If none matches, PidRoute checks eligible ancestors, nearest first, then defaults to Direct. Changes apply to new TCP connections and reset UDP associations. A blank field matches anything. When set, both fields must match. Each accepts up to 64 entries. Use IPv4, IPv6, address ranges, CIDR and ports or port ranges such as `443, 8000-8099`. Prefix exclusions with `!`, e.g. `10.0.0.0/8, !10.1.0.0/16`. Exclusions win. Matching uses the original destination IP. DNS hints do not affect rule selection. Loopback stays direct.

The tree labels conditional routes **By destination**. Traffic totals are attributed to the rule that handled each connection. **Back up before downgrading.** Versions before v0.6 ignore destination limits and may apply a narrow rule to every destination.

### Proxy Git only for selected domains

Put a Git proxy rule before its general fallback, select **TCP**, open **Limit by destination** and enter `example.com, *.example.com, !office.example.com`. The apex and nested subdomains use the proxy. The office host continues to the next rule. A wildcard alone excludes the apex. Domain, original IP, port and launcher conditions must all match when specified. Try an IP, port and domain together in **Preview route**.

- Routing uses the visible TLS SNI or HTTP/1.x Host on the new TCP connection without decrypting TLS or guessing from cached DNS. It reads up to 24 KiB and waits about 150 ms for the first bytes, then up to 180 ms for fragments.
- Missing, disabled or incomplete hostname detection skips domain rules. With no other match, traffic goes direct. ECH can expose only an outer name. Applications can supply arbitrary names. UDP and QUIC are outside this feature. Do not use it for security isolation.
- If the relay must read a hostname before choosing Direct, PidRoute opens the connection to the original IP and port itself. Ordinary direct rules keep their original socket. Import profiles with host conditions in v0.14 or later and back up settings before downgrading.

### Why is my direct rule never used?

A general Git proxy rule above an office-only direct exception will win first. Choose **Find conflicts** in the rules toolbar to locate the earlier rule. You can move the exception above it after reviewing the change. The check runs again and offers one undo while the dialog stays open. Changing the order resets active UDP sessions.

The offline review checks enabled program, protocol, child, launcher, domain, address and port conditions. It also reports fully excluded destinations, disabled hostname detection, missing proxies and incompatible UDP nodes. It only reports full coverage it can establish from one earlier rule. For partial overlaps or combined effects, use **Preview route** for a specific destination.

<details>
<summary>Example · find the Git rule that overrides an office exception</summary>

![Review an earlier rule and move a specific exception](./docs/images/review.png)

</details>

### Check why a connection takes a route

Choose **Preview route** or click a program in the process tree. Select TCP or UDP and enter a destination IP and port to see which rule wins and why earlier rules were skipped. Click a result to open its rule. Use full paths for file and folder matches. Enter any parents nearest first. The tree prefills the visible chain.

This offline preview uses the current profile and does not test connectivity. Search or pause the activity view and select a destination to compare its recorded action with current rules. The recorded chain can be partial. Add any missing parent paths manually. **Add a rule for this target** creates an unsaved draft for one program, IP and port.

![Check the route inherited by a child process](./docs/images/check_route.png)

### Check your usual routes after editing rules

Git started by an editor may need a proxy while Git from a terminal should connect directly. Use **Preview route** for each launcher. When the result is correct, click **Save expectation**. After reordering rules, changing domains or switching default proxies, choose **Manage → Route checks** to run the whole profile. Select **See why** to trace a result through the current rules.

![A check catches a terminal Git connection taking an unexpected proxy](./docs/images/route_checks.png)

**Preview a change before you save.** Once this profile has a saved check, choose **Preview impact** when creating, editing or copying a rule. For example, set the launcher of the Git rule above to `Code.exe`. The terminal would go back to Direct while the other two checks keep their routes. Save the rule to apply it or cancel to discard the draft.

![A preview shows terminal Git returning to Direct, bringing the passing count from two to three](./docs/images/rule_impact.png)

The preview only covers saved checks. It makes no connections, writes no settings and leaves active rules alone. Preview again after editing the draft. Toggles, moves and deletions in the list take effect immediately.

**Undo a mistake.** After a successful edit, **Undo last edit** appears above the list. Profiles with saved checks also show how many passed. Select the count to inspect the results. For example, if you accidentally moved a Git exception below a broad rule, undo restores the previous order.

- Additions, edits, copies, deletions, reordering, proxy changes, child scope, enabling or disabling rules and setting a child to Direct all support undo. No saved checks are required.
- PidRoute keeps one previous list in memory for the active profile. Another settings write, a profile switch or exiting the app expires that entry. A failed write can be retried.
- Undo saves the restored rules for new connections. Requests already sent cannot be recalled. Existing TCP connections keep their route and UDP associations reset.

<details>
<summary>See the check count and undo control above the rules</summary>

![The rules list shows three passing checks and an Undo last edit button](./docs/images/rule_undo.png)

</details>

- Each check compares the routing action and primary proxy ID. A rename passes. Switching to another proxy with the same name is a change. Checks do not test server availability, edits to the same endpoint or backup selection.
- Saving an expectation records your inputs, including paths, launchers, domains, IPs and ports, in local `settings.json` and potentially its `.bak` backup. Profile copies and exports exclude these checks. Each profile holds up to 64. Deleting the profile removes them from active settings. Older backups may still contain them.
- Each input has one expectation. To accept a deliberate change, delete that check and save the new preview.

**Scripted checks** are available from v0.21.0. Run this PowerShell in the directory containing `PidRoute.exe`. The command reads the saved active profile, without opening the desktop, asking for elevation, starting the engine, decrypting passwords, repairing settings or connecting to a target.

```powershell
if ([version](Get-Item .\PidRoute.exe).VersionInfo.FileVersion -lt [version]'0.21.0.0') {
    throw 'PidRoute 0.21.0+ required'
}
& .\PidRoute.exe --check-routes | Out-String
$LASTEXITCODE
```

To try the three editor, terminal and UDP scenarios, save the [fictional example](./examples/route-checks.settings.json) alongside the executable and use `--check-routes --settings .\route-checks.settings.json` above. Keep personal settings out of source control. The command accepts the full local settings format. Portable profile exports omit checks.

The JSON report uses the same order as the desktop and omits programs, paths, destinations, proxies and accounts. Exit `0` means every check passed. Exit `1` indicates at least one changed, unavailable or invalid route. Exit `2` indicates no checks, an unreadable or malformed file, or incorrect arguments.

### 2. Multi-Proxy Pool &amp; Per-App Upstream Binding
- Manage multiple `HTTP CONNECT`, `HTTPS`, `SOCKS5` and `SOCKS5 + TLS` (with optional username/password authentication) proxy servers across hot-swappable **Routing Profiles**.
- Bind individual rules to **Default Proxy**, a **specific proxy server**, **Direct**, or **Block** (per-app firewall), with fail-closed protection if a bound proxy is removed.
- **Test** and **Test all** contact `cp.cloudflare.com` through each selected proxy. They do not switch to a backup. The figure measures the round trip from sending `HEAD /generate_204` to receiving the HTTP status line after tunnel setup and TLS. Setup time and download speed are separate measurements. Up to four tests run concurrently.

### What to check after a failed proxy test

| Where the check stopped | What to look at |
| --- | --- |
| DNS failed or connection refused | Proxy hostname and port. For a local proxy, check whether it is running |
| Proxy TLS | Certificate, hostname and system clock. Keep verification enabled |
| Proxy negotiation, HTTP 407 | The credentials and authentication method required by the proxy |
| Proxy negotiation, HTTP 403 | Whether the proxy permits access to the test destination |
| Test site TLS or response | The tunnel opened. Try the actual application to distinguish a test-site issue from a proxy outage |
| Previous test failed without a reason | Older results contain a failure marker only. Run a new test for details |

Detailed diagnostics stay in memory for this session. Only the latency or a failure marker is stored in settings. Editing the protocol, host, port or credentials clears the old result. **Check UDP** negotiates only with the selected proxy and leaves TCP latency unchanged.

### Encrypt the connection to a remote proxy

Select **HTTPS** for HTTP/1.1 CONNECT over TLS, or **SOCKS5 + TLS** for a SOCKS5 endpoint wrapped in TLS. Enter the server host without a scheme. Use the name listed on the certificate. A proxy must explicitly support the selected transport. A normal HTTP CONNECT proxy can already carry a website’s HTTPS traffic without supporting TLS on the connection to the proxy itself.

PidRoute checks the proxy certificate using Windows trust and the configured host before proxy authentication. A certificate error terminates the application connection. Only another TLS proxy can serve as its fallback. Both encrypted transports are TCP-only. Keep the default plain HTTP or SOCKS5 for a local proxy that does not support TLS. Back up settings before downgrading as old versions do not recognize these protocols.

### Opt in to UDP per rule (experimental)

Use **Application rules → Edit → Protocol**. TCP remains the default for both existing and new rules. Pick **UDP** to match just datagrams, or **TCP + UDP** for both. Direct and Block also respect the selected protocol. For example, a UDP-only Block rule on port `443` leaves TCP/443 alone. Applications decide whether to retry over TCP.

- Proxy requires SOCKS5 with [UDP ASSOCIATE](https://www.rfc-editor.org/rfc/rfc1928.html#section-7) on the same server address. An HTTP CONNECT proxy or a successful TCP test does not establish UDP support. If a matched proxy cannot handle UDP, the datagram is dropped without retrying direct or using a backup. The rule checker evaluates configuration only.
- Activity groups proxied UDP by process, local socket and destination. The client handles unfragmented numeric IPv4/IPv6 endpoints, up to 128 active associations, eight queued datagrams per flow, a five-second negotiation timeout and 45 seconds of inactivity. Oversize or excess datagrams can be dropped. Changing settings closes open associations.
- UDP profile exports require v0.10 or later. **Back up local settings before downgrading.** Earlier versions may apply UDP-only rules to TCP.

### Check a SOCKS5 node

In **Proxies → Edit**, select **Check UDP** to try the same UDP ASSOCIATE negotiation used by the relay. This does not send a UDP payload, prove the remote destination is reachable or change the TCP latency result. If the proxy host, port, protocol or account changes, re-enter the password or explicitly clear it before testing or saving.

### Optional backup proxy for TCP

Edit a proxy and select **Backup proxy**. It is off by default and applies across profiles that use the primary. A latency test checks only the selected proxy.

- New connections try the primary first. A network error, abrupt disconnect or five-second timeout during setup allows one attempt with the named backup (ten-second timeout). Each proxy uses its own credentials.
- An explicit refusal or authentication rejection ends the attempt. Established tunnels never switch or replay application data. If both proxies fail the connection fails without a direct fallback.
- Activity shows which proxy was attempted. Removing a backup clears its references. Proxy-level failover settings are local and do not travel with a rules file.

### Back up, copy and switch profiles

Choose **Profiles → Manage → Duplicate and switch** to edit an independent copy of a profile. Right-click the tray icon to switch profiles for new connections.

- **Export current profile** saves a `.pidroute.json` file with program paths, rule order, destination filters and referenced proxy names. Proxy configurations, logins, passwords, icons and activity history are omitted. Review names, addresses and paths before sharing.
- **Import profile** previews the rules and lets you map proxy references to local nodes. Import always creates a separate inactive profile. Review paths if applications are installed elsewhere on this PC.
- The interchange format supports up to 1 MiB, 512 rules and 64 named proxy references. Raw `settings.json` files and UNC executable paths are not supported.

### Switch profiles when joining the office network

1. Create a work profile and open **Settings → Profiles by network → Manage networks**. The profile menu also opens this editor.
2. Assign the connected network, add an optional local label and enable automatic switching. Review the selected profile before choosing **Save and switch**.
3. A manual choice lasts until a mapped network changes or PidRoute restarts. Turning switching off keeps your mappings. Select **Unassigned** to remove a mapping.

Off by default. When enabled, PidRoute checks [connected Windows network IDs](https://learn.microsoft.com/windows/win32/api/netlistmgr/nf-netlistmgr-inetwork-getnetworkid) at startup and about every 2.5 seconds. Later changes require two matching observations. Missing, unreadable or conflicting assignments keep the current profile. Switching affects new TCP connections and resets active UDP sessions. Traffic can still use the old profile during the transition.

Local settings store the ID, selected profile and optional label. Profile exports omit them. Windows names are displayed only in the editor. A recreated Windows network may require reassignment. This convenience feature does not authenticate a network.

<details>
<summary>Example · assign a profile to the studio network</summary>

![Assign a profile to a connected Windows network](./docs/images/networks.png)

</details>

### 3. Fragment-Safe TLS 1.3 SNI Remote Hostname Resolution (No MITM)
- Reassembles initial client TCP payload segments—including **2 KB+ Post-Quantum TLS 1.3 (`X25519MLKEM768`) `ClientHello` handshakes**—to extract the plaintext `server_name` (SNI) or HTTP `Host` header.
- Delegates hostname resolution cleanly to your upstream proxy (`CONNECT host:443` / SOCKS5 `ATYP=0x03`), avoiding split-DNS mismatches and dual-stack IPv6 timeouts **without installing root CA certificates or decrypting TLS**.

### 4. Which app is using the most data?

Open **Traffic** for a 60-second chart. Select a program to isolate it, or select it again for all apps. Sort by total, speed, uploaded or downloaded bytes. Choose **View** to see recent activity for that exact name. You can also enter `=git.exe` in the activity search box.

![Per-app proxy traffic and a minute of transfer rates](./docs/images/traffic.png)

- Counts proxied TCP streams and UDP payloads. Excludes proxy handshakes, relay headers, direct traffic and blocked attempts. Rates use the last full second. Network adapter and billing totals can differ.
- The first 256 program names are listed individually, with same-name processes grouped together. Additional names appear under **Other apps**. In-memory totals span profiles and survive clearing Activity. They disappear on exit.
- **Reset** asks for confirmation and clears usage for all apps. Existing transfers continue. Activity shows the latest 120 records, so older traffic may have no corresponding entry.

### 5. TCP flow lookup and diagnostic logs
- Correlates `WINDIVERT_LAYER_SOCKET` pre-SYN events with `WINDIVERT_LAYER_NETWORK` packet threads in **O(1)** via separate IPv4/IPv6 port tables; unmatched `Direct` traffic bypasses without checksum recalculation to preserve NIC hardware offload.
- Rolling persistent diagnostic logger (`%LOCALAPPDATA%\PidRoute\logs\pidroute.log`, capped at `2 MB × 3`) with automatic credential, path, and IP redaction on 1-click clipboard export.

---

## How PidRoute Compares

**As of 2026-12-30.** Other projects' cells below summarize their current linked READMEs, not our runtime tests. “Not documented” means the README does not state it, not that the feature is absent.

| Project / README source | Proxied traffic | Child inheritance | Key features |
| :--- | :--- | :--- | :--- |
| **PidRoute** | TCP via HTTP CONNECT or SOCKS5 with optional TLS, UDP via SOCKS5 | Up to 6 ancestors; observed exited-parent retention, polling limits above | Launcher conditions, process trees, route previews, rule review, network profiles and per-app totals on Windows x64 |
| [ProxyBridge](https://raw.githubusercontent.com/InterceptSuite/ProxyBridge/master/README.md) | TCP + UDP; SOCKS5 / HTTP | Not documented | UDP; Windows, macOS, Linux, iOS, Android |
| [ProxiFyre](https://raw.githubusercontent.com/wiresock/proxifyre/main/README.md) | IPv4/IPv6 TCP + UDP; SOCKS5 | Optional, up to 256 levels | UDP, SOCKS5-over-TLS, DNS proxy policy, Windows service |
| [ProxyLane](https://raw.githubusercontent.com/threatexpert/ProxyLane/main/README.md) | TCP + UDP via SOCKS5; TCP via HTTP / SSH | Optional child rules | UDP, proxy chains, traffic recording; user-mode injection rather than a kernel driver |
| [Clew](https://raw.githubusercontent.com/ymonster/clew-proxy/main/README.md) | TCP + UDP; SOCKS5 | Process trees including later-spawned children | UDP, command-line keyword rules, DNS forwarder, process-tree UI |
| [Antlane](https://raw.githubusercontent.com/lprensoft/antlane/main/README.md) | TCP + UDP; SOCKS5 / HTTP CONNECT upstream options | Tombstones + nested Job Objects | UDP, persistent WFP kill switch, managed CLI commands, DNS interception |

UDP support varies by upstream. PidRoute uses SOCKS5 UDP ASSOCIATE and keeps UDP disabled unless a rule explicitly selects it.

---

## FAQ &amp; Known Limitations

- **UDP boundaries** — Without an active UDP rule, UDP including QUIC goes direct. When enabled, loopback, multicast, configured upstream endpoints, unknown or shared process ownership and unmatched traffic still go direct. No forced DNS changes. Incoming DNS replies may be observed for display hints. A UDP capture error is shown in the app.
- **Fail-closed scope**: While the engine runs, a matched **Proxy** rule with a missing explicitly bound proxy or no configured proxy is blocked. An unavailable upstream or failed proxy handshake closes the relay connection without retrying direct. **Unidentified processes** (PID 0 or failed metadata lookup) and unmatched processes go **Direct** to avoid disrupting unrelated traffic. The UI reports unattributed routing decisions, not unique connections (retries/concurrent packets can count again). This is **not a system-wide kill switch**; stopping the engine restores direct traffic.
- **Pre-existing connections**: TCP sockets opened before enabling a rule are not retroactively rerouted; trigger a new request or restart the target app once after enabling rules.
- **Detached background services**: Daemons spawned by Windows `services.exe`, Task Scheduler, WSL, or an already-running parent instance outside your target app's process ancestry require their own rule.
- **Administrator privileges &amp; kernel anti-cheat**: Loading Microsoft-signed `WinDivert64.sys` and configuring the local relay firewall rule require Administrator privileges. While the engine runs, TCP connections from other devices straight to the local relay port are dropped. Pause or exit PidRoute before games with strict kernel-level anti-cheat (e.g., Vanguard / EAC).
- **Windows SmartScreen**: Until Authenticode code signing approval completes, Windows SmartScreen may display an unrecognized-publisher prompt; verify downloads against the SHA-256 checksums published on each GitHub Release.

---

## Security, Privacy &amp; Acceptable Use

> [!IMPORTANT]
> - **Zero Telemetry &amp; DPAPI Secret Encryption**: PidRoute makes **no** unrequested background network connections (auto-update checks default to **OFF**). Proxy passwords are encrypted at rest via **Windows DPAPI (`CurrentUser`)** inside atomic `.tmp → settings.json` transactions with non-destructive `.bak` recovery.
> - **Acceptable Use &amp; Compliance**: PidRoute is a general-purpose local RFC 7231 / RFC 1928 proxy routing utility intended solely for lawful enterprise gateway access, multi-network software development, and local protocol debugging. Users are responsible for complying with all applicable local laws and organizational network policies.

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
    Upstream["Designated Upstream Proxy - HTTP CONNECT or SOCKS5"]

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

### Build Prerequisites &amp; Commands

Requires **Windows 10 / 11 (x64)**, **[.NET 10 LTS SDK](https://dotnet.microsoft.com/download/dotnet/10.0)**, and **[Inno Setup 6](https://jrsoftware.org/isinfo.php)** (`winget install JRSoftware.InnoSetup`, optional with `-SkipInstaller`):

```powershell
git clone https://github.com/Zia6/pidroute.git
Set-Location pidroute
.\scripts\build-release.ps1
```

For the offline UI tests, install Node.js, run `npm ci --ignore-scripts`, set `PIDROUTE_BROWSER` to the local Chrome or Edge executable and run `npm test`. Installation and uninstallation tests are restricted to disposable GitHub-hosted Windows runners.

`build-release.ps1` verifies pinned SHA-256 digests of official Microsoft-signed `WinDivert 2.2.2` binaries, publishes the single-file `PidRoute.exe`, executes the automated `--selftest` regression suite, and packages both `PidRoute-Setup-vX.Y.Z-x64.exe` and `PidRoute-Portable-vX.Y.Z-x64.zip` under `artifacts\release\`.

---

## License &amp; Third-Party Notices

- **PidRoute** is licensed under the **[MIT License](./LICENSE)**.
- Third-party component licenses (including unmodified official **[WinDivert 2.2.2](https://github.com/basil00/WinDivert)** under LGPL-3.0 / GPL-2.0 dynamic linking) are documented in **[THIRD_PARTY_NOTICES.md](./THIRD_PARTY_NOTICES.md)**.
