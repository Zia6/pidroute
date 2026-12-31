<div align="center">
  <img src="./docs/images/logo.svg" alt="PidRoute Logo" width="88" height="88" />

  <h1>PidRoute</h1>
  <p>原名 Subflow。</p>

  <p>
    <strong>跟随子进程的 Windows 按应用代理工具</strong><br/>
    <sub>面向 Windows 10 / 11 (x64) 的开源进程级代理分流客户端，轻量级 Proxifier 替代方案。<br/>TCP 与可选 SOCKS5 UDP · 可视化进程树 · 6 层子进程继承 · 零虚拟网卡（Zero-TUN）</sub>
  </p>

  <p>
    <a href="https://github.com/Zia6/pidroute/releases/latest"><img src="https://img.shields.io/github/v/release/Zia6/pidroute?style=flat-square&logo=github&color=18181b&label=Release" alt="Latest Release" /></a>
    <a href="https://github.com/Zia6/pidroute/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/Zia6/pidroute/ci.yml?branch=main&style=flat-square&logo=githubactions&logoColor=white&label=Build" alt="Build Status" /></a>
    <a href="https://github.com/Zia6/pidroute/releases"><img src="https://img.shields.io/github/downloads/Zia6/pidroute/total?style=flat-square&color=10b981&label=Downloads" alt="Downloads" /></a>
    <img src="https://img.shields.io/badge/Windows-10%20%7C%2011%20(x64)-18181b?style=flat-square&logo=windows11&logoColor=white" alt="Windows 10/11 x64" />
    <a href="./LICENSE"><img src="https://img.shields.io/badge/License-MIT-18181b?style=flat-square" alt="MIT License" /></a>
  </p>

  <p>
    <a href="https://github.com/Zia6/pidroute/releases/latest"><strong>下载 Windows 最新版</strong></a> &nbsp;·&nbsp;
    <a href="https://zia6.github.io/pidroute/">项目主页</a> &nbsp;·&nbsp;
    <a href="./README.md">English</a> &nbsp;·&nbsp;
    <strong>简体中文</strong> &nbsp;·&nbsp;
    <a href="https://github.com/Zia6/pidroute/issues">问题反馈</a>
  </p>
</div>

<br/>

<div align="center">
  <img src="./docs/images/demo.gif" alt="PidRoute 演示 — 按应用代理与可视化进程树" width="100%" />
</div>

---

## 解决什么问题

Windows 上的很多桌面软件和命令行工具不会读取系统代理或 `HTTP_PROXY` / `HTTPS_PROXY` 环境变量，而是直接建立底层 TCP/UDP 连接；如果为此开启全局 TUN 虚拟网卡，又很容易抢占系统路由表和 DNS，与公司内网 VPN、WSL 或本地容器网段冲突。

PidRoute 只把你选定的程序（以及它拉起的子进程）透明转发到已有的 `HTTP CONNECT` 或 `SOCKS5` 代理节点：

- **子进程自动继承** — 向上回溯最多 **6 层父子进程链**（`IDE → 终端 → language_server / node / python / git`），同时校验进程创建时间戳，避免 Windows PID 复用误匹配。
- **行内可视化进程树** — 展开任意规则即可看到当前活跃的子进程、命中原因（跟随父应用或命中独立规则）与实时流量；执行完即退出的短命命令行工具也会在树中保留 60 秒灰态记录。
- **同程序细粒度分流** — 支持按 **启动来源**（例如让 VS Code 拉起的 `git.exe` 走代理，终端直接运行的 `git.exe` 保持直连）、**目标 IP / 网段 / 端口** 或 **可见 TLS SNI / HTTP Host 域名** 拆分路由。
- **零虚拟网卡、免装根证书** — 基于微软 WHQL 数字签名的 `WinDivert 2.2` 驱动按包过滤，不建虚拟网卡、不改系统路由与系统 DNS，也不解密 TLS 流量。
- **原生暗色界面** — Windows 11 DWM Mica 无边框暗色界面，MIT 开源，无任何遥测上报。

> [!NOTE]
> **运行环境：Windows 10 / 11 (x64) · 需自备 HTTP CONNECT 或 SOCKS5 代理节点。**
> PidRoute 是纯粹的本地进程级代理路由客户端，不内置任何代理节点或订阅服务。请对接本机已有的代理端口、企业研发网关、SSH 动态转发（`ssh -D`）或本地调试代理（`mitmproxy` / `Fiddler` / `Charles`）。平时打开界面编辑规则无需管理员权限，开启底层分流引擎时按需提权。

---

## 下载与快速上手

### 1. 下载安装

前往 **[GitHub Releases](https://github.com/Zia6/pidroute/releases/latest)** 或 **[zia6.github.io/pidroute](https://zia6.github.io/pidroute/)** 获取最新发行包：

| 版本 | 文件名 | 说明 |
| :--- | :--- | :--- |
| **标准安装版（推荐）** | [`PidRoute-Setup-vX.Y.Z-x64.exe`](https://github.com/Zia6/pidroute/releases/latest) | 安装至 `C:\Program Files\PidRoute`，创建开始菜单/桌面快捷方式，支持登录进托盘与应用内 SHA-256 校验更新。 |
| **绿色便携版** | [`PidRoute-Portable-vX.Y.Z-x64.zip`](https://github.com/Zia6/pidroute/releases/latest) | 单文件自包含打包（含 `PidRoute.exe`、`WinDivert.dll`、`WinDivert64.sys`），解压即用，无需安装 `.NET` 运行时。 |

- **按需提权**：首次启动默认处于暂停状态；也可从开始菜单打开「PidRoute - 仅管理规则」（或运行 `PidRoute.exe --manage`）在普通权限下配置规则、预下载更新包。
- **旧版升级提示**：安装版可直接覆盖升级，原 Subflow 配置会自动迁移至 `%APPDATA%\PidRoute`；`v0.4.8` 及更早的便携版因主程序更名为 `PidRoute.exe`，需手动解压一次新版 ZIP。

### 2. 添加代理节点

打开 **代理节点 → 扫描本机端口**，勾选你正在使用的本机代理端口（如 `7890`、`7897`、`1080`、`10808` 等），确认协议无误后点击 **保存**；或点击 **新建节点** 手动填入远端网关地址与账号密码。

### 3. 选择应用并开启分流

进入 **应用规则 → 运行中应用**（或 **添加应用**）勾选目标程序（默认按完整路径匹配并开启「包含子进程」），打开左上角分流开关，随后在目标软件里发起新连接即可生效。

---

## 核心能力

<div align="center">
  <img src="./docs/images/process_tree_cn.png" alt="PidRoute 行内多级可视化进程树" width="100%" />
</div>

<table>
  <thead>
    <tr>
      <th width="50%" align="center">多节点池与隧道 RTT 分段诊断</th>
      <th width="50%" align="center">父子进程链路与 TLS SNI 域名流</th>
    </tr>
  </thead>
  <tbody>
    <tr>
      <td width="50%"><img src="./docs/images/proxies_cn.png" alt="代理节点池" width="100%" /></td>
      <td width="50%"><img src="./docs/images/activity_cn.png" alt="实时活动监控" width="100%" /></td>
    </tr>
  </tbody>
</table>

### 1. 可视化进程树与退出父进程继承

- **直观核对规则归属**：展开应用卡片即可查看每个子进程当前走 **代理**、**直连** 还是 **阻止**，是「跟随父应用」还是命中了更高优先级的独立规则，并可点击规则名一键跳转。
- **60 秒瞬时进程留痕**：像 `git-remote-https.exe`、`curl.exe` 这类瞬间执行完毕退出的命令行子进程，会在进程树中保留 60 秒灰态快照（如 `已退出 7 秒`），不用盯着一闪而过的进程抓包。
- **一键为子进程单开直连**：在进程树子进程旁点击「改为直连…」，即可快速生成一条针对该子进程的直连例外规则（能识别启动方时默认仅限该启动来源）。
- **中间父进程退出后继续继承**：在 `IDE → cmd → git` 这类调用链中，即便中间的 `cmd` 已经退出，`git` 仍能继续继承 IDE 的规则。进程链以 `(PID, 创建时间)` 唯一标识并维护最多 4,096 条墓碑记录，配合约 250 ms 的后台轮询（若中间进程在两次轮询间隔内完整启停且无任何网络活动，仍可能漏采，可为关键独立工具单独配规则）。
- **明确的作用域边界**：支持 `ExactPath`（单文件完整路径）、`Directory`（安装目录）和 `ProcessName`（同名进程），避免给单个 EXE 配规则时误伤同目录下的其他程序。

### 2. 细粒度规则条件：启动来源、目标网段与可见域名

连接发生时，优先按列表从上到下匹配针对该程序本身的规则；若未命中，再由近及远查找祖先链上开启了「包含子进程」的规则；均未命中则直接放行（**Direct**）。

#### 按启动来源区分（同一程序走不同路线）
同一份 `git.exe` 或 `python.exe` 可以根据是谁启动了它采用不同策略：
1. 复制或编辑一条规则，展开 **仅在指定程序启动时生效**，填入祖先进程名或完整路径（如 `Code.exe`）。
2. 将这条带启动来源的规则排在通用规则上方（最多向上回溯 6 层祖先）。

<details>
<summary>查看界面示例：只让 VS Code 启动的 Python 走直连</summary>

![限定启动来源为 VS Code](./docs/images/launcher_cn.png)

</details>

#### 按目标 IP、网段与端口分流
适合「公司内网 Git 仓库直连、外网仓库走代理」等混合办公场景：
- 展开规则中的 **限定域名、地址和端口**，支持填写 IPv4/IPv6 单地址、CIDR 网段（`10.0.0.0/8`）、连续地址段（`192.168.1.10-192.168.1.25`、`2001:db8::10-2001:db8::2f`）以及端口或端口段（`443, 8000-8099`）。
- 使用 `!` 前缀设置排除项（如 `10.0.0.0/8, !10.1.0.0/16`），排除项优先跳过并继续匹配后续规则。本机回环地址始终直连。

#### 按可见域名分流（TLS SNI / HTTP Host，免根证书）
无需解密 HTTPS，也不依赖易失真的本地 DNS 缓存猜测域名：
- 在域名条件中支持主域名、通配子域名与 `!` 排除项（如 `example.com, *.example.com, !office.example.com`，其中 `*.example.com` 仅匹配子域名）。
- 本地透明中继会重组新建 TCP 连接前 24 KiB 内的握手分段（兼容 **2 KB+ 跨分片后量子 TLS 1.3 `X25519MLKEM768` `ClientHello`**），读取明文 SNI 或 HTTP/1.x `Host`，并将主机名直接交给上游代理做远端解析（`CONNECT host:443` / SOCKS5 `ATYP=0x03`），避免本地 DNS 污染与不可达 IPv6 超时。
- 纯 IP 连接、未携带明文主机名、启用 ECH 或走 UDP/QUIC 的流量会自动跳过域名规则；由于客户端可自报 SNI，请勿将域名规则用于安全边界隔离。

### 3. 多节点池、TLS 加密上游、主备切换与可选 UDP

- **明文与 TLS 加密代理协议**：支持 `HTTP CONNECT`、`HTTPS`（HTTP CONNECT over TLS）、`SOCKS5` 与 `SOCKS5 + TLS` 及账密认证；TLS 上游会在发送代理凭据前通过 Windows 系统信任链校验服务端证书。
- **隧道 RTT 测速与分段排障**：点击 **测速** / **全部测速** 会在建好代理隧道并完成目标 TLS 握手后测量 `HEAD /generate_204` 的真实往返耗时；失败时直接指出卡在连接节点、代理证书、HTTP 407 鉴权、HTTP 403 策略拒绝还是测试站响应阶段。
- **连接阶段 TCP 主备自动切换**：可为节点指定一个 **备用节点**。当主节点在建连或握手阶段超时（5 秒）或意外断开时，在尚未发送应用数据前自动尝试一次备用节点（10 秒超时）；若代理明确拒绝鉴权或主备均不可用，则直接关闭连接，绝不静默漏回直连。
- **按规则按需开启 UDP（试验性）**：规则默认仅处理 **TCP**；将规则协议改为 **UDP** 或 **TCP + UDP** 后，可通过支持 [RFC 1928 `UDP ASSOCIATE`](https://www.rfc-editor.org/rfc/rfc1928.html#section-7) 的 `SOCKS5` 节点转发 IPv4/IPv6 未分片数据报（含双栈 Socket 归属识别）。可在节点编辑页点击 **检查 UDP 支持** 验证协商是否可用。
- **多配置方案（Profile）热切换与导入导出**：支持侧边栏或系统托盘右键随时切换方案；导出的 `.pidroute.json` 仅保留规则结构与节点引用名，自动剥离节点地址与密码，导入时再手动映射到本地节点。

### 4. 按程序流量统计与自动脱敏日志

![按程序统计代理流量与最近 60 秒速率曲线](./docs/images/traffic_cn.png)

- **按应用看代理流量**：「用量统计」页展示最近 60 秒的实时代理上下行速率曲线，并按程序汇总累计代理字节数（不含直连流量与代理握手开销）；点击程序可单独高亮其曲线，或一键联动筛选该程序的实时连接记录（搜索框支持 `=git.exe` 精确匹配）。
- **直连零校验和损耗**：联动 `WINDIVERT_LAYER_SOCKET` 与 `WINDIVERT_LAYER_NETWORK` 双层事件，`O(1)` 关联本地端口与 PID；未匹配规则的直连数据包原包放行、不重算校验和，完整保留网卡硬件 Offload 吞吐能力。
- **脱敏滚动日志**：诊断日志（`%LOCALAPPDATA%\PidRoute\logs\pidroute.log`，`2 MB × 3` 封顶）在一键复制到剪贴板时会自动抹除代理密码、本机用户目录与目标 IP。

---

## 同类开源方案对比

*整理自各项目截至 2026 年 12 月的公开 README（非运行实测对比；「未说明」仅代表其 README 未提及）。*

| 项目 | 代理流量与上游协议 | 子进程继承方式 | 功能侧重 |
| :--- | :--- | :--- | :--- |
| **PidRoute** | TCP（`HTTP CONNECT` / `SOCKS5`，可选 TLS）；按规则可选 UDP（`SOCKS5`） | 最多 6 层祖先 + 退出父进程墓碑（约 250 ms 轮询边界） | 启动来源/网段/域名条件、行内可视化进程树、TLS 上游与主备切换、按程序流量曲线（Windows x64） |
| [ProxyBridge](https://github.com/InterceptSuite/ProxyBridge) | TCP + UDP（`SOCKS5` / `HTTP`） | 未说明 | 跨平台支持（Windows、macOS、Linux、iOS、Android） |
| [ProxiFyre](https://github.com/wiresock/proxifyre) | IPv4/IPv6 TCP + UDP（`SOCKS5`） | 可选，最多 256 层 | SOCKS5-over-TLS、DNS 代理策略、Windows 系统服务模式 |
| [ProxyLane](https://github.com/threatexpert/ProxyLane) | TCP + UDP（`SOCKS5`）；TCP（`HTTP` / `SSH`） | 可选子进程规则 | 代理链、流量录制、用户态注入（无需内核驱动） |
| [Clew](https://github.com/ymonster/clew-proxy) | TCP + UDP（`SOCKS5`） | 进程树，含后续派生子进程 | 命令行关键词匹配、DNS 转发器、进程树界面 |
| [Antlane](https://github.com/lprensoft/antlane) | TCP + UDP（`SOCKS5` / `HTTP CONNECT`） | 墓碑 + 嵌套 Job Objects | 持久 WFP 网络锁、CLI 命令托管运行、DNS 拦截 |

---

## 已知限制与常见问题

- **UDP 与 QUIC 边界**：未显式配置 `UDP` 或 `TCP + UDP` 规则时，所有 UDP 流量（含浏览器 QUIC / HTTP/3）均保持直连；开启 UDP 规则后，回环、多播、上游代理自身地址及无法唯一定位归属进程的报文仍走直连，且不会劫持系统 DNS。
- **命中代理规则时 Fail-Closed，但并非全局断网锁**：引擎运行期间，一旦连接命中 **代理** 规则而绑定节点缺失或上游握手失败，连接会直接阻断报错、不会退回直连；但未命中规则的应用和系统底层未知连接（`PID 0`）照常直连，关闭分流开关即恢复直连。
- **开启前的存量长连接**：分流开启前已建立的 TCP 连接不会中途改道，请在目标应用中重新发起一次请求或重启该应用。
- **脱离父子链的后台服务**：由 Windows 服务（`services.exe`）、计划任务、WSL 或原先已常驻后台的守护进程发起的连接不在桌面主程序祖先链下，需为其单独添加规则。
- **管理员权限与内核反作弊**：加载微软签名的 `WinDivert64.sys` 驱动及维护本地中继防火墙保护规则需要管理员权限。启动带强内核反作弊的游戏（如 Vanguard、EAC）前，请先暂停或退出 PidRoute。
- **配置降级兼容**：使用了启动来源、域名、连续地址段、TLS 代理协议或 UDP 规则的配置与 `.pidroute.json` 方案需 `v0.6.0+` 识别；如需回退至 `v0.5.x`，请提前备份 `%APPDATA%\PidRoute\settings.json`。
- **SmartScreen 未知发布者提示**：在开源代码签名证书审批落地前，首次运行安装程序可能遇到 Windows SmartScreen 提示，可比对 GitHub Release 页面公布的 `SHA-256` 摘要校验文件完整性。

---

## 安全、隐私与合规声明

> [!IMPORTANT]
> - **零遥测与本机 DPAPI 加密**：PidRoute 无任何未授权后台联网（启动自动检查更新默认关闭）。代理密码通过 **Windows DPAPI（`CurrentUser`）** 加密保存在 `%APPDATA%\PidRoute\settings.json`，采用 `.tmp` 原子替换写入并带 `.bak` 备份恢复。
> - **合规使用**：PidRoute 是面向企业内网网关接入、多网络研发环境分流与本地协议调试的通用标准代理（RFC 7231 / RFC 1928）路由工具，不提供任何代理节点、订阅或私有传输协议。使用者须遵守所在地法律法规及所属机构的网络安全管理规定。

### 代码签名策略（Code Signing Policy）

Free code signing provided by [SignPath.io](https://signpath.io/), certificate by [SignPath Foundation](https://signpath.org/)（正在申请开源项目签名审批；获批后官方发行包将由 GitHub Actions 可复现构建并签名）。

- **Committers and reviewers（代码提交与审查）**：[@Zia6](https://github.com/Zia6)
- **Approvers（签名审批）**：[@Zia6](https://github.com/Zia6)

### 隐私声明（Privacy Policy）

This program will not transfer any information to other networked systems unless specifically requested by the user or the person installing or operating it.

---

## 架构与源码构建

```mermaid
flowchart TD
    App["目标应用 / 派生子进程"]
    Sock["WinDivert SOCKET 事件层 - O(1) 本地端口映射 PID"]
    Tree["ProcessTreeTracker - 6 层父进程回溯与创建时间校验"]
    Net["WinDivert NETWORK 数据包层 - 4 线程收发循环"]
    Direct["原包直连快路径 - 不改校验和并保留硬件加速"]
    Drop["内核层丢弃 - Block 应用级禁网"]
    Relay["双栈透明中继 LocalRelayServer - IPv4 与 IPv6"]
    Sniff["ProtocolSniffer 与 DnsSnooper - TLS 1.3 SNI / HTTP / DNS"]
    Upstream["上游代理节点 - HTTP CONNECT / HTTPS / SOCKS5 / SOCKS5+TLS"]

    App -->|"Socket Connect 事件"| Sock
    Sock --> Tree
    App -->|"出站 TCP SYN"| Net
    Tree -->|"规则判定"| Net

    Net -->|"Direct / 未匹配应用"| Direct
    Net -->|"Block"| Drop
    Net -->|"Proxy: 地址对调并注入本地入站"| Relay
    Relay --> Sniff
    Sniff -->|"目标主机名 : 端口"| Upstream
```

### 从源码构建

环境依赖：**Windows 10 / 11 (x64)**、**[.NET 10 LTS SDK](https://dotnet.microsoft.com/download/dotnet/10.0)** 以及 **[Inno Setup 6](https://jrsoftware.org/isinfo.php)**（`winget install JRSoftware.InnoSetup`；若仅构建便携版可传 `-SkipInstaller`）：

```powershell
git clone https://github.com/Zia6/pidroute.git
Set-Location pidroute
.\scripts\build-release.ps1
```

脚本会自动校验微软官方签名版 `WinDivert 2.2.2` 二进制文件的 SHA-256 摘要、编译发布单文件 `PidRoute.exe`、执行 `--selftest` 自动化回归自检，并在 `artifacts\release\` 下生成安装版 `.exe` 与便携版 `.zip`。

---

## 开源许可与第三方声明

- **PidRoute** 基于 **[MIT License](./LICENSE)** 开源。
- 第三方组件许可（包括以 LGPL-3.0 / GPL-2.0 动态链接方式加载的原版 **[WinDivert 2.2.2](https://github.com/basil00/WinDivert)**）详见 **[THIRD_PARTY_NOTICES.md](./THIRD_PARTY_NOTICES.md)**。
