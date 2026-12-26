<div align="center">
  <img src="./docs/images/logo.svg" alt="Subflow Logo" width="92" height="92" />

  <h1>Subflow</h1>

  <p>
    <strong>面向 Windows 10 / 11 的零虚拟网卡（Zero-TUN）按应用及子进程树透明分流工具</strong><br/>
    <sub>无需开启全局 TUN 虚拟网卡，在内核包过滤层将不读系统代理与环境变量的桌面软件、IDE 守护进程及派生 CLI 工具精准路由至指定代理。</sub>
  </p>

  <p>
    <a href="https://github.com/Zia6/subflow/releases/latest"><img src="https://img.shields.io/github/v/release/Zia6/subflow?style=flat-square&logo=github&color=18181b&label=Release" alt="Latest Release" /></a>
    <a href="https://github.com/Zia6/subflow/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/Zia6/subflow/ci.yml?branch=main&style=flat-square&logo=githubactions&logoColor=white&label=Build" alt="Build Status" /></a>
    <a href="https://github.com/Zia6/subflow/releases"><img src="https://img.shields.io/github/downloads/Zia6/subflow/total?style=flat-square&color=10b981&label=Downloads" alt="Downloads" /></a>
    <img src="https://img.shields.io/badge/Windows-10%20%7C%2011%20(x64)-18181b?style=flat-square&logo=windows11&logoColor=white" alt="Windows 10/11 x64" />
    <a href="./LICENSE"><img src="https://img.shields.io/badge/License-MIT-18181b?style=flat-square" alt="MIT License" /></a>
  </p>

  <p>
    <a href="./README.md">English</a> &nbsp;·&nbsp; <strong>简体中文</strong> &nbsp;·&nbsp; <a href="https://zia6.github.io/subflow/">产品官网与一键下载</a> &nbsp;·&nbsp; <a href="https://github.com/Zia6/subflow/issues">问题反馈</a>
  </p>
</div>

<br/>

<div align="center">
  <img src="./docs/images/process_tree_cn.png" alt="Subflow 可视化进程树与应用分流规则" width="100%" />
</div>

<table>
  <thead>
    <tr>
      <th width="50%" align="center">多代理节点池与统一延迟（Unified-Delay）测速</th>
      <th width="50%" align="center">实时子进程命中与 TLS SNI 域名流监控</th>
    </tr>
  </thead>
  <tbody>
    <tr>
      <td width="50%"><img src="./docs/images/proxies_cn.png" alt="代理节点池" width="100%" /></td>
      <td width="50%"><img src="./docs/images/activity_cn.png" alt="实时活动监控" width="100%" /></td>
    </tr>
  </tbody>
</table>

---

## 为什么需要 Subflow？

在 Windows 开发与日常使用中，大量现代桌面工具、AI 编程客户端、内置的 Go / Rust 语言服务器（`language_server.exe`）以及插件授权网关 <strong>既不读取 Windows 系统代理，也直接忽略 `HTTP_PROXY` / `HTTPS_PROXY` 环境变量</strong>，而是直接调用底层 Socket 发起裸 IPv4 / IPv6 TCP 直连。

过去在 Windows 上通常只能二选一：
- **开启全局 TUN 模式（虚拟网卡）**：接管全机路由表与系统 DNS，极易干扰公司办公内网、VPN 分流、本地容器/数据库服务或联机游戏延迟；
- **传统按进程代理软件（如 Proxifier）**：闭源付费商业软件（\$39.95 买断），且界面停留在十多年前的传统 Win32 多层弹窗表格。

**Subflow** 基于微软官方 WHQL 数字签名的 `WinDivert 2.2` 驱动与 Windows 11 原生无边框黑曜石界面，把 <strong>克制、现代、零虚拟网卡的按应用透明分流体验</strong> 带到了 Windows 平台。

> [!NOTE]
> **Subflow 是本地应用分流策略引擎，本身不提供任何代理服务器或节点订阅。** 请将其对接到你已有的本地或远端 `HTTP CONNECT` / `SOCKS5` 代理端口（例如 Clash / Mihomo、Sing-box、v2rayN 或企业研发合规网关）。

---

## 方案定位对比

Subflow 专注于低心智负担的 Windows 按应用 **TCP** 透明分流体验，提供显式规则边界（`ExactPath` / `Directory` / `ProcessName`）与最多 6 层子进程继承。同类工具各有侧重（如 UDP/QUIC、跨平台或命令行参数匹配），可按实际需求选择。

| 能力维度 | 系统代理 / `HTTP_PROXY` | 全局 TUN 虚拟网卡 | **Subflow** |
| :--- | :---: | :---: | :---: |
| 接管忽略代理环境变量的裸 TCP 进程 | 不支持 | 支持 | **支持** |
| 免创建虚拟网卡 / 不接管系统全局路由表 | 支持 | 不支持 | **支持**（需加载 WinDivert 驱动） |
| 父子进程树继承（`主程序 → 守护进程 → 插件`） | 部分继承 | 全局接管 | **最多 6 层祖先回溯** |
| IPv4 / IPv6 双栈 TCP 透明劫持 | 视应用而定 | 视配置而定 | **支持** |
| TLS 1.3 SNI 域名还原（免证书解密） | 不支持 | 通常依赖 Fake-IP DNS | **支持（兼容多分片握手）** |
| 单规则独立指定出口（`HTTP CONNECT` / `SOCKS5`） | 不支持 | 视配置而定 | **支持** |
| 出站 UDP / QUIC 代理 | 不支持 | 支持 | **暂不支持（仅 TCP）** |
| 开源协议 | — | 视项目而定 | **MIT License** |

---

## 核心特性详解

### 1. 可视化派生子进程树 &amp; 60 秒瞬时进程留痕（`含子进程 / Subprocesses`）
现代桌面应用极少只靠主界面进程联网——例如 IDE 启动后台 `language_server.exe`，后者又在终端或沙盒中拉起 `git`、`python` 或各类插件 CLI。
- Subflow 通过 `NtQueryInformationProcess` 追踪父子进程链（最深 6 层），并校验 <strong>进程创建时间戳（<code>CreationTime</code>）</strong> 以降低 Windows PID 复用导致的误匹配风险；
- **行内实时可视化进程树**：任意规则点击即可展开多级父子拓扑树（`主进程 → 继承 L1 → 继承 L2`）、连接流量与最新嗅探域名；针对 `git-remote-https.exe`、`curl.exe` 等只存活零点几秒的命令提供 **60 秒瞬时留痕**，并支持对任意子进程一键点击 **「单独直连」** 创建高优先级豁免规则；
- 选择单个主程序时默认采用 <strong><code>ExactPath</code>（精准完整路径）</strong>，配合开启 <strong>「含子进程」</strong>，即可在不误伤同目录无关程序或异目录同名程序的前提下覆盖该调用链下的派生子进程。

### 2. 多代理节点池 &amp; 单应用独立出口
- 支持同时配置任意多个 `HTTP CONNECT` 与 `SOCKS5`（支持可选用户名/密码鉴权）代理节点；
- **一键扫描本机端口**：200 ms 内并行探测本机活跃代理监听端口（`7890`、`7897`、`7891`、`10808`、`10809`、`2080`、`1080`）；
- **Unified-Delay 真实端到端测速**：先通过代理隧道完成到目标的完整 TLS 握手（强制本地客户端真正拨通远端节点），再对加密隧道内的 `HEAD /generate_204` 往返单独计时，测出真实海外节点 RTT，告别本地环回口 `0 ms` 假握手延迟；
- 每条应用规则都可独立指定：**跟随默认出口**、**绑定特定代理节点**、**Direct（强制直连）** 或 **Block（禁止联网）**，并支持多套 <strong>Profile（配置方案）</strong> 一键热切。

### 3. 无损 TLS 1.3 SNI 域名嗅探（彻底无视本地 DNS 污染与 IPv6 黑洞）
在 Windows 上，应用通常通过系统 `svchost.exe`（`Dnscache`）解析域名。即便本地 DNS 返回了被污染的伪造 IP，或是返回了本机宽带根本无法直连的 Google IPv6 地址（如 `[2001:4860:...]:443`）：
1. Subflow 会在首包 `SYN` 发出网卡前于本地瞬间完成三次握手接管；
2. 自动重组首包应用层数据（原生兼容 <strong>2 KB+ 跨 TCP 分片的后量子 TLS 1.3 <code>X25519MLKEM768</code> <code>ClientHello</code></strong>），无损提取明文 `server_name`（SNI）或 HTTP `Host`（非 TLS 流量自动回退至 UDP 53 `A`/`AAAA` 响应嗅探缓存）；
3. 直接将 <strong>真实域名</strong>（`CONNECT www.googleapis.com:443` / SOCKS5 `ATYP=0x03`）发给上游代理做远端干净解析——<strong>全程不解密 TLS 内容、无需安装任何根证书</strong>。

### 4. O(1) 内核快路径与多重防环保护
- 联动 `WINDIVERT_LAYER_SOCKET`（在 `SYN` 发出前以 `O(1)` 数组记录 `LocalPort → PID`）与 4 个高优先级 `WINDIVERT_LAYER_NETWORK` 数据包线程，彻底避开高频调用 `GetExtendedTcpTable` 带来的 CPU 开销；
- 未命中的 `Direct` 连接按端口缓存并在驱动层 <strong>原包直通放行（不重算校验和，完整保留网卡硬件 Offload 吞吐性能）</strong>；
- 所有已配置的上游代理端点及 `Subflow.exe` 自身流量均自动纳入内核免劫持白名单，避免回环死锁。

---

## 工作流架构

```mermaid
flowchart TD
    App["目标应用 / 派生子进程"]
    Sock["WinDivert SOCKET 事件层 - O(1) 本地端口映射 PID"]
    Tree["ProcessTreeTracker - 6 层父进程回溯与创建时间戳校验"]
    Net["WinDivert NETWORK 数据包层 - 4 线程零拷贝循环"]
    Direct["原包直连快路径 - 不改校验和并保留硬件加速"]
    Drop["内核层丢弃 - Block 应用级断网"]
    Relay["双栈透明中继 LocalRelayServer - IPv4 与 IPv6"]
    Sniff["ProtocolSniffer 与 DnsSnooper - TLS 1.3 SNI / HTTP / DNS"]
    Upstream["规则绑定的上游代理节点 - HTTP CONNECT 或 SOCKS5"]

    App -->|"Socket Connect 事件"| Sock
    Sock --> Tree
    App -->|"出站 TCP SYN"| Net
    Tree -->|"匹配策略"| Net

    Net -->|"Direct / 未配置应用"| Direct
    Net -->|"Block"| Drop
    Net -->|"Proxy: 地址对调并注入本地入站"| Relay
    Relay --> Sniff
    Sniff -->|"还原真实域名 : 端口"| Upstream
```

---

## 快速开始

### 方式一：标准 Windows 安装程序（推荐）

1. 访问 **[zia6.github.io/subflow](https://zia6.github.io/subflow/)** 或前往 [**GitHub Releases**](https://github.com/Zia6/subflow/releases/latest) 下载：
   - **标准安装版（`Subflow-Setup-v0.3.4-x64.exe`）**：标准 Windows 10/11 安装向导，自动安装至 `C:\Program Files\Subflow`，注册系统「开始菜单」、桌面快捷方式、「设置 → 已安装的应用」一键卸载；升级时自动校验跳过已加载的同哈希 `WinDivert64.sys` 驱动并支持应用内 SHA-256 校验一键静默更新。
   - **纯净便携版（`Subflow-Portable-v0.3.4-x64.zip`）**：单文件内嵌打包，解压后整个文件夹**仅有 3 个核心文件**（`Subflow.exe`、`WinDivert.dll`、`WinDivert64.sys`），彻底告别数百个零散 `.dll` 文件，无需安装 `.NET` 运行时。
2. 进入 **「代理节点」** → 点击 **「扫描本机端口」**（或点击 **「新建节点」** 手动填入代理地址）→ 点击 **「测速」** 确认端到端延迟正常。
3. 进入 **「应用规则」** → 点击 **「运行中应用」** 或 **「添加应用」** 勾选需要接管的程序 → 打开左上角引擎总开关即可透明接管。

### 方式二：从源码构建

环境要求：**Windows 10 / 11 (x64)**、**[.NET 9.0 SDK](https://dotnet.microsoft.com/download/dotnet/9.0)** 以及 **[Inno Setup 6](https://jrsoftware.org/isinfo.php)**（可通过 `winget install JRSoftware.InnoSetup` 安装；若仅构建便携版可加 `-SkipInstaller`）。

```powershell
git clone https://github.com/Zia6/subflow.git
cd subflow
powershell -ExecutionPolicy Bypass -File .\scripts\build-release.ps1
```

构建流水线会自动校验微软签名版 `WinDivert 2.2.2` 固定 SHA-256 摘要、编译内嵌前端与多尺寸图标的单文件 `Subflow.exe`、运行 24 项 `--selftest` 自动化回归套件，并在 `artifacts\release\` 下同时输出 `Subflow-Setup-v0.3.4-x64.exe` 安装包与 `Subflow-Portable-v0.3.4-x64.zip` 便携包。

---

## 项目目录架构

```text
subflow/
├── assets/branding/          # 品牌矢量图标 (logo.svg) 与多尺寸高清 Windows 应用图标 (subflow.ico)
├── docs/                     # 官方产品落地页与一键下载站点 (GitHub Pages)
├── installer/                # Inno Setup 6 标准 Windows 安装向导脚本与简体中文语言包 (.iss / .isl)
├── scripts/                  # SHA-256 驱动摘要校验、单文件编译、自动化回归自检与安装包构建脚本
├── src/Subflow/
│   ├── Core/
│   │   ├── Diagnostics/      # 24 项回环传输、存储容错与在线更新校验自动化回归套件 (--selftest)
│   │   ├── Driver/           # WinDivert 双栈包拦截引擎、IPv4/IPv6 独立归属表与双向 FIN 流回收
│   │   ├── Routing/          # IRuleMatcher (精准路径 / 目录 / 进程名) 与代理引用一致性服务
│   │   ├── Security/         # ICredentialProtector 与 Windows CurrentUser DPAPI 凭据加密
│   │   ├── Storage/          # 原子化临时文件替换、.bak 回滚与损坏配置无损保留存储
│   │   └── Transport/        # 可扩展 IProxyConnector (HTTP CONNECT / SOCKS5)、TLS SNI、TTL DNS 与双栈中继
│   ├── UI/                   # 内嵌黑曜石桌面前端资源（编译期内嵌至 Subflow.exe 单文件内部）
│   ├── MainForm.cs           # Win11 DWM Mica 无边框原生宿主窗口与 WebView2 RPC 桥接
│   └── Program.cs            # 应用入口、自动提权引导与 CLI 自检入口
├── Directory.Build.props     # 全局统一版本号与确定性构建元数据
└── Subflow.sln               # 标准 Visual Studio / .NET 解决方案
```

---

## 安全与隐私承诺

> [!IMPORTANT]
> - **零遥测与 DPAPI 凭据加密保护**：Subflow 自身无任何后台联网上报（仅在手动点击「测速」时经代理隧道发起 `HEAD /generate_204` 请求）。配置通过原子替换写入 `%APPDATA%\Subflow\settings.json`（配置异常时自动保留损坏原件不覆盖），代理鉴权密码全程采用 **Windows DPAPI（`CurrentUser`）** 加密落盘，绝不明文落盘或回填至前端界面。
> - **明确的协议接管边界（TCP 范围说明）**：当前版本专注于接管命中规则进程的 **IPv4 与 IPv6 出站 TCP** 连接（辅以入站 UDP 53 DNS 响应嗅探用于界面域名展示，默认不覆盖无 SNI 连接的真实目标 IP）。UDP / QUIC 数据报及极少数在内核查表前已退出的短命连接保持原包直连（通过 `unknownPidFlows` 计数可观测），不虚报为已代理。
> - **非中间人解密（No MITM）**：仅读取明文握手阶段的目标域名扩展并原样透传字节流，不安装系统根证书，不破坏端到端 TLS 加密。
> - **微软官方签名驱动与摘要锁定**：动态加载原版 `WinDivert 2.2.2`（`WinDivert64.sys` 带微软 WHQL 内核签名，构建脚本强制校验固定 SHA-256 哈希摘要），原生兼容 Secure Boot。

---

## 代码签名与隐私策略（Code Signing Policy）

Free code signing provided by [SignPath.io](https://signpath.io/), certificate by [SignPath Foundation](https://signpath.org/)（正在申请计划审批；获批后的官方发行包将通过 GitHub Actions 可复现构建并签名）。

- **Committers and reviewers（代码提交与审查）**：[@Zia6](https://github.com/Zia6)
- **Approvers（签名审批）**：[@Zia6](https://github.com/Zia6)

### 隐私声明（Privacy Policy）

This program will not transfer any information to other networked systems unless specifically requested by the user or the person installing or operating it.

（本程序不会向任何其他网络系统传输任何信息，除非由用户或安装、操作本程序的人员明确请求。）

---

## 已知限制（Known Limitations）

- **仅接管 TCP 流量**：当前仅透明重定向命中规则进程的 **IPv4 与 IPv6 出站 TCP** 连接。出站 UDP / QUIC 数据报保持直连（入站 UDP 53 DNS 响应仅做被动观测用于域名展示，不接管为系统 DNS 代理）。
- **已建立的历史长连接**：启用规则前已打开的 TCP Socket 不会被回溯接管；启用后需在目标应用中发起全新请求或重启一次目标应用。
- **短命或脱离父子链的进程**：在内核查表完成前已退出的短命进程保持直连，并通过 `unknownPidFlows` 计数可观测；由系统服务、计划任务、WSL 或已有后台常驻实例拉起的进程可能不在 GUI 主程序的祖先链中。
- **管理员权限与内核驱动**：虽无需创建 TUN 虚拟网卡，但仍需以管理员权限加载微软签名的 `WinDivert64.sys` 驱动；启动强内核级反作弊游戏前请从托盘暂停或退出 Subflow。
- **代码签名状态**：早期开源发行包尚未完成 Authenticode 代码签名，Windows SmartScreen 可能会弹出「未知发布者」提示，可对照官网及 Release 页面提供的 SHA-256 校验值验证完整性。

---

## 常见问题（FAQ）

<details>
<summary><strong>为什么开启分流引擎时需要管理员权限？</strong></summary>
<p>Windows 系统规定，加载 WFP（Windows Filtering Platform）内核包过滤驱动（<code>WinDivert64.sys</code>）以及自动放行本地透明中继端口防火墙入站规则均需要管理员权限。普通权限下仍可正常预览界面和编辑所有配置。</p>
</details>

<details>
<summary><strong>会影响带内核级反作弊的联机游戏（如无畏契约 Vanguard / 部分 EAC 游戏）吗？</strong></summary>
<p>部分强内核级反作弊驱动在游戏启动期间会排斥正在运行的底层包拦截驱动（<code>WinDivert64.sys</code>）。由于 Subflow 不安装任何常驻虚拟网卡，在启动此类游戏前只需在右下角系统托盘将 Subflow 暂停或退出即可完全恢复纯净状态。</p>
</details>

<details>
<summary><strong>当前支持接管 UDP / QUIC 流量吗？</strong></summary>
<p>当前版本聚焦于 IPv4/IPv6 双栈 TCP 透明接管（及入站 UDP 53 DNS 被动观测）。绝大多数桌面应用、浏览器、IDE 与云端 API 在 UDP 443（QUIC）未代理时会自动回退至标准的 TCP 443（HTTP/2 + TLS）。完整的 SOCKS5 <code>UDP ASSOCIATE</code> 透明转发已列入后续迭代计划。</p>
</details>

---

## 演进路线（Roadmap）

- [x] IPv4 &amp; IPv6 双栈零虚拟网卡 TCP 透明接管
- [x] 6 层父子进程树自动继承与创建时间戳防复用保护
- [x] 多代理节点池（`HTTP CONNECT` / `SOCKS5`）、单应用独立出口绑定与多套 Profile 热切
- [x] 兼容后量子跨分片的 TLS 1.3 SNI 域名嗅探与 Unified-Delay 真实 RTT 测速
- [ ] SOCKS5 `UDP ASSOCIATE` 透明 UDP 转发支持
- [ ] 应用规则支持附加目标域名 / IP 段 / 端口通配条件
- [ ] 根据当前 Wi-Fi SSID / 网络环境自动切换 Profile
- [ ] 配置方案一键导入 / 导出分享

---

## 开源许可与致谢

- **Subflow** 源代码基于 **[MIT License](./LICENSE)** 协议开源。
- 底层数据包拦截能力基于 *basil00* 开发的原版 **[WinDivert 2.2.2](https://github.com/basil00/WinDivert)**（LGPLv3 / GPLv2 双重许可，动态加载未修改官方二进制文件）。
