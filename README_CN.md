<div align="center">
  <img src="./docs/images/logo.svg" alt="Subflow Logo" width="88" height="88" />

  <h1>Subflow</h1>

  <p>
    <strong>指定一个应用，派生子进程自动跟随。</strong><br/>
    <sub>面向 Windows 10 / 11 的免费开源 Proxifier 替代方案。<br/>按应用 TCP 透明分流 · 实时可视化进程树 · 6 层子进程继承 · 零虚拟网卡（Zero-TUN）</sub>
  </p>

  <p>
    <a href="https://github.com/Zia6/subflow/releases/latest"><img src="https://img.shields.io/github/v/release/Zia6/subflow?style=flat-square&logo=github&color=18181b&label=Release" alt="Latest Release" /></a>
    <a href="https://github.com/Zia6/subflow/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/Zia6/subflow/ci.yml?branch=main&style=flat-square&logo=githubactions&logoColor=white&label=Build" alt="Build Status" /></a>
    <a href="https://github.com/Zia6/subflow/releases"><img src="https://img.shields.io/github/downloads/Zia6/subflow/total?style=flat-square&color=10b981&label=Downloads" alt="Downloads" /></a>
    <img src="https://img.shields.io/badge/Windows-10%20%7C%2011%20(x64)-18181b?style=flat-square&logo=windows11&logoColor=white" alt="Windows 10/11 x64" />
    <a href="./LICENSE"><img src="https://img.shields.io/badge/License-MIT-18181b?style=flat-square" alt="MIT License" /></a>
  </p>

  <p>
    <a href="https://github.com/Zia6/subflow/releases/latest"><strong>下载 Windows 最新版</strong></a> &nbsp;·&nbsp;
    <a href="https://zia6.github.io/subflow/">产品官网</a> &nbsp;·&nbsp;
    <a href="./README.md">English</a> &nbsp;·&nbsp;
    <strong>简体中文</strong> &nbsp;·&nbsp;
    <a href="https://github.com/Zia6/subflow/issues">问题反馈</a>
  </p>
</div>

<br/>

<div align="center">
  <img src="./docs/images/demo.gif" alt="Subflow 动态功能演示 — 按应用代理与可视化进程树" width="100%" />
</div>

---

## 为什么选择 Subflow？

在 Windows 研发与办公环境中，许多现代桌面工具、IDE 内置的 Go / Rust 语言服务（`language_server.exe`）以及命令行子进程 **既不遵循系统代理设置，也不读取 `HTTP_PROXY` / `HTTPS_PROXY` 环境变量**，而是直接发起底层 IPv4 / IPv6 TCP 连接。

- **按应用精准路由** — 将选定的 Windows 可执行程序透明引导至你现有的 `HTTP CONNECT` 或 `SOCKS5` 代理服务器。
- **派生子进程自动跟随** — 自动回溯最多 **6 层父子进程链**（`IDE → 终端 → language_server / python / git`），并校验进程创建时间戳防止 Windows PID 复用误匹配。
- **实时可视化进程树** — 在规则行内直接展开多级父子拓扑、连接流量与目标域名，支持 **60 秒瞬时命令行子进程留痕** 与子节点一键 **「单独直连」** 豁免。
- **零虚拟网卡（Zero-TUN）** — 基于微软 WHQL 数字签名的 `WinDivert 2.2` 包过滤驱动，不创建虚拟网卡、不改写系统路由表与系统 DNS，不干扰企业内网、VPN 与本地容器环境。
- **免费开源、现代原生体验** — Windows 11 DWM Mica 暗色无边框界面，MIT 协议开源，零遥测上报。

> [!NOTE]
> **运行环境：Windows 10 / 11 (x64) · 仅接管 TCP · 启用引擎需管理员权限。**
> Subflow 是**本地通用进程级代理路由客户端**（标准 RFC 7231 `HTTP CONNECT` / RFC 1928 `SOCKS5`），本身不提供任何代理服务器或节点订阅。请对接你已有的企业研发代理网关、SSH 动态转发隧道（`ssh -D`）或本地接口抓包调试代理（`mitmproxy` / `Fiddler` / `Charles`）。

---

## 下载与 3 步快速上手

### 1. 下载最新发行包

前往 **[GitHub Releases](https://github.com/Zia6/subflow/releases/latest)** 或 **[产品官网 zia6.github.io/subflow](https://zia6.github.io/subflow/)** 下载最新版本：

| 发行版本 | 安装包文件名 | 适用场景 |
| :--- | :--- | :--- |
| **Windows 标准安装版（推荐）** | [`Subflow-Setup-vX.Y.Z-x64.exe`](https://github.com/Zia6/subflow/releases/latest) | 自动安装至 `C:\Program Files\Subflow`，注册开始菜单/桌面快捷方式与系统卸载项，支持可选免弹窗开机自启与应用内 SHA-256 校验一键静默更新。 |
| **独立绿色便携版** | [`Subflow-Portable-vX.Y.Z-x64.zip`](https://github.com/Zia6/subflow/releases/latest) | 内嵌单文件打包（仅含 `Subflow.exe`、`WinDivert.dll`、`WinDivert64.sys` 及许可声明），解压即用，无需安装 `.NET` 运行时。 |

### 2. 配置代理服务器

进入 **「代理节点」** → 点击 **「扫描本机端口」**（200 ms 内自动发现本机活跃的 `HTTP CONNECT` / `SOCKS5` 或调试代理端口，亦可点击 **「新建节点」** 手动填写网关地址与可选 DPAPI 加密账密）→ 点击 **「测速」** 验证端到端隧道延迟。

### 3. 选择目标应用并开启分流

进入 **「应用规则」** → 点击 **「运行中应用」** 或 **「添加应用」** 选中目标程序（默认采用 `精准路径 ExactPath` + 开启 `含子进程`）→ 打开左上角引擎开关并在目标软件中发起新连接即可。

---

## 核心功能与界面预览

<div align="center">
  <img src="./docs/images/process_tree_cn.png" alt="Subflow 行内多级可视化进程树" width="100%" />
</div>

<table>
  <thead>
    <tr>
      <th width="50%" align="center">多代理节点池与端到端隧道 RTT 测速</th>
      <th width="50%" align="center">父子穿透链路与 TLS SNI 域名流观测</th>
    </tr>
  </thead>
  <tbody>
    <tr>
      <td width="50%"><img src="./docs/images/proxies_cn.png" alt="代理节点池" width="100%" /></td>
      <td width="50%"><img src="./docs/images/activity_cn.png" alt="实时活动监控" width="100%" /></td>
    </tr>
  </tbody>
</table>

### 1. 行内多级可视化进程树 &amp; 60 秒瞬时进程留痕
- 点击任意规则即可展开实时父子进程拓扑（`主进程 → 继承 L1 → 继承 L2`）、连接计数、上下行流量与最新目标域名。
- **60 秒瞬时子进程留痕**：针对 `git-remote-https.exe`、`curl.exe` 等仅存活零点几秒即退出的命令行子进程，拦截后自动在进程树中保留 60 秒灰态快照（`已退出 · Xs 前`），方便核验调用链命中情况。
- **一键「单独直连」豁免**：在展开的任意子进程右侧点击 `单独直连`，即可通过原子事务自动提取图标并创建高优先级 `ExactPath → Direct` 直连豁免规则。
- **严格作用域隔离**：显式区分 `ExactPath`（单程序完整路径）、`Directory`（目录范围）与 `ProcessName`（进程名），避免单程序规则误伤同目录下的其他可执行文件。

### 2. 多代理节点池与单应用独立出口
- 支持同时管理多个 `HTTP CONNECT` 与 `SOCKS5` 代理服务器，并按 **Profile（配置方案）** 一键热切换。
- 每条应用规则可独立指定：**跟随默认代理**、**绑定特定代理节点**、**Direct（直连）** 或 **Block（禁止联网）**；删除被引用节点前自动做跨方案影响分析与 Fail-Closed 保护。
- **端到端隧道 RTT 探测**：先穿透代理完成完整 TLS 握手，再对加密隧道内的 `HEAD /generate_204` 往返计时，真实反映上游代理链路应用层延迟而非本地环回口 `0 ms` 握手耗时。

### 3. 兼容跨分片的 TLS 1.3 SNI 远端主机名解析（免根证书 / 非 MITM）
- 自动重组首包 TCP 应用层数据（兼容 **2 KB+ 跨分片后量子 TLS 1.3 `X25519MLKEM768` `ClientHello`**），无损提取明文 `server_name`（SNI）或 HTTP `Host`。
- 将真实目标主机名（`CONNECT host:443` / SOCKS5 `ATYP=0x03`）委托给上游代理网关完成远端解析，避免本地分流 DNS 缓存差异与不可达 IPv6 `AAAA` 双栈连接超时——**全程不解密 TLS 流量，无需安装任何系统根证书**。

### 4. O(1) 内核快路径与自动脱敏滚动日志
- 联动 `WINDIVERT_LAYER_SOCKET` 预连接事件与 `WINDIVERT_LAYER_NETWORK` 数据包线程，未匹配应用在驱动层 **原包放行（不重算校验和，保留网卡硬件 Offload 吞吐性能）**。
- 内置滚动持久化诊断日志（`%LOCALAPPDATA%\Subflow\logs\subflow.log`，`2 MB × 3` 容量封顶），一键复制导出时自动对代理凭据、本地路径、节点标签与目标 IP 进行隐私脱敏。

---

## 方案对比

Subflow 专注于轻量直观的 Windows 按应用 TCP 路由与子进程树可视化体验；同类工具在协议覆盖（如 UDP）或跨平台支持上各有侧重，可按实际研发环境选用。

| 能力维度 | 系统代理 / `HTTP_PROXY` | 全局 TUN 虚拟网卡 | 传统商业 Proxifier | **Subflow** |
| :--- | :---: | :---: | :---: | :---: |
| 接管忽略代理环境变量的裸 TCP 进程 | 不支持 | 支持 | 支持 | **支持** |
| 零虚拟网卡 / 不改动系统全局路由表 | 支持 | 不支持 | 支持 | **支持**（WinDivert 驱动） |
| 派生子进程树自动继承 | 部分继承 | 全局接管 | 需手动逐个配规则 | **最多 6 层祖先回溯** |
| 行内实时可视化进程树与子节点一键豁免 | 不支持 | 不支持 | 不支持 | **支持（含 60s 瞬时留痕）** |
| IPv4 / IPv6 双栈 TCP 透明接管 | 视应用而定 | 视配置而定 | 支持 | **支持** |
| 跨分片 TLS 1.3 SNI 主机名透传（非 MITM） | 不支持 | 通常依赖 Fake-IP DNS | DNS Hook | **支持** |
| 出站 UDP / QUIC 转发 | 不支持 | 支持 | 部分支持 | **暂不支持（仅 TCP）** |
| 授权许可 | 系统内置 | 视项目而定 | 商业闭源（\$39.95+） | **MIT 免费开源** |

---

## 常见问题与已知限制

- **仅接管 TCP 流量**：当前仅透明重定向命中规则进程的 **IPv4 与 IPv6 出站 TCP** 连接。出站 UDP / QUIC 数据报保持直连（绝大多数浏览器、IDE 与 HTTPS 接口在 UDP 443 未代理时会自动回退至标准 TCP 443；入站 UDP 53 DNS 响应仅做被动观测用于界面域名展示）。
- **已建立的历史长连接**：启用规则前已打开的 TCP 连接不会被回溯重路由，启用后请在目标应用中触发一次新请求或重启该应用。
- **脱离父子链的后台服务**：由 Windows 系统服务（`services.exe`）、计划任务、WSL 或原先已常驻后台的独立进程拉起的连接不在 GUI 主程序祖先链中，需为其单独添加规则。
- **管理员权限与反作弊兼容性**：加载微软签名的 `WinDivert64.sys` 驱动与配置本地回环防火墙规则需要管理员权限；启动带强内核级反作弊的联机游戏（如 Vanguard / EAC）前，请从系统托盘暂停或退出 Subflow。
- **SmartScreen 提示**：在开源代码签名证书审批完成前，Windows SmartScreen 可能提示「未知发布者」，可核对 GitHub Release 页面公布的 `SHA-256` 校验值确认安装包完整性。

---

## 安全、隐私与合规使用声明

> [!IMPORTANT]
> - **零遥测与 DPAPI 凭据加密**：Subflow 无任何未授权后台联网行为（启动自动检查更新默认关闭）。代理鉴权密码全程通过 **Windows DPAPI（`CurrentUser`）** 加密存储于 `%APPDATA%\Subflow\settings.json`，并具备原子替换写入与 `.bak` 自动校验恢复保护。
> - **合规使用声明**：Subflow 是面向企业内网网关接入、多网络软件开发环境路由与本地协议抓包调试的通用进程级标准代理（RFC 7231 / RFC 1928）客户端工具，不内置任何代理节点、订阅服务或私有加密传输协议。使用者须严格遵守所在地法律法规及所属机构网络安全管理规定，禁止将本软件用于任何违法违规用途。

### 代码签名策略（Code Signing Policy）

Free code signing provided by [SignPath.io](https://signpath.io/), certificate by [SignPath Foundation](https://signpath.org/)（正在申请计划审批；获批后的官方发行包将通过 GitHub Actions 可复现构建并签名）。

- **Committers and reviewers（代码提交与审查）**：[@Zia6](https://github.com/Zia6)
- **Approvers（签名审批）**：[@Zia6](https://github.com/Zia6)

### 隐私声明（Privacy Policy）

This program will not transfer any information to other networked systems unless specifically requested by the user or the person installing or operating it.

---

## 工作流架构与源码构建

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
    Upstream["规则绑定的上游代理网关 - HTTP CONNECT 或 SOCKS5"]

    App -->|"Socket Connect 事件"| Sock
    Sock --> Tree
    App -->|"出站 TCP SYN"| Net
    Tree -->|"匹配策略"| Net

    Net -->|"Direct / 未配置应用"| Direct
    Net -->|"Block"| Drop
    Net -->|"Proxy: 地址对调并注入本地入站"| Relay
    Relay --> Sniff
    Sniff -->|"目标主机名 : 端口"| Upstream
```

### 从源码构建

环境要求：**Windows 10 / 11 (x64)**、**[.NET 9.0 SDK](https://dotnet.microsoft.com/download/dotnet/9.0)** 及 **[Inno Setup 6](https://jrsoftware.org/isinfo.php)**（`winget install JRSoftware.InnoSetup`，仅构建便携版可传 `-SkipInstaller`）：

```powershell
git clone https://github.com/Zia6/subflow.git
cd subflow
powershell -ExecutionPolicy Bypass -File .\scripts\build-release.ps1
```

构建脚本会自动校验微软官方签名版 `WinDivert 2.2.2` 二进制 SHA-256 摘要、发布单文件 `Subflow.exe`、运行全套 `--selftest` 自动化回归测试，并在 `artifacts\release\` 生成 `Subflow-Setup-vX.Y.Z-x64.exe` 与 `Subflow-Portable-vX.Y.Z-x64.zip`。

---

## 开源许可与第三方声明

- **Subflow** 基于 **[MIT License](./LICENSE)** 协议开源。
- 第三方组件许可声明（含基于 LGPL-3.0 / GPL-2.0 动态链接加载的原版 **[WinDivert 2.2.2](https://github.com/basil00/WinDivert)**）详见 **[THIRD_PARTY_NOTICES.md](./THIRD_PARTY_NOTICES.md)**。
