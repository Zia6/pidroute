<div align="center">
  <img src="./docs/images/logo.svg" alt="PidRoute Logo" width="88" height="88" />

  <h1>PidRoute</h1>
  <p>原名 Subflow。</p>

  <p>
    <strong>PidRoute — 跟随子进程的 Windows 按应用代理</strong><br/>
    <sub>面向 Windows 10 / 11 的免费开源按应用代理（per-app proxy for Windows），Proxifier 替代方案（Proxifier alternative）。<br/>按应用分流 TCP 和可选 UDP · 实时可视化进程树 · 子进程继承 · 零虚拟网卡（Zero-TUN）</sub>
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
    <a href="https://zia6.github.io/pidroute/">产品官网</a> &nbsp;·&nbsp;
    <a href="./README.md">English</a> &nbsp;·&nbsp;
    <strong>简体中文</strong> &nbsp;·&nbsp;
    <a href="https://github.com/Zia6/pidroute/issues">问题反馈</a>
  </p>
</div>

<br/>

<div align="center">
  <img src="./docs/images/demo.gif" alt="PidRoute 动态功能演示 — 按应用代理与可视化进程树" width="100%" />
</div>

---

## 为什么选择 PidRoute？

**让 VS Code 里的 Git 走代理，终端里的 Git 直连。** 两个窗口用的是同一份 Git。用启动来源区分它们，把两种连接保存为预期，改规则前就能看出哪一个会受影响。[试用三条虚构场景](./examples/route-checks.settings.json)。

当 Cursor、Claude Code 或 VS Code 拉起 `git`、`node`、`python` 时，子进程走哪条网络路径？展开应用就能看到哪些程序会跟随它、哪些会使用其他规则，还能直接查看和修改对应的规则。这些是使用场景示例，**不是已测试的兼容性清单**。

Windows 应用与命令行工具可能忽略系统代理及 `HTTP_PROXY` / `HTTPS_PROXY`，直接发起底层 IPv4 / IPv6 TCP 连接。

- **按应用精准路由** — 将选定的 Windows 可执行程序透明引导至已有的 HTTP CONNECT 或 SOCKS5 代理服务器，可选 TLS 加密。
- **派生子进程自动跟随** — 自动回溯最多 **6 层父子进程链**（`IDE → 终端 → language_server / python / git`），并校验进程创建时间戳防止 Windows PID 复用误匹配。
- **实时可视化进程树** — 查看每个程序的联网方式和决定它的规则。短暂运行的命令行程序退出后仍可查看 60 秒。
- **零虚拟网卡（Zero-TUN）** — 基于微软 WHQL 数字签名的 `WinDivert 2.2` 包过滤驱动，不创建虚拟网卡、不改写系统路由表与系统 DNS，不干扰企业内网、VPN 与本地容器环境。
- **免费开源、现代原生体验** — Windows 11 DWM Mica 暗色无边框界面，MIT 协议开源，零遥测上报。

> [!NOTE]
> **运行环境：Windows 10 / 11 (x64) · 默认 TCP，可按规则开启试验性 UDP · 启用引擎需管理员权限。**
> 再次启动时先检查应用是否在运行。普通快捷方式会在权限允许时打开已有窗口，后台重复启动会静默返回。首次启动分流或安装驱动仍可能需要 Windows 确认。
> PidRoute 是**本地通用进程级代理路由客户端**（标准 RFC 7231 `HTTP CONNECT` / RFC 1928 `SOCKS5`），本身不提供任何代理服务器或节点订阅。请对接你已有的企业研发代理网关、SSH 动态转发隧道（`ssh -D`）或本地接口抓包调试代理（`mitmproxy` / `Fiddler` / `Charles`）。

---

## 下载与 3 步快速上手

### 1. 下载最新发行包

前往 **[GitHub Releases](https://github.com/Zia6/pidroute/releases/latest)** 或 **[产品官网 zia6.github.io/pidroute](https://zia6.github.io/pidroute/)** 下载最新版本：

**升级说明：** 安装版会原位升级（保留原安装目录），首次启动时会将设置复制迁移至 `%APPDATA%\PidRoute`，不会删除旧文件。v0.4.8 或更早版本的便携版用户需要手动下载并解压新版 ZIP 一次，然后启动 `PidRoute.exe`；旧版便携更新器无法处理更名后的可执行文件。

| 发行版本 | 安装包文件名 | 适用场景 |
| :--- | :--- | :--- |
| **Windows 标准安装版（推荐）** | [`PidRoute-Setup-vX.Y.Z-x64.exe`](https://github.com/Zia6/pidroute/releases/latest) | 自动安装至 `C:\Program Files\PidRoute`，注册开始菜单/桌面快捷方式与系统卸载项，可选登录自启，应用内安装前校验 SHA-256。 |
| **独立绿色便携版** | [`PidRoute-Portable-vX.Y.Z-x64.zip`](https://github.com/Zia6/pidroute/releases/latest) | 内嵌单文件打包（仅含 `PidRoute.exe`、`WinDivert.dll`、`WinDivert64.sys` 及许可声明），解压即用，无需安装 `.NET` 运行时。 |

**检查、下载和安装可以分开。** 在左下角点「检查更新」。从 v0.17 起，可选「仅下载」，程序会把通过 SHA-256 校验的更新包放进本机临时缓存，保持当前版本运行。之后点「安装并重启」时会再次校验。缓存被清理后会重新下载。也可以直接选择「立即更新」。

- 首次运行分流引擎或从普通权限进程安装时，Windows 可能需要你确认权限。开机检查更新不会自动安装。安装包准备写入文件时会请求 PidRoute 退出，等不到正常退出就中止升级。其他软件使用的 WinDivert 服务不会被强制停止。
- 便携版更新要求目录可写。驱动文件一致时，程序会用新文件替换当前程序，把上一份保留为 `PidRoute.exe.previous`。如果新进程无法启动，将尝试恢复上一份。驱动变化时，请将完整 ZIP 解压到新目录。

**只想改规则或检查更新？** 安装版可从开始菜单打开「PidRoute - 仅管理规则」。便携版可运行 `PidRoute.exe --manage`。这个入口在新启动时保持暂停，打开界面不会请求管理员权限。已有实例运行时只尝试显示窗口，当前连接不受影响。

- 新建配置默认暂停。主动开启分流时，Windows 可能要求管理员确认。取消后可继续编辑规则、模拟连接和下载更新。
- 已有的「设置 → 启动时自动开启分流」选择会保留。开启时，从常规快捷方式打开可能触发 Windows 权限确认。关闭后下次启动先保持暂停。
- 安装器的「登录时在托盘打开」决定是否随 Windows 打开程序。分流是否自动开启取决于应用内设置和已有权限。后台启动不会主动发起交互式提权。
- 安装包本身仍可能要求确认。请只在方便操作时选择安装。

### 2. 配置代理服务器

新安装时代理列表为空，PidRoute 会保持暂停。打开 **代理节点 → 扫描本机端口**，从候选中选择你自己的本机代理，核对协议和端口后点 **保存**。端口有程序监听只代表它能建立 TCP 连接，也可能是一个普通开发服务器。扫描只检查本机常用端口，不会自动新增节点或访问外部测速站点。已有节点可直接编辑。也可以点 **新建节点** 手动填写服务器地址和认证信息。保存第一个节点后，回到 **应用规则** 选择需要分流的程序。未配置节点时，点开启分流会先引导你配置节点，无须管理员确认。

### 3. 选择目标应用并开启分流

进入 **「应用规则」** → 点击 **「运行中应用」** 或 **「添加应用」** 选中目标程序（默认匹配所选程序的完整路径，并开启「包含子进程」）→ 打开左上角引擎开关并在目标软件中发起新连接即可。

---

## 核心功能与界面预览

<div align="center">
  <img src="./docs/images/process_tree_cn.png" alt="PidRoute 行内多级可视化进程树" width="100%" />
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
- **看懂联网方式**。展开规则，先看「代理 / 直连 / 阻止」，再看原因。「跟随 Cursor」表示使用 Cursor 的设置。`按「Git」规则`表示另一条规则决定了 Git 的联网方式，点击规则名就能找到它。
- **区分预览与记录**。进程树显示当前规则会如何处理新连接。暂停时仅供预览。实时活动只记录代理和阻止的连接，直连不统计流量。
- **60 秒瞬时子进程留痕**：针对 `git-remote-https.exe`、`curl.exe` 等仅存活零点几秒即退出的命令行子进程，拦截后自动在进程树中保留 60 秒灰态快照（`已退出 7 秒`），方便核验调用链命中情况。
- **改为直连**。在跟随父程序的子进程旁点击「改为直连…」。能识别启动来源时，默认只修改这个来源的 TCP 规则。选「所有启动方式」才会跨来源生效。目标没有路径时会按同名程序匹配，保存前请检查范围。
- **修改或撤回**。确认后会在规则列表顶部新建直连规则，或启用并更新已有规则。新规则默认包含子进程，更新时保留原有的子进程选项。要恢复原设置，请删除新增的规则，或把已有规则改回原来的联网方式和启用状态。
- **严格作用域隔离**：显式区分 `ExactPath`（单程序完整路径）、`Directory`（目录范围）与 `ProcessName`（进程名），避免单程序规则误伤同目录下的其他可执行文件。
- **父进程退出后继承**：已观测到的 `IDE → cmd → git` 链可在 `cmd` 退出后继续继承。元数据以 PID 和创建时间标识，查找时拒绝较新的复用 PID 与已知生命周期空档。仍被引用的祖先可超出界面 60 秒留痕窗口，继续用于路由及进程树；失去引用后有 60 秒宽限期，墓碑记录硬上限为 **4,096 条**（容量压力可能丢弃祖先信息）。
- **轮询限制**：启动时同步快照，随后约每 **250 ms** 非重叠轮询，即使父进程没有联网也可记录。但完全在两次轮询之间启动并退出的中间进程仍可能漏采，不能保证完整追踪所有生命周期；重要子程序可按需单独添加规则。

### 只让 VS Code 启动的 Git 走指定路线

同一个 `git.exe` 可以根据谁启动它来决定如何联网。比如平时 Git 走代理，只有 VS Code 里的 Git 需要直连。

1. 编辑 Git 规则的副本，展开 **仅在指定程序启动时生效**，选择 `Code.exe` 的完整路径，联网方式选 **直连**。把它放在通用 Git 规则之前。
2. 在 **模拟连接** 里输入 Git 的路径、目标和端口。在「启动它的程序」里依次填 `cmd.exe` 和 VS Code 路径，最近的一层写在前面。清空启动来源后再检查，对比两次结果。
3. 也可以直接从进程树中的「改为直连…」创建范围受限的规则。默认不把新规则传给这个子进程启动的其他程序。

启动来源可以是一个进程名或一个完整路径，包含间接启动。最多从联网程序回溯六层。若来源不可见、已超出这个范围或缺失指定路径，继续匹配下一条规则。相同的来源条件会影响今后的启动，范围不局限于当前进程编号。含来源条件的方案需要 v0.13 或更新版本导入。降级前请备份设置，旧版本可能忽略该限制。

<details>
<summary>查看示例，只让 VS Code 启动的 Python 直连</summary>

![指定启动来源后再确认修改](./docs/images/launcher_cn.png)

</details>

### 同一程序按目标分流

例如让 Git 访问公司仓库时直连，访问其他地址时使用代理。

1. 给 Git 添加一条普通的代理规则。打开该行的 **··· → 复制并编辑**。
2. 在副本中选择 **直连**，展开 **限定域名、地址和端口**，填入公司网段（例如 `10.0.0.0/8`）。如只允许 HTTPS，再填端口 `443`。保存后副本排在原规则上方。
3. 同一程序从上到下采用首条匹配的规则。点 **···** 调整顺序。子进程自身没有匹配时，才查找允许继承的父级规则。都没有命中时直连。新设置会应用到新建的 TCP 连接，并重置 UDP 会话。

**只匹配办公室里的部分地址。** 目标 IP 填 `192.168.1.10-192.168.1.25, !192.168.1.16-192.168.1.18`，端口填 `443`。规则将覆盖 .10 到 .25 的 443 端口，跳过中间的 .16 到 .18，跳过的连接继续匹配后续规则。IPv6 也能填 `2001:db8::10-2001:db8::2f`。两端都包含，必须同为 IPv4 或 IPv6，短横线两侧不要留空格。建议用「模拟连接」分别测试起点、终点和排除项。

从 v0.20 开始，含连续 IP 范围的方案导出为第 5 版格式。旧版无法读取这种写法。如需降级，请先导出备份，并将范围改为单个地址或等效的网段组合。

地址支持单个 IPv4 或 IPv6、连续地址范围及 CIDR 网段，端口支持 `443, 8000-8099`。两个字段分别留空表示不限，均填写时要同时满足。`!` 排除项优先，例如 `10.0.0.0/8, !10.1.0.0/16`。每栏最多 64 项。使用原始目标 IP 匹配，不按日志里推测的域名匹配。本机回环等保留地址仍然直连。

不同目标可能走不同路线，进程树会标为「按目标决定」。每条规则只统计自身记录的连接。**降级前请备份配置**，v0.5.x 无法识别目标条件，可能将一条窄规则应用到整个程序。

### 只让 Git 访问特定域名时走代理

将 Git 的代理规则放在通用规则之前，选择 **TCP**，在 **限定域名、地址和端口** 中填写 `example.com, *.example.com, !office.example.com`。这样主域名和各级子域名走代理，`office.example.com` 继续匹配下一条规则。`*.example.com` 本身不含主域名。域名、IP 范围、端口和启动来源如果同时填写，必须全部满足。可在 **模拟连接** 中输入 IP、端口和域名进行离线验证。

- 只使用新建 TCP 连接中可见的 TLS SNI 或 HTTP/1.x Host。不会拿 DNS 缓存猜测目标，也不解密 TLS。读取上限为 24 KiB，等待首段最多约 150 毫秒，后续分段最多约 180 毫秒。
- 关闭域名识别、名称不可见或数据不完整时跳过域名规则。没有其他命中时默认直连。ECH 可能仅展示外层名称，应用也可以自报名称。UDP 和 QUIC 不适用。不要依赖域名规则进行安全隔离。
- 需要先读到域名才能决定的直连由本地中继连接原始 IP 和端口，外部工具可能显示 PidRoute 为联网程序。普通直连规则不经过这一步。带域名的方案需 v0.14 或更高版本导入，降级前请备份设置。

### 设置了直连，为什么还是走代理？

如果「Git 全部走代理」排在「公司仓库直连」之前，第一条会先命中。在 **应用规则 → 排查冲突** 中可以查看哪条规则挡住了后面的例外，点规则名定位，也可以选择 **移到 #… 前面**。确认后会重新检查。在本次检查窗口中，可撤销刚才的移动。顺序调整会重置已有 UDP 会话。

检查只在本地进行，涵盖已启用的程序、协议、子进程、启动来源、域名、地址和端口条件，也会提醒目标被全部排除、域名识别关闭、节点缺失或节点不支持 UDP。只报告能够确认的完整覆盖。部分重叠或多条规则共同作用时，可用 **模拟连接** 检查具体目标。

<details>
<summary>示例 · 找到挡住公司仓库直连的 Git 规则</summary>

![排查规则顺序导致的冲突](./docs/images/review_cn.png)

</details>

### 为什么这次连接走了代理？

在「应用规则」点 **模拟连接**，或在进程树里点程序名。选择 TCP 或 UDP，输入目标 IP 和端口，检查器会按当前方案给出结果，列出哪些规则因为端口、地址、启用状态或子进程范围被跳过。点击结果中的规则可直接定位。输入程序名时只匹配按名称配置的规则，检查路径或文件夹规则请填写完整路径。

这个检查不会发起网络请求，也不能判断节点是否在线。手动检查时请按从近到远的顺序填写需要考虑的父程序。进程树只会预填可见的启动链。实时活动里可以搜索、暂停刷新，点击目标地址比较当时的记录与当前规则。历史记录只保留当时匹配路径的一部分，无法还原的路径需要手动补充。点 **为此目标添加规则** 会预填编辑器，确认保存后才生效。

![检查子进程的联网方式与规则来源](./docs/images/check_route_cn.png)

### 改完规则后，检查常用连接有没有变

想让编辑器启动的 Git 走代理，终端启动的 Git 直连？在 **模拟连接** 里分别填入两种启动来源。每次看到正确结果，再点 **保存为预期**。以后调整顺序、改域名或更换默认节点，在 **管理 → 规则自测** 里就能一次检查整个方案。点 **查看原因** 回到这条连接，逐条查看本次命中的规则。

![自测发现终端启动的 Git 意外走了代理](./docs/images/route_checks_cn.png)

**保存之前，先看会影响谁。** 当前方案有自测时，新建、编辑或复制规则的窗口会显示 **预览影响**。例如，给上图的 Git 规则加上启动来源 `Code.exe`，点击预览。终端里的 Git 将恢复直连，另外两条结果不变。确认后再点 **保存规则**，取消即可放弃草稿。

![预览 Git 规则草稿，三条自测中有一条恢复直连](./docs/images/rule_impact_cn.png)

预览只比较已保存的场景，不保存草稿、不联网，也不改变正在运行的规则。改动输入后需重新预览。在列表里开关、移动或删除规则仍会直接生效。

**改错了可以撤销。** 保存规则后，列表上方会显示 **撤销上次修改**。有自测的方案还会显示通过数，点数字就能查看不符合预期的连接。例如，误把 Git 规则移到一个通用规则后面，可以直接恢复原顺序。

- 支持添加、编辑、复制、删除、改顺序、换代理、切换子进程范围、启用和停用规则，以及从进程树设置直连。未保存自测也能撤销。
- 只保留当前方案最近一次规则修改，保存在内存中。下一次配置写入、切换方案或退出程序后，原来的撤销入口失效。保存失败可以重试。
- 撤销会把规则写回配置，影响新建连接。已经发送的请求无法收回，已建立的 TCP 连接不会改道，UDP 会话会重建。

<details>
<summary>查看保存后的自测结果和撤销入口</summary>

![规则列表上方显示自测通过数和撤销上次修改按钮](./docs/images/rule_undo_cn.png)

</details>

- 自测比较分流方式和主代理的编号。改名不会触发提示，换成另一个同名代理会。修改同一代理的地址、更换备用节点或服务器离线不在检查范围内。
- 只有点 **保存为预期** 才会保存模拟输入。路径、启动来源、域名、IP 和端口可能出现在本机 `settings.json` 及其 `.bak` 备份中。复制和导出方案不会带上这些自测。每个方案最多 64 条。删掉方案会一并移除它的自测，旧备份可能仍有记录。
- 同一输入只能保存一次。确认规则变化符合预期后，删除旧自测再保存新结果。

**用脚本检查**（v0.21.0 起）。在 `PidRoute.exe` 所在目录运行以下 PowerShell。无须管理员权限，也不会启动窗口或分流引擎。它读取磁盘上已保存的当前方案，不会解密密码、修复配置或连接目标。

```powershell
if ([version](Get-Item .\PidRoute.exe).VersionInfo.FileVersion -lt [version]'0.21.0.0') {
    throw 'PidRoute 0.21.0+ required'
}
& .\PidRoute.exe --check-routes | Out-String
$LASTEXITCODE
```

也可以把[虚构示例](./examples/route-checks.settings.json)保存到同一目录，在上面的命令里用 `--check-routes --settings .\route-checks.settings.json`。它覆盖 IDE、终端和 UDP 三个场景。请勿把个人配置提交到仓库。`--settings` 接受完整本机配置格式，方案导出文件不含自测。

JSON 报告按界面顺序编号，省略程序、路径、目标、代理及账号。退出码 `0` 表示全部符合预期，`1` 表示至少一项变化、不可用或无效，`2` 表示没有自测、文件无法读取、格式或参数有误。

### 2. 多代理节点池与单应用独立出口
- 支持同时管理 `HTTP CONNECT`、`HTTPS`、`SOCKS5` 和 `SOCKS5 + TLS` 代理服务器，并按 **Profile（配置方案）** 一键热切换。
- 每条应用规则可独立指定：**跟随默认代理**、**绑定特定代理节点**、**Direct（直连）** 或 **Block（禁止联网）**；删除被引用节点前自动做跨方案影响分析与 Fail-Closed 保护。
- **测速** 和 **全部测速** 会通过各自的节点访问 `cp.cloudflare.com`，不自动切换到备用节点。数字是建立隧道并完成 TLS 握手后，发送 `HEAD /generate_204` 到收到响应状态行的往返时间。它不包含连接耗时，也不代表下载速度。每次最多同时测试四个节点。

### 看到节点测试失败时，先看哪一步

| 界面提示 | 建议检查 |
| --- | --- |
| 找不到节点 / 连接被拒绝 | 节点主机名、端口，以及本机代理是否已启动 |
| 节点 TLS 握手失败 | 节点使用的证书、主机名和系统时间。保持证书验证开启 |
| 建立代理隧道时收到 HTTP 407 | 节点要求的账号、密码和认证方式 |
| 建立代理隧道时收到 HTTP 403 | 代理是否允许访问测试目的地 |
| 测试站点 TLS 或响应异常 | 代理已建好隧道。请再用实际目标应用验证。站点异常不一定表示代理不可用 |
| 上次测试失败，缺少具体原因 | 旧记录只有成败标记。点「测速」获取当前原因 |

详细诊断只在本次运行期间保留，配置文件仍只记录上次延迟或失败标记。编辑节点时，更改协议、主机、端口、账号或密码会清除旧结果。**检查 UDP 支持** 只与所选节点协商，不影响 TCP 测速。

### 连接远程代理时使用 TLS

如果节点支持加密连接，HTTP/1.1 CONNECT 套 TLS 选 **HTTPS**，SOCKS5 套 TLS 选 **SOCKS5 + TLS**。地址栏填写与证书匹配的主机名，无需加协议前缀。访问 HTTPS 网站和加密到代理节点的连接是两件事。普通 HTTP CONNECT 节点也能转发 HTTPS 网站的流量，本机节点没有明确提供 TLS 就保持原选项。

PidRoute 会在发送代理认证信息前，用 Windows 信任链和节点地址校验证书。校验失败时结束应用连接。加密节点只能选另一台支持 TLS 的节点作为备用。两种加密模式都仅支持 TCP。旧版无法识别新协议，降级前请备份设置。

### 按应用开启 UDP（试验功能）

在「应用规则」里编辑一条规则，找到「协议」。新旧规则都默认只处理 TCP。选 **UDP** 仅处理数据报，选 **TCP + UDP** 同时处理两种协议。直连、阻止也遵守这个选择。例如，只阻止某个程序的 UDP 443 不会影响它的 TCP 443。程序是否会自动改用 TCP 取决于程序本身。

- 代理节点必须支持 [SOCKS5 UDP ASSOCIATE](https://www.rfc-editor.org/rfc/rfc1928.html#section-7)，且中继与节点地址相同。HTTP CONNECT 无法代理 UDP。TCP 测速成功也不代表 UDP 可用。「模拟连接」只检查配置。代理规则一旦命中，转发失败会丢弃数据报，不切到备用节点或直连。
- 实时活动按进程、本地端口和目标地址汇总 UDP 会话。支持 IPv4、IPv6 的数字地址及未分片数据报。最多 128 个会话，每个会话最多暂存 8 个数据报，超出队列或长度限制可能丢包。协商超时为 5 秒，空闲 45 秒或更改设置会关闭会话。
- 含 UDP 的导出方案需 v0.10 或更高版本导入。**降级前请备份本机设置**，旧版可能把 UDP 专用规则误用到 TCP。

### 检查节点是否接受 UDP 请求

在「代理节点」里编辑一个 SOCKS5 节点，点 **检查 UDP 支持**。它会按实际代理流程请求 UDP 中继，随后关闭连接。这个测试不会发送 UDP 业务数据，不代表目标可达，也不会改写 TCP 延迟。修改节点地址、端口、协议或账号后，请重新输入密码或明确勾选「清除已存密码」，再测试或保存。

### TCP 主节点不可用时切换到指定备用节点

编辑「代理节点」，选择一个 **备用节点**。默认关闭。这个选择适用于所有使用该主节点的方案。节点测速只测试所选节点，避免把备用节点的成功误报成主节点可用。

- 开启后，每次新连接优先尝试主节点。连接或握手阶段遇到网络错误、突然断开或 5 秒超时，只尝试一次指定的备用节点（10 秒超时）。各节点使用自己的凭据。
- 代理明确拒绝请求或认证失败时不会切换。已经通过隧道发送应用数据后不会改走其他节点或重放请求。两个节点都失败时连接报错，不自动转直连。
- 触发切换后，可在「实时活动」查看主节点和实际尝试的节点。删除备用节点后关联的备用设置清空。方案文件不包含节点级备用设置。

### 备份、复制和切换方案

在左侧 **配置方案 → 管理** 中选择「复制并切换」，就能保留原方案，独立修改新方案的规则。右键 Windows 托盘图标也能切换。不需要重启应用，已有连接不会因此改道。

- **导出当前方案** 会生成 `.pidroute.json`。其中包含应用路径、规则顺序、目标条件与引用的节点名称。节点配置、账号、密码、图标和活动记录不会写进文件。分享前检查路径、地址和自定义名称。
- **导入方案** 先预览，手动为每个引用选择本机节点，另存为新方案。只有切换后才会生效。另一台电脑上程序路径可能不同，请核对后再用。
- 只接受 PidRoute 规则方案（最多 1 MiB、512 条规则、64 个独立节点引用）。不直接导入 `settings.json` 或网络共享路径。请勿把个人配置文件当作可分享的方案。

### 到办公室时自动切换方案

1. 创建一套办公方案，回到 **设置 → 按网络切换方案 → 管理网络**。也可以从方案菜单进入。
2. 为当前网络选择办公方案，按需写一条本机备注。勾选自动切换，检查保存后使用的方案，再点 **保存并切换**。
3. 手动切换仍然有效，直到关联的网络发生稳定变化或 PidRoute 重启。取消勾选会暂停切换并保留关联。选「不指定」会解除该网络的关联。

默认关闭。启用后，程序在启动时检查一次，之后每约 2.5 秒读取 [Windows 已连接网络的标识](https://learn.microsoft.com/windows/win32/api/netlistmgr/nf-netlistmgr-inetwork-getnetworkid)。后续切换要求连续两次结果一致，可能需要几秒钟。未匹配、读取失败或同时匹配多个不同方案时，保持原方案。新 TCP 连接按切换后的规则处理，已有 UDP 会话会重置。切换期间仍可能有连接使用之前的方案。

本机设置只保存网络标识、所选方案和你填写的备注，导出方案不包含这些关联。Windows 网络名仅在管理窗口中显示。系统重新创建网络配置后可能需要重新关联。这个功能用于减少手动操作，不验证网络可信度。

<details>
<summary>示例 · 工作室网络使用公司开发方案</summary>

![给已连接网络指定方案](./docs/images/networks_cn.png)

</details>

### 3. 兼容跨分片的 TLS 1.3 SNI 远端主机名解析（免根证书 / 非 MITM）
- 自动重组首包 TCP 应用层数据（兼容 **2 KB+ 跨分片后量子 TLS 1.3 `X25519MLKEM768` `ClientHello`**），无损提取明文 `server_name`（SNI）或 HTTP `Host`。
- 将真实目标主机名（`CONNECT host:443` / SOCKS5 `ATYP=0x03`）委托给上游代理网关完成远端解析，避免本地分流 DNS 缓存差异与不可达 IPv6 `AAAA` 双栈连接超时——**全程不解密 TLS 流量，无需安装任何系统根证书**。

### 4. 哪个程序用了最多流量？

打开「用量统计」看最近 60 秒的下载和上传速度。点程序名可单独看它的曲线，再点一次回到全部程序。按总用量、总速度、累计上传或下载排序。点「查看」可精确筛选该程序的实时活动。若只想查找特定程序，也可以在活动搜索框输入 `=git.exe`。

![按程序查看代理用量和最近一分钟的速率](./docs/images/traffic_cn.png)

- 只统计经代理转发的 TCP 流和 UDP 数据，排除代理握手、UDP 转发封装、直连及阻止。速度以最近一个完整秒为准，用量可能与网卡或服务商的计费数字不同。
- 同名程序合并，前 256 个不同的程序名单独列出，之后遇到的新名字归入「其他程序」。统计保存在内存中，切换方案或清空实时活动后继续累计，退出后清空。
- 「清零」需确认，作用于全部程序。已有连接继续传输。实时活动只显示最近 120 条记录，所以有用量的程序不一定还在列表里。

### 5. TCP 连接查找与自动脱敏滚动日志
- 联动 `WINDIVERT_LAYER_SOCKET` 预连接事件与 `WINDIVERT_LAYER_NETWORK` 数据包线程，未匹配应用在驱动层 **原包放行（不重算校验和，保留网卡硬件 Offload 吞吐性能）**。
- 内置滚动持久化诊断日志（`%LOCALAPPDATA%\PidRoute\logs\pidroute.log`，`2 MB × 3` 容量封顶），一键复制导出时自动对代理凭据、本地路径、节点标签与目标 IP 进行隐私脱敏。

---

## 方案对比

**截至 2026-12-30（as of 2026-12-30）。** 以下其他项目的信息来自链接中的当前 README，非本项目实测。“未说明（not documented）”表示 README 未明确描述，不等于没有该功能。

| 项目 / README 来源 | 代理流量 | 子进程继承 | 功能侧重 |
| :--- | :--- | :--- | :--- |
| **PidRoute** | TCP 支持 HTTP CONNECT 和 SOCKS5，可选 TLS。UDP 通过 SOCKS5 | 最多 6 层祖先；保留已观测的退出父进程，受上述轮询限制 | 启动来源条件、进程树、离线模拟连接、冲突排查、按网络切换方案、按程序看用量。Windows x64 |
| [ProxyBridge](https://raw.githubusercontent.com/InterceptSuite/ProxyBridge/master/README.md) | TCP + UDP；SOCKS5 / HTTP | 未说明（not documented） | UDP；Windows、macOS、Linux、iOS、Android |
| [ProxiFyre](https://raw.githubusercontent.com/wiresock/proxifyre/main/README.md) | IPv4/IPv6 TCP + UDP；SOCKS5 | 可选，最多 256 层 | UDP、SOCKS5-over-TLS、DNS 代理策略、Windows 服务 |
| [ProxyLane](https://raw.githubusercontent.com/threatexpert/ProxyLane/main/README.md) | SOCKS5 支持 TCP + UDP；HTTP / SSH 支持 TCP | 可选子进程规则 | UDP、代理链、流量录制；用户态注入而非内核驱动 |
| [Clew](https://raw.githubusercontent.com/ymonster/clew-proxy/main/README.md) | TCP + UDP；SOCKS5 | 进程树，含后续派生子进程 | UDP、命令行关键词规则、DNS 转发器、进程树界面 |
| [Antlane](https://raw.githubusercontent.com/lprensoft/antlane/main/README.md) | TCP + UDP；可选 SOCKS5 / HTTP CONNECT 上游 | 墓碑 + 嵌套 Job Objects | UDP、持久 WFP 网络锁、CLI 命令托管、DNS 拦截 |

各项目的 UDP 能力受上游节点限制。PidRoute 仅在规则明确选择时才处理 UDP，代理需要 SOCKS5 UDP ASSOCIATE 支持。

---

## 常见问题与已知限制

- **UDP 适用范围**。没有开启 UDP 规则时，UDP（包括 QUIC）保持直连。开启后，回环、多播、已配置的上游地址和端口、未匹配或无法确定唯一进程的流量依然直连。应用会提示 UDP 捕获异常。系统 DNS 不会被强制接管，入站 DNS 响应仍可用于显示域名。
- **Fail-Closed 边界**：引擎运行时，命中 **Proxy** 规则但显式绑定的代理不存在或无任何已配置代理时会阻断；上游不可用或代理握手失败时关闭中继连接，不回退直连。**无法识别的进程**（PID 0 或元数据查询失败）及未匹配进程仍走 **Direct**，以免破坏无关流量。界面显示的是未归属的路由判断次数，非独立连接数（重试/并发数据包可能重复计数）。这**不是系统级网络锁**；停止引擎后恢复直连。
- **已建立的历史长连接**：启用规则前已打开的 TCP 连接不会被回溯重路由，启用后请在目标应用中触发一次新请求或重启该应用。
- **脱离父子链的后台服务**：由 Windows 系统服务（`services.exe`）、计划任务、WSL 或原先已常驻后台的独立进程拉起的连接不在 GUI 主程序祖先链中，需为其单独添加规则。
- **管理员权限与反作弊兼容性**：加载微软签名的 `WinDivert64.sys` 驱动与配置本地中继防火墙规则需要管理员权限。引擎运行时，来自其他设备、直接访问本地中继端口的 TCP 连接会被丢弃。启动带强内核级反作弊的游戏（如 Vanguard / EAC）前，请暂停或退出 PidRoute。
- **SmartScreen 提示**：在开源代码签名证书审批完成前，Windows SmartScreen 可能提示「未知发布者」，可核对 GitHub Release 页面公布的 `SHA-256` 校验值确认安装包完整性。

---

## 安全、隐私与合规使用声明

> [!IMPORTANT]
> - **零遥测与 DPAPI 凭据加密**：PidRoute 无任何未授权后台联网行为（启动自动检查更新默认关闭）。代理鉴权密码全程通过 **Windows DPAPI（`CurrentUser`）** 加密存储于 `%APPDATA%\PidRoute\settings.json`，并具备原子替换写入与 `.bak` 自动校验恢复保护。
> - **合规使用声明**：PidRoute 是面向企业内网网关接入、多网络软件开发环境路由与本地协议抓包调试的通用进程级标准代理（RFC 7231 / RFC 1928）客户端工具，不内置任何代理节点、订阅服务或私有加密传输协议。使用者须严格遵守所在地法律法规及所属机构网络安全管理规定，禁止将本软件用于任何违法违规用途。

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

环境要求：**Windows 10 / 11 (x64)**、**[.NET 10 LTS SDK](https://dotnet.microsoft.com/download/dotnet/10.0)** 及 **[Inno Setup 6](https://jrsoftware.org/isinfo.php)**（`winget install JRSoftware.InnoSetup`，仅构建便携版可传 `-SkipInstaller`）：

```powershell
git clone https://github.com/Zia6/pidroute.git
Set-Location pidroute
.\scripts\build-release.ps1
```

本地界面测试使用 Node.js 和 Chromium。运行 `npm ci --ignore-scripts`，将 `PIDROUTE_BROWSER` 设为本机 Chrome 或 Edge 的可执行文件路径，再运行 `npm test`。测试使用离线示例数据。安装与卸载测试只在一次性的 GitHub 托管 Windows 环境中运行。

构建脚本会自动校验微软官方签名版 `WinDivert 2.2.2` 二进制 SHA-256 摘要、发布单文件 `PidRoute.exe`、运行全套 `--selftest` 自动化回归测试，并在 `artifacts\release\` 生成 `PidRoute-Setup-vX.Y.Z-x64.exe` 与 `PidRoute-Portable-vX.Y.Z-x64.zip`。

---

## 开源许可与第三方声明

- **PidRoute** 基于 **[MIT License](./LICENSE)** 协议开源。
- 第三方组件许可声明（含基于 LGPL-3.0 / GPL-2.0 动态链接加载的原版 **[WinDivert 2.2.2](https://github.com/basil00/WinDivert)**）详见 **[THIRD_PARTY_NOTICES.md](./THIRD_PARTY_NOTICES.md)**。
