# Third-Party Notices

PidRoute is licensed under the [MIT License](./LICENSE). Binary distributions dynamically load or interoperate with the following third-party components under their respective open-source licenses:

---

## 1. WinDivert 2.2.2

- **Project**: WinDivert — Windows Packet Divert (`WinDivert.dll`, `WinDivert64.sys`)
- **Author**: basil00
- **Upstream**: https://reqrypt.org/windivert.html / https://github.com/basil00/WinDivert
- **License**: Dual-licensed under the **GNU Lesser General Public License v3.0 (LGPL-3.0)** and the **GNU General Public License v2.0 (GPL-2.0)**

PidRoute dynamically links (`P/Invoke`) against unmodified, official Microsoft WHQL-signed `WinDivert 2.2.2` binaries (`WinDivert.dll` and `WinDivert64.sys`) distributed side-by-side with `PidRoute.exe` in accordance with the LGPL-3.0 dynamic linking terms. Users may inspect or replace `WinDivert.dll` with a compatible version obtained from the upstream project.

---

## 2. Microsoft Edge WebView2 SDK

- **Package**: `Microsoft.Web.WebView2` (`1.0.4443.33`)
- **Author**: Microsoft Corporation
- **Upstream**: https://developer.microsoft.com/en-us/microsoft-edge/webview2/
- **License**: Redistribution governed by the [Microsoft Edge WebView2 SDK license](https://www.nuget.org/packages/Microsoft.Web.WebView2/1.0.4443.33/License).
