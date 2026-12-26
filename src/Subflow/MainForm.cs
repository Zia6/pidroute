using System.Diagnostics;
using System.Drawing.Drawing2D;
using System.Runtime.InteropServices;
using System.Text.Json;
using Microsoft.Web.WebView2.Core;
using Microsoft.Web.WebView2.WinForms;
using Subflow.Core;
using Subflow.Core.Driver;
using Subflow.Core.Routing;
using Subflow.Core.Storage;
using Subflow.Core.Transport;
using Subflow.Core.Updates;

namespace Subflow;

public sealed class MainForm : Form
{
    private readonly WebView2 _webView;
    private readonly NotifyIcon _trayIcon;
    private readonly ToolStripMenuItem _trayToggleItem;
    private readonly ISettingsStore _settingsStore;
    private readonly WinDivertEngine _engine;
    private readonly EventWaitHandle? _shutdownEvent;
    private AppSettings _settings;
    private string? _storageWarning;
    private UpdateCheckResult? _latestUpdate;
    private readonly bool _forceAutoStart;
    private readonly bool _startMinimized;
    private readonly string? _screenshotDir;
    private readonly bool _demoMode;
    private readonly string _demoLang;
    private bool _allowExit;

    private static readonly JsonSerializerOptions JsonOpts = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase
    };

    [DllImport("dwmapi.dll")]
    private static extern int DwmSetWindowAttribute(IntPtr hwnd, int attr, ref int attrValue, int attrSize);

    [DllImport("user32.dll")]
    private static extern bool ReleaseCapture();

    [DllImport("user32.dll")]
    private static extern IntPtr SendMessage(IntPtr hWnd, int msg, int wParam, int lParam);

    public MainForm(
        bool forceAutoStart,
        bool startMinimized,
        string? screenshotDir = null,
        bool demoMode = false,
        string demoLang = "en",
        bool enableUpdateCheck = false)
    {
        _forceAutoStart = forceAutoStart;
        _startMinimized = startMinimized;
        _screenshotDir = screenshotDir;
        _demoMode = demoMode;
        _demoLang = demoLang;
        _settingsStore = new JsonSettingsStore();

        if (demoMode)
        {
            _settings = BuildDemoSettings(demoLang);
        }
        else
        {
            var loadRes = _settingsStore.Load(() => ProxyLatencyProber.DetectLocalProxiesAsync().GetAwaiter().GetResult());
            _settings = loadRes.Settings;
            _storageWarning = loadRes.WarningMessage;

            if (enableUpdateCheck && !_settings.AutoCheckUpdates)
            {
                var (ok, _, _, committed) = SettingsTransaction.TryCommit(_settings, _settingsStore, c =>
                {
                    c.AutoCheckUpdates = true;
                    return (true, null);
                });
                if (ok) _settings = committed;
            }
        }

        _engine = new WinDivertEngine(_settings);
        if (!string.IsNullOrEmpty(_storageWarning))
            _engine.AddLog($"[Storage] {_storageWarning}");
        if (!demoMode)
            HydrateAllProfileRuleIcons();

        Text = "Subflow";
        FormBorderStyle = FormBorderStyle.None;
        AutoScaleDimensions = new SizeF(96F, 96F);
        AutoScaleMode = AutoScaleMode.Dpi;
        StartPosition = FormStartPosition.CenterScreen;
        BackColor = Color.FromArgb(10, 10, 12);
        ForeColor = Color.White;
        Icon = CreateDynamicIcon(active: false);
        ApplyDpiAwareWindowBounds();

        _webView = new WebView2
        {
            Dock = DockStyle.Fill,
            DefaultBackgroundColor = Color.FromArgb(10, 10, 12)
        };
        Controls.Add(_webView);

        var menu = new ContextMenuStrip();
        _trayToggleItem = new ToolStripMenuItem("Start Engine / 启动分流", null, (_, _) => ToggleEngineFromTray());
        menu.Items.Add(_trayToggleItem);
        menu.Items.Add(new ToolStripSeparator());
        menu.Items.Add("Open Subflow / 打开主界面", null, (_, _) => ShowMainWindow());
        menu.Items.Add("Check for Updates / 检查更新", null, async (_, _) =>
        {
            ShowMainWindow();
            await CheckAndNotifyUpdateAsync(manualTrigger: true);
        });
        menu.Items.Add("Quit / 彻底退出", null, (_, _) => ExitApplication());

        _trayIcon = new NotifyIcon
        {
            Text = "Subflow",
            Icon = Icon,
            ContextMenuStrip = menu,
            Visible = screenshotDir is null
        };
        _trayIcon.DoubleClick += (_, _) => ShowMainWindow();
        _trayIcon.BalloonTipClicked += (_, _) => ShowMainWindow();

        if (_screenshotDir is null)
        {
            try
            {
                _shutdownEvent = new EventWaitHandle(false, EventResetMode.AutoReset, Program.ShutdownEventName);
                ThreadPool.RegisterWaitForSingleObject(_shutdownEvent, (_, _) =>
                {
                    if (!IsDisposed) BeginInvoke(ExitApplication);
                }, null, -1, executeOnlyOnce: true);
            }
            catch { }
        }

        Load += OnFormLoadAsync;
        FormClosing += OnFormClosing;
    }

    protected override void OnHandleCreated(EventArgs e)
    {
        base.OnHandleCreated(e);
        ApplyWin11DarkMica(Handle);
        ApplyDpiAwareWindowBounds();
    }

    private void ApplyDpiAwareWindowBounds()
    {
        double scale = (DeviceDpi > 0 ? DeviceDpi : 96.0) / 96.0;
        var work = Screen.FromControl(this).WorkingArea;

        int minW = Math.Min((int)Math.Round(960 * scale), (int)(work.Width * 0.85));
        int minH = Math.Min((int)Math.Round(620 * scale), (int)(work.Height * 0.85));
        MinimumSize = new Size(minW, minH);

        int targetW = Math.Min((int)Math.Round(1140 * scale), (int)(work.Width * 0.90));
        int targetH = Math.Min((int)Math.Round(740 * scale), (int)(work.Height * 0.88));
        Size = new Size(Math.Max(targetW, minW), Math.Max(targetH, minH));
    }

    private static void ApplyWin11DarkMica(IntPtr hwnd)
    {
        try
        {
            int dark = 1;
            DwmSetWindowAttribute(hwnd, 20, ref dark, sizeof(int));
            int cornerPref = 2;
            DwmSetWindowAttribute(hwnd, 33, ref cornerPref, sizeof(int));
            int borderColor = 0x00242220;
            DwmSetWindowAttribute(hwnd, 34, ref borderColor, sizeof(int));
            int backdrop = 2;
            DwmSetWindowAttribute(hwnd, 38, ref backdrop, sizeof(int));
        }
        catch { }
    }

    private void HydrateAllProfileRuleIcons()
    {
        foreach (var prof in _settings.Profiles)
        {
            foreach (var r in prof.Rules)
            {
                if (string.IsNullOrEmpty(r.IconDataUrl) && !string.IsNullOrEmpty(r.ExecutablePath))
                {
                    r.IconDataUrl = _engine.ProcessTracker.GetIconDataUrl(r.ExecutablePath);
                }
            }
        }
    }

    private async void OnFormLoadAsync(object? sender, EventArgs e)
    {
        string profileSlot = _screenshotDir is not null
            ? "WebView2_Snap"
            : (WinDivertEngine.IsAdministrator() ? "WebView2_Admin" : "WebView2_User");
        var userDataFolder = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "Subflow", profileSlot);
        var env = await CoreWebView2Environment.CreateAsync(null, userDataFolder);
        await _webView.EnsureCoreWebView2Async(env);

        _webView.CoreWebView2.Settings.AreDefaultContextMenusEnabled = false;
        _webView.CoreWebView2.Settings.AreDevToolsEnabled = true;
        _webView.CoreWebView2.Settings.IsStatusBarEnabled = false;

        string uiFolder = Path.Combine(AppContext.BaseDirectory, "UI");
        if (!File.Exists(Path.Combine(uiFolder, "index.html")))
        {
            uiFolder = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "Subflow", "RuntimeUI");
            Directory.CreateDirectory(uiFolder);
            using var resStream = typeof(MainForm).Assembly.GetManifestResourceStream("Subflow.UI.index.html");
            if (resStream is not null)
            {
                using var outFs = File.Create(Path.Combine(uiFolder, "index.html"));
                resStream.CopyTo(outFs);
            }
        }

        _webView.CoreWebView2.SetVirtualHostNameToFolderMapping(
            "subflow.local",
            uiFolder,
            CoreWebView2HostResourceAccessKind.Allow);

        _webView.CoreWebView2.WebMessageReceived += OnWebMessageReceived;
        if (_screenshotDir is not null)
        {
            _webView.CoreWebView2.NavigationCompleted += async (_, _) =>
            {
                try
                {
                    Directory.CreateDirectory(_screenshotDir);
                    await Task.Delay(550);
                    string suffix = _demoMode && _demoLang == "zh" ? "_cn" : "";
                    foreach (var (tab, baseName) in new[] { ("rules", "rules"), ("proxies", "proxies"), ("live", "activity") })
                    {
                        await _webView.CoreWebView2.ExecuteScriptAsync($"switchTab('{tab}')");
                        await Task.Delay(220);
                        await using var fs = File.Create(Path.Combine(_screenshotDir, $"{baseName}{suffix}.png"));
                        await _webView.CoreWebView2.CapturePreviewAsync(CoreWebView2CapturePreviewImageFormat.Png, fs);
                    }

                    await _webView.CoreWebView2.ExecuteScriptAsync("switchTab('rules'); openUpdateModal();");
                    await Task.Delay(260);
                    await using (var updFs = File.Create(Path.Combine(_screenshotDir, $"update_modal{suffix}.png")))
                    {
                        await _webView.CoreWebView2.CapturePreviewAsync(CoreWebView2CapturePreviewImageFormat.Png, updFs);
                    }
                }
                finally
                {
                    ExitApplication();
                }
            };
        }
        _webView.CoreWebView2.Navigate("https://subflow.local/index.html");

        if (_screenshotDir is null && WinDivertEngine.IsAdministrator() && (_forceAutoStart || _settings.AutoStartEngine))
        {
            var (ok, err) = _engine.Start();
            if (!ok) _engine.AddLog($"Auto-start failed: {err}");
            UpdateTrayState();
        }

        if (_startMinimized)
        {
            BeginInvoke(Hide);
        }

        if (_screenshotDir is null && !_demoMode && _settings.AutoCheckUpdates)
        {
            _ = Task.Run(async () =>
            {
                await Task.Delay(3000).ConfigureAwait(false);
                await CheckAndNotifyUpdateAsync(manualTrigger: false).ConfigureAwait(false);
            });
        }
    }

    private async Task<UpdateCheckResult> CheckAndNotifyUpdateAsync(bool manualTrigger)
    {
        var defPx = RoutingPolicyService.ResolveProxy(_settings, null).Proxy;
        var res = await UpdateService.CheckForUpdatesAsync(defPx).ConfigureAwait(false);
        _latestUpdate = res;

        if (!IsDisposed)
        {
            BeginInvoke(() =>
            {
                SendReply("push", BuildFullState());
                if (res.Ok && res.HasUpdate && !manualTrigger && _trayIcon.Visible)
                {
                    string title = _settings.Language == "en"
                        ? $"Subflow v{res.LatestVersion} Available"
                        : $"发现 Subflow 新版本 v{res.LatestVersion}";
                    string body = _settings.Language == "en"
                        ? "Click to view release notes and install with 1 click."
                        : "点击打开主界面查看更新内容并一键升级。";
                    _trayIcon.ShowBalloonTip(4500, title, body, ToolTipIcon.Info);
                }
            });
        }

        return res;
    }

    private async void OnWebMessageReceived(object? sender, CoreWebView2WebMessageReceivedEventArgs e)
    {
        try
        {
            using var doc = JsonDocument.Parse(e.WebMessageAsJson);
            var root = doc.RootElement;
            if (root.ValueKind == JsonValueKind.String)
            {
                using var inner = JsonDocument.Parse(root.GetString()!);
                await DispatchRpcAsync(inner.RootElement.Clone());
            }
            else
            {
                await DispatchRpcAsync(root.Clone());
            }
        }
        catch (Exception ex)
        {
            _engine.AddLog($"[IPC Error] {ex.Message}");
        }
    }

    private async Task DispatchRpcAsync(JsonElement msg)
    {
        string cmd = msg.GetProperty("cmd").GetString() ?? "";
        string reqId = msg.TryGetProperty("reqId", out var rProp) ? (rProp.GetString() ?? "") : "";

        switch (cmd)
        {
            case "getState":
                SendReply(reqId, _demoMode ? BuildDemoFullState() : BuildFullState());
                break;

            case "pollLive":
                if (_demoMode)
                {
                    SendReply(reqId, BuildDemoLivePayload());
                    break;
                }
                SendReply(reqId, new
                {
                    isRunning = _engine.IsRunning,
                    isAdmin = WinDivertEngine.IsAdministrator(),
                    unknownPidFlows = _engine.UnknownPidFlowCount,
                    connections = _engine.GetRecentConnectionsSnapshot(),
                    logs = _engine.GetRecentLogs()
                });
                break;

            case "toggleEngine":
            {
                bool wantStart = msg.GetProperty("enable").GetBoolean();
                if (wantStart)
                {
                    var (ok, err) = _engine.Start();
                    UpdateTrayState();
                    SendReply(reqId, new { ok, error = err, state = BuildFullState() });
                }
                else
                {
                    _engine.Stop();
                    UpdateTrayState();
                    SendReply(reqId, new { ok = true, error = "", state = BuildFullState() });
                }
                break;
            }

            case "elevateAndStart":
                RelaunchAsAdmin();
                break;

            case "saveSettings":
            {
                var settingsJson = msg.GetProperty("settings").GetRawText();
                var parsed = JsonSerializer.Deserialize<AppSettings>(settingsJson, JsonOpts);
                if (parsed is null)
                {
                    SendReply(reqId, new { ok = false, error = "Failed to deserialize settings payload.", state = BuildFullState() });
                    break;
                }

                // Reattach in-memory decrypted DPAPI secrets by proxy ID so UI round-trips never erase stored credentials
                var existingSecrets = _settings.Proxies.ToDictionary(p => p.Id, p => (p.Password, p.EncryptedPassword));
                foreach (var px in parsed.Proxies)
                {
                    if (existingSecrets.TryGetValue(px.Id, out var sec))
                    {
                        px.Password = sec.Password;
                        px.EncryptedPassword = sec.EncryptedPassword;
                    }
                }

                parsed.EnsureValidStructure();
                var saveRes = _settingsStore.Save(parsed);
                if (!saveRes.Ok)
                {
                    _engine.AddLog($"[Storage Error] Failed to save settings: {saveRes.ErrorMessage}");
                    SendReply(reqId, new { ok = false, error = saveRes.ErrorMessage, state = BuildFullState() });
                    break;
                }

                _storageWarning = saveRes.BackupWarning;
                if (!string.IsNullOrEmpty(saveRes.BackupWarning))
                    _engine.AddLog($"[Storage Warning] {saveRes.BackupWarning}");
                _settings = parsed;
                HydrateAllProfileRuleIcons();
                _engine.UpdateSettings(_settings);
                UpdateTrayState();
                SendReply(reqId, new { ok = true, error = (string?)null, warning = saveRes.BackupWarning, state = BuildFullState() });
                break;
            }

            case "upsertProxy":
            {
                var proxyJson = msg.GetProperty("proxy").GetRawText();
                var incoming = JsonSerializer.Deserialize<ProxyServerConfig>(proxyJson, JsonOpts);
                if (incoming is null)
                {
                    SendReply(reqId, new { ok = false, error = "Invalid proxy configuration." });
                    break;
                }

                string? newPass = msg.TryGetProperty("newPassword", out var np) ? np.GetString() : null;
                bool clearPass = msg.TryGetProperty("clearPassword", out var cp) && cp.GetBoolean();

                var (ok, err, warning, committed) = SettingsTransaction.TryCommit(_settings, _settingsStore, candidate =>
                {
                    var existing = candidate.Proxies.FirstOrDefault(p => p.Id == incoming.Id);
                    var nextPx = incoming.DeepClone();

                    if (clearPass || string.IsNullOrEmpty(nextPx.Username))
                    {
                        nextPx.Password = null;
                        nextPx.EncryptedPassword = null;
                    }
                    else if (!string.IsNullOrEmpty(newPass))
                    {
                        nextPx.Password = newPass;
                    }
                    else if (existing is not null)
                    {
                        nextPx.Password = existing.Password;
                        nextPx.EncryptedPassword = existing.EncryptedPassword;
                    }

                    if (existing is not null)
                    {
                        nextPx.LastLatencyMs = existing.LastLatencyMs;
                        int idx = candidate.Proxies.IndexOf(existing);
                        candidate.Proxies[idx] = nextPx;
                    }
                    else
                    {
                        candidate.Proxies.Add(nextPx);
                    }

                    if (string.IsNullOrWhiteSpace(candidate.DefaultProxyId))
                        candidate.DefaultProxyId = nextPx.Id;

                    return (true, null);
                });

                if (!ok)
                {
                    SendReply(reqId, new { ok = false, error = err, state = BuildFullState() });
                    break;
                }

                _storageWarning = warning;
                if (!string.IsNullOrEmpty(warning))
                    _engine.AddLog($"[Storage Warning] {warning}");
                _settings = committed;
                _engine.UpdateSettings(_settings);
                UpdateTrayState();
                SendReply(reqId, new { ok = true, error = (string?)null, warning, state = BuildFullState() });
                break;
            }

            case "analyzeDeleteProxy":
            {
                string pxId = msg.GetProperty("proxyId").GetString() ?? "";
                var impact = RoutingPolicyService.AnalyzeProxyDeletionImpact(_settings, pxId);
                SendReply(reqId, new { impact });
                break;
            }

            case "confirmDeleteProxy":
            {
                string pxId = msg.GetProperty("proxyId").GetString() ?? "";
                string stratRaw = msg.TryGetProperty("strategy", out var sp) ? (sp.GetString() ?? "") : "";
                string? replacementId = msg.TryGetProperty("replacementProxyId", out var rp) ? rp.GetString() : null;

                var strategy = Enum.TryParse<ProxyRemovalStrategy>(stratRaw, ignoreCase: true, out var parsedStrat)
                    ? parsedStrat
                    : ProxyRemovalStrategy.RebindToReplacement;

                var (ok, err, warning, committed) = SettingsTransaction.TryCommit(_settings, _settingsStore, candidate =>
                    RoutingPolicyService.RemoveProxy(candidate, pxId, strategy, replacementId));

                if (!ok)
                {
                    SendReply(reqId, new { ok = false, error = err, state = BuildFullState() });
                    break;
                }

                _storageWarning = warning;
                if (!string.IsNullOrEmpty(warning))
                    _engine.AddLog($"[Storage Warning] {warning}");
                _settings = committed;
                _engine.UpdateSettings(_settings);
                UpdateTrayState();
                SendReply(reqId, new { ok = true, error = (string?)null, warning, state = BuildFullState() });
                break;
            }

            case "testProxy":
            {
                var proxyJson = msg.GetProperty("proxy").GetRawText();
                var proxyCfg = JsonSerializer.Deserialize<ProxyServerConfig>(proxyJson, JsonOpts);
                if (proxyCfg is null)
                {
                    SendReply(reqId, new { ok = false, latencyMs = -1, message = "Invalid proxy config" });
                    break;
                }

                string? modalNewPass = msg.TryGetProperty("newPassword", out var np) ? np.GetString() : null;
                bool clearPass = msg.TryGetProperty("clearPassword", out var cp) && cp.GetBoolean();
                var existing = _settings.Proxies.FirstOrDefault(p => p.Id == proxyCfg.Id);

                if (clearPass || string.IsNullOrEmpty(proxyCfg.Username))
                    proxyCfg.Password = null;
                else if (!string.IsNullOrEmpty(modalNewPass))
                    proxyCfg.Password = modalNewPass;
                else if (existing is not null)
                    proxyCfg.Password = existing.Password;

                var (ok, ms, message) = await ProxyLatencyProber.ProbeAsync(proxyCfg);
                if (existing is not null)
                {
                    int newLatency = ok ? Math.Max(1, ms) : -1;
                    var (savedOk, _, warning, committed) = SettingsTransaction.TryCommit(_settings, _settingsStore, candidate =>
                    {
                        var target = candidate.Proxies.FirstOrDefault(p => p.Id == proxyCfg.Id);
                        if (target is not null) target.LastLatencyMs = newLatency;
                        return (true, null);
                    });
                    if (savedOk)
                    {
                        _settings = committed;
                        if (!string.IsNullOrEmpty(warning))
                            _engine.AddLog($"[Storage Warning] {warning}");
                    }
                }
                SendReply(reqId, new { ok, latencyMs = ok ? Math.Max(1, ms) : -1, message, state = BuildFullState() });
                break;
            }

            case "testAllProxies":
            {
                var probeSnapshots = _settings.Proxies.Select(p => p.DeepClone()).ToList();
                var results = new Dictionary<string, int>();
                var tasks = probeSnapshots.Select(async px =>
                {
                    var (ok, ms, _) = await ProxyLatencyProber.ProbeAsync(px);
                    lock (results) { results[px.Id] = ok ? Math.Max(1, ms) : -1; }
                });
                await Task.WhenAll(tasks);

                var (savedOk, _, warning, committed) = SettingsTransaction.TryCommit(_settings, _settingsStore, candidate =>
                {
                    foreach (var px in candidate.Proxies)
                    {
                        if (results.TryGetValue(px.Id, out int lat))
                            px.LastLatencyMs = lat;
                    }
                    return (true, null);
                });
                if (savedOk)
                {
                    _settings = committed;
                    if (!string.IsNullOrEmpty(warning))
                        _engine.AddLog($"[Storage Warning] {warning}");
                }

                SendReply(reqId, new { ok = true, state = BuildFullState() });
                break;
            }

            case "detectLocalProxies":
            {
                var found = await ProxyLatencyProber.DetectLocalProxiesAsync();
                SendReply(reqId, new { proxies = found });
                break;
            }

            case "discoverApps":
            {
                var apps = await Task.Run(() => _engine.ProcessTracker.DiscoverRunningApps());
                SendReply(reqId, new { apps });
                break;
            }

            case "pickExe":
            {
                using var ofd = new OpenFileDialog
                {
                    Title = _settings.Language == "en" ? "Select Application (.exe)" : "选择应用程序 (.exe)",
                    Filter = "Executable (*.exe)|*.exe|All Files (*.*)|*.*",
                    CheckFileExists = true
                };
                if (ofd.ShowDialog(this) == DialogResult.OK)
                {
                    string path = ofd.FileName;
                    string friendly = Path.GetFileNameWithoutExtension(path);
                    try
                    {
                        var vi = FileVersionInfo.GetVersionInfo(path);
                        if (!string.IsNullOrWhiteSpace(vi.FileDescription))
                            friendly = vi.FileDescription.Trim();
                    }
                    catch { }

                    SendReply(reqId, new
                    {
                        picked = true,
                        displayName = friendly,
                        processName = Path.GetFileName(path),
                        executablePath = path,
                        directoryPrefix = Path.GetDirectoryName(path),
                        iconDataUrl = _engine.ProcessTracker.GetIconDataUrl(path)
                    });
                }
                else
                {
                    SendReply(reqId, new { picked = false });
                }
                break;
            }

            case "clearConnections":
                _engine.ClearConnections();
                SendReply(reqId, new { ok = true });
                break;

            case "checkUpdate":
            {
                var res = await CheckAndNotifyUpdateAsync(manualTrigger: true);
                SendReply(reqId, new { update = res, state = BuildFullState() });
                break;
            }

            case "installUpdate":
            {
                if (_latestUpdate is null || !_latestUpdate.HasUpdate)
                {
                    SendReply(reqId, new { ok = false, error = "No pending update available." });
                    break;
                }

                try
                {
                    var defPx = RoutingPolicyService.ResolveProxy(_settings, null).Proxy;
                    SendReply("updateProgress", new { percent = 1, stage = "downloading" });
                    string verifiedPath = await UpdateService.DownloadAndVerifyUpdateAsync(
                        _latestUpdate,
                        defPx,
                        pct => SendReply("updateProgress", new { percent = pct, stage = pct >= 99 ? "verifying" : "downloading" }));

                    SendReply("updateProgress", new { percent = 100, stage = "launching" });
                    UpdateService.LaunchVerifiedUpdate(verifiedPath, _latestUpdate.IsInstalledEdition);
                    SendReply(reqId, new { ok = true });
                    await Task.Delay(250);
                    ExitApplication();
                }
                catch (Exception ex)
                {
                    _engine.AddLog($"[Update Error] {ex.Message}");
                    SendReply(reqId, new { ok = false, error = ex.Message });
                }
                break;
            }

            case "openExternalUrl":
            {
                string url = msg.TryGetProperty("url", out var up) ? (up.GetString() ?? "") : "";
                if (url.StartsWith("https://github.com/Zia6/subflow", StringComparison.OrdinalIgnoreCase) ||
                    url.StartsWith("https://zia6.github.io/subflow", StringComparison.OrdinalIgnoreCase))
                {
                    try { Process.Start(new ProcessStartInfo(url) { UseShellExecute = true }); } catch { }
                }
                SendReply(reqId, new { ok = true });
                break;
            }

            case "dragWindow":
                ReleaseCapture();
                SendMessage(Handle, 0xA1, 0x2, 0);
                break;

            case "resizeWindow":
            {
                int dir = msg.GetProperty("dir").GetInt32();
                if (dir >= 10 && dir <= 17 && WindowState == FormWindowState.Normal)
                {
                    ReleaseCapture();
                    SendMessage(Handle, 0xA1, dir, 0);
                }
                break;
            }

            case "minimizeWindow":
                WindowState = FormWindowState.Minimized;
                break;

            case "maxRestoreWindow":
                WindowState = WindowState == FormWindowState.Maximized ? FormWindowState.Normal : FormWindowState.Maximized;
                SendReply(reqId, new { maximized = WindowState == FormWindowState.Maximized });
                break;

            case "closeWindow":
                Hide();
                break;
        }
    }

    /// <summary>
    /// Projects application state for WebView2 while stripping all raw/encrypted credential secrets.
    /// </summary>
    private object BuildFullState() => new
    {
        appVersion = UpdateService.GetCurrentVersionString(),
        latestUpdate = _latestUpdate,
        isRunning = _engine.IsRunning,
        isAdmin = WinDivertEngine.IsAdministrator(),
        storageWarning = _storageWarning,
        unknownPidFlows = _engine.UnknownPidFlowCount,
        settings = new
        {
            _settings.SchemaVersion,
            _settings.Language,
            _settings.LocalRelayPort,
            _settings.SniffTlsSni,
            _settings.UseDnsFallbackForTarget,
            _settings.AutoStartEngine,
            _settings.AutoCheckUpdates,
            _settings.DefaultProxyId,
            _settings.ActiveProfileId,
            proxies = _settings.Proxies.Select(p => new
            {
                p.Id,
                p.Name,
                Protocol = p.Protocol.ToString(),
                p.Host,
                p.Port,
                p.Username,
                hasPassword = p.HasPassword,
                p.LastLatencyMs
            }).ToList(),
            profiles = _settings.Profiles
        },
        connections = _engine.GetRecentConnectionsSnapshot(),
        logs = _engine.GetRecentLogs()
    };

    private static AppSettings BuildDemoSettings(string lang = "en") => new()
    {
        Language = lang,
        LocalRelayPort = 34010,
        SniffTlsSni = true,
        AutoStartEngine = true,
        Proxies =
        [
            new ProxyServerConfig { Id = "px-clash", Name = "Clash Mixed", Protocol = ProxyProtocol.Http, Host = "127.0.0.1", Port = 7890, LastLatencyMs = 46 },
            new ProxyServerConfig { Id = "px-us", Name = "US Dev SOCKS5", Protocol = ProxyProtocol.Socks5, Host = "127.0.0.1", Port = 10808, LastLatencyMs = 134 },
            new ProxyServerConfig { Id = "px-corp", Name = "Corp Gateway", Protocol = ProxyProtocol.Http, Host = "10.12.0.10", Port = 8080, Username = "dev", Password = "redacted", LastLatencyMs = 18 }
        ],
        DefaultProxyId = "px-clash",
        ActiveProfileId = "prof-dev",
        Profiles =
        [
            new RoutingProfile
            {
                Id = "prof-dev",
                Name = "Workspace",
                DefaultProxyId = "px-clash",
                Rules =
                [
                    new AppRule { Id = "r1", DisplayName = "AI Coding IDE", MatchScope = RuleMatchScope.ExactPath, ProcessName = "Code.exe", ExecutablePath = @"C:\Program Files\IDE\Code.exe", Action = RuleAction.Proxy, ProxyId = "default", IncludeSpawned = true, Enabled = true },
                    new AppRule { Id = "r2", DisplayName = "Git & Node Toolchain", MatchScope = RuleMatchScope.ProcessName, ProcessName = "git.exe; node.exe", Action = RuleAction.Proxy, ProxyId = "px-us", IncludeSpawned = true, Enabled = true },
                    new AppRule { Id = "r3", DisplayName = "Internal DB Client", MatchScope = RuleMatchScope.ExactPath, ProcessName = "datagrip64.exe", ExecutablePath = @"C:\Program Files\JetBrains\datagrip64.exe", Action = RuleAction.Direct, ProxyId = "default", IncludeSpawned = false, Enabled = true },
                    new AppRule { Id = "r4", DisplayName = "Telemetry Updater", MatchScope = RuleMatchScope.ProcessName, ProcessName = "updater.exe", Action = RuleAction.Block, ProxyId = "default", IncludeSpawned = true, Enabled = true }
                ]
            }
        ]
    };

    private object BuildDemoFullState() => new
    {
        appVersion = UpdateService.GetCurrentVersionString(),
        latestUpdate = (UpdateCheckResult?)null,
        isRunning = true,
        isAdmin = true,
        storageWarning = (string?)null,
        unknownPidFlows = 0L,
        settings = new
        {
            _settings.SchemaVersion,
            _settings.Language,
            _settings.LocalRelayPort,
            _settings.SniffTlsSni,
            _settings.UseDnsFallbackForTarget,
            _settings.AutoStartEngine,
            _settings.AutoCheckUpdates,
            _settings.DefaultProxyId,
            _settings.ActiveProfileId,
            proxies = _settings.Proxies.Select(p => new
            {
                p.Id,
                p.Name,
                Protocol = p.Protocol.ToString(),
                p.Host,
                p.Port,
                p.Username,
                hasPassword = p.HasPassword,
                p.LastLatencyMs
            }).ToList(),
            profiles = _settings.Profiles
        },
        connections = BuildDemoConnections(),
        logs = new[] { "[11:40:02] Engine started (local relay :34010, default proxy: Clash Mixed)" }
    };

    private static object BuildDemoLivePayload() => new
    {
        isRunning = true,
        isAdmin = true,
        unknownPidFlows = 0L,
        connections = BuildDemoConnections(),
        logs = new[] { "[11:40:02] Engine started (local relay :34010, default proxy: Clash Mixed)" }
    };

    private static object[] BuildDemoConnections() =>
    [
        new { Id = 4, Time = "11:40:18", Pid = 18420, ProcessName = "language_server.exe", MatchedRule = "AI Coding IDE", ProxyName = "Clash Mixed", Host = "www.googleapis.com", DestinationIp = "2001:4860:4842:400::", DestinationPort = 443, IpVersion = "IPv6", Action = "Proxy", Sent = 6840L, Received = 48210L, LatencyMs = 47, Status = "Connected" },
        new { Id = 3, Time = "11:40:15", Pid = 9210, ProcessName = "node.exe", MatchedRule = "Git & Node Toolchain", ProxyName = "US Dev SOCKS5", Host = "registry.npmjs.org", DestinationIp = "104.16.29.34", DestinationPort = 443, IpVersion = "IPv4", Action = "Proxy", Sent = 2140L, Received = 194500L, LatencyMs = 135, Status = "Connected" },
        new { Id = 2, Time = "11:40:09", Pid = 14308, ProcessName = "git-remote-https.exe", MatchedRule = "Git & Node Toolchain", ProxyName = "US Dev SOCKS5", Host = "github.com", DestinationIp = "140.82.113.4", DestinationPort = 443, IpVersion = "IPv4", Action = "Proxy", Sent = 1520L, Received = 18400L, LatencyMs = 132, Status = "Closed" },
        new { Id = 1, Time = "11:40:05", Pid = 6012, ProcessName = "updater.exe", MatchedRule = "Telemetry Updater", ProxyName = (string?)null, Host = "telemetry.example.com", DestinationIp = "203.0.113.50", DestinationPort = 443, IpVersion = "IPv4", Action = "Block", Sent = 0L, Received = 0L, LatencyMs = 0, Status = "Blocked" }
    ];

    private void SendReply(string reqId, object payload)
    {
        if (IsDisposed || _webView.CoreWebView2 is null) return;
        string json = JsonSerializer.Serialize(new { reqId, data = payload }, JsonOpts);
        if (InvokeRequired)
            BeginInvoke(() => _webView.CoreWebView2?.PostWebMessageAsJson(json));
        else
            _webView.CoreWebView2.PostWebMessageAsJson(json);
    }

    private void RelaunchAsAdmin()
    {
        string? exe = Environment.ProcessPath;
        if (string.IsNullOrEmpty(exe)) return;

        try
        {
            var psi = new ProcessStartInfo
            {
                FileName = exe,
                Arguments = "--relaunch --autostart",
                UseShellExecute = true,
                Verb = "runas"
            };
            Process.Start(psi);
            ExitApplication();
        }
        catch (Exception ex)
        {
            _engine.AddLog($"Elevation cancelled or failed: {ex.Message}");
        }
    }

    private void ToggleEngineFromTray()
    {
        if (_engine.IsRunning)
        {
            _engine.Stop();
        }
        else
        {
            if (!WinDivertEngine.IsAdministrator())
            {
                RelaunchAsAdmin();
                return;
            }
            _engine.Start();
        }
        UpdateTrayState();
        SendReply("push", BuildFullState());
    }

    private void UpdateTrayState()
    {
        bool active = _engine.IsRunning;
        var defPx = RoutingPolicyService.ResolveProxy(_settings, null).Proxy;
        var newIcon = CreateDynamicIcon(active);
        Icon = newIcon;
        _trayIcon.Icon = newIcon;
        string pxDesc = defPx is not null ? $"{defPx.Host}:{defPx.Port}" : "No Proxy";
        _trayIcon.Text = active
            ? $"Subflow ({pxDesc} · Active)"
            : "Subflow (Paused · Direct)";
        _trayToggleItem.Text = active ? "Pause Engine / 暂停分流" : "Start Engine / 启动分流";
    }

    private void ShowMainWindow()
    {
        Show();
        if (WindowState == FormWindowState.Minimized)
            WindowState = FormWindowState.Normal;
        Activate();
    }

    private void OnFormClosing(object? sender, FormClosingEventArgs e)
    {
        if (!_allowExit && e.CloseReason == CloseReason.UserClosing)
        {
            e.Cancel = true;
            Hide();
            return;
        }

        _trayIcon.Visible = false;
        _shutdownEvent?.Dispose();
        _engine.Dispose();
    }

    private void ExitApplication()
    {
        _allowExit = true;
        _trayIcon.Visible = false;
        try { _shutdownEvent?.Dispose(); } catch { }
        _engine.Dispose();
        Application.Exit();
    }

    private static Icon CreateDynamicIcon(bool active)
    {
        using var bmp = new Bitmap(32, 32);
        using (var g = Graphics.FromImage(bmp))
        {
            g.SmoothingMode = SmoothingMode.AntiAlias;
            g.Clear(Color.Transparent);

            using var bgBrush = new LinearGradientBrush(
                new Rectangle(2, 2, 28, 28),
                Color.FromArgb(38, 38, 46),
                Color.FromArgb(20, 20, 25),
                90f);

            using var path = RoundedRect(new Rectangle(2, 2, 28, 28), 8);
            g.FillPath(bgBrush, path);
            using var borderSpec = new Pen(Color.FromArgb(75, 255, 255, 255), 1f);
            g.DrawPath(borderSpec, path);

            using var pen = new Pen(Color.FromArgb(244, 244, 245), 2.5f)
            {
                StartCap = LineCap.Round,
                EndCap = LineCap.Round,
                LineJoin = LineJoin.Round
            };
            using var sPath = new GraphicsPath();
            sPath.AddArc(10, 8, 11, 7, 270, -180);
            sPath.AddArc(11, 15, 11, 8, 270, 180);
            g.DrawPath(pen, sPath);

            if (active)
            {
                using var dotBrush = new SolidBrush(Color.FromArgb(16, 185, 129));
                using var dotBorder = new Pen(Color.FromArgb(16, 16, 19), 2f);
                g.FillEllipse(dotBrush, 21, 21, 9, 9);
                g.DrawEllipse(dotBorder, 21, 21, 9, 9);
            }
        }
        return Icon.FromHandle(bmp.GetHicon());
    }

    private static GraphicsPath RoundedRect(Rectangle bounds, int radius)
    {
        int d = radius * 2;
        var gp = new GraphicsPath();
        gp.AddArc(bounds.X, bounds.Y, d, d, 180, 90);
        gp.AddArc(bounds.Right - d, bounds.Y, d, d, 270, 90);
        gp.AddArc(bounds.Right - d, bounds.Bottom - d, d, d, 0, 90);
        gp.AddArc(bounds.X, bounds.Bottom - d, d, d, 90, 90);
        gp.CloseFigure();
        return gp;
    }
}
