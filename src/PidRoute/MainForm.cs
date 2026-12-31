using System.Diagnostics;
using System.Drawing.Drawing2D;
using System.Runtime.InteropServices;
using System.Text.Json;
using Microsoft.Web.WebView2.Core;
using Microsoft.Web.WebView2.WinForms;
using PidRoute.Core;
using PidRoute.Core.Diagnostics;
using PidRoute.Core.Driver;
using PidRoute.Core.Routing;
using PidRoute.Core.Storage;
using PidRoute.Core.Transport;
using PidRoute.Core.Updates;

namespace PidRoute;

public sealed partial class MainForm : Form
{
    private readonly WebView2 _webView;
    private readonly NotifyIcon _trayIcon;
    private readonly ToolStripMenuItem _trayToggleItem;
    private readonly ISettingsStore _settingsStore;
    private readonly WinDivertEngine _engine;
    private readonly EventWaitHandle? _shutdownEvent;
    private EventWaitHandle? _showEvent;
    private RegisteredWaitHandle? _showRegistration;
    private AppSettings _settings;
    private string? _storageWarning;
    private UpdateCheckResult? _latestUpdate;
    private readonly bool _forceAutoStart;
    private readonly bool _keepStopped;
    private readonly bool _startMinimized;
    private readonly string? _screenshotDir;
    private readonly bool _demoMode;
    private readonly string _demoLang;
    private Icon? _ownedAppIcon;
    private bool _initialPlacementApplied;
    private bool _allowExit;

    private static readonly JsonSerializerOptions JsonOpts = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase
    };

    private const int WS_MINIMIZEBOX = 0x00020000;
    private const int WS_SYSMENU = 0x00080000;
    private const int CS_DBLCLKS = 0x0008;
    private const uint MONITOR_DEFAULTTONEAREST = 2;
    private const int MDT_EFFECTIVE_DPI = 0;

    internal readonly record struct WindowLayout(Rectangle Bounds, Size MinimumSize);

    [StructLayout(LayoutKind.Sequential)]
    private struct NativePoint
    {
        public int X;
        public int Y;
    }

    [DllImport("dwmapi.dll")]
    private static extern int DwmSetWindowAttribute(IntPtr hwnd, int attr, ref int attrValue, int attrSize);

    [DllImport("user32.dll")]
    private static extern bool ReleaseCapture();

    [DllImport("user32.dll")]
    private static extern IntPtr SendMessage(IntPtr hWnd, int msg, int wParam, int lParam);

    [DllImport("user32.dll", SetLastError = true)]
    private static extern bool DestroyIcon(IntPtr hIcon);

    [DllImport("user32.dll")]
    private static extern IntPtr MonitorFromPoint(NativePoint pt, uint dwFlags);

    [DllImport("user32.dll")]
    private static extern uint GetDpiForSystem();

    [DllImport("shcore.dll")]
    private static extern int GetDpiForMonitor(IntPtr hmonitor, int dpiType, out uint dpiX, out uint dpiY);

    /// <summary>
    /// Restores <c>WS_MINIMIZEBOX | WS_SYSMENU</c> and <c>CS_DBLCLKS</c> on a borderless
    /// (<c>FormBorderStyle.None</c>) window without adding <c>WS_CAPTION</c>, enabling native
    /// Windows Taskbar icon click-to-minimize / restore animations while keeping a pure frameless client area.
    /// </summary>
    protected override CreateParams CreateParams
    {
        get
        {
            var cp = base.CreateParams;
            cp.Style |= WS_MINIMIZEBOX | WS_SYSMENU;
            cp.ClassStyle |= CS_DBLCLKS;
            return cp;
        }
    }

    public MainForm(
        bool forceAutoStart,
        bool startMinimized,
        string? screenshotDir = null,
        bool demoMode = false,
        string demoLang = "en",
        bool enableUpdateCheck = false,
        bool keepStopped = false)
    {
        _forceAutoStart = forceAutoStart;
        _keepStopped = keepStopped;
        _startMinimized = startMinimized;
        _screenshotDir = screenshotDir;
        _demoMode = demoMode;
        _demoLang = demoLang;
        // Demo screenshots and UI self-tests must not trigger a real settings migration.
        _settingsStore = demoMode
            ? new DemoSettingsStore(BuildDemoSettings(demoLang))
            : new JsonSettingsStore();

        if (demoMode)
        {
            _settings = _settingsStore.Load().Settings;
            _settings.EnsureValidStructure();
        }
        else
        {
            var loadRes = _settingsStore.Load();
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

        _engine = demoMode || screenshotDir is not null
            ? new WinDivertEngine(_settings, new AppLogger(Path.Combine(Path.GetTempPath(), "PidRoute_DemoLogs")))
            : new WinDivertEngine(_settings, AppLogger.Shared);
        if (!string.IsNullOrEmpty(_storageWarning))
            _engine.AddLog($"[Storage] {_storageWarning}");
        if (!demoMode)
            HydrateActiveProfileRuleIcons();

        Text = "PidRoute";
        FormBorderStyle = FormBorderStyle.None;
        // WebView2 natively scales its Chromium viewport per monitor under PerMonitorV2.
        // Disable WinForms AutoScaleMode.Dpi and CenterScreen so WinForms never centers a 300x300
        // default window via premature Handle creation or double-scales manual physical pixel bounds.
        AutoScaleMode = AutoScaleMode.None;
        StartPosition = FormStartPosition.Manual;
        bool initialDark = ResolveIsDarkTheme(_settings.Theme);
        var hostBg = initialDark ? Color.FromArgb(19, 19, 20) : Color.FromArgb(248, 250, 253);
        BackColor = hostBg;
        ForeColor = initialDark ? Color.White : Color.FromArgb(31, 31, 31);
        _ownedAppIcon = CreateDynamicIcon(active: false);
        Icon = _ownedAppIcon;
        ApplyInitialCursorScreenPlacement();
        if (_screenshotDir is not null)
        {
            ShowInTaskbar = false;
            Opacity = 0;
        }

        _webView = new WebView2
        {
            Dock = DockStyle.Fill,
            DefaultBackgroundColor = hostBg
        };
        Controls.Add(_webView);

        var menu = new ContextMenuStrip();
        _trayToggleItem = new ToolStripMenuItem("Start Engine / 启动分流", null, (_, _) => ToggleEngineFromTray());
        menu.Items.Add(_trayToggleItem);
        _trayProfiles.Text = _settings.Language == "en" ? "Switch profile" : "切换方案";
        _trayProfiles.DropDownOpening += (_, _) => RefreshTrayProfiles();
        _trayProfiles.DropDownItems.Add("…");
        menu.Items.Add(_trayProfiles);
        menu.Items.Add(new ToolStripSeparator());
        menu.Items.Add("Open PidRoute / 打开主界面", null, (_, _) => ShowMainWindow());
        menu.Items.Add("Check for Updates / 检查更新", null, async (_, _) =>
        {
            ShowMainWindow();
            if (_webView.CoreWebView2 is { } core && ClientPage.IsDocument(core.Source))
                await core.ExecuteScriptAsync("void triggerManualUpdateCheck();");
        });
        menu.Items.Add("Quit / 彻底退出", null, (_, _) => ExitApplication());

        _trayIcon = new NotifyIcon
        {
            Text = "PidRoute",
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
        if (_screenshotDir is null && _showEvent is null)
        {
            try
            {
                _showEvent = SingleInstance.CreateShowEvent(Program.ShowEventName);
                _showRegistration = ThreadPool.RegisterWaitForSingleObject(_showEvent, (_, _) =>
                {
                    if (IsDisposed || !IsHandleCreated) return;
                    try { BeginInvoke(() => { if (!_allowExit && !IsDisposed) ShowMainWindow(); }); }
                    catch (InvalidOperationException) { /* Window disposed during handoff. */ }
                }, null, Timeout.Infinite, executeOnlyOnce: false);
            }
            catch (Exception ex) when (ex is UnauthorizedAccessException or IOException or WaitHandleCannotBeOpenedException)
            {
                _showEvent?.Dispose();
                _showEvent = null;
            }
        }
        ApplyWindowThemeChrome(Handle, ResolveIsDarkTheme(_settings.Theme));

        var work = _screenshotDir is not null
            ? new Rectangle(0, 0, 1440, 920)
            : Screen.FromHandle(Handle).WorkingArea;
        int dpi = DeviceDpi > 0 ? DeviceDpi : QueryPointDpi(new Point(work.Left + work.Width / 2, work.Top + work.Height / 2));
        var layout = CalculateCenteredLayout(work, dpi);

        if (!_initialPlacementApplied)
        {
            MinimumSize = Size.Empty;
            Bounds = layout.Bounds;
            MinimumSize = layout.MinimumSize;
            _initialPlacementApplied = true;
        }
        else if (WindowState == FormWindowState.Normal)
        {
            var safeBounds = ClampOrRecenterBounds(Bounds, work, layout.MinimumSize, layout.Bounds.Size);
            MinimumSize = Size.Empty;
            Bounds = safeBounds;
            MinimumSize = layout.MinimumSize;
        }
    }

    protected override void OnDpiChanged(DpiChangedEventArgs e)
    {
        base.OnDpiChanged(e);
        var work = Screen.FromRectangle(e.SuggestedRectangle).WorkingArea;
        var layout = CalculateCenteredLayout(work, e.DeviceDpiNew);
        var nextBounds = ClampOrRecenterBounds(e.SuggestedRectangle, work, layout.MinimumSize, layout.Bounds.Size);

        MinimumSize = Size.Empty;
        Bounds = nextBounds;
        MinimumSize = layout.MinimumSize;
        e.Cancel = true;
    }

    /// <summary>
    /// Computes initial window bounds on the active monitor containing the mouse cursor
    /// WITHOUT touching <see cref="Control.Handle"/> (unlike <c>Screen.FromControl(this)</c>,
    /// which prematurely creates the HWND while <c>Size</c> is still WinForms' 300x300 default).
    /// </summary>
    private void ApplyInitialCursorScreenPlacement()
    {
        Point cursorPt;
        try { cursorPt = Cursor.Position; }
        catch { cursorPt = Point.Empty; }

        var screen = Screen.FromPoint(cursorPt) ?? Screen.PrimaryScreen;
        var work = _screenshotDir is not null
            ? new Rectangle(0, 0, 1440, 920)
            : (screen?.WorkingArea ?? new Rectangle(0, 0, 1920, 1040));
        int dpi = QueryPointDpi(cursorPt);
        var layout = CalculateCenteredLayout(work, dpi);

        MinimumSize = Size.Empty;
        Bounds = layout.Bounds;
        MinimumSize = layout.MinimumSize;
    }

    private static int QueryPointDpi(Point pt)
    {
        try
        {
            IntPtr hMon = MonitorFromPoint(new NativePoint { X = pt.X, Y = pt.Y }, MONITOR_DEFAULTTONEAREST);
            if (hMon != IntPtr.Zero && GetDpiForMonitor(hMon, MDT_EFFECTIVE_DPI, out uint dpiX, out _) == 0 && dpiX > 0)
                return (int)dpiX;
        }
        catch { }

        try
        {
            uint sysDpi = GetDpiForSystem();
            if (sysDpi > 0) return (int)sysDpi;
        }
        catch { }

        return 96;
    }

    /// <summary>
    /// Pure deterministic physical-pixel layout calculator for both High-DPI laptops (125%–225%)
    /// and large desktop displays. Caps window footprint at 84% of <paramref name="work"/> so
    /// 1080p/2.5K high-scaling laptops always keep comfortable desktop breathing room on all four sides,
    /// and centers <see cref="WindowLayout.Bounds"/> symmetrically inside <paramref name="work"/>.
    /// </summary>
    internal static WindowLayout CalculateCenteredLayout(Rectangle work, int dpi)
    {
        double scale = (dpi > 0 ? dpi : 96) / 96.0;
        int safeWorkW = Math.Max(320, work.Width);
        int safeWorkH = Math.Max(240, work.Height);

        int maxMinW = Math.Max(320, (int)Math.Round(safeWorkW * 0.76));
        int maxMinH = Math.Max(240, (int)Math.Round(safeWorkH * 0.76));
        int minW = Math.Clamp((int)Math.Round(880 * scale), Math.Min(640, maxMinW), maxMinW);
        int minH = Math.Clamp((int)Math.Round(560 * scale), Math.Min(440, maxMinH), maxMinH);

        int maxTargetW = Math.Max(minW, (int)Math.Round(safeWorkW * 0.84));
        int maxTargetH = Math.Max(minH, (int)Math.Round(safeWorkH * 0.84));
        int width = Math.Clamp((int)Math.Round(1140 * scale), minW, maxTargetW);
        int height = Math.Clamp((int)Math.Round(740 * scale), minH, maxTargetH);

        int x = work.Left + (safeWorkW - width) / 2;
        int y = work.Top + (safeWorkH - height) / 2;

        return new WindowLayout(new Rectangle(x, y, width, height), new Size(minW, minH));
    }

    /// <summary>
    /// Ensures an existing window rectangle fits and remains reachable within <paramref name="work"/>
    /// (e.g., after unplugging an external 4K monitor and restoring PidRoute on a laptop display).
    /// </summary>
    internal static Rectangle ClampOrRecenterBounds(Rectangle current, Rectangle work, Size minSize, Size defaultTargetSize)
    {
        int safeWorkW = Math.Max(320, work.Width);
        int safeWorkH = Math.Max(240, work.Height);

        bool oversizedForScreen = current.Width > safeWorkW || current.Height > safeWorkH;
        var intersection = Rectangle.Intersect(current, work);
        long currentArea = Math.Max(1L, (long)current.Width * current.Height);
        long visibleArea = intersection.IsEmpty ? 0L : (long)intersection.Width * intersection.Height;
        bool mostlyOffScreen = visibleArea * 100L < currentArea * 45L;

        if (oversizedForScreen || mostlyOffScreen)
        {
            int w = Math.Clamp(defaultTargetSize.Width, minSize.Width, safeWorkW);
            int h = Math.Clamp(defaultTargetSize.Height, minSize.Height, safeWorkH);
            int cx = work.Left + (safeWorkW - w) / 2;
            int cy = work.Top + (safeWorkH - h) / 2;
            return new Rectangle(cx, cy, w, h);
        }

        int clampedW = Math.Clamp(current.Width, minSize.Width, safeWorkW);
        int clampedH = Math.Clamp(current.Height, minSize.Height, safeWorkH);
        int clampedX = Math.Clamp(current.Left, work.Left, work.Left + safeWorkW - clampedW);
        int clampedY = Math.Clamp(current.Top, work.Top, work.Top + safeWorkH - clampedH);
        return new Rectangle(clampedX, clampedY, clampedW, clampedH);
    }

    private static bool ResolveIsDarkTheme(string? theme)
    {
        if (string.Equals(theme, "dark", StringComparison.OrdinalIgnoreCase))
            return true;
        if (string.Equals(theme, "system", StringComparison.OrdinalIgnoreCase))
        {
            try
            {
                using var key = Microsoft.Win32.Registry.CurrentUser.OpenSubKey(
                    @"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize");
                if (key?.GetValue("AppsUseLightTheme") is int lightVal)
                    return lightVal == 0;
            }
            catch { }
        }
        return false;
    }

    private void SyncHostWindowTheme(bool isDark)
    {
        var bg = isDark ? Color.FromArgb(19, 19, 20) : Color.FromArgb(248, 250, 253);
        BackColor = bg;
        ForeColor = isDark ? Color.White : Color.FromArgb(31, 31, 31);
        try { _webView.DefaultBackgroundColor = bg; } catch { }
        if (IsHandleCreated)
            ApplyWindowThemeChrome(Handle, isDark);
    }

    private static void ApplyWindowThemeChrome(IntPtr hwnd, bool isDark)
    {
        try
        {
            int dark = isDark ? 1 : 0;
            DwmSetWindowAttribute(hwnd, 20, ref dark, sizeof(int));
            int cornerPref = 2;
            DwmSetWindowAttribute(hwnd, 33, ref cornerPref, sizeof(int));
            int borderColor = isDark ? 0x002C2A28 : 0x00EAE2DC;
            DwmSetWindowAttribute(hwnd, 34, ref borderColor, sizeof(int));
            int backdrop = 2;
            DwmSetWindowAttribute(hwnd, 38, ref backdrop, sizeof(int));
        }
        catch { }
    }

    private void HydrateActiveProfileRuleIcons()
    {
        foreach (var rule in _settings.ActiveRules)
        {
            if (string.IsNullOrEmpty(rule.IconDataUrl))
            {
                rule.IconDataUrl = _engine.ProcessTracker.ResolveProgramIconDataUrl(
                    rule.ExecutablePath, rule.DirectoryPrefix, rule.ProcessName);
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
            "PidRoute", profileSlot);
        var env = await CoreWebView2Environment.CreateAsync(null, userDataFolder);
        await _webView.EnsureCoreWebView2Async(env);

        _webView.CoreWebView2.Settings.AreDefaultContextMenusEnabled = false;
        var core = _webView.CoreWebView2;
        core.Settings.AreDevToolsEnabled = false;
        core.Settings.IsStatusBarEnabled = false;
        core.Settings.AreHostObjectsAllowed = false;
        core.Settings.AreDefaultScriptDialogsEnabled = false;
        core.NavigationStarting += (_, ev) => ev.Cancel = !ClientPage.IsDocument(ev.Uri);
        core.FrameNavigationStarting += (_, ev) => ev.Cancel = true;
        core.NewWindowRequested += (_, ev) => ev.Handled = true;
        core.PermissionRequested += (_, ev) => ev.State = CoreWebView2PermissionState.Deny;
        core.AddWebResourceRequestedFilter("*", CoreWebView2WebResourceContext.All);
        core.WebResourceRequested += (_, ev) =>
        {
            bool page = ClientPage.IsDocument(ev.Request.Uri) && ev.Request.Method == "GET" &&
                ev.ResourceContext == CoreWebView2WebResourceContext.Document;
            ev.Response = page
                ? env.CreateWebResourceResponse(ClientPage.Open(), 200, "OK", ClientPage.Headers)
                : env.CreateWebResourceResponse(null, 404, "Not found", "Cache-Control: no-store");
        };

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
                    foreach (var (tab, baseName) in new[] { ("rules", "rules"), ("proxies", "proxies"), ("live", "activity"), ("traffic", "traffic") })
                    {
                        await _webView.CoreWebView2.ExecuteScriptAsync($"switchTab('{tab}')");
                        await Task.Delay(220);
                        await using var fs = File.Create(Path.Combine(_screenshotDir, $"{baseName}{suffix}.png"));
                        await _webView.CoreWebView2.CapturePreviewAsync(CoreWebView2CapturePreviewImageFormat.Png, fs);
                    }

                    await _webView.CoreWebView2.ExecuteScriptAsync("switchTab('rules'); openDiscoverModal();");
                    await Task.Delay(260);
                    await using (var discFs = File.Create(Path.Combine(_screenshotDir, $"discover{suffix}.png")))
                    {
                        await _webView.CoreWebView2.CapturePreviewAsync(CoreWebView2CapturePreviewImageFormat.Png, discFs);
                    }
                    await _webView.CoreWebView2.ExecuteScriptAsync("closeModal('discoverModal');");
                    await Task.Delay(120);

                    await _webView.CoreWebView2.ExecuteScriptAsync("switchTab('rules'); toggleRuleTree('r1', true);");
                    await Task.Delay(240);
                    await using (var treeFs = File.Create(Path.Combine(_screenshotDir, $"process_tree{suffix}.png")))
                    {
                        await _webView.CoreWebView2.CapturePreviewAsync(CoreWebView2CapturePreviewImageFormat.Png, treeFs);
                    }

                    await _webView.CoreWebView2.ExecuteScriptAsync("openUpdateModal();");
                    await Task.Delay(260);
                    await using (var updFs = File.Create(Path.Combine(_screenshotDir, $"update_modal{suffix}.png")))
                    {
                        await _webView.CoreWebView2.CapturePreviewAsync(CoreWebView2CapturePreviewImageFormat.Png, updFs);
                    }

                    await _webView.CoreWebView2.ExecuteScriptAsync("closeModal('updateModal'); setThemePreference('dark');");
                    await Task.Delay(240);
                    await using (var darkFs = File.Create(Path.Combine(_screenshotDir, $"process_tree_dark{suffix}.png")))
                    {
                        await _webView.CoreWebView2.CapturePreviewAsync(CoreWebView2CapturePreviewImageFormat.Png, darkFs);
                    }
                }
                finally
                {
                    ExitApplication();
                }
            };
        }
        _webView.CoreWebView2.Navigate(ClientPage.Url);

        if (_screenshotDir is null && !_keepStopped && _settings.Proxies.Count > 0 &&
            WinDivertEngine.IsAdministrator() && (_forceAutoStart || _settings.AutoStartEngine))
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
            await Task.Delay(3000);
            if (!IsDisposed && !_allowExit && _settings.AutoCheckUpdates && _latestUpdate is null)
                await CheckAndNotifyUpdateAsync(manualTrigger: false);
        }
    }

    private async void OnWebMessageReceived(object? sender, CoreWebView2WebMessageReceivedEventArgs e)
    {
        try
        {
            if (!ClientPage.IsDocument(e.Source) || !ClientPage.IsDocument(_webView.CoreWebView2?.Source)) return;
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
                if (_screenshotDir is null)
                    AppLogger.Shared.Info($"Desktop ready (PID={Environment.ProcessId}, Routing={_engine.IsRunning})");
                SendReply(reqId, _demoMode ? BuildDemoFullState() : BuildFullState());
                break;

            case "pollLive":
                if (_demoMode)
                {
                    SendReply(reqId, BuildDemoLivePayload());
                    break;
                }
                {
                    var ruleTrees = await Task.Run(() => _engine.GetRuleTreesSnapshot());
                    SendReply(reqId, new
                    {
                        isRunning = _engine.IsRunning,
                        isAdmin = WinDivertEngine.IsAdministrator(),
                        unknownPidFlows = _engine.UnknownPidFlowCount,
                        udpError = _engine.UdpError,
                        ruleTrees,
                        connections = _engine.GetRecentConnectionsSnapshot(),
                        logs = _engine.GetRecentLogs()
                    });
                    break;
                }

            case "refreshRuleTrees":
                if (_demoMode)
                {
                    SendReply(reqId, new { ruleTrees = BuildDemoRuleTrees() });
                    break;
                }
                {
                    var ruleTrees = await Task.Run(() => _engine.GetRuleTreesSnapshot(forceRefresh: true));
                    SendReply(reqId, new { ruleTrees });
                    break;
                }

            case "previewChildDirect":
            case "exemptSubprocess":
            {
                string procName = msg.TryGetProperty("processName", out var pn) ? (pn.GetString()?.Trim() ?? "") : "";
                string exePath = msg.TryGetProperty("executablePath", out var ep) ? (ep.GetString()?.Trim() ?? "") : "";
                if (string.IsNullOrEmpty(procName) && string.IsNullOrEmpty(exePath))
                {
                    string error = _settings.Language == "en" ? "No program name or path was found." : "找不到程序名称或路径。";
                    SendReply(reqId, new { ok = false, error });
                    break;
                }

                if (string.IsNullOrEmpty(procName) && !string.IsNullOrEmpty(exePath))
                    procName = Path.GetFileName(exePath);

                string? requested = msg.TryGetProperty("launcher", out var launchedBy) ? launchedBy.GetString() : null;
                if (!LauncherCondition.TryNormalize(requested, out var launcher))
                {
                    SendReply(reqId, new { ok = false, error = _settings.Language == "en"
                        ? "Cannot identify the launcher." : "无法识别启动来源。" });
                    break;
                }
                var profile = _settings.GetActiveProfile();
                var plan = ChildDirectPlan.Describe(profile, exePath, procName, launcher);
                if (cmd == "previewChildDirect")
                {
                    var all = launcher is null ? plan : ChildDirectPlan.Describe(profile, exePath, procName);
                    SendReply(reqId, new { ok = true, preview = all, limitedPreview = launcher is null ? null : plan });
                    break;
                }

                // Recompute from live settings before applying the change the user reviewed.
                if (!msg.TryGetProperty("preview", out var preview) ||
                    preview.Deserialize<ChildDirectPlan>(JsonOpts) != plan)
                {
                    string message = _settings.Language == "en"
                        ? "The profile or rule has changed. Review the new settings and try again."
                        : "配置方案或规则已变更，请重新确认直连范围。";
                    SendReply(reqId, new { ok = false, error = message, state = BuildFullState() });
                    break;
                }

                string friendly = Path.GetFileNameWithoutExtension(procName);
                if (!string.IsNullOrEmpty(exePath) && File.Exists(exePath))
                {
                    try
                    {
                        var vi = FileVersionInfo.GetVersionInfo(exePath);
                        if (!string.IsNullOrWhiteSpace(vi.FileDescription))
                            friendly = vi.FileDescription.Trim();
                    }
                    catch { }
                }

                string? iconUrl = !string.IsNullOrEmpty(exePath)
                    ? _engine.ProcessTracker.GetIconDataUrl(exePath)
                    : null;

                var draft = profile.DeepClone();
                var rule = plan.ApplyTo(draft, procName, friendly, iconUrl);
                string name = string.IsNullOrWhiteSpace(rule.DisplayName) ? procName : rule.DisplayName;
                CommitActiveProfileRules(reqId, _settings.Revision, profile.Id, draft.Rules, name);
                break;
            }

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
                if (!TryRelaunchAsAdmin())
                    SendReply(reqId, new { ok = false });
                break;

            case "switchProfile":
            case "exportProfile":
            case "pickProfile":
            case "importProfile":
                HandleProfileRequest(reqId, cmd, msg);
                break;

            case "saveRules":
                HandleSaveRules(reqId, msg);
                break;

            case "saveSettings":
            {
                if (msg.TryGetProperty("expectedProfileId", out var profileId) &&
                    profileId.GetString() != _settings.ActiveProfileId)
                {
                    SendReply(reqId, new { ok = false, changed = true, state = BuildFullState() });
                    break;
                }
                if (msg.TryGetProperty("expectedRevision", out var revision) &&
                    (revision.ValueKind != JsonValueKind.String || !revision.TryGetGuid(out var expected) ||
                     expected != _settings.Revision))
                {
                    SendReply(reqId, new { ok = false, changed = true, state = BuildFullState() });
                    break;
                }
                var settingsJson = msg.GetProperty("settings").GetRawText();
                var parsed = JsonSerializer.Deserialize<AppSettings>(settingsJson, JsonOpts);
                if (parsed is null)
                {
                    SendReply(reqId, new { ok = false, error = "Failed to deserialize settings payload.", state = BuildFullState() });
                    break;
                }

                // The browser cannot bring back secrets or stale latency values.
                // Only an unchanged local endpoint/account can reuse its credential.
                var known = _settings.Proxies.ToDictionary(p => p.Id);
                string? invalidProxy = null;
                foreach (var px in parsed.Proxies)
                {
                    known.TryGetValue(px.Id, out var stored);
                    if (!ProxyDraft.TryPrepare(px, stored, null, false, _settings.Language, out invalidProxy))
                        break;
                }
                if (invalidProxy is not null)
                {
                    SendReply(reqId, new { ok = false, error = invalidProxy, state = BuildFullState() });
                    break;
                }

                try { parsed.EnsureValidStructure(); }
                catch (RuleFieldFormatException error)
                {
                    SendReply(reqId, new
                    {
                        ok = false, invalidField = error.Field, invalidValue = error.InvalidValue,
                        error = error.Message, state = BuildFullState()
                    });
                    break;
                }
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
                SyncHostWindowTheme(ResolveIsDarkTheme(_settings.Theme));
                HydrateActiveProfileRuleIcons();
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
                    if (!string.IsNullOrWhiteSpace(nextPx.BackupProxyId) &&
                        RoutingPolicyService.ResolveBackup(candidate, nextPx) is null)
                    {
                        return (false, _settings.Language == "en"
                            ? "Choose another available proxy for backup."
                            : "请从现有节点中选择另一个备用节点。");
                    }
                    if (candidate.Proxies.Any(p => p.BackupProxyId == nextPx.Id && !p.Protocol.MayUseBackup(nextPx.Protocol)))
                        return (false, _settings.Language == "en"
                            ? "This proxy backs up a TLS proxy. Choose a different backup before turning off TLS."
                            : "这个节点是加密节点的备用节点。请先更换备用节点，再关闭 TLS。");

                    if (!ProxyDraft.TryPrepare(nextPx, existing, newPass, clearPass, _settings.Language, out var error))
                        return (false, error);

                    if (existing is not null)
                    {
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

            case "testUdpProxy":
            case "testProxy":
                await TestProxyAsync(reqId, msg, cmd == "testUdpProxy");
                break;

            case "testAllProxies":
                await TestAllProxiesAsync(reqId);
                break;

            case "detectLocalProxies":
            {
                var found = await ProxyLatencyProber.DetectLocalProxiesAsync();
                SendReply(reqId, new { proxies = found });
                break;
            }

            case "discoverApps":
            {
                if (_demoMode)
                {
                    SendReply(reqId, new { apps = BuildDemoDiscoveredApps() });
                    break;
                }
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

            case "getTraffic":
            case "clearTraffic":
                ReplyWithTraffic(reqId, msg, cmd == "clearTraffic");
                break;

            case "clearConnections":
                _engine.ClearConnections();
                SendReply(reqId, new { ok = true });
                break;

            case "openLogFolder":
            {
                try
                {
                    Directory.CreateDirectory(AppLogger.Shared.LogDirectory);
                    string logFile = AppLogger.Shared.ActiveLogFilePath;
                    if (File.Exists(logFile))
                    {
                        Process.Start(new ProcessStartInfo("explorer.exe", $"/select,\"{logFile}\"") { UseShellExecute = true });
                    }
                    else
                    {
                        Process.Start(new ProcessStartInfo("explorer.exe", $"\"{AppLogger.Shared.LogDirectory}\"") { UseShellExecute = true });
                    }
                    SendReply(reqId, new { ok = true, path = AppLogger.Shared.ActiveLogFilePath });
                }
                catch (Exception ex)
                {
                    SendReply(reqId, new { ok = false, error = ex.Message });
                }
                break;
            }

            case "exportDiagnostics":
            {
                try
                {
                    string report = AppLogger.Shared.ExportDiagnosticBundle(
                        UpdateService.GetCurrentVersionString(),
                        WinDivertEngine.IsAdministrator(),
                        _engine.IsRunning);
                    Clipboard.SetText(report);
                    SendReply(reqId, new { ok = true });
                }
                catch (Exception ex)
                {
                    SendReply(reqId, new { ok = false, error = ex.Message });
                }
                break;
            }

            case "checkUpdate":
            {
                var res = await CheckAndNotifyUpdateAsync(manualTrigger: true);
                SendReply(reqId, new { update = res, state = BuildFullState() });
                break;
            }

            case "downloadUpdate":
            case "installUpdate":
                await TransferUpdateAsync(reqId, msg, install: cmd == "installUpdate");
                break;

            case "openExternalUrl":
            {
                string url = msg.TryGetProperty("url", out var up) ? (up.GetString() ?? "") : "";
                if (ClientPage.CanOpenLink(url))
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

            case "syncWindowTheme":
            {
                bool dark = msg.TryGetProperty("dark", out var dp) && dp.GetBoolean();
                SyncHostWindowTheme(dark);
                if (!string.IsNullOrEmpty(reqId))
                    SendReply(reqId, new { ok = true });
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

    private void HandleSaveRules(string requestId, JsonElement message)
    {
        if (!message.TryGetProperty("revision", out var revision) ||
            revision.ValueKind != JsonValueKind.String || !revision.TryGetGuid(out var expected) ||
            !message.TryGetProperty("profileId", out var id) || id.ValueKind != JsonValueKind.String ||
            (_screenshotDir is not null && !_demoMode))
        {
            SendReply(requestId, new { ok = false, changed = true, state = _demoMode ? BuildDemoFullState() : BuildFullState() });
            return;
        }

        List<AppRule> proposed;
        try
        {
            if (!message.TryGetProperty("rules", out var rules) || rules.ValueKind != JsonValueKind.Array ||
                rules.Deserialize<List<AppRule>>(JsonOpts) is not { } parsedRules ||
                parsedRules.Any(r => r is null || !Enum.IsDefined(r.Action) || !Enum.IsDefined(r.Transport) ||
                    (r.MatchScope is { } scope && !Enum.IsDefined(scope))))
                throw new JsonException();
            proposed = parsedRules;
        }
        catch (Exception ex) when (ex is JsonException or InvalidDataException or ArgumentException)
        {
            SendReply(requestId, new { ok = false, invalidDraft = true });
            return;
        }

        CommitActiveProfileRules(requestId, expected, id.GetString(), proposed);
    }

    private void CommitActiveProfileRules(string requestId, Guid expectedRevision, string? profileId,
        List<AppRule> proposed, string? ruleName = null)
    {
        if (expectedRevision != _settings.Revision || string.IsNullOrEmpty(profileId) || profileId != _settings.ActiveProfileId)
        {
            SendReply(requestId, new { ok = false, changed = true, state = _demoMode ? BuildDemoFullState() : BuildFullState() });
            return;
        }

        try
        {
            var candidate = _settings.DeepClone();
            foreach (var r in proposed)
            {
                _ = r.Destinations;
                _ = r.Domains;
                if (!LauncherCondition.TryNormalize(r.Launcher, out var cleanLauncher))
                    throw new RuleFieldFormatException("launcher", r.Launcher ?? "");
                r.Launcher = cleanLauncher;
            }
            candidate.GetActiveProfile().Rules = proposed.Select(r => r.DeepClone()).ToList();
            candidate.EnsureValidStructure();

            var saveRes = _settingsStore.Save(candidate);
            if (!saveRes.Ok)
            {
                SendReply(requestId, new { ok = false, error = saveRes.ErrorMessage, state = _demoMode ? BuildDemoFullState() : BuildFullState() });
                return;
            }

            if (_demoMode)
            {
                _settings = candidate;
            }
            else
            {
                _storageWarning = saveRes.BackupWarning;
                if (!string.IsNullOrEmpty(saveRes.BackupWarning))
                    _engine.AddLog($"[Storage Warning] {saveRes.BackupWarning}");
                _settings = candidate;
                HydrateActiveProfileRuleIcons();
                _engine.UpdateSettings(_settings);
                UpdateTrayState();
            }

            SendReply(requestId, new
            {
                ok = true, warning = saveRes.BackupWarning, ruleName,
                state = _demoMode ? BuildDemoFullState() : BuildFullState()
            });
        }
        catch (RuleFieldFormatException error)
        {
            SendReply(requestId, new { ok = false, invalidField = error.Field, invalidValue = error.InvalidValue });
        }
        catch (Exception ex) when (ex is JsonException or InvalidDataException or ArgumentException)
        {
            SendReply(requestId, new { ok = false, invalidDraft = true });
        }
    }

    private object BuildFullState() => new
    {
        appVersion = UpdateService.GetCurrentVersionString(),
        _settings.Revision,
        logFilePath = AppLogger.Shared.ActiveLogFilePath,
        latestUpdate = _latestUpdate,
        isRunning = _engine.IsRunning,
        isAdmin = WinDivertEngine.IsAdministrator(),
        storageWarning = _storageWarning,
        udpError = _engine.UdpError,
        unknownPidFlows = _engine.UnknownPidFlowCount,
        settings = new
        {
            _settings.SchemaVersion,
            _settings.Language,
            _settings.Theme,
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
                p.BackupProxyId,
                p.LastLatencyMs,
                p.LastProbe
            }).ToList(),
            profiles = _settings.Profiles
        },
        ruleTrees = _engine.GetRuleTreesSnapshot(),
        connections = _engine.GetRecentConnectionsSnapshot(),
        logs = _engine.GetRecentLogs()
    };

    private static string DemoSvgIcon(string bgHex, string fgPathMarkup)
    {
        string svg = $"<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 48 48'><rect width='48' height='48' rx='12' fill='{bgHex}'/>{fgPathMarkup}</svg>";
        return "data:image/svg+xml;base64," + Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes(svg));
    }

    private static List<DiscoveredApp> BuildDemoDiscoveredApps() =>
    [
        new DiscoveredApp { DisplayName = "AI Coding IDE", ProcessName = "Code.exe", ExecutablePath = @"C:\Program Files\IDE\Code.exe", ProcessCount = 5, HasWindow = true, IconDataUrl = DemoSvgIcon("#0B57D0", "<path d='M19 16l-7 8 7 8M29 16l7 8-7 8' fill='none' stroke='#fff' stroke-width='3.2' stroke-linecap='round' stroke-linejoin='round'/>") },
        new DiscoveredApp { DisplayName = "Windows Terminal", ProcessName = "WindowsTerminal.exe", ExecutablePath = @"C:\Program Files\WindowsApps\Terminal\WindowsTerminal.exe", ProcessCount = 2, HasWindow = true, IconDataUrl = DemoSvgIcon("#1E293B", "<path d='M14 18l6 6-6 6M24 30h10' fill='none' stroke='#93C5FD' stroke-width='3.2' stroke-linecap='round' stroke-linejoin='round'/>") },
        new DiscoveredApp { DisplayName = "Postman API Client", ProcessName = "Postman.exe", ExecutablePath = @"C:\Users\dev\AppData\Local\Postman\Postman.exe", ProcessCount = 4, HasWindow = true, IconDataUrl = DemoSvgIcon("#EA580C", "<circle cx='24' cy='24' r='10' fill='none' stroke='#fff' stroke-width='3.2'/><path d='M20 28l8-8' stroke='#fff' stroke-width='3.2' stroke-linecap='round'/>") },
        new DiscoveredApp { DisplayName = "Docker Desktop", ProcessName = "Docker Desktop.exe", ExecutablePath = @"C:\Program Files\Docker\Docker\Docker Desktop.exe", ProcessCount = 3, HasWindow = true, IconDataUrl = DemoSvgIcon("#0284C7", "<rect x='13' y='21' width='22' height='10' rx='4' fill='#fff'/><rect x='16' y='15' width='5' height='5' rx='1' fill='#BAE6FD'/><rect x='23' y='15' width='5' height='5' rx='1' fill='#BAE6FD'/>") },
        new DiscoveredApp { DisplayName = "Internal DB Client", ProcessName = "datagrip64.exe", ExecutablePath = @"C:\Program Files\JetBrains\datagrip64.exe", ProcessCount = 1, HasWindow = true, IconDataUrl = DemoSvgIcon("#4F46E5", "<ellipse cx='24' cy='16' rx='10' ry='4.5' fill='none' stroke='#fff' stroke-width='3'/><path d='M14 16v16c0 2.5 4.5 4.5 10 4.5s10-2 10-4.5V16' fill='none' stroke='#fff' stroke-width='3'/>") },
        new DiscoveredApp { DisplayName = "Node.js Runtime", ProcessName = "node.exe", ExecutablePath = @"C:\Program Files\nodejs\node.exe", ProcessCount = 2, HasWindow = false, IconDataUrl = DemoSvgIcon("#059669", "<polygon points='24,12 34,18 34,30 24,36 14,30 14,18' fill='none' stroke='#fff' stroke-width='3' stroke-linejoin='round'/>") },
        new DiscoveredApp { DisplayName = "Python Interpreter", ProcessName = "python.exe", ExecutablePath = @"C:\Python312\python.exe", ProcessCount = 1, HasWindow = false, IconDataUrl = DemoSvgIcon("#2563EB", "<circle cx='24' cy='24' r='10' fill='none' stroke='#FDE047' stroke-width='3.2'/>") }
    ];

    private static AppSettings BuildDemoSettings(string lang = "en") => new()
    {
        Language = lang,
        Theme = "light",
        LocalRelayPort = 34010,
        SniffTlsSni = true,
        AutoStartEngine = true,
        Proxies =
        [
            new ProxyServerConfig { Id = "px-local", Name = "Local HTTP Proxy", Protocol = ProxyProtocol.Http, Host = "127.0.0.1", Port = 7890, LastLatencyMs = 46 },
            new ProxyServerConfig { Id = "px-ssh", Name = "SSH Tunnel SOCKS5", Protocol = ProxyProtocol.Socks5, Host = "127.0.0.1", Port = 1080, LastLatencyMs = 118 },
            new ProxyServerConfig { Id = "px-corp", Name = "Corp R&D Gateway", Protocol = ProxyProtocol.Http, Host = "10.12.0.10", Port = 8080, Username = "dev", Password = "redacted", LastLatencyMs = -1,
                LastProbe = new(ProbeStage.Tunnel, ProbeIssue.Credentials, HttpCode: 407) }
        ],
        DefaultProxyId = "px-local",
        ActiveProfileId = "prof-dev",
        Profiles =
        [
            new RoutingProfile
            {
                Id = "prof-dev",
                Name = "Workspace",
                DefaultProxyId = "px-local",
                Rules =
                [
                    new AppRule { Id = "r1", DisplayName = "AI Coding IDE", MatchScope = RuleMatchScope.ExactPath, ProcessName = "Code.exe", ExecutablePath = @"C:\Program Files\IDE\Code.exe", Action = RuleAction.Proxy, ProxyId = "default", IncludeSpawned = true, Enabled = true, IconDataUrl = DemoSvgIcon("#0B57D0", "<path d='M19 16l-7 8 7 8M29 16l7 8-7 8' fill='none' stroke='#fff' stroke-width='3.2' stroke-linecap='round' stroke-linejoin='round'/>") },
                    new AppRule { Id = "r2", DisplayName = "Git & Node Toolchain", MatchScope = RuleMatchScope.ProcessName, ProcessName = "git.exe; node.exe", Action = RuleAction.Proxy, ProxyId = "px-ssh", IncludeSpawned = true, Enabled = true, IconDataUrl = DemoSvgIcon("#059669", "<path d='M15 19l5 5-5 5M23 29h9' fill='none' stroke='#fff' stroke-width='3.2' stroke-linecap='round' stroke-linejoin='round'/>") },
                    new AppRule { Id = "r3", DisplayName = "Internal DB Client", MatchScope = RuleMatchScope.ExactPath, ProcessName = "datagrip64.exe", ExecutablePath = @"C:\Program Files\JetBrains\datagrip64.exe", Action = RuleAction.Direct, ProxyId = "default", IncludeSpawned = false, Enabled = true, IconDataUrl = DemoSvgIcon("#4F46E5", "<ellipse cx='24' cy='16' rx='10' ry='4.5' fill='none' stroke='#fff' stroke-width='3'/><path d='M14 16v16c0 2.5 4.5 4.5 10 4.5s10-2 10-4.5V16' fill='none' stroke='#fff' stroke-width='3'/>") },
                    new AppRule { Id = "r5", DisplayName = "Ollama Local Runtime", MatchScope = RuleMatchScope.ExactPath, ProcessName = "ollama.exe", ExecutablePath = @"C:\Users\dev\AppData\Local\Programs\Ollama\ollama.exe", Action = RuleAction.Direct, IconDataUrl = DemoSvgIcon("#334155", "<circle cx='24' cy='24' r='9.5' fill='none' stroke='#fff' stroke-width='3.2'/>") },
                    new AppRule { Id = "r4", DisplayName = "Telemetry Updater", MatchScope = RuleMatchScope.ProcessName, ProcessName = "updater.exe", Action = RuleAction.Block, ProxyId = "default", IncludeSpawned = true, Enabled = true, IconDataUrl = DemoSvgIcon("#DC2626", "<path d='M24 13l10 4.5v6.5c0 6-4.3 10.2-10 12-5.7-1.8-10-6-10-12v-6.5L24 13z' fill='none' stroke='#fff' stroke-width='3' stroke-linejoin='round'/>") }
                ]
            }
        ]
    };

    private object BuildDemoFullState() => new
    {
        appVersion = UpdateService.GetCurrentVersionString(),
        _settings.Revision,
        latestUpdate = (UpdateCheckResult?)null,
        isRunning = true,
        isAdmin = true,
        storageWarning = (string?)null,
        unknownPidFlows = 0L,
        settings = new
        {
            _settings.SchemaVersion,
            _settings.Language,
            _settings.Theme,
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
                p.BackupProxyId,
                p.LastLatencyMs,
                p.LastProbe
            }).ToList(),
            profiles = _settings.Profiles
        },
        ruleTrees = BuildDemoRuleTrees(),
        connections = BuildDemoConnections(),
        logs = new[] { "[11:40:02] [INFO] Engine started (local relay :34010, default proxy: Local HTTP Proxy)" }
    };

    private static object BuildDemoLivePayload() => new
    {
        isRunning = true,
        isAdmin = true,
        unknownPidFlows = 0L,
        ruleTrees = BuildDemoRuleTrees(),
        connections = BuildDemoConnections(),
        logs = new[] { "[11:40:02] [INFO] Engine started (local relay :34010, default proxy: Local HTTP Proxy)" }
    };

    private static Dictionary<string, RuleProcessTreeSummary> BuildDemoRuleTrees() => new()
    {
        ["r1"] = new RuleProcessTreeSummary
        {
            RuleId = "r1",
            ActiveProcessCount = 4,
            GhostProcessCount = 1,
            OverriddenChildCount = 1,
            TotalConnections = 9,
            TotalBytes = 3_482_100,
            Roots =
            [
                new ProcessTreeNodeView
                {
                    Pid = 14200,
                    ParentPid = 4812,
                    ProcessName = "Code.exe",
                    ExecutablePath = @"C:\Program Files\IDE\Code.exe",
                    Depth = 0,
                    Status = ProcessTreeNodeStatus.RootMatch,
                    EffectiveAction = "Proxy",
                    ConnectionCount = 2,
                    BytesSent = 18_400,
                    BytesReceived = 264_000,
                    LastHost = "marketplace.visualstudio.com:443",
                    Children =
                    [
                        new ProcessTreeNodeView
                        {
                            Pid = 18420,
                            ParentPid = 14200,
                            ProcessName = "language_server_windows_x64.exe",
                            ExecutablePath = @"C:\Program Files\IDE\resources\app\extensions\ai\language_server_windows_x64.exe",
                            Depth = 1,
                            Status = ProcessTreeNodeStatus.Inherited,
                            EffectiveAction = "Proxy",
                            ConnectionCount = 5,
                            BytesSent = 94_200,
                            BytesReceived = 2_410_000,
                            LastHost = "api.github.com:443"
                        },
                        new ProcessTreeNodeView
                        {
                            Pid = 21044,
                            ParentPid = 14200,
                            ProcessName = "pwsh.exe",
                            ExecutablePath = @"C:\Program Files\PowerShell\7\pwsh.exe",
                            Depth = 1,
                            Status = ProcessTreeNodeStatus.Inherited,
                            EffectiveAction = "Proxy",
                            ConnectionCount = 0,
                            Children =
                            [
                                new ProcessTreeNodeView
                                {
                                    Pid = 24912,
                                    ParentPid = 21044,
                                    ProcessName = "python.exe",
                                    ExecutablePath = @"C:\Users\dev\.venv\Scripts\python.exe",
                                    Depth = 2,
                                    Status = ProcessTreeNodeStatus.Inherited,
                                    EffectiveAction = "Proxy",
                                    ConnectionCount = 1,
                                    BytesSent = 12_500,
                                    BytesReceived = 664_600,
                                    LastHost = "huggingface.co:443"
                                },
                                new ProcessTreeNodeView
                                {
                                    Pid = 26108,
                                    ParentPid = 21044,
                                    ProcessName = "git-remote-https.exe",
                                    ExecutablePath = @"C:\Program Files\Git\mingw64\libexec\git-core\git-remote-https.exe",
                                    Depth = 2,
                                    Status = ProcessTreeNodeStatus.Inherited,
                                    EffectiveAction = "Proxy",
                                    IsExited = true,
                                    ExitedAgoSeconds = 7,
                                    ConnectionCount = 1,
                                    BytesSent = 1_520,
                                    BytesReceived = 18_400,
                                    LastHost = "github.com:443"
                                }
                            ]
                        },
                        new ProcessTreeNodeView
                        {
                            Pid = 22890,
                            ParentPid = 14200,
                            ProcessName = "ollama.exe",
                            ExecutablePath = @"C:\Users\dev\AppData\Local\Programs\Ollama\ollama.exe",
                            Depth = 1,
                            Status = ProcessTreeNodeStatus.Overridden,
                            EffectiveAction = "Direct",
                            OverriddenByRuleId = "r5",
                            OverriddenByRuleName = "Ollama Local Runtime",
                            ConnectionCount = 0
                        }
                    ]
                }
            ]
        },
        ["r2"] = new RuleProcessTreeSummary
        {
            RuleId = "r2",
            ActiveProcessCount = 1,
            TotalConnections = 1,
            TotalBytes = 196_640,
            Roots =
            [
                new ProcessTreeNodeView
                {
                    Pid = 9210,
                    ParentPid = 5100,
                    ProcessName = "node.exe",
                    ExecutablePath = @"C:\Program Files\nodejs\node.exe",
                    Depth = 0,
                    Status = ProcessTreeNodeStatus.RootMatch,
                    EffectiveAction = "Proxy",
                    ConnectionCount = 1,
                    BytesSent = 2_140,
                    BytesReceived = 194_500,
                    LastHost = "registry.npmjs.org:443"
                }
            ]
        },
        ["r3"] = new RuleProcessTreeSummary
        {
            RuleId = "r3",
            ActiveProcessCount = 1,
            UnmanagedChildCount = 1,
            Roots =
            [
                new ProcessTreeNodeView
                {
                    Pid = 11040,
                    ParentPid = 4812,
                    ProcessName = "datagrip64.exe",
                    ExecutablePath = @"C:\Program Files\JetBrains\datagrip64.exe",
                    Depth = 0,
                    Status = ProcessTreeNodeStatus.RootMatch,
                    EffectiveAction = "Direct",
                    Children =
                    [
                        new ProcessTreeNodeView
                        {
                            Pid = 12904,
                            ParentPid = 11040,
                            ProcessName = "ssh.exe",
                            ExecutablePath = @"C:\Windows\System32\OpenSSH\ssh.exe",
                            Depth = 1,
                            Status = ProcessTreeNodeStatus.Unmanaged,
                            EffectiveAction = "Direct"
                        }
                    ]
                }
            ]
        }
    };

    private static object[] BuildDemoConnections() =>
    [
        new { Id = 4, Time = "11:40:18", Pid = 18420, ProcessName = "language_server_windows_x64.exe", MatchedRuleId = "r1", MatchedRule = "AI Coding IDE", AncestryPath = "Code.exe ▸ language_server_windows_x64.exe", ProxyName = "Local HTTP Proxy", Host = "api.github.com", DestinationIp = "2606:50c0:8000::154", DestinationPort = 443, IpVersion = "IPv6", Action = "Proxy", Sent = 6840L, Received = 48210L, LatencyMs = 47, Status = "Connected" },
        new { Id = 3, Time = "11:40:15", Pid = 24912, ProcessName = "python.exe", MatchedRuleId = "r1", MatchedRule = "AI Coding IDE", AncestryPath = "Code.exe ▸ pwsh.exe ▸ python.exe", ProxyName = "Local HTTP Proxy", Host = "pypi.org", DestinationIp = "151.101.128.223", DestinationPort = 443, IpVersion = "IPv4", Action = "Proxy", Sent = 12500L, Received = 664600L, LatencyMs = 52, Status = "Connected" },
        new { Id = 2, Time = "11:40:09", Pid = 26108, ProcessName = "git-remote-https.exe", MatchedRuleId = "r1", MatchedRule = "AI Coding IDE", AncestryPath = "Code.exe ▸ pwsh.exe ▸ git-remote-https.exe", ProxyName = "SSH Tunnel SOCKS5", Host = "github.com", DestinationIp = "140.82.113.4", DestinationPort = 443, IpVersion = "IPv4", Action = "Proxy", Sent = 1520L, Received = 18400L, LatencyMs = 118, Status = "Closed" },
        new { Id = 1, Time = "11:40:05", Pid = 6012, ProcessName = "updater.exe", MatchedRuleId = "r4", MatchedRule = "Telemetry Updater", AncestryPath = (string?)null, ProxyName = (string?)null, Host = "telemetry.example.com", DestinationIp = "203.0.113.50", DestinationPort = 443, IpVersion = "IPv4", Action = "Block", Sent = 0L, Received = 0L, LatencyMs = 0, Status = "Blocked" }
    ];

    /// <summary>
    /// Marshals IPC messages to WebView2 safely from both the STA UI thread and MTA background threads.
    /// IMPORTANT: Never touch <c>_webView.CoreWebView2</c> before checking <c>InvokeRequired</c>, because
    /// <see cref="WebView2.CoreWebView2"/> throws <see cref="InvalidOperationException"/> if read off the UI thread.
    /// </summary>
    internal void SendReply(string reqId, object payload)
    {
        if (IsDisposed || !IsHandleCreated) return;
        string json = JsonSerializer.Serialize(new { reqId, data = payload }, JsonOpts);

        if (InvokeRequired)
        {
            try
            {
                BeginInvoke(() =>
                {
                    if (!IsDisposed && _webView.CoreWebView2 is { } web && ClientPage.IsDocument(web.Source))
                        web.PostWebMessageAsJson(json);
                });
            }
            catch (ObjectDisposedException) { }
            catch (InvalidOperationException) { }
            return;
        }

        if (_webView.CoreWebView2 is { } view && ClientPage.IsDocument(view.Source))
            view.PostWebMessageAsJson(json);
    }

    private bool TryRelaunchAsAdmin()
    {
        string? exe = Environment.ProcessPath;
        if (_settings.Proxies.Count == 0 || string.IsNullOrEmpty(exe) || _screenshotDir is not null || _allowExit ||
            WinDivertEngine.IsAdministrator()) return false;

        try
        {
            var psi = new ProcessStartInfo
            {
                FileName = exe,
                Arguments = "--relaunch --wait-for-instance --autostart",
                UseShellExecute = true,
                Verb = "runas"
            };
            if (Process.Start(psi) is { } elevated)
            {
                elevated.Dispose();
                ExitApplication();
                return true;
            }
        }
        catch (System.ComponentModel.Win32Exception ex) when (ex.NativeErrorCode == 1223)
        {
            // Declining Windows consent is a normal return to rule management.
        }
        catch (Exception ex)
        {
            _engine.AddLog($"Unable to start routing as administrator: {ex.Message}");
        }
        return false;
    }

    private void ToggleEngineFromTray()
    {
        if (!_engine.IsRunning && _settings.Proxies.Count == 0)
        {
            ShowMainWindow();
            return;
        }
        if (_engine.IsRunning)
        {
            _engine.Stop();
        }
        else
        {
            if (!WinDivertEngine.IsAdministrator())
            {
                TryRelaunchAsAdmin();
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
        var prevIcon = _ownedAppIcon;
        var newIcon = CreateDynamicIcon(active);
        _ownedAppIcon = newIcon;
        Icon = newIcon;
        _trayIcon.Icon = newIcon;
        prevIcon?.Dispose();
        string pxDesc = defPx is not null ? $"{defPx.Host}:{defPx.Port}" : "No Proxy";
        _trayIcon.Text = active
            ? $"PidRoute ({pxDesc} · Active)"
            : "PidRoute (Paused · Direct)";
        _trayProfiles.Text = _settings.Language == "en" ? "Switch profile" : "切换方案";
        _trayToggleItem.Text = active ? "Pause Engine / 暂停分流" :
            _settings.Proxies.Count == 0 ? "Configure Proxy / 配置代理节点" : "Start Engine / 启动分流";
    }

    private void ShowMainWindow()
    {
        Show();
        if (WindowState == FormWindowState.Minimized)
            WindowState = FormWindowState.Normal;

        if (WindowState == FormWindowState.Normal && IsHandleCreated)
        {
            bool visibleOnAny = Screen.AllScreens.Any(s =>
            {
                var inter = Rectangle.Intersect(Bounds, s.WorkingArea);
                return !inter.IsEmpty && inter.Width >= 160 && inter.Height >= 100;
            });
            var targetScreen = visibleOnAny
                ? Screen.FromHandle(Handle)
                : (Screen.FromPoint(Cursor.Position) ?? Screen.PrimaryScreen);
            if (targetScreen is not null)
            {
                var work = targetScreen.WorkingArea;
                int dpi = visibleOnAny && DeviceDpi > 0
                    ? DeviceDpi
                    : QueryPointDpi(new Point(work.Left + work.Width / 2, work.Top + work.Height / 2));
                var layout = CalculateCenteredLayout(work, dpi);
                var safeBounds = ClampOrRecenterBounds(Bounds, work, layout.MinimumSize, layout.Bounds.Size);
                if (safeBounds != Bounds || MinimumSize != layout.MinimumSize)
                {
                    MinimumSize = Size.Empty;
                    Bounds = safeBounds;
                    MinimumSize = layout.MinimumSize;
                }
            }
        }

        if (!TopMost)
        {
            TopMost = true;
            TopMost = false;
        }
        BringToFront();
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
        _showRegistration?.Unregister(null);
        _showRegistration = null;
        _showEvent?.Dispose();
        _showEvent = null;
        _shutdownEvent?.Dispose();
        _engine.Dispose();
        _ownedAppIcon?.Dispose();
        _ownedAppIcon = null;
    }

    private void ExitApplication()
    {
        _allowExit = true;
        _trayIcon.Visible = false;
        try { _shutdownEvent?.Dispose(); } catch { }
        _engine.Dispose();
        _ownedAppIcon?.Dispose();
        _ownedAppIcon = null;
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
                Color.FromArgb(37, 117, 252),
                Color.FromArgb(11, 87, 208),
                65f);

            using var path = RoundedRect(new Rectangle(2, 2, 28, 28), 7);
            g.FillPath(bgBrush, path);

            // Child subprocess route leg ('R' branch off 'P')
            using (var childPen = new Pen(Color.FromArgb(168, 199, 250), 2.5f)
            {
                StartCap = LineCap.Round,
                EndCap = LineCap.Round,
                LineJoin = LineJoin.Round
            })
            {
                using var childPath = new GraphicsPath();
                childPath.AddBezier(14.0f, 16.8f, 16.5f, 16.8f, 17.5f, 22.0f, 21.2f, 22.0f);
                g.DrawPath(childPen, childPath);
            }
            using (var childNode = new SolidBrush(Color.FromArgb(168, 199, 250)))
            {
                g.FillEllipse(childNode, 21.6f - 1.6f, 22.0f - 1.6f, 3.2f, 3.2f);
            }

            // Primary 'P' parent-process stem & loop
            using var pen = new Pen(Color.White, 2.75f)
            {
                StartCap = LineCap.Round,
                EndCap = LineCap.Round,
                LineJoin = LineJoin.Round
            };
            using var pPath = new GraphicsPath();
            pPath.AddLine(10.5f, 22.5f, 10.5f, 9.5f);
            pPath.AddLine(10.5f, 9.5f, 16.2f, 9.5f);
            pPath.AddArc(12.6f, 9.5f, 7.3f, 7.3f, 270f, 180f);
            pPath.AddLine(16.2f, 16.8f, 10.5f, 16.8f);
            g.DrawPath(pen, pPath);

            if (active)
            {
                using var dotBrush = new SolidBrush(Color.FromArgb(22, 163, 74));
                using var dotBorder = new Pen(Color.White, 1.8f);
                g.FillEllipse(dotBrush, 21, 21, 9, 9);
                g.DrawEllipse(dotBorder, 21, 21, 9, 9);
            }
        }

        IntPtr hIcon = bmp.GetHicon();
        try
        {
            using var transient = Icon.FromHandle(hIcon);
            return (Icon)transient.Clone();
        }
        finally
        {
            DestroyIcon(hIcon);
        }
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
