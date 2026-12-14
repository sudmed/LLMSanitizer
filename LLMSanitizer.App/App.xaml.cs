using System.Windows;
using System.Windows.Threading;
using LLMSanitizer.App.Services;
using LLMSanitizer.App.Views;
using LLMSanitizer.Core.Engine;
using LLMSanitizer.Core.Models;

namespace LLMSanitizer.App;

/// <summary>
/// Точка входа WPF-приложения, оркестратор тем, трея, глобального хоткея и Single-Instance.
/// </summary>
public partial class App : Application
{
    private SingleInstanceService? _singleInstance;

    public static App CurrentApp => (App)Current;

    public ConfigService ConfigService { get; private set; } = null!;
    public AppConfig Config { get; private set; } = null!;
    public SanitizationPipeline Pipeline { get; private set; } = null!;
    public SessionFilterState SessionState { get; private set; } = null!;
    public GlobalHotkeyService HotkeyService { get; private set; } = null!;
    public TrayService TrayService { get; private set; } = null!;
    public bool IsExiting { get; private set; }

    public event Action<bool>? ThemeChanged;
    public event Action? GlobalHotkeyTriggered;
    public event Action<SanitizeResult>? TrayClipboardSanitized;

    protected override void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);

        _singleInstance = new SingleInstanceService();
        if (!_singleInstance.TryAcquireOrSignalExisting())
        {
            _singleInstance.Dispose();
            _singleInstance = null;
            Shutdown(0);
            return;
        }

        ConfigService = new ConfigService();
        Config = ConfigService.Load();
        ApplyTheme(Config.IsDarkTheme);

        // SanitizationPipeline создаётся мгновенно (детекторы инициализируются лениво/в фоне)
        Pipeline = new SanitizationPipeline();
        SessionState = new SessionFilterState();
        HotkeyService = new GlobalHotkeyService();

        var mainWindow = new MainWindow();
        MainWindow = mainWindow;

        // Показываем главное окно немедленно для минимального времени холодного старта
        if (!Config.StartMinimizedToTray)
        {
            mainWindow.Show();
        }

        // Инициализация трея и привязка глобального хоткея
        TrayService = new TrayService();
        mainWindow.Icon = TrayService.WindowIconSource;

        _singleInstance.SecondInstanceLaunched += () => _ = Dispatcher.InvokeAsync(ShowMainWindow);
        TrayService.OpenRequested += () => _ = Dispatcher.InvokeAsync(ShowMainWindow);
        TrayService.QuickSanitizeRequested += () => _ = Dispatcher.InvokeAsync(QuickSanitizeClipboard);
        TrayService.QuickRestoreRequested += () => _ = Dispatcher.InvokeAsync(QuickRestoreClipboard);
        TrayService.ExitRequested += () => _ = Dispatcher.InvokeAsync(RequestExit, DispatcherPriority.Normal);
        HotkeyService.HotkeyPressed += () => _ = Dispatcher.InvokeAsync(OnGlobalHotkeyPressed);

        HotkeyService.AttachWindow(mainWindow);
        HotkeyService.TryRegisterFromConfig(Config);
        mainWindow.RefreshHotkeyStatusText();
    }

    public void ApplyTheme(bool isDark)
    {
        Config.IsDarkTheme = isDark;
        string uri = isDark ? "Themes/DarkTheme.xaml" : "Themes/LightTheme.xaml";
        var dict = new ResourceDictionary { Source = new Uri(uri, UriKind.Relative) };

        Resources.MergedDictionaries.Clear();
        Resources.MergedDictionaries.Add(dict);
        ThemeChanged?.Invoke(isDark);
    }

    public void SaveConfig()
    {
        if (ConfigService is not null && Config is not null)
        {
            ConfigService.Save(Config);
        }
    }

    public void ShowMainWindow()
    {
        if (IsExiting || MainWindow is null)
            return;

        if (!MainWindow.IsVisible)
            MainWindow.Show();

        if (MainWindow.WindowState == WindowState.Minimized)
            MainWindow.WindowState = WindowState.Normal;

        MainWindow.Activate();
        MainWindow.Focus();
    }

    private void OnGlobalHotkeyPressed()
    {
        if (IsExiting)
            return;

        ShowMainWindow();
        if (MainWindow is not null)
        {
            bool configuredTopmost = Config.Topmost;
            MainWindow.Topmost = true;
            MainWindow.Activate();
            MainWindow.Topmost = configuredTopmost;
        }

        GlobalHotkeyTriggered?.Invoke();
    }

    public void QuickSanitizeClipboard()
    {
        if (IsExiting)
            return;

        if (!ClipboardService.TryGetText(out string rawText))
        {
            TrayService?.ShowBalloon("LLMSanitizer", "Буфер обмена пуст или не содержит текста.", isWarning: true);
            return;
        }

        SanitizeOptions options = SessionState.BuildOptions(Config);
        SanitizeResult result = Pipeline.Sanitize(rawText, options);

        if (ClipboardService.TrySetText(result.SanitizedText))
        {
            TrayClipboardSanitized?.Invoke(result);
            TrayService?.ShowBalloon(
                "LLMSanitizer — Буфер очищен",
                $"Очищено: заменено {result.TotalReplacementsCount} фрагментов ({result.UniqueReplacementsCount} уник.)");
        }
    }

    public void QuickRestoreClipboard()
    {
        if (IsExiting)
            return;

        if (Pipeline.Vault.Count == 0)
        {
            TrayService?.ShowBalloon("LLMSanitizer", "Карта замен текущей сессии пуста.", isWarning: true);
            return;
        }

        if (!ClipboardService.TryGetText(out string aiText))
        {
            TrayService?.ShowBalloon("LLMSanitizer", "Буфер обмена пуст или не содержит текста.", isWarning: true);
            return;
        }

        string restored = DeSanitizer.Restore(aiText, Pipeline.Vault);
        if (ClipboardService.TrySetText(restored))
        {
            bool changed = !string.Equals(aiText, restored, StringComparison.Ordinal);
            TrayService?.ShowBalloon(
                "LLMSanitizer — Десанитизация",
                changed ? "Ответ ИИ в буфере обмена успешно восстановлен." : "Плейсхолдеры текущей сессии в буфере не найдены.");
        }
    }

    public void RequestExit()
    {
        if (IsExiting)
            return;

        IsExiting = true;

        if (MainWindow is MainWindow mw)
        {
            mw.PrepareForExit();
        }

        SaveConfig();
        CleanupServices();

        foreach (Window window in Windows.OfType<Window>().ToArray())
        {
            try
            {
                window.Close();
            }
            catch
            {
            }
        }

        Shutdown(0);
    }

    protected override void OnExit(ExitEventArgs e)
    {
        IsExiting = true;
        CleanupServices();
        base.OnExit(e);
    }

    private void CleanupServices()
    {
        try
        {
            HotkeyService?.Dispose();
        }
        catch
        {
        }

        try
        {
            TrayService?.Dispose();
        }
        catch
        {
        }

        try
        {
            _singleInstance?.Dispose();
            _singleInstance = null;
        }
        catch
        {
        }
    }
}