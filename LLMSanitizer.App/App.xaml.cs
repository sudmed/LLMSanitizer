using System.Globalization;
using System.Windows;
using System.Windows.Threading;
using LLMSanitizer.App.Localization;
using LLMSanitizer.App.Services;
using LLMSanitizer.App.Views;
using LLMSanitizer.Core.Engine;
using LLMSanitizer.Core.Localization;
using LLMSanitizer.Core.Models;

namespace LLMSanitizer.App;

/// <summary>
/// Точка входа WPF-приложения, оркестратор тем, системного трея и Single-Instance.
/// </summary>
public partial class App : Application
{
    private SingleInstanceService? _singleInstance;

    public static App CurrentApp => (App)Current;

    public ConfigService ConfigService { get; private set; } = null!;
    public AppConfig Config { get; private set; } = null!;
    public SanitizationPipeline Pipeline { get; private set; } = null!;
    public SessionFilterState SessionState { get; private set; } = null!;
    public TrayService TrayService { get; private set; } = null!;
    public bool IsExiting { get; private set; }

    public event Action<bool>? ThemeChanged;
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

        bool forceChooseLanguage = e.Args.Any(static a =>
            string.Equals(a, "--choose-language", StringComparison.OrdinalIgnoreCase));
        InitializeStartupLanguage(forceChooseLanguage);

        // SanitizationPipeline создаётся мгновенно (детекторы инициализируются лениво/в фоне)
        Pipeline = new SanitizationPipeline();
        SessionState = new SessionFilterState();

        var mainWindow = new MainWindow();
        MainWindow = mainWindow;

        if (!Config.StartMinimizedToTray)
        {
            mainWindow.Show();
        }

        TrayService = new TrayService();
        mainWindow.Icon = TrayService.WindowIconSource;

        _singleInstance.SecondInstanceLaunched += () => _ = Dispatcher.InvokeAsync(ShowMainWindow);
        TrayService.OpenRequested += () => _ = Dispatcher.InvokeAsync(ShowMainWindow);
        TrayService.QuickSanitizeRequested += () => _ = Dispatcher.InvokeAsync(QuickSanitizeClipboard);
        TrayService.QuickRestoreRequested += () => _ = Dispatcher.InvokeAsync(QuickRestoreClipboard);
        TrayService.ExitRequested += () => _ = Dispatcher.InvokeAsync(RequestExit, DispatcherPriority.Normal);
    }

    private void InitializeStartupLanguage(bool forceChooseDialog)
    {
        if (!forceChooseDialog && Config.Language is CoreLocalization.Russian or CoreLocalization.English)
        {
            LocalizationService.ApplyLanguage(Config.Language);
            return;
        }

        if (!forceChooseDialog)
        {
            string osLang = CultureInfo.CurrentUICulture.TwoLetterISOLanguageName;
            if (string.Equals(osLang, CoreLocalization.Russian, StringComparison.OrdinalIgnoreCase))
            {
                Config.Language = CoreLocalization.Russian;
                LocalizationService.ApplyLanguage(CoreLocalization.Russian);
                SaveConfig();
                return;
            }
        }

        var langDialog = new LanguageSelectDialog();
        langDialog.ShowDialog();

        string chosen = CoreLocalization.Normalize(langDialog.SelectedLanguage);
        Config.Language = chosen;
        LocalizationService.ApplyLanguage(chosen);
        SaveConfig();
    }

    public void ApplyTheme(bool isDark)
    {
        Config.IsDarkTheme = isDark;
        string uri = isDark ? "Themes/DarkTheme.xaml" : "Themes/LightTheme.xaml";
        var dict = new ResourceDictionary { Source = new Uri(uri, UriKind.Relative) };

        int existingIdx = -1;
        for (int i = 0; i < Resources.MergedDictionaries.Count; i++)
        {
            string? source = Resources.MergedDictionaries[i].Source?.OriginalString;
            if (source is not null &&
                source.Contains("Themes/", StringComparison.OrdinalIgnoreCase))
            {
                existingIdx = i;
                break;
            }
        }

        if (existingIdx >= 0)
            Resources.MergedDictionaries[existingIdx] = dict;
        else
            Resources.MergedDictionaries.Insert(0, dict);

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

    public void QuickSanitizeClipboard()
    {
        if (IsExiting)
            return;

        if (!ClipboardService.TryGetText(out string rawText))
        {
            TrayService?.ShowBalloon(
                "LLMSanitizer",
                LocalizationService.Get("Loc.Tray.BalloonClipboardEmpty"),
                isWarning: true);
            return;
        }

        SanitizeOptions options = SessionState.BuildOptions(Config);
        SanitizeResult result = Pipeline.Sanitize(rawText, options);

        if (ClipboardService.TrySetText(result.SanitizedText))
        {
            TrayClipboardSanitized?.Invoke(result);
            TrayService?.ShowBalloon(
                LocalizationService.Get("Loc.Tray.BalloonSanitizedTitle"),
                LocalizationService.Format(
                    "Loc.Tray.BalloonSanitizedFmt",
                    result.TotalReplacementsCount,
                    result.UniqueReplacementsCount));
        }
    }

    public void QuickRestoreClipboard()
    {
        if (IsExiting)
            return;

        if (Pipeline.Vault.Count == 0)
        {
            TrayService?.ShowBalloon(
                "LLMSanitizer",
                LocalizationService.Get("Loc.Tray.BalloonVaultEmpty"),
                isWarning: true);
            return;
        }

        if (!ClipboardService.TryGetText(out string aiText))
        {
            TrayService?.ShowBalloon(
                "LLMSanitizer",
                LocalizationService.Get("Loc.Tray.BalloonClipboardEmpty"),
                isWarning: true);
            return;
        }

        string restored = DeSanitizer.Restore(aiText, Pipeline.Vault);
        if (ClipboardService.TrySetText(restored))
        {
            bool changed = !string.Equals(aiText, restored, StringComparison.Ordinal);
            TrayService?.ShowBalloon(
                LocalizationService.Get("Loc.Tray.BalloonRestoredTitle"),
                LocalizationService.Get(changed
                    ? "Loc.Tray.BalloonRestoredSuccess"
                    : "Loc.Tray.BalloonRestoredNone"));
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