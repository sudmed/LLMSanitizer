using System.Collections.ObjectModel;
using System.ComponentModel;
using System.IO;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Threading;
using ICSharpCode.AvalonEdit;
using LLMSanitizer.App.Controls;
using LLMSanitizer.App.Localization;
using LLMSanitizer.App.Services;
using LLMSanitizer.Core.Engine;
using LLMSanitizer.Core.Models;
using Microsoft.Win32;

namespace LLMSanitizer.App.Views;

/// <summary>
/// Строка таблицы «Карта замен».
/// Не запускает побочных событий из сеттера свойства при виртуализации DataGrid.
/// </summary>
public sealed class VaultRowViewModel : INotifyPropertyChanged
{
    private bool _isEnabled;

    public string VaultKey { get; }
    public SecretCategory Category { get; }
    public string CategoryDisplay => Category.GetDisplayName();
    public string OriginalValue { get; }
    public string DisplayOriginal { get; }
    public string ReplacedValue { get; }
    public int Count { get; }
    public int FirstOriginalOffset { get; }
    public int FirstReplacedOffset { get; }
    public int FirstLineNumber { get; }
    public Brush BadgeBackground { get; set; }
    public Brush BadgeForeground { get; set; }

    public bool IsEnabled => _isEnabled;

    public event PropertyChangedEventHandler? PropertyChanged;

    public VaultRowViewModel(VaultEntry entry, Brush badgeBg, Brush badgeFg)
    {
        VaultKey = entry.VaultKey;
        Category = entry.Category;
        OriginalValue = entry.OriginalValue;
        DisplayOriginal = entry.DisplayOriginal;
        ReplacedValue = entry.ReplacedValue;
        Count = entry.Count;
        FirstOriginalOffset = entry.FirstOriginalOffset;
        FirstReplacedOffset = entry.FirstReplacedOffset;
        FirstLineNumber = entry.FirstLineNumber;
        BadgeBackground = badgeBg;
        BadgeForeground = badgeFg;
        _isEnabled = entry.IsEnabled;
    }

    public void SetIsEnabledSilently(bool value)
    {
        if (_isEnabled != value)
        {
            _isEnabled = value;
            PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(nameof(IsEnabled)));
        }
    }

    public void NotifyLanguageChanged()
    {
        PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(nameof(CategoryDisplay)));
    }
}

/// <summary>
/// Главное двухпанельное окно LLMSanitizer («ДО / ПОСЛЕ») в стиле Total Commander.
/// </summary>
public partial class MainWindow : Window
{
    public static readonly RoutedCommand OpenSearchCommand = new(nameof(OpenSearchCommand), typeof(MainWindow));

    private const long ScrollEchoSuppressionMs = 150;
    private const int MaxCtrlFSelectionLength = 256;

    private readonly App _app;
    private readonly SanitizerColorizer _leftColorizer;
    private readonly SanitizerColorizer _rightColorizer;
    private readonly SearchHighlightTransformer _leftSearchHighlighter;
    private readonly SearchHighlightTransformer _rightSearchHighlighter;
    private readonly SearchController _searchController;
    private readonly SearchPanelControl _searchPanel;
    private readonly DispatcherTimer _debounceTimer;
    private readonly ObservableCollection<VaultRowViewModel> _vaultRows = [];

    private FloatingSearchWindow? _floatingSearchWindow;
    private double? _floatingSearchLeft;
    private double? _floatingSearchTop;
    private bool _lastFocusedEditorIsRight;

    private ScrollViewer? _leftScroll;
    private ScrollViewer? _rightScroll;
    private ScrollViewer? _scrollMaster;
    private long _lastMasterScrollTick;

    private CancellationTokenSource? _sanitizeCts;
    private int _sanitizeRunVersion;
    private int _copyFeedbackVersion;
    private SanitizeResult _currentResult = SanitizeResult.Empty();
    private EditorViewData? _currentViewData;

    private enum SourceEncodingKind
    {
        RawEncoding,
        Clipboard,
        ClipboardTray
    }

    private string _fullOriginalText = string.Empty;
    private SourceEncodingKind _currentSourceKind = SourceEncodingKind.RawEncoding;
    private string _currentEncodingName = "UTF-8";
    private int _currentMatchNavIndex = -1;
    private double _savedVaultHeight = 165.0;

    private bool _isUpdatingUi;
    private bool _isShuttingDown;
    private bool _trayHintShownOnce;
    private string _contextMenuTargetText = string.Empty;
    private int _leftRightClickOffset = -1;
    private int _rightRightClickOffset = -1;

    public MainWindow()
    {
        _app = App.CurrentApp;
        _isUpdatingUi = true;

        InitializeComponent();

        // Локальная горячая клавиша Ctrl+F (без глобальных Win32-перехватчиков)
        CommandBindings.Add(new CommandBinding(OpenSearchCommand, (_, _) => OpenSearchFromCtrlF()));

        // Отключаем встроенные синие гиперссылки AvalonEdit (высокий контраст URL в тёмной теме + Zero-Network)
        LeftEditor.Options.EnableHyperlinks = false;
        LeftEditor.Options.EnableEmailHyperlinks = false;
        RightEditor.Options.EnableHyperlinks = false;
        RightEditor.Options.EnableEmailHyperlinks = false;

        _leftColorizer = new SanitizerColorizer(isSourcePanel: true);
        _rightColorizer = new SanitizerColorizer(isSourcePanel: false);
        _leftSearchHighlighter = new SearchHighlightTransformer();
        _rightSearchHighlighter = new SearchHighlightTransformer();

        LeftEditor.TextArea.TextView.LineTransformers.Add(_leftColorizer);
        LeftEditor.TextArea.TextView.LineTransformers.Add(_leftSearchHighlighter);
        RightEditor.TextArea.TextView.LineTransformers.Add(_rightColorizer);
        RightEditor.TextArea.TextView.LineTransformers.Add(_rightSearchHighlighter);

        _searchController = new SearchController(
            LeftEditor,
            RightEditor,
            _leftSearchHighlighter,
            _rightSearchHighlighter,
            ScrollToSearchHit);

        _searchPanel = new SearchPanelControl();
        _searchPanel.AttachController(_searchController);
        _searchPanel.SetFloatingMode(isFloating: false);
        _searchPanel.ToggleFloatingRequested += ToggleSearchFloatingMode;
        _searchPanel.CloseRequested += CloseSearch;
        SearchBarBorder.Child = _searchPanel;

        LeftEditor.TextArea.GotKeyboardFocus += (_, _) => _lastFocusedEditorIsRight = false;
        RightEditor.TextArea.GotKeyboardFocus += (_, _) => _lastFocusedEditorIsRight = true;
        LeftEditor.AddHandler(UIElement.PreviewMouseDownEvent, new MouseButtonEventHandler((_, _) => _lastFocusedEditorIsRight = false), handledEventsToo: true);
        RightEditor.AddHandler(UIElement.PreviewMouseDownEvent, new MouseButtonEventHandler((_, _) => _lastFocusedEditorIsRight = true), handledEventsToo: true);

        VaultGrid.ItemsSource = _vaultRows;

        _debounceTimer = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(150) };
        _debounceTimer.Tick += async (_, _) =>
        {
            _debounceTimer.Stop();
            if (!_isShuttingDown && !_isUpdatingUi)
            {
                await RunSanitizationAsync();
            }
        };

        LeftEditor.TextChanged += LeftEditor_TextChanged;
        RegisterScrollMasterInputHandlers();
        LoadStateFromConfig();

        _app.ThemeChanged += OnAppThemeChanged;
        _app.TrayClipboardSanitized += OnTrayClipboardSanitized;
        LocalizationService.LanguageChanged += OnAppLanguageChanged;

        Loaded += MainWindow_Loaded;
        Closing += MainWindow_Closing;
        IsVisibleChanged += MainWindow_IsVisibleChanged;

        ApplyLocalizedDynamicUi(refreshDiffView: false);
        _isUpdatingUi = false;
    }

    private void MainWindow_Loaded(object sender, RoutedEventArgs e)
    {
        EnsureScrollViewersAttached();
        ApplyThemeVisualsToEditors();

        // Прогреваем Regex-детекторы конвейера асинхронно в фоне уже после отображения окна
        _ = Task.Run(() => _app.Pipeline.Warmup());
    }

    private void LoadStateFromConfig()
    {
        AppConfig cfg = _app.Config;

        Width = cfg.WindowWidth;
        Height = cfg.WindowHeight;
        if (cfg.WindowLeft.HasValue && cfg.WindowTop.HasValue)
        {
            WindowStartupLocation = WindowStartupLocation.Manual;
            Left = cfg.WindowLeft.Value;
            Top = cfg.WindowTop.Value;
        }
        else
        {
            WindowStartupLocation = WindowStartupLocation.CenterScreen;
        }

        if (cfg.IsMaximized)
            WindowState = WindowState.Maximized;

        Topmost = cfg.Topmost;
        TopmostCheck.IsChecked = cfg.Topmost;

        _savedVaultHeight = cfg.VaultPanelHeight;
        VaultExpander.IsExpanded = cfg.IsVaultExpanded;
        ApplyVaultExpanderLayout(cfg.IsVaultExpanded);

        ApplyFontAndFilterControlsFromConfig();
        UpdateThemeButtonCaption();
    }

    public void ApplyFontAndFilterControlsFromConfig()
    {
        bool prevUpdating = _isUpdatingUi;
        _isUpdatingUi = true;
        try
        {
            AppConfig cfg = _app.Config;
            double dipSize = Math.Round(cfg.EditorFontSize * (96.0 / 72.0), 1);
            LeftEditor.FontSize = dipSize;
            RightEditor.FontSize = dipSize;

            ReplacementStyleCombo.SelectedIndex = cfg.ReplacementStyle == ReplacementStyle.ValidSyntax ? 1 : 0;

            FilterNetworkCheck.IsChecked = cfg.EnableNetwork;
            FilterTokensCheck.IsChecked = cfg.EnableTokens;
            FilterPasswordsCheck.IsChecked = cfg.EnablePasswords;
            FilterDomainsCheck.IsChecked = cfg.EnableDomains;
            FilterPiiCheck.IsChecked = cfg.EnablePii;
            FilterEntropyCheck.IsChecked = cfg.EnableEntropy;
            FilterCustomCheck.IsChecked = cfg.EnableCustomRules;
        }
        finally
        {
            _isUpdatingUi = prevUpdating;
        }
    }

    // ==================== ПОИСК ПО ТЕКСТУ (CTRL+F, NOTEPAD++ STYLE, ОТКРЕПЛЯЕМОЕ ОКНО) ====================

    private void OpenSearchFromCtrlF()
    {
        if (_isShuttingDown)
            return;

        TextEditor activeEditor = _lastFocusedEditorIsRight ? RightEditor : LeftEditor;
        _searchController.Scope = _lastFocusedEditorIsRight ? SearchScope.Right : SearchScope.Left;

        string? selectedFirstLine = ExtractCtrlFSelection(activeEditor.SelectedText);
        bool hasNewSelection = !string.IsNullOrEmpty(selectedFirstLine);
        if (hasNewSelection)
            _searchController.Query = selectedFirstLine!;

        _searchController.IsOpen = true;
        SearchToggleBtn.IsChecked = true;
        _searchPanel.SyncFromController();

        if (_floatingSearchWindow is not null && _floatingSearchWindow.IsVisible)
        {
            _floatingSearchWindow.Activate();
            _searchPanel.FocusQueryBox(selectAll: true);
        }
        else
        {
            EnsureSearchPanelDocked();
            SearchBarBorder.Visibility = Visibility.Visible;
            _searchPanel.FocusQueryBox(selectAll: true);
        }

        _searchController.RefreshMatches(scrollToActive: true, resetIndex: hasNewSelection);
    }

    private void SearchToggleBtn_Click(object sender, RoutedEventArgs e)
    {
        if (SearchToggleBtn.IsChecked == true)
        {
            _searchController.IsOpen = true;
            _searchPanel.SyncFromController();

            if (_floatingSearchWindow is not null && _floatingSearchWindow.IsVisible)
            {
                _floatingSearchWindow.Activate();
                _searchPanel.FocusQueryBox(selectAll: true);
            }
            else
            {
                EnsureSearchPanelDocked();
                SearchBarBorder.Visibility = Visibility.Visible;
                _searchPanel.FocusQueryBox(selectAll: true);
            }

            _searchController.RefreshMatches(scrollToActive: true, resetIndex: false);
        }
        else
        {
            CloseSearch();
        }
    }

    private void ToggleSearchFloatingMode()
    {
        if (_isShuttingDown)
            return;

        if (_searchController.IsFloating)
            DockSearchToBar();
        else
            DetachSearchToFloatingWindow();
    }

    private void EnsureSearchPanelDocked()
    {
        if (!ReferenceEquals(SearchBarBorder.Child, _searchPanel))
        {
            _floatingSearchWindow?.DetachPanel();
            SearchBarBorder.Child = _searchPanel;
        }

        _searchController.IsFloating = false;
        _searchPanel.SetFloatingMode(isFloating: false);
    }

    private void DetachSearchToFloatingWindow()
    {
        if (_isShuttingDown)
            return;

        SearchBarBorder.Child = null;
        SearchBarBorder.Visibility = Visibility.Collapsed;

        _searchController.IsFloating = true;
        _searchPanel.SetFloatingMode(isFloating: true);

        var win = new FloatingSearchWindow
        {
            Owner = this,
            Icon = _app.TrayService?.WindowIconSource
        };

        if (_floatingSearchLeft.HasValue && _floatingSearchTop.HasValue)
        {
            win.WindowStartupLocation = WindowStartupLocation.Manual;
            win.Left = _floatingSearchLeft.Value;
            win.Top = _floatingSearchTop.Value;
        }
        else
        {
            win.WindowStartupLocation = WindowStartupLocation.Manual;
            double targetLeft = Left + Math.Max(40.0, ActualWidth - 590.0);
            double targetTop = Top + 88.0;
            win.Left = Math.Max(SystemParameters.VirtualScreenLeft + 10.0, targetLeft);
            win.Top = Math.Max(SystemParameters.VirtualScreenTop + 10.0, targetTop);
        }

        win.LocationChanged += (_, _) =>
        {
            if (win.IsLoaded && !double.IsNaN(win.Left) && !double.IsNaN(win.Top))
            {
                _floatingSearchLeft = win.Left;
                _floatingSearchTop = win.Top;
            }
        };

        win.ClosedByUser += () =>
        {
            if (!double.IsNaN(win.Left) && !double.IsNaN(win.Top))
            {
                _floatingSearchLeft = win.Left;
                _floatingSearchTop = win.Top;
            }

            _floatingSearchWindow = null;
            _searchController.IsFloating = false;
            _searchPanel.SetFloatingMode(isFloating: false);
            SearchBarBorder.Child = _searchPanel;

            CloseSearch();
        };

        _floatingSearchWindow = win;
        win.AttachPanel(_searchPanel);
        win.Show();
        SearchToggleBtn.IsChecked = true;

        _ = Dispatcher.InvokeAsync(() =>
        {
            if (!_isShuttingDown && _floatingSearchWindow is not null)
                _searchPanel.FocusQueryBox(selectAll: true);
        }, DispatcherPriority.Input);
    }

    private void DockSearchToBar()
    {
        CloseFloatingWindowProgrammatically();
        EnsureSearchPanelDocked();
        SearchBarBorder.Visibility = Visibility.Visible;
        SearchToggleBtn.IsChecked = true;

        _ = Dispatcher.InvokeAsync(() =>
        {
            if (!_isShuttingDown)
                _searchPanel.FocusQueryBox(selectAll: false);
        }, DispatcherPriority.Input);
    }

    private void CloseSearch()
    {
        _searchController.IsOpen = false;
        _searchController.ClearHighlights();
        SearchToggleBtn.IsChecked = false;

        CloseFloatingWindowProgrammatically();
        EnsureSearchPanelDocked();
        SearchBarBorder.Visibility = Visibility.Collapsed;

        if (!_isShuttingDown && IsVisible)
        {
            TextEditor targetEditor = _lastFocusedEditorIsRight ? RightEditor : LeftEditor;
            targetEditor.Focus();
            Keyboard.Focus(targetEditor.TextArea);
        }
    }

    private void CloseFloatingWindowProgrammatically()
    {
        if (_floatingSearchWindow is null)
            return;

        FloatingSearchWindow win = _floatingSearchWindow;
        _floatingSearchWindow = null;

        if (!double.IsNaN(win.Left) && !double.IsNaN(win.Top))
        {
            _floatingSearchLeft = win.Left;
            _floatingSearchTop = win.Top;
        }

        win.IsProgrammaticClose = true;
        win.DetachPanel();
        try
        {
            win.Close();
        }
        catch
        {
        }
    }

    private static string? ExtractCtrlFSelection(string? selectedText)
    {
        if (string.IsNullOrEmpty(selectedText))
            return null;

        int lineBreakIdx = selectedText.IndexOfAny(['\r', '\n']);
        string firstLine = lineBreakIdx >= 0 ? selectedText[..lineBreakIdx] : selectedText;
        if (string.IsNullOrEmpty(firstLine))
            return null;

        return firstLine.Length > MaxCtrlFSelectionLength
            ? firstLine[..MaxCtrlFSelectionLength]
            : firstLine;
    }

    private void MainWindow_IsVisibleChanged(object sender, DependencyPropertyChangedEventArgs e)
    {
        if (_isShuttingDown || _floatingSearchWindow is null)
            return;

        if (IsVisible)
            _floatingSearchWindow.Show();
        else
            _floatingSearchWindow.Hide();
    }

    private void ScrollToSearchHit(SearchHit hit)
    {
        EnsureScrollViewersAttached();

        TextEditor targetEditor = hit.IsRightPanel ? RightEditor : LeftEditor;
        ScrollViewer? masterSv = hit.IsRightPanel ? _rightScroll : _leftScroll;
        ScrollViewer? followerSv = hit.IsRightPanel ? _leftScroll : _rightScroll;

        SetScrollMaster(masterSv);

        if (hit.Start + hit.Length <= targetEditor.Document.TextLength)
        {
            var docLine = targetEditor.Document.GetLineByOffset(hit.Start);
            int col = Math.Max(1, hit.Start - docLine.Offset + 1);
            targetEditor.Select(hit.Start, hit.Length);
            targetEditor.ScrollTo(docLine.LineNumber, col);
        }

        if (masterSv is not null && followerSv is not null)
        {
            _ = Dispatcher.InvokeAsync(() =>
            {
                if (_isShuttingDown)
                    return;

                SetScrollMaster(masterSv);
                PropagateScrollOffsets(masterSv, followerSv);
            }, DispatcherPriority.Loaded);
        }
    }

    // ==================== СИНХРОНИЗАЦИЯ ПРОКРУТКИ БЕЗ АСИНХРОННОГО ЭХА ====================

    private void RegisterScrollMasterInputHandlers()
    {
        LeftEditor.AddHandler(
            UIElement.PreviewMouseWheelEvent,
            new MouseWheelEventHandler((_, _) => SetScrollMaster(_leftScroll)),
            handledEventsToo: true);
        LeftEditor.AddHandler(
            UIElement.PreviewMouseDownEvent,
            new MouseButtonEventHandler((_, _) => SetScrollMaster(_leftScroll)),
            handledEventsToo: true);
        LeftEditor.AddHandler(
            UIElement.PreviewKeyDownEvent,
            new KeyEventHandler((_, _) => SetScrollMaster(_leftScroll)),
            handledEventsToo: true);

        RightEditor.AddHandler(
            UIElement.PreviewMouseWheelEvent,
            new MouseWheelEventHandler((_, _) => SetScrollMaster(_rightScroll)),
            handledEventsToo: true);
        RightEditor.AddHandler(
            UIElement.PreviewMouseDownEvent,
            new MouseButtonEventHandler((_, _) => SetScrollMaster(_rightScroll)),
            handledEventsToo: true);
        RightEditor.AddHandler(
            UIElement.PreviewKeyDownEvent,
            new KeyEventHandler((_, _) => SetScrollMaster(_rightScroll)),
            handledEventsToo: true);
    }

    private void EnsureScrollViewersAttached()
    {
        if (_leftScroll is not null && _rightScroll is not null)
            return;

        _leftScroll = FindEditorScrollViewer(LeftEditor);
        _rightScroll = FindEditorScrollViewer(RightEditor);

        if (_leftScroll is not null)
            _leftScroll.ScrollChanged += LeftScroll_ScrollChanged;

        if (_rightScroll is not null)
            _rightScroll.ScrollChanged += RightScroll_ScrollChanged;

        _scrollMaster = _leftScroll;
    }

    private static ScrollViewer? FindEditorScrollViewer(TextEditor editor)
    {
        editor.ApplyTemplate();
        if (editor.Template?.FindName("PART_ScrollViewer", editor) is ScrollViewer partSv)
            return partSv;

        return FindVisualChild<ScrollViewer>(editor);
    }

    private static T? FindVisualChild<T>(DependencyObject parent) where T : DependencyObject
    {
        int count = VisualTreeHelper.GetChildrenCount(parent);
        for (int i = 0; i < count; i++)
        {
            DependencyObject child = VisualTreeHelper.GetChild(parent, i);
            if (child is T typed)
                return typed;

            T? nested = FindVisualChild<T>(child);
            if (nested is not null)
                return nested;
        }

        return null;
    }

    private void SetScrollMaster(ScrollViewer? master)
    {
        if (master is null || _isShuttingDown)
            return;

        _scrollMaster = master;
        _lastMasterScrollTick = Environment.TickCount64;
    }

    private void LeftScroll_ScrollChanged(object sender, ScrollChangedEventArgs e)
    {
        if (_leftScroll is not null && _rightScroll is not null)
            HandleSynchronizedScroll(_leftScroll, _rightScroll, e);
    }

    private void RightScroll_ScrollChanged(object sender, ScrollChangedEventArgs e)
    {
        if (_rightScroll is not null && _leftScroll is not null)
            HandleSynchronizedScroll(_rightScroll, _leftScroll, e);
    }

    private void HandleSynchronizedScroll(ScrollViewer source, ScrollViewer target, ScrollChangedEventArgs e)
    {
        if (_isShuttingDown || _isUpdatingUi)
            return;

        if (Math.Abs(e.VerticalChange) < 0.01 && Math.Abs(e.HorizontalChange) < 0.01)
            return;

        long now = Environment.TickCount64;

        if (_scrollMaster is not null &&
            !ReferenceEquals(_scrollMaster, source) &&
            (now - _lastMasterScrollTick) < ScrollEchoSuppressionMs)
        {
            return;
        }

        _scrollMaster = source;
        _lastMasterScrollTick = now;

        PropagateScrollOffsets(source, target);
    }

    private static void PropagateScrollOffsets(ScrollViewer source, ScrollViewer target)
    {
        double maxV = Math.Max(0.0, target.ScrollableHeight);
        double clampedV = Math.Clamp(source.VerticalOffset, 0.0, maxV);
        if (Math.Abs(target.VerticalOffset - clampedV) > 0.5)
        {
            target.ScrollToVerticalOffset(clampedV);
        }

        double maxH = Math.Max(0.0, target.ScrollableWidth);
        double clampedH = Math.Clamp(source.HorizontalOffset, 0.0, maxH);
        if (Math.Abs(target.HorizontalOffset - clampedH) > 0.5)
        {
            target.ScrollToHorizontalOffset(clampedH);
        }
    }

    private void AlignRightScrollToLeft()
    {
        if (_isShuttingDown)
            return;

        EnsureScrollViewersAttached();
        if (_leftScroll is null || _rightScroll is null)
            return;

        _scrollMaster = _leftScroll;
        _lastMasterScrollTick = Environment.TickCount64;
        PropagateScrollOffsets(_leftScroll, _rightScroll);
    }

    // ==================== КОНВЕЙЕР САНИТИЗАЦИИ И ОТРИСОВКА ====================

    private void LeftEditor_TextChanged(object? sender, EventArgs e)
    {
        if (_isUpdatingUi || _isShuttingDown)
            return;

        if (DiffOnlyCheck.IsChecked != true)
        {
            _fullOriginalText = LeftEditor.Text;
            _debounceTimer.Stop();
            _debounceTimer.Start();

            if (_searchController.IsOpen)
                _searchController.ScheduleDebouncedRefresh();
        }
    }

    private async Task RunSanitizationAsync()
    {
        if (_isShuttingDown)
            return;

        _debounceTimer.Stop();

        if (_sanitizeCts is not null)
        {
            _sanitizeCts.Cancel();
            _sanitizeCts.Dispose();
            _sanitizeCts = null;
        }

        var cts = new CancellationTokenSource();
        _sanitizeCts = cts;
        int myVersion = ++_sanitizeRunVersion;

        string textToProcess = _fullOriginalText;
        SanitizeOptions options = _app.SessionState.BuildOptions(_app.Config);

        try
        {
            SanitizeResult result = await _app.Pipeline.SanitizeAsync(textToProcess, options, cts.Token);
            if (_isShuttingDown || cts.IsCancellationRequested || myVersion != _sanitizeRunVersion)
                return;

            _currentResult = result;
            RenderSanitizeResult(result);
        }
        catch (OperationCanceledException)
        {
        }
    }

    private void RenderSanitizeResult(SanitizeResult result)
    {
        if (_isShuttingDown)
            return;

        EnsureScrollViewersAttached();

        bool diffOnly = DiffOnlyCheck.IsChecked == true;
        EditorViewData viewData = diffOnly
            ? DiffViewHelper.BuildDiffOnlyView(result, contextLines: 2)
            : DiffViewHelper.BuildFullView(result);

        _currentViewData = viewData;

        bool prevUpdating = _isUpdatingUi;
        _isUpdatingUi = true;
        try
        {
            double savedLeftV = _leftScroll?.VerticalOffset ?? LeftEditor.VerticalOffset;
            double savedLeftH = _leftScroll?.HorizontalOffset ?? LeftEditor.HorizontalOffset;

            LeftEditor.IsReadOnly = diffOnly;
            UpdateLeftModeHint(diffOnly);

            bool leftTextReplaced = false;
            if (diffOnly)
            {
                if (!string.Equals(LeftEditor.Text, viewData.LeftDisplayText, StringComparison.Ordinal))
                {
                    LeftEditor.Text = viewData.LeftDisplayText;
                    leftTextReplaced = true;
                }
            }
            else if (!string.Equals(LeftEditor.Text, result.OriginalText, StringComparison.Ordinal))
            {
                int caret = Math.Min(LeftEditor.CaretOffset, result.OriginalText.Length);
                LeftEditor.Text = result.OriginalText;
                LeftEditor.CaretOffset = caret;
                leftTextReplaced = true;
            }

            if (!string.Equals(RightEditor.Text, viewData.RightDisplayText, StringComparison.Ordinal))
            {
                RightEditor.Text = viewData.RightDisplayText;
            }

            _leftColorizer.HighlightedLineNumber = -1;
            _rightColorizer.HighlightedLineNumber = -1;
            _leftColorizer.SetSpans(viewData.LeftHighlights);
            _rightColorizer.SetSpans(viewData.RightHighlights);

            if (_searchController.IsOpen)
            {
                _searchController.RefreshMatches(scrollToActive: false, resetIndex: false);
            }

            LeftEditor.TextArea.TextView.Redraw();
            RightEditor.TextArea.TextView.Redraw();

            RebuildVaultTable(result);
            UpdateStatusAndNavigationCounters(result);

            if (_leftScroll is not null)
            {
                _scrollMaster = _leftScroll;
                _lastMasterScrollTick = Environment.TickCount64;

                if (leftTextReplaced && !diffOnly)
                {
                    _leftScroll.ScrollToVerticalOffset(savedLeftV);
                    _leftScroll.ScrollToHorizontalOffset(savedLeftH);
                }
            }

            AlignRightScrollToLeft();
        }
        finally
        {
            _isUpdatingUi = prevUpdating;
        }

        _ = Dispatcher.InvokeAsync(AlignRightScrollToLeft, DispatcherPriority.Loaded);
    }

    private void RebuildVaultTable(SanitizeResult result)
    {
        _vaultRows.Clear();
        foreach (VaultEntry entry in result.VaultEntries)
        {
            (Brush bg, Brush fg) = GetCategoryBadgeBrushes(entry.Category.GetUiGroup());
            _vaultRows.Add(new VaultRowViewModel(entry, bg, fg));
        }

        VaultHeaderText.Text = LocalizationService.Format(
            "Loc.Main.VaultHeaderFmt",
            result.UniqueReplacementsCount,
            result.TotalReplacementsCount);
    }

    private void VaultRowCheckBox_Click(object sender, RoutedEventArgs e)
    {
        if (_isUpdatingUi || _isShuttingDown)
            return;

        if (sender is CheckBox cb && cb.DataContext is VaultRowViewModel row)
        {
            bool enabled = cb.IsChecked == true;
            row.SetIsEnabledSilently(enabled);

            if (enabled)
                _app.SessionState.DisabledVaultKeys.Remove(row.VaultKey);
            else
                _app.SessionState.DisabledVaultKeys.Add(row.VaultKey);

            _ = RunSanitizationAsync();
        }
    }

    private void UpdateStatusAndNavigationCounters(SanitizeResult result)
    {
        List<SanitizedMatch> activeMatches = GetActiveMatches();
        if (activeMatches.Count == 0)
        {
            _currentMatchNavIndex = -1;
            NavPositionText.Text = "0 / 0";
        }
        else
        {
            if (_currentMatchNavIndex >= activeMatches.Count)
                _currentMatchNavIndex = activeMatches.Count - 1;

            NavPositionText.Text = _currentMatchNavIndex < 0
                ? $"0 / {activeMatches.Count}"
                : $"{_currentMatchNavIndex + 1} / {activeMatches.Count}";
        }

        StatsStatusText.Text = LocalizationService.Format(
            "Loc.Main.StatusBarFmt",
            result.LineCount,
            result.UniqueReplacementsCount,
            result.TotalReplacementsCount,
            result.ElapsedMilliseconds,
            GetLocalizedEncodingDisplay());
    }

    private string GetLocalizedEncodingDisplay() => _currentSourceKind switch
    {
        SourceEncodingKind.Clipboard => LocalizationService.Get("Loc.Common.Clipboard"),
        SourceEncodingKind.ClipboardTray => LocalizationService.Get("Loc.Common.ClipboardTray"),
        _ => _currentEncodingName
    };

    private List<SanitizedMatch> GetActiveMatches() =>
        _currentResult.Matches.Where(static m => m.IsEnabled).ToList();

    private void LoadNewSourceText(string text, SourceEncodingKind sourceKind, string encodingName = "UTF-8")
    {
        if (_isShuttingDown)
            return;

        EnsureScrollViewersAttached();
        _debounceTimer.Stop();
        _currentSourceKind = sourceKind;
        _currentEncodingName = encodingName;
        _fullOriginalText = text ?? string.Empty;
        _currentMatchNavIndex = -1;

        bool prevUpdating = _isUpdatingUi;
        _isUpdatingUi = true;
        try
        {
            if (DiffOnlyCheck.IsChecked != true)
            {
                LeftEditor.Text = _fullOriginalText;
            }

            SetScrollMaster(_leftScroll);
            LeftEditor.ScrollToHome();
            RightEditor.ScrollToHome();
        }
        finally
        {
            _isUpdatingUi = prevUpdating;
        }

        _ = RunSanitizationAsync();
    }

    // ==================== ЗАВЕРШЕНИЕ РАБОТЫ ====================

    private void ExitAppBtn_Click(object sender, RoutedEventArgs e)
    {
        _app.RequestExit();
    }

    public void PrepareForExit()
    {
        if (_isShuttingDown)
            return;

        _isShuttingDown = true;
        _isUpdatingUi = true;
        _copyFeedbackVersion++;

        _debounceTimer.Stop();
        _searchController.StopTimers();
        CloseFloatingWindowProgrammatically();

        if (_sanitizeCts is not null)
        {
            try
            {
                _sanitizeCts.Cancel();
                _sanitizeCts.Dispose();
            }
            catch
            {
            }

            _sanitizeCts = null;
        }

        if (_leftScroll is not null)
            _leftScroll.ScrollChanged -= LeftScroll_ScrollChanged;

        if (_rightScroll is not null)
            _rightScroll.ScrollChanged -= RightScroll_ScrollChanged;

        LeftEditor.TextChanged -= LeftEditor_TextChanged;
        IsVisibleChanged -= MainWindow_IsVisibleChanged;
        _app.ThemeChanged -= OnAppThemeChanged;
        _app.TrayClipboardSanitized -= OnTrayClipboardSanitized;
        LocalizationService.LanguageChanged -= OnAppLanguageChanged;

        CaptureWindowGeometryIntoConfig();
    }

    // ==================== ОБРАБОТЧИКИ ВЕРХНЕЙ ПАНЕЛИ ====================

    private void PasteBtn_Click(object sender, RoutedEventArgs e)
    {
        if (ClipboardService.TryGetText(out string clipText))
        {
            LoadNewSourceText(clipText, SourceEncodingKind.Clipboard);
        }
    }

    private void OpenFileBtn_Click(object sender, RoutedEventArgs e)
    {
        var dlg = new OpenFileDialog
        {
            Title = LocalizationService.Get("Loc.Main.OpenFileDialogTitle"),
            Filter = LocalizationService.Get("Loc.Main.OpenFileDialogFilter")
        };

        if (dlg.ShowDialog(this) == true)
        {
            OpenFileFromPath(dlg.FileName);
        }
    }

    private void OpenFileFromPath(string filePath)
    {
        try
        {
            (string content, string encodingName) = ClipboardService.ReadFileWithAutoEncoding(filePath);
            LoadNewSourceText(content, SourceEncodingKind.RawEncoding, encodingName);
        }
        catch (Exception ex)
        {
            MessageBox.Show(
                this,
                LocalizationService.Format("Loc.Main.FileReadErrorFmt", ex.Message),
                LocalizationService.Get("Loc.Main.FileReadErrorTitle"),
                MessageBoxButton.OK,
                MessageBoxImage.Warning);
        }
    }

    private void ClearBtn_Click(object sender, RoutedEventArgs e)
    {
        _debounceTimer.Stop();
        _sanitizeCts?.Cancel();
        _sanitizeRunVersion++;

        _app.Pipeline.Vault.Clear();
        _app.SessionState.Clear();

        _fullOriginalText = string.Empty;
        _currentSourceKind = SourceEncodingKind.RawEncoding;
        _currentEncodingName = "UTF-8";
        _currentMatchNavIndex = -1;
        _currentResult = SanitizeResult.Empty(_app.Config.ReplacementStyle);
        _currentViewData = null;

        bool prevUpdating = _isUpdatingUi;
        _isUpdatingUi = true;
        try
        {
            LeftEditor.Text = string.Empty;
            RightEditor.Text = string.Empty;
            _leftColorizer.HighlightedLineNumber = -1;
            _rightColorizer.HighlightedLineNumber = -1;
            _leftColorizer.SetSpans([]);
            _rightColorizer.SetSpans([]);

            if (_searchController.IsOpen)
            {
                _searchController.RefreshMatches(scrollToActive: false, resetIndex: false);
            }

            LeftEditor.TextArea.TextView.Redraw();
            RightEditor.TextArea.TextView.Redraw();

            _vaultRows.Clear();
            VaultHeaderText.Text = LocalizationService.Format("Loc.Main.VaultHeaderFmt", 0, 0);
            UpdateStatusAndNavigationCounters(_currentResult);
        }
        finally
        {
            _isUpdatingUi = prevUpdating;
        }
    }

    private void PrevMatchBtn_Click(object sender, RoutedEventArgs e) => NavigateMatch(delta: -1);

    private void NextMatchBtn_Click(object sender, RoutedEventArgs e) => NavigateMatch(delta: +1);

    private void NavigateMatch(int delta)
    {
        List<SanitizedMatch> active = GetActiveMatches();
        if (active.Count == 0)
            return;

        if (_currentMatchNavIndex < 0)
            _currentMatchNavIndex = delta > 0 ? 0 : active.Count - 1;
        else
            _currentMatchNavIndex = (_currentMatchNavIndex + delta + active.Count) % active.Count;

        SanitizedMatch target = active[_currentMatchNavIndex];
        NavPositionText.Text = $"{_currentMatchNavIndex + 1} / {active.Count}";
        ScrollToSanitizedMatch(target);
    }

    private void ScrollToSanitizedMatch(SanitizedMatch match)
    {
        EnsureScrollViewersAttached();

        int targetDisplayLine = match.LineNumber;
        if (DiffOnlyCheck.IsChecked == true && _currentViewData is not null)
        {
            if (_currentViewData.OriginalLineToDisplayLine.TryGetValue(match.LineNumber, out int mappedLine))
                targetDisplayLine = mappedLine;
            else
                return;
        }

        targetDisplayLine = Math.Clamp(targetDisplayLine, 1, Math.Max(1, LeftEditor.LineCount));

        _leftColorizer.HighlightedLineNumber = targetDisplayLine;
        _rightColorizer.HighlightedLineNumber = targetDisplayLine;

        SetScrollMaster(_leftScroll);

        if (DiffOnlyCheck.IsChecked != true)
        {
            if (match.OriginalEnd <= LeftEditor.Document.TextLength)
                LeftEditor.Select(match.OriginalStart, match.OriginalLength);

            if (match.ReplacedEnd <= RightEditor.Document.TextLength)
                RightEditor.Select(match.ReplacedStart, match.ReplacedLength);
        }

        LeftEditor.ScrollTo(targetDisplayLine, 1);
        RightEditor.ScrollTo(targetDisplayLine, 1);
        LeftEditor.TextArea.TextView.Redraw();
        RightEditor.TextArea.TextView.Redraw();

        _ = Dispatcher.InvokeAsync(AlignRightScrollToLeft, DispatcherPriority.Loaded);
    }

    private void DiffOnlyCheck_Changed(object sender, RoutedEventArgs e)
    {
        if (_isUpdatingUi || _isShuttingDown)
            return;

        RenderSanitizeResult(_currentResult);
    }

    private void ReplacementStyleCombo_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (_isUpdatingUi || _isShuttingDown)
            return;

        _app.Config.ReplacementStyle = ReplacementStyleCombo.SelectedIndex == 1
            ? ReplacementStyle.ValidSyntax
            : ReplacementStyle.Placeholders;

        _app.SaveConfig();
        _ = RunSanitizationAsync();
    }

    private void FilterCheck_Changed(object sender, RoutedEventArgs e)
    {
        if (_isUpdatingUi || _isShuttingDown)
            return;

        AppConfig cfg = _app.Config;
        cfg.EnableNetwork = FilterNetworkCheck.IsChecked == true;
        cfg.EnableTokens = FilterTokensCheck.IsChecked == true;
        cfg.EnablePasswords = FilterPasswordsCheck.IsChecked == true;
        cfg.EnableDomains = FilterDomainsCheck.IsChecked == true;
        cfg.EnablePii = FilterPiiCheck.IsChecked == true;
        cfg.EnableEntropy = FilterEntropyCheck.IsChecked == true;
        cfg.EnableCustomRules = FilterCustomCheck.IsChecked == true;

        _app.SaveConfig();
        _ = RunSanitizationAsync();
    }

    private async void CopyAllBtn_Click(object sender, RoutedEventArgs e)
    {
        if (_isShuttingDown)
            return;

        if (!ClipboardService.TrySetText(_currentResult.SanitizedText))
            return;

        if (_app.Config.MinimizeToTrayOnCopy)
        {
            Hide();
            return;
        }

        int myVersion = ++_copyFeedbackVersion;
        CopiedFeedbackText.Visibility = Visibility.Visible;
        CopyAllBtn.Content = LocalizationService.Get("Loc.Common.Copied");

        await Task.Delay(1500);

        if (!_isShuttingDown && myVersion == _copyFeedbackVersion)
        {
            CopiedFeedbackText.Visibility = Visibility.Collapsed;
            CopyAllBtn.Content = LocalizationService.Get("Loc.Main.CopyAllBtn");
        }
    }

    // ==================== DRAG & DROP И КОНТЕКСТНОЕ МЕНЮ ПКМ (БЕЛЫЙ И ЧЁРНЫЙ СПИСКИ) ====================

    private void LeftEditor_PreviewDragOver(object sender, DragEventArgs e)
    {
        if (e.Data.GetDataPresent(DataFormats.FileDrop))
        {
            e.Effects = DragDropEffects.Copy;
            e.Handled = true;
        }
    }

    private void LeftEditor_PreviewDrop(object sender, DragEventArgs e)
    {
        if (e.Data.GetData(DataFormats.FileDrop) is string[] files && files.Length > 0)
        {
            string firstFile = files[0];
            if (File.Exists(firstFile))
            {
                e.Handled = true;
                OpenFileFromPath(firstFile);
            }
        }
    }

    private void LeftEditor_PreviewMouseRightButtonDown(object sender, MouseButtonEventArgs e)
    {
        _lastFocusedEditorIsRight = false;
        _leftRightClickOffset = GetOffsetFromMousePoint(LeftEditor, e.GetPosition(LeftEditor));

        // Если ничего не выделено мышью, ставим каретку точно под курсор перед открытием контекстного меню
        if (LeftEditor.SelectionLength == 0 && _leftRightClickOffset >= 0)
        {
            LeftEditor.CaretOffset = _leftRightClickOffset;
        }
    }

    private void RightEditor_PreviewMouseRightButtonDown(object sender, MouseButtonEventArgs e)
    {
        _lastFocusedEditorIsRight = true;
        _rightRightClickOffset = GetOffsetFromMousePoint(RightEditor, e.GetPosition(RightEditor));

        if (RightEditor.SelectionLength == 0 && _rightRightClickOffset >= 0)
        {
            RightEditor.CaretOffset = _rightRightClickOffset;
        }
    }

    private static int GetOffsetFromMousePoint(TextEditor editor, Point point)
    {
        TextViewPosition? pos = editor.GetPositionFromPoint(point);
        if (!pos.HasValue || editor.Document is null)
            return -1;

        int line = Math.Clamp(pos.Value.Line, 1, Math.Max(1, editor.Document.LineCount));
        var docLine = editor.Document.GetLineByNumber(line);
        int col = Math.Clamp(pos.Value.Column, 1, docLine.Length + 1);
        return editor.Document.GetOffset(line, col);
    }

    private (string TargetText, SecretCategory? Category) ResolveEditorContextTarget(
        TextEditor editor,
        bool isRightPanel,
        int rightClickOffset)
    {
        string selected = editor.SelectedText;
        if (!string.IsNullOrEmpty(selected))
        {
            SecretCategory? matchedCategory = FindCategoryForSelectedText(selected);
            return (selected, matchedCategory);
        }

        if (_currentViewData is not null)
        {
            int offset = rightClickOffset >= 0 ? rightClickOffset : editor.CaretOffset;
            IReadOnlyList<DisplayedSecretSpan> spans = isRightPanel
                ? _currentViewData.RightSecretSpans
                : _currentViewData.LeftSecretSpans;

            DisplayedSecretSpan? hit = EditorViewData.FindSecretAtOffset(spans, offset);
            if (hit.HasValue)
                return (hit.Value.OriginalValue, hit.Value.Category);
        }

        return (string.Empty, null);
    }

    private SecretCategory? FindCategoryForSelectedText(string selected)
    {
        foreach (VaultEntry entry in _currentResult.VaultEntries)
        {
            if (string.Equals(entry.OriginalValue, selected, StringComparison.OrdinalIgnoreCase))
                return entry.Category;
        }

        return null;
    }

    private void LeftEditor_ContextMenuOpening(object sender, ContextMenuEventArgs e)
    {
        MenuCopySelection.IsEnabled = !string.IsNullOrEmpty(LeftEditor.SelectedText);

        (string targetText, SecretCategory? targetCategory) = ResolveEditorContextTarget(
            LeftEditor,
            isRightPanel: false,
            _leftRightClickOffset);

        ConfigureEditorSecretContextMenu(
            targetText,
            targetCategory,
            MenuMaskSeparator,
            MenuMaskSession,
            MenuAddToBlacklist,
            MenuExcludeSeparator,
            MenuExcludeSession,
            MenuAddToAllowlist,
            MenuTemplateSeparator,
            MenuTemplateSubmenu);
    }

    private void RightEditor_ContextMenuOpening(object sender, ContextMenuEventArgs e)
    {
        RightMenuCopySelection.IsEnabled = !string.IsNullOrEmpty(RightEditor.SelectedText);

        (string targetText, SecretCategory? targetCategory) = ResolveEditorContextTarget(
            RightEditor,
            isRightPanel: true,
            _rightRightClickOffset);

        ConfigureEditorSecretContextMenu(
            targetText,
            targetCategory,
            RightMenuMaskSeparator,
            RightMenuMaskSession,
            RightMenuAddToBlacklist,
            RightMenuExcludeSeparator,
            RightMenuExcludeSession,
            RightMenuAddToAllowlist,
            RightMenuTemplateSeparator,
            RightMenuTemplateSubmenu);
    }

    private void ConfigureEditorSecretContextMenu(
        string targetText,
        SecretCategory? targetCategory,
        Separator maskSeparator,
        MenuItem maskSessionItem,
        MenuItem addBlacklistItem,
        Separator excludeSeparator,
        MenuItem excludeSessionItem,
        MenuItem addAllowlistItem,
        Separator templateSeparator,
        MenuItem templateSubmenu)
    {
        _contextMenuTargetText = targetText;
        bool hasTarget = !string.IsNullOrWhiteSpace(targetText);
        Visibility targetVisibility = hasTarget ? Visibility.Visible : Visibility.Collapsed;

        maskSeparator.Visibility = targetVisibility;
        maskSessionItem.Visibility = targetVisibility;
        addBlacklistItem.Visibility = targetVisibility;
        excludeSeparator.Visibility = targetVisibility;
        excludeSessionItem.Visibility = targetVisibility;
        addAllowlistItem.Visibility = targetVisibility;
        templateSeparator.Visibility = targetVisibility;
        templateSubmenu.Visibility = targetVisibility;

        if (hasTarget)
        {
            string preview = TruncateForMenu(targetText, maxLength: 30);
            maskSessionItem.Header = LocalizationService.Format("Loc.Main.CtxMaskSessionFmt", preview);
            addBlacklistItem.Header = LocalizationService.Format("Loc.Main.CtxAddBlacklistFmt", preview);
            excludeSessionItem.Header = LocalizationService.Format("Loc.Main.CtxExcludeSessionFmt", preview);
            addAllowlistItem.Header = LocalizationService.Format("Loc.Main.CtxAddAllowlistFmt", preview);

            PopulateTemplateSubmenu(templateSubmenu, targetText, targetCategory);
        }
        else
        {
            templateSubmenu.Items.Clear();
        }
    }

    private void PopulateTemplateSubmenu(MenuItem submenu, string targetText, SecretCategory? category)
    {
        submenu.Items.Clear();

        IReadOnlyList<WildcardSuggestion> suggestions = WildcardTemplateGenerator.Generate(targetText, category);
        foreach (WildcardSuggestion suggestion in suggestions)
        {
            string pattern = suggestion.Pattern;
            var item = new MenuItem
            {
                Header = $"{EscapeMenuAccessKey(pattern)}  ({suggestion.Description})"
            };
            item.Click += (_, _) => OpenWildcardPatternDialog(targetText, pattern, suggestions);
            submenu.Items.Add(item);
        }

        if (suggestions.Count > 0)
            submenu.Items.Add(new Separator());

        var customItem = new MenuItem { Header = LocalizationService.Get("Loc.Main.CtxCustomPattern") };
        customItem.Click += (_, _) => OpenWildcardPatternDialog(targetText, targetText, suggestions);
        submenu.Items.Add(customItem);
    }

    private void OpenWildcardPatternDialog(
        string originalValue,
        string initialPattern,
        IReadOnlyList<WildcardSuggestion> suggestions)
    {
        var dlg = new WildcardPatternDialog(
            originalValue,
            initialPattern,
            suggestions,
            _fullOriginalText,
            _currentResult.Matches)
        {
            Owner = this,
            Icon = _app.TrayService?.WindowIconSource
        };

        if (dlg.ShowDialog() == true &&
            dlg.SelectedAction != WildcardRuleAction.None &&
            WildcardMatcher.IsValidPattern(dlg.NormalizedPattern))
        {
            ApplyWildcardRuleAction(dlg.SelectedAction, dlg.NormalizedPattern);
        }
    }

    private void ApplyWildcardRuleAction(WildcardRuleAction action, string pattern)
    {
        switch (action)
        {
            case WildcardRuleAction.ExcludeSession:
                _app.SessionState.ManualSecrets.RemoveAll(s => string.Equals(s, pattern, StringComparison.OrdinalIgnoreCase));
                AddUniqueIgnoreCase(_app.SessionState.SessionExcludedValues, pattern);
                _ = RunSanitizationAsync();
                break;

            case WildcardRuleAction.AddToAllowlist:
                AddValueToPermanentAllowlist(pattern);
                break;

            case WildcardRuleAction.MaskSession:
                RemoveIgnoreCase(_app.SessionState.SessionExcludedValues, pattern);
                if (!_app.SessionState.ManualSecrets.Contains(pattern, StringComparer.OrdinalIgnoreCase))
                    _app.SessionState.ManualSecrets.Add(pattern);
                EnsureCustomRulesEnabled();
                _ = RunSanitizationAsync();
                break;

            case WildcardRuleAction.AddToBlacklist:
                RemoveIgnoreCase(_app.SessionState.SessionExcludedValues, pattern);
                _app.Config.AllowlistItems.RemoveAll(s => string.Equals(s, pattern, StringComparison.OrdinalIgnoreCase));
                if (!_app.Config.Blacklist.Contains(pattern, StringComparer.OrdinalIgnoreCase))
                    _app.Config.Blacklist.Add(pattern);
                EnsureCustomRulesEnabled();
                _app.SaveConfig();
                _ = RunSanitizationAsync();
                break;
        }
    }

    private static void AddUniqueIgnoreCase(HashSet<string> set, string value)
    {
        foreach (string existing in set)
        {
            if (string.Equals(existing, value, StringComparison.OrdinalIgnoreCase))
                return;
        }

        set.Add(value);
    }

    private static void RemoveIgnoreCase(HashSet<string> set, string value)
    {
        set.RemoveWhere(s => string.Equals(s, value, StringComparison.OrdinalIgnoreCase));
    }

    private void MenuMaskSession_Click(object sender, RoutedEventArgs e)
    {
        string target = _contextMenuTargetText;
        if (string.IsNullOrEmpty(target))
            return;

        _app.SessionState.SessionExcludedValues.Remove(target);
        if (!_app.SessionState.ManualSecrets.Contains(target, StringComparer.Ordinal))
        {
            _app.SessionState.ManualSecrets.Add(target);
        }

        EnsureCustomRulesEnabled();
        _ = RunSanitizationAsync();
    }

    private void MenuAddToBlacklist_Click(object sender, RoutedEventArgs e)
    {
        string target = _contextMenuTargetText;
        if (string.IsNullOrEmpty(target))
            return;

        _app.SessionState.SessionExcludedValues.Remove(target);

        // Удаляем из Белого списка, если строка была там
        _app.Config.AllowlistItems.RemoveAll(s => string.Equals(s, target, StringComparison.OrdinalIgnoreCase));

        if (!_app.Config.Blacklist.Contains(target, StringComparer.OrdinalIgnoreCase))
        {
            _app.Config.Blacklist.Add(target);
        }

        EnsureCustomRulesEnabled();
        _app.SaveConfig();
        _ = RunSanitizationAsync();
    }

    private void MenuExcludeSession_Click(object sender, RoutedEventArgs e)
    {
        string target = _contextMenuTargetText;
        if (string.IsNullOrEmpty(target))
            return;

        _app.SessionState.ManualSecrets.RemoveAll(s => string.Equals(s, target, StringComparison.Ordinal));
        _app.SessionState.SessionExcludedValues.Add(target);
        _ = RunSanitizationAsync();
    }

    private void MenuAddToAllowlist_Click(object sender, RoutedEventArgs e)
    {
        AddValueToPermanentAllowlist(_contextMenuTargetText);
    }

    private void AddValueToPermanentAllowlist(string? value)
    {
        if (string.IsNullOrEmpty(value) || string.IsNullOrWhiteSpace(value))
            return;

        // Удаляем из сессионных скрытий и из постоянного Чёрного списка, если строка была там
        _app.SessionState.ManualSecrets.RemoveAll(s => string.Equals(s, value, StringComparison.OrdinalIgnoreCase));
        _app.Config.Blacklist.RemoveAll(s => string.Equals(s, value, StringComparison.OrdinalIgnoreCase));

        if (!_app.Config.AllowlistItems.Contains(value, StringComparer.OrdinalIgnoreCase))
        {
            _app.Config.AllowlistItems.Add(value);
        }

        _app.SaveConfig();
        _ = RunSanitizationAsync();
    }

    private void EnsureCustomRulesEnabled()
    {
        if (!_app.Config.EnableCustomRules)
        {
            _app.Config.EnableCustomRules = true;
            ApplyFontAndFilterControlsFromConfig();
        }
    }

    private void LeftCopyMenu_Click(object sender, RoutedEventArgs e) => LeftEditor.Copy();

    private void LeftSelectAllMenu_Click(object sender, RoutedEventArgs e) => LeftEditor.SelectAll();

    private void RightCopyMenu_Click(object sender, RoutedEventArgs e) => RightEditor.Copy();

    private void RightSelectAllMenu_Click(object sender, RoutedEventArgs e) => RightEditor.SelectAll();

    // ==================== НИЖНЯЯ ТАБЛИЦА «КАРТА ЗАМЕН» ====================

    private void VaultExpander_StateChanged(object sender, RoutedEventArgs e)
    {
        if (_isUpdatingUi || _isShuttingDown)
            return;

        bool expanded = VaultExpander.IsExpanded;
        if (!expanded && VaultPanelRow.ActualHeight > 60)
        {
            _savedVaultHeight = VaultPanelRow.ActualHeight;
            _app.Config.VaultPanelHeight = _savedVaultHeight;
        }

        _app.Config.IsVaultExpanded = expanded;
        ApplyVaultExpanderLayout(expanded);
        _app.SaveConfig();
    }

    private void ApplyVaultExpanderLayout(bool expanded)
    {
        if (expanded)
        {
            VaultSplitter.Visibility = Visibility.Visible;
            VaultSplitterRow.Height = new GridLength(5);
            VaultPanelRow.MinHeight = 90;
            VaultPanelRow.Height = new GridLength(Math.Max(90, _savedVaultHeight));
        }
        else
        {
            VaultSplitter.Visibility = Visibility.Collapsed;
            VaultSplitterRow.Height = new GridLength(0);
            VaultPanelRow.MinHeight = 0;
            VaultPanelRow.Height = GridLength.Auto;
        }
    }

    private void VaultGrid_MouseDoubleClick(object sender, MouseButtonEventArgs e) => JumpToSelectedVaultRow();

    private void VaultGotoFirstMenu_Click(object sender, RoutedEventArgs e) => JumpToSelectedVaultRow();

    private void JumpToSelectedVaultRow()
    {
        if (VaultGrid.SelectedItem is not VaultRowViewModel row)
            return;

        SanitizedMatch? match = _currentResult.Matches.FirstOrDefault(m => m.VaultKey == row.VaultKey);
        if (match is not null)
            ScrollToSanitizedMatch(match);
    }

    private void VaultAddAllowlistMenu_Click(object sender, RoutedEventArgs e)
    {
        if (VaultGrid.SelectedItem is VaultRowViewModel row)
            AddValueToPermanentAllowlist(row.OriginalValue);
    }

    private void VaultCopyOriginalMenu_Click(object sender, RoutedEventArgs e)
    {
        if (VaultGrid.SelectedItem is VaultRowViewModel row)
            ClipboardService.TrySetText(row.OriginalValue);
    }

    private void VaultGrid_ContextMenuOpening(object sender, ContextMenuEventArgs e)
    {
        if (VaultGrid.SelectedItem is VaultRowViewModel row && !string.IsNullOrWhiteSpace(row.OriginalValue))
        {
            VaultTemplateSubmenu.IsEnabled = true;
            PopulateTemplateSubmenu(VaultTemplateSubmenu, row.OriginalValue, row.Category);
        }
        else
        {
            VaultTemplateSubmenu.Items.Clear();
            VaultTemplateSubmenu.IsEnabled = false;
        }
    }

    // ==================== ДИАЛОГИ, СТАТУСБАР, ТЕМА И ТРЕЙ ====================

    private void RestoreAiBtn_Click(object sender, RoutedEventArgs e)
    {
        e.Handled = true;
        var dlg = new RestoreDialog
        {
            Owner = this,
            Icon = _app.TrayService?.WindowIconSource
        };
        dlg.ShowDialog();
    }

    private void SettingsBtn_Click(object sender, RoutedEventArgs e)
    {
        var settingsWin = new SettingsWindow
        {
            Owner = this,
            Icon = _app.TrayService?.WindowIconSource
        };

        if (settingsWin.ShowDialog() == true)
        {
            ApplyFontAndFilterControlsFromConfig();
            _ = RunSanitizationAsync();
        }
    }

    private void TopmostCheck_Changed(object sender, RoutedEventArgs e)
    {
        if (_isUpdatingUi || _isShuttingDown)
            return;

        bool top = TopmostCheck.IsChecked == true;
        Topmost = top;
        _app.Config.Topmost = top;
        _app.SaveConfig();
    }

    private void ThemeToggleBtn_Click(object sender, RoutedEventArgs e)
    {
        if (_isShuttingDown)
            return;

        _app.ApplyTheme(!_app.Config.IsDarkTheme);
        _app.SaveConfig();
    }

    private void OnAppThemeChanged(bool isDark)
    {
        if (_isShuttingDown)
            return;

        bool prevUpdating = _isUpdatingUi;
        _isUpdatingUi = true;
        try
        {
            UpdateThemeButtonCaption();
            ApplyThemeVisualsToEditors();
            _searchPanel.RefreshThemeBrushes();

            if (_searchController.IsOpen)
            {
                _searchController.RefreshMatches(scrollToActive: false, resetIndex: false);
            }

            foreach (VaultRowViewModel row in _vaultRows)
            {
                (Brush bg, Brush fg) = GetCategoryBadgeBrushes(row.Category.GetUiGroup());
                row.BadgeBackground = bg;
                row.BadgeForeground = fg;
            }

            VaultGrid.Items.Refresh();
        }
        finally
        {
            _isUpdatingUi = prevUpdating;
        }
    }

    private void UpdateThemeButtonCaption()
    {
        ThemeToggleBtn.Content = _app.Config.IsDarkTheme
            ? LocalizationService.Get("Loc.Main.ThemeLight")
            : LocalizationService.Get("Loc.Main.ThemeDark");
    }

    private void UpdateLeftModeHint(bool diffOnly)
    {
        LeftModeHintText.Text = diffOnly
            ? LocalizationService.Get("Loc.Main.BeforeModeHintDiffOnly")
            : LocalizationService.Get("Loc.Main.BeforeModeHintDefault");
    }

    private void OnAppLanguageChanged()
    {
        if (_isShuttingDown)
            return;

        ApplyLocalizedDynamicUi(refreshDiffView: true);
    }

    private void ApplyLocalizedDynamicUi(bool refreshDiffView)
    {
        bool prevUpdating = _isUpdatingUi;
        _isUpdatingUi = true;
        try
        {
            VaultColEnabled.Header = LocalizationService.Get("Loc.Main.VaultColEnabled");
            VaultColCategory.Header = LocalizationService.Get("Loc.Main.VaultColCategory");
            VaultColOriginal.Header = LocalizationService.Get("Loc.Main.VaultColOriginal");
            VaultColReplaced.Header = LocalizationService.Get("Loc.Main.VaultColReplaced");
            VaultColCount.Header = LocalizationService.Get("Loc.Main.VaultColCount");

            int styleIdx = ReplacementStyleCombo.SelectedIndex;
            StylePlaceholdersItem.Content = LocalizationService.Get("Loc.Main.StylePlaceholders");
            StyleValidSyntaxItem.Content = LocalizationService.Get("Loc.Main.StyleValidSyntax");
            if (styleIdx >= 0)
            {
                ReplacementStyleCombo.SelectedIndex = -1;
                ReplacementStyleCombo.SelectedIndex = styleIdx;
            }

            UpdateThemeButtonCaption();
            UpdateLeftModeHint(DiffOnlyCheck.IsChecked == true);

            if (CopiedFeedbackText.Visibility != Visibility.Visible)
                CopyAllBtn.Content = LocalizationService.Get("Loc.Main.CopyAllBtn");

            VaultHeaderText.Text = LocalizationService.Format(
                "Loc.Main.VaultHeaderFmt",
                _currentResult.UniqueReplacementsCount,
                _currentResult.TotalReplacementsCount);

            foreach (VaultRowViewModel row in _vaultRows)
                row.NotifyLanguageChanged();

            UpdateStatusAndNavigationCounters(_currentResult);
            _searchPanel.RefreshLocalization();
        }
        finally
        {
            _isUpdatingUi = prevUpdating;
        }

        if (refreshDiffView && DiffOnlyCheck.IsChecked == true)
        {
            RenderSanitizeResult(_currentResult);
        }
    }

    private void ApplyThemeVisualsToEditors()
    {
        if (TryFindResource("EditorBgBrush") is Brush editorBg)
        {
            LeftEditor.Background = editorBg;
            RightEditor.Background = editorBg;
        }

        if (TryFindResource("TextPrimaryBrush") is Brush textFg)
        {
            LeftEditor.Foreground = textFg;
            RightEditor.Foreground = textFg;
        }

        if (TryFindResource("EditorLineNumFgBrush") is Brush lineNumFg)
        {
            LeftEditor.LineNumbersForeground = lineNumFg;
            RightEditor.LineNumbersForeground = lineNumFg;
        }

        _leftColorizer.RefreshThemeBrushes();
        _rightColorizer.RefreshThemeBrushes();
        _leftSearchHighlighter.RefreshThemeBrushes();
        _rightSearchHighlighter.RefreshThemeBrushes();
        LeftEditor.TextArea.TextView.Redraw();
        RightEditor.TextArea.TextView.Redraw();
    }

    private void OnTrayClipboardSanitized(SanitizeResult result)
    {
        if (_isShuttingDown)
            return;

        _debounceTimer.Stop();
        _currentSourceKind = SourceEncodingKind.ClipboardTray;
        _currentEncodingName = "UTF-8";
        _fullOriginalText = result.OriginalText;
        _currentResult = result;
        RenderSanitizeResult(result);
    }

    private void MainWindow_Closing(object? sender, CancelEventArgs e)
    {
        if (!_app.IsExiting && !_isShuttingDown)
        {
            CaptureWindowGeometryIntoConfig();
            _app.SaveConfig();

            e.Cancel = true;
            Hide();

            if (!_trayHintShownOnce)
            {
                _trayHintShownOnce = true;
                _app.TrayService?.ShowBalloon(
                    LocalizationService.Get("Loc.Main.MinimizedToTrayTitle"),
                    LocalizationService.Get("Loc.Main.MinimizedToTrayBody"));
            }
        }
    }

    private void CaptureWindowGeometryIntoConfig()
    {
        AppConfig cfg = _app.Config;
        cfg.IsMaximized = WindowState == WindowState.Maximized;

        if (WindowState == WindowState.Normal)
        {
            cfg.WindowWidth = Width;
            cfg.WindowHeight = Height;
            cfg.WindowLeft = Left;
            cfg.WindowTop = Top;
        }
        else if (RestoreBounds is { Width: > 0, Height: > 0 } rb)
        {
            cfg.WindowWidth = rb.Width;
            cfg.WindowHeight = rb.Height;
            cfg.WindowLeft = rb.Left;
            cfg.WindowTop = rb.Top;
        }

        if (VaultExpander.IsExpanded && VaultPanelRow.ActualHeight > 60)
            cfg.VaultPanelHeight = VaultPanelRow.ActualHeight;
    }

    private (Brush Bg, Brush Fg) GetCategoryBadgeBrushes(SecretUiGroup group)
    {
        string bgKey = group switch
        {
            SecretUiGroup.Network => "CatNetworkBgBrush",
            SecretUiGroup.TokenOrUrl => "CatTokenBgBrush",
            SecretUiGroup.Password => "CatPasswordBgBrush",
            _ => "CatDomainBgBrush"
        };

        string fgKey = group switch
        {
            SecretUiGroup.Network => "CatNetworkFgBrush",
            SecretUiGroup.TokenOrUrl => "CatTokenFgBrush",
            SecretUiGroup.Password => "CatPasswordFgBrush",
            _ => "CatDomainFgBrush"
        };

        Brush bg = TryFindResource(bgKey) as Brush ?? Brushes.LightGray;
        Brush fg = TryFindResource(fgKey) as Brush ?? Brushes.Black;
        return (bg, fg);
    }

    private static string TruncateForMenu(string text, int maxLength = 30)
    {
        string singleLine = text
            .Replace("\r\n", " ", StringComparison.Ordinal)
            .Replace('\r', ' ')
            .Replace('\n', ' ')
            .Trim();

        if (singleLine.Length > maxLength)
            singleLine = singleLine[..maxLength] + "...";

        return EscapeMenuAccessKey(singleLine);
    }

    private static string EscapeMenuAccessKey(string text)
    {
        // В WPF MenuItem символ '_' трактуется как мнемонический AccessKey, поэтому удваиваем '_' для точного отображения
        return text.Replace("_", "__", StringComparison.Ordinal);
    }
}