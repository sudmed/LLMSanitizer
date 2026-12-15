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
using LLMSanitizer.App.Services;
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
}

/// <summary>
/// Главное двухпанельное окно LLMSanitizer («ДО / ПОСЛЕ») в стиле Total Commander.
/// </summary>
public partial class MainWindow : Window
{
    private const long ScrollEchoSuppressionMs = 150;
    private const int MaxSearchMatchesPerPane = 20_000;

    private readonly record struct SearchHit(bool IsRightPanel, int LineNumber, int Start, int Length);

    private readonly App _app;
    private readonly SanitizerColorizer _leftColorizer;
    private readonly SanitizerColorizer _rightColorizer;
    private readonly SearchHighlightTransformer _leftSearchHighlighter;
    private readonly SearchHighlightTransformer _rightSearchHighlighter;
    private readonly DispatcherTimer _debounceTimer;
    private readonly ObservableCollection<VaultRowViewModel> _vaultRows = [];

    private readonly List<SearchHit> _searchHits = [];
    private List<SearchMatchSpan> _leftSearchSpans = [];
    private List<SearchMatchSpan> _rightSearchSpans = [];
    private int _currentSearchHitIndex = -1;

    private ScrollViewer? _leftScroll;
    private ScrollViewer? _rightScroll;
    private ScrollViewer? _scrollMaster;
    private long _lastMasterScrollTick;

    private CancellationTokenSource? _sanitizeCts;
    private int _sanitizeRunVersion;
    private int _copyFeedbackVersion;
    private SanitizeResult _currentResult = SanitizeResult.Empty();
    private EditorViewData? _currentViewData;

    private string _fullOriginalText = string.Empty;
    private string _currentEncodingName = "UTF-8";
    private int _currentMatchNavIndex = -1;
    private double _savedVaultHeight = 165.0;

    private bool _isUpdatingUi;
    private bool _isShuttingDown;
    private bool _trayHintShownOnce;
    private string _contextMenuTargetText = string.Empty;

    public MainWindow()
    {
        _app = App.CurrentApp;
        _isUpdatingUi = true;

        InitializeComponent();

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

        Loaded += MainWindow_Loaded;
        Closing += MainWindow_Closing;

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

    // ==================== ПОИСК ПО ТЕКСТУ В СТИЛЕ TOTAL COMMANDER ====================

    private void SearchToggleBtn_Click(object sender, RoutedEventArgs e)
    {
        if (SearchToggleBtn.IsChecked == true)
        {
            SearchBarBorder.Visibility = Visibility.Visible;
            RefreshSearchMatches(scrollToActive: true);
            SearchQueryBox.Focus();
            SearchQueryBox.SelectAll();
        }
        else
        {
            CloseSearchBar();
        }
    }

    private void SearchCloseBtn_Click(object sender, RoutedEventArgs e) => CloseSearchBar();

    private void CloseSearchBar()
    {
        SearchToggleBtn.IsChecked = false;
        SearchBarBorder.Visibility = Visibility.Collapsed;
        ClearSearchHighlights();
    }

    private void SearchQueryBox_TextChanged(object sender, TextChangedEventArgs e)
    {
        if (_isUpdatingUi || _isShuttingDown)
            return;

        _currentSearchHitIndex = 0;
        RefreshSearchMatches(scrollToActive: true);
    }

    private void SearchQueryBox_KeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key == Key.Enter)
        {
            e.Handled = true;
            NavigateSearchHit(delta: +1);
        }
    }

    private void SearchPrevBtn_Click(object sender, RoutedEventArgs e) => NavigateSearchHit(delta: -1);

    private void SearchNextBtn_Click(object sender, RoutedEventArgs e) => NavigateSearchHit(delta: +1);

    private void SearchFilterOptions_Changed(object sender, RoutedEventArgs e)
    {
        if (_isUpdatingUi || _isShuttingDown)
            return;

        _currentSearchHitIndex = 0;
        RefreshSearchMatches(scrollToActive: true);
    }

    private void SearchScopeCombo_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (_isUpdatingUi || _isShuttingDown || SearchBarBorder is null)
            return;

        _currentSearchHitIndex = 0;
        RefreshSearchMatches(scrollToActive: true);
    }

    private void ClearSearchHighlights()
    {
        _searchHits.Clear();
        _leftSearchSpans = [];
        _rightSearchSpans = [];
        _currentSearchHitIndex = -1;

        _leftSearchHighlighter.Clear();
        _rightSearchHighlighter.Clear();
        LeftEditor.TextArea.TextView.Redraw();
        RightEditor.TextArea.TextView.Redraw();

        SearchCounterText.Text = "0 / 0";
        SearchCounterText.Foreground = TryFindResource("TextSecondaryBrush") as Brush ?? Brushes.Gray;
    }

    private void RefreshSearchMatches(bool scrollToActive)
    {
        if (_isShuttingDown || SearchBarBorder.Visibility != Visibility.Visible)
            return;

        string query = SearchQueryBox.Text;
        if (string.IsNullOrEmpty(query))
        {
            ClearSearchHighlights();
            return;
        }

        StringComparison comparison = SearchCaseCheck.IsChecked == true
            ? StringComparison.Ordinal
            : StringComparison.OrdinalIgnoreCase;

        int scopeIndex = SearchScopeCombo.SelectedIndex;
        bool searchLeft = scopeIndex is 0 or 1;
        bool searchRight = scopeIndex is 0 or 2;

        _searchHits.Clear();
        _leftSearchSpans = searchLeft ? CollectPaneSearchSpans(LeftEditor, query, comparison, isRightPanel: false, _searchHits) : [];
        _rightSearchSpans = searchRight ? CollectPaneSearchSpans(RightEditor, query, comparison, isRightPanel: true, _searchHits) : [];

        if (scopeIndex == 0 && _searchHits.Count > 1)
        {
            _searchHits.Sort(static (a, b) =>
            {
                int lineCmp = a.LineNumber.CompareTo(b.LineNumber);
                if (lineCmp != 0)
                    return lineCmp;

                int panelCmp = a.IsRightPanel.CompareTo(b.IsRightPanel);
                return panelCmp != 0 ? panelCmp : a.Start.CompareTo(b.Start);
            });
        }

        if (_searchHits.Count == 0)
        {
            _currentSearchHitIndex = -1;
            _leftSearchHighlighter.SetMatches([], -1);
            _rightSearchHighlighter.SetMatches([], -1);
            LeftEditor.TextArea.TextView.Redraw();
            RightEditor.TextArea.TextView.Redraw();

            SearchCounterText.Text = "0 / 0";
            SearchCounterText.Foreground = TryFindResource("DangerTextBrush") as Brush ?? Brushes.IndianRed;
            return;
        }

        if (_currentSearchHitIndex < 0 || _currentSearchHitIndex >= _searchHits.Count)
            _currentSearchHitIndex = 0;

        ApplyActiveSearchHitVisuals(scrollToActive);
    }

    private static List<SearchMatchSpan> CollectPaneSearchSpans(
        TextEditor editor,
        string query,
        StringComparison comparison,
        bool isRightPanel,
        List<SearchHit> allHits)
    {
        var paneSpans = new List<SearchMatchSpan>();
        string text = editor.Text;
        if (string.IsNullOrEmpty(text) || query.Length > text.Length)
            return paneSpans;

        int pos = 0;
        int docLen = editor.Document.TextLength;

        while (pos <= text.Length - query.Length && paneSpans.Count < MaxSearchMatchesPerPane)
        {
            int idx = text.IndexOf(query, pos, comparison);
            if (idx < 0)
                break;

            paneSpans.Add(new SearchMatchSpan(idx, query.Length));

            int lineNum = idx <= docLen ? editor.Document.GetLineByOffset(idx).LineNumber : 1;
            allHits.Add(new SearchHit(isRightPanel, lineNum, idx, query.Length));

            pos = idx + query.Length;
        }

        return paneSpans;
    }

    private void NavigateSearchHit(int delta)
    {
        if (SearchBarBorder.Visibility != Visibility.Visible)
            return;

        if (_searchHits.Count == 0)
        {
            RefreshSearchMatches(scrollToActive: true);
            return;
        }

        if (_currentSearchHitIndex < 0)
            _currentSearchHitIndex = delta > 0 ? 0 : _searchHits.Count - 1;
        else
            _currentSearchHitIndex = (_currentSearchHitIndex + delta + _searchHits.Count) % _searchHits.Count;

        ApplyActiveSearchHitVisuals(scrollToActive: true);
    }

    private void ApplyActiveSearchHitVisuals(bool scrollToActive)
    {
        if (_currentSearchHitIndex < 0 || _currentSearchHitIndex >= _searchHits.Count)
            return;

        SearchHit active = _searchHits[_currentSearchHitIndex];
        int leftActiveOffset = active.IsRightPanel ? -1 : active.Start;
        int rightActiveOffset = active.IsRightPanel ? active.Start : -1;

        _leftSearchHighlighter.SetMatches(_leftSearchSpans, leftActiveOffset);
        _rightSearchHighlighter.SetMatches(_rightSearchSpans, rightActiveOffset);

        SearchCounterText.Text = $"{_currentSearchHitIndex + 1} / {_searchHits.Count}";
        SearchCounterText.Foreground = TryFindResource("TextPrimaryBrush") as Brush ?? Brushes.White;

        LeftEditor.TextArea.TextView.Redraw();
        RightEditor.TextArea.TextView.Redraw();

        if (scrollToActive)
        {
            ScrollToSearchHit(active);
        }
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
            LeftModeHintText.Text = diffOnly
                ? "Режим «Только отличия» (для редактирования снимите галочку)"
                : "Drag & Drop файла | ПКМ — Белый / Чёрный список";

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

            if (SearchBarBorder.Visibility == Visibility.Visible)
            {
                RefreshSearchMatches(scrollToActive: false);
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

        VaultHeaderText.Text =
            $"Карта замен (уникальных: {result.UniqueReplacementsCount} / всего замен: {result.TotalReplacementsCount})";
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

        StatsStatusText.Text =
            $"Строк: {result.LineCount}  |  " +
            $"Замен: {result.UniqueReplacementsCount} уник. / {result.TotalReplacementsCount} всего  |  " +
            $"Время: {result.ElapsedMilliseconds:F1} мс  |  " +
            $"Кодировка: {_currentEncodingName}";
    }

    private List<SanitizedMatch> GetActiveMatches() =>
        _currentResult.Matches.Where(static m => m.IsEnabled).ToList();

    private void LoadNewSourceText(string text, string encodingName)
    {
        if (_isShuttingDown)
            return;

        EnsureScrollViewersAttached();
        _debounceTimer.Stop();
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
        _app.ThemeChanged -= OnAppThemeChanged;
        _app.TrayClipboardSanitized -= OnTrayClipboardSanitized;

        CaptureWindowGeometryIntoConfig();
    }

    // ==================== ОБРАБОТЧИКИ ВЕРХНЕЙ ПАНЕЛИ ====================

    private void PasteBtn_Click(object sender, RoutedEventArgs e)
    {
        if (ClipboardService.TryGetText(out string clipText))
        {
            LoadNewSourceText(clipText, "Буфер обмена");
        }
    }

    private void OpenFileBtn_Click(object sender, RoutedEventArgs e)
    {
        var dlg = new OpenFileDialog
        {
            Title = "Открыть лог или конфигурационный файл",
            Filter = "Логи и конфиги (*.log;*.conf;*.cfg;*.json;*.yaml;*.yml;*.ini;*.env;*.txt;*.xml)|*.log;*.conf;*.cfg;*.json;*.yaml;*.yml;*.ini;*.env;*.txt;*.xml|Все файлы (*.*)|*.*"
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
            LoadNewSourceText(content, encodingName);
        }
        catch (Exception ex)
        {
            MessageBox.Show(
                this,
                $"Не удалось прочитать файл:\n{ex.Message}",
                "Ошибка чтения файла",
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

            if (SearchBarBorder.Visibility == Visibility.Visible)
            {
                RefreshSearchMatches(scrollToActive: false);
            }

            LeftEditor.TextArea.TextView.Redraw();
            RightEditor.TextArea.TextView.Redraw();

            _vaultRows.Clear();
            VaultHeaderText.Text = "Карта замен (уникальных: 0 / всего замен: 0)";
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
        CopyAllBtn.Content = "✓ Скопировано!";

        await Task.Delay(1500);

        if (!_isShuttingDown && myVersion == _copyFeedbackVersion)
        {
            CopiedFeedbackText.Visibility = Visibility.Collapsed;
            CopyAllBtn.Content = "📋 Копировать всё";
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
        // Если ничего не выделено мышью, ставим каретку точно под курсор перед открытием контекстного меню
        if (LeftEditor.SelectionLength == 0)
        {
            TextViewPosition? pos = LeftEditor.GetPositionFromPoint(e.GetPosition(LeftEditor));
            if (pos.HasValue)
            {
                int line = Math.Clamp(pos.Value.Line, 1, Math.Max(1, LeftEditor.Document.LineCount));
                var docLine = LeftEditor.Document.GetLineByNumber(line);
                int col = Math.Clamp(pos.Value.Column, 1, docLine.Length + 1);
                LeftEditor.CaretOffset = LeftEditor.Document.GetOffset(line, col);
            }
        }
    }

    private void LeftEditor_ContextMenuOpening(object sender, ContextMenuEventArgs e)
    {
        string selected = LeftEditor.SelectedText;
        MenuCopySelection.IsEnabled = !string.IsNullOrEmpty(selected);

        // 1. Если пользователь выделил мышью текст — берём ровно LeftEditor.SelectedText.
        // 2. Иначе, если курсор находится внутри уже найденного секрета (в полном режиме) — берём OriginalValue этого секрета.
        string targetText = string.Empty;
        if (!string.IsNullOrEmpty(selected))
        {
            targetText = selected;
        }
        else if (DiffOnlyCheck.IsChecked != true)
        {
            SanitizedMatch? hit = FindMatchAtCaret();
            if (hit is not null)
                targetText = hit.OriginalValue;
        }

        _contextMenuTargetText = targetText;
        bool hasTarget = !string.IsNullOrEmpty(targetText) && !string.IsNullOrWhiteSpace(targetText);
        Visibility targetVisibility = hasTarget ? Visibility.Visible : Visibility.Collapsed;

        MenuMaskSeparator.Visibility = targetVisibility;
        MenuMaskSession.Visibility = targetVisibility;
        MenuAddToBlacklist.Visibility = targetVisibility;
        MenuExcludeSeparator.Visibility = targetVisibility;
        MenuExcludeSession.Visibility = targetVisibility;
        MenuAddToAllowlist.Visibility = targetVisibility;

        if (hasTarget)
        {
            string preview = TruncateForMenu(targetText, maxLength: 30);
            MenuMaskSession.Header = $"Скрыть везде (эта сессия): \"{preview}\"";
            MenuAddToBlacklist.Header = $"Добавить в Чёрный список (всегда скрывать): \"{preview}\"";
            MenuExcludeSession.Header = $"Исключить (эта сессия): \"{preview}\"";
            MenuAddToAllowlist.Header = $"Добавить в Белый список (никогда не скрывать): \"{preview}\"";
        }
    }

    private SanitizedMatch? FindMatchAtCaret()
    {
        int offset = LeftEditor.CaretOffset;
        foreach (SanitizedMatch m in _currentResult.Matches)
        {
            if (offset >= m.OriginalStart && offset <= m.OriginalEnd)
                return m;
        }

        return null;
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

            if (SearchBarBorder.Visibility == Visibility.Visible)
            {
                RefreshSearchMatches(scrollToActive: false);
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
        ThemeToggleBtn.Content = _app.Config.IsDarkTheme ? "☀ Светлая" : "🌙 Тёмная";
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
        _currentEncodingName = "Буфер (трей)";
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
                    "LLMSanitizer работает в фоне",
                    "Окно свёрнуто в трей. Для полного выхода нажмите кнопку «Выход» или выберите «Выход» в меню трея.");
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
        // В WPF MenuItem символ '_' трактуется как мнемонический AccessKey, поэтому удваиваем '_' для точного отображения
        string singleLine = text
            .Replace("\r\n", " ", StringComparison.Ordinal)
            .Replace('\r', ' ')
            .Replace('\n', ' ')
            .Trim();

        if (singleLine.Length > maxLength)
            singleLine = singleLine[..maxLength] + "...";

        return singleLine.Replace("_", "__", StringComparison.Ordinal);
    }
}