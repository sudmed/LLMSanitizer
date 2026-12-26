using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using LLMSanitizer.App.Localization;

namespace LLMSanitizer.App.Controls;

/// <summary>
/// Единый переиспользуемый контрол интерфейса поиска (Notepad++ style),
/// работающий как в закреплённой полоске над редакторами, так и в открепляемом окне FloatingSearchWindow.
/// </summary>
public partial class SearchPanelControl : UserControl
{
    private SearchController? _controller;
    private bool _isSyncing;
    private bool _isFloating;

    public event Action? ToggleFloatingRequested;
    public event Action? CloseRequested;

    public SearchPanelControl()
    {
        InitializeComponent();
    }

    public void AttachController(SearchController controller)
    {
        if (_controller is not null)
            _controller.StateChanged -= OnControllerStateChanged;

        _controller = controller;
        _controller.StateChanged += OnControllerStateChanged;
        SyncFromController();
    }

    public void SetFloatingMode(bool isFloating)
    {
        _isFloating = isFloating;
        UpdateFloatingButtonCaption();

        if (isFloating)
        {
            CloseBtn.Visibility = Visibility.Collapsed;
            MaxWidth = 560;
        }
        else
        {
            CloseBtn.Visibility = Visibility.Visible;
            MaxWidth = double.PositiveInfinity;
        }
    }

    public void RefreshLocalization()
    {
        UpdateFloatingButtonCaption();
        UpdateCounterAndValidationVisuals();
    }

    private void UpdateFloatingButtonCaption()
    {
        if (_isFloating)
        {
            DetachToggleBtn.Content = LocalizationService.Get("Loc.Search.Dock");
            DetachToggleBtn.ToolTip = LocalizationService.Get("Loc.Search.DockTooltip");
        }
        else
        {
            DetachToggleBtn.Content = LocalizationService.Get("Loc.Search.Detach");
            DetachToggleBtn.ToolTip = LocalizationService.Get("Loc.Search.DetachTooltip");
        }
    }

    public void FocusQueryBox(bool selectAll = true)
    {
        QueryBox.Focus();
        Keyboard.Focus(QueryBox);

        if (selectAll)
            QueryBox.SelectAll();
        else
            QueryBox.CaretIndex = QueryBox.Text.Length;
    }

    public void RefreshThemeBrushes()
    {
        UpdateCounterAndValidationVisuals();
    }

    public void SyncFromController()
    {
        if (_controller is null)
            return;

        _isSyncing = true;
        try
        {
            if (!string.Equals(QueryBox.Text, _controller.Query, StringComparison.Ordinal))
                QueryBox.Text = _controller.Query;

            ScopeLeftRadio.IsChecked = _controller.Scope == SearchScope.Left;
            ScopeRightRadio.IsChecked = _controller.Scope == SearchScope.Right;
            ScopeBothRadio.IsChecked = _controller.Scope == SearchScope.Both;

            MatchCaseCheck.IsChecked = _controller.MatchCase;
            WholeWordCheck.IsChecked = _controller.WholeWord;
            UseRegexCheck.IsChecked = _controller.UseRegex;
            WrapAroundCheck.IsChecked = _controller.WrapAround;

            UpdateCounterAndValidationVisuals();
        }
        finally
        {
            _isSyncing = false;
        }
    }

    private void OnControllerStateChanged()
    {
        UpdateCounterAndValidationVisuals();
    }

    private void UpdateCounterAndValidationVisuals()
    {
        if (_controller is null)
            return;

        bool hasError = !string.IsNullOrEmpty(_controller.RegexError);

        if (hasError)
        {
            QueryBox.BorderBrush = TryFindResource("DangerTextBrush") as Brush ?? Brushes.IndianRed;
            QueryBox.ToolTip = _controller.RegexError;
            RegexErrorText.Text = _controller.RegexError;
            RegexErrorText.ToolTip = _controller.RegexError;
            RegexErrorText.Visibility = Visibility.Visible;

            CounterText.Text = LocalizationService.Get("Loc.Search.RegexErrorShort");
            CounterText.Foreground = TryFindResource("DangerTextBrush") as Brush ?? Brushes.IndianRed;
            return;
        }

        QueryBox.BorderBrush = TryFindResource("BorderBrushPrimary") as Brush ?? Brushes.Gray;
        QueryBox.ToolTip = LocalizationService.Get("Loc.Search.QueryTooltip");
        RegexErrorText.Visibility = Visibility.Collapsed;

        if (string.IsNullOrEmpty(_controller.Query))
        {
            CounterText.Text = LocalizationService.Get("Loc.Search.ZeroMatches");
            CounterText.Foreground = TryFindResource("TextSecondaryBrush") as Brush ?? Brushes.Gray;
        }
        else if (_controller.TotalCount == 0)
        {
            CounterText.Text = LocalizationService.Get("Loc.Search.ZeroMatches");
            CounterText.Foreground = TryFindResource("DangerTextBrush") as Brush ?? Brushes.IndianRed;
        }
        else
        {
            CounterText.Text = LocalizationService.Format(
                "Loc.Search.MatchCounterFmt",
                _controller.CurrentIndex + 1,
                _controller.TotalCount);
            CounterText.Foreground = TryFindResource("TextPrimaryBrush") as Brush ?? Brushes.White;
        }
    }

    private void QueryBox_TextChanged(object sender, TextChangedEventArgs e)
    {
        if (_isSyncing || _controller is null)
            return;

        _controller.Query = QueryBox.Text;
        _controller.RefreshMatches(scrollToActive: true, resetIndex: true);
    }

    private void ScopeRadio_Checked(object sender, RoutedEventArgs e)
    {
        if (_isSyncing || _controller is null)
            return;

        if (ScopeLeftRadio.IsChecked == true)
            _controller.Scope = SearchScope.Left;
        else if (ScopeRightRadio.IsChecked == true)
            _controller.Scope = SearchScope.Right;
        else if (ScopeBothRadio.IsChecked == true)
            _controller.Scope = SearchScope.Both;

        _controller.RefreshMatches(scrollToActive: true, resetIndex: true);
    }

    private void OptionCheck_Changed(object sender, RoutedEventArgs e)
    {
        if (_isSyncing || _controller is null)
            return;

        _controller.MatchCase = MatchCaseCheck.IsChecked == true;
        _controller.WholeWord = WholeWordCheck.IsChecked == true;
        _controller.UseRegex = UseRegexCheck.IsChecked == true;
        _controller.WrapAround = WrapAroundCheck.IsChecked == true;

        _controller.RefreshMatches(scrollToActive: true, resetIndex: true);
    }

    private void PrevBtn_Click(object sender, RoutedEventArgs e) => _controller?.FindPrevious();

    private void NextBtn_Click(object sender, RoutedEventArgs e) => _controller?.FindNext();

    private void DetachToggleBtn_Click(object sender, RoutedEventArgs e) => ToggleFloatingRequested?.Invoke();

    private void CloseBtn_Click(object sender, RoutedEventArgs e) => CloseRequested?.Invoke();

    private void SearchPanel_PreviewKeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key == Key.Enter)
        {
            e.Handled = true;
            if ((Keyboard.Modifiers & ModifierKeys.Shift) != 0)
                _controller?.FindPrevious();
            else
                _controller?.FindNext();
        }
        else if (e.Key == Key.Escape)
        {
            e.Handled = true;
            CloseRequested?.Invoke();
        }
        else if (e.Key == Key.F && (Keyboard.Modifiers & ModifierKeys.Control) != 0)
        {
            e.Handled = true;
            FocusQueryBox(selectAll: true);
        }
    }
}
