using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Threading;
using LLMSanitizer.App.Localization;
using LLMSanitizer.Core.Engine;
using LLMSanitizer.Core.Models;

namespace LLMSanitizer.App.Views;

/// <summary>
/// Действие, выбранное пользователем в диалоге настройки wildcard-шаблона.
/// </summary>
public enum WildcardRuleAction
{
    None,
    ExcludeSession,
    AddToAllowlist,
    MaskSession,
    AddToBlacklist
}

/// <summary>
/// Компактный модальный диалог редактирования wildcard-шаблона («*»)
/// с быстрыми вариантами, валидацией и асинхронными живыми счётчиками совпадений.
/// </summary>
public partial class WildcardPatternDialog : Window
{
    private readonly string _sourceText;
    private readonly IReadOnlyList<SanitizedMatch> _currentMatches;
    private readonly DispatcherTimer _debounceTimer;
    private CancellationTokenSource? _countCts;
    private int _countVersion;
    private bool _isClosing;

    public WildcardRuleAction SelectedAction { get; private set; } = WildcardRuleAction.None;
    public string NormalizedPattern { get; private set; } = string.Empty;

    public WildcardPatternDialog(
        string originalValue,
        string initialPattern,
        IReadOnlyList<WildcardSuggestion> suggestions,
        string sourceText,
        IReadOnlyList<SanitizedMatch> currentMatches)
    {
        _sourceText = sourceText ?? string.Empty;
        _currentMatches = currentMatches ?? [];

        InitializeComponent();

        OriginalValueText.Text = originalValue;
        OriginalValueText.ToolTip = originalValue;
        SecretMatchCountText.Text = LocalizationService.Format("Loc.Wildcard.SecretMatchesFmt", 0);
        TextMatchCountText.Text = LocalizationService.Format("Loc.Wildcard.TextMatchesFmt", 0);

        PopulateQuickSuggestions(suggestions);

        _debounceTimer = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(90) };
        _debounceTimer.Tick += (_, _) =>
        {
            _debounceTimer.Stop();
            TriggerLiveCountAsync();
        };

        PatternBox.Text = initialPattern;

        Loaded += (_, _) =>
        {
            PatternBox.Focus();
            PatternBox.SelectAll();
            ValidateAndScheduleCount(immediate: true);
        };
    }

    protected override void OnClosed(EventArgs e)
    {
        _isClosing = true;
        _debounceTimer.Stop();
        CancelActiveCount();
        base.OnClosed(e);
    }

    private void PopulateQuickSuggestions(IReadOnlyList<WildcardSuggestion> suggestions)
    {
        QuickSuggestionsPanel.Children.Clear();

        if (suggestions.Count == 0)
        {
            QuickSuggestionsContainer.Visibility = Visibility.Collapsed;
            return;
        }

        foreach (WildcardSuggestion suggestion in suggestions)
        {
            string pattern = suggestion.Pattern;
            var chipBtn = new Button
            {
                Content = pattern.Replace("_", "__", StringComparison.Ordinal),
                FontFamily = new FontFamily("Consolas"),
                FontSize = 11.5,
                Padding = new Thickness(7, 2, 7, 2),
                Margin = new Thickness(0, 0, 5, 5),
                ToolTip = $"{pattern} — {suggestion.Description}"
            };

            chipBtn.Click += (_, _) =>
            {
                PatternBox.Text = pattern;
                PatternBox.Focus();
                PatternBox.CaretIndex = PatternBox.Text.Length;
            };

            QuickSuggestionsPanel.Children.Add(chipBtn);
        }
    }

    private void PatternBox_TextChanged(object sender, TextChangedEventArgs e)
    {
        if (!_isClosing)
            ValidateAndScheduleCount(immediate: false);
    }

    private void ValidateAndScheduleCount(bool immediate)
    {
        string raw = PatternBox.Text;
        bool isValid = WildcardMatcher.IsValidPattern(raw);

        ValidationWarningText.Visibility = isValid ? Visibility.Collapsed : Visibility.Visible;
        ExcludeSessionBtn.IsEnabled = isValid;
        AddAllowlistBtn.IsEnabled = isValid;
        MaskSessionBtn.IsEnabled = isValid;
        AddBlacklistBtn.IsEnabled = isValid;

        if (!isValid)
        {
            _debounceTimer.Stop();
            CancelActiveCount();
            SecretMatchCountText.Text = LocalizationService.Format("Loc.Wildcard.SecretMatchesFmt", 0);
            TextMatchCountText.Text = LocalizationService.Format("Loc.Wildcard.TextMatchesFmt", 0);
            return;
        }

        if (immediate)
        {
            _debounceTimer.Stop();
            TriggerLiveCountAsync();
        }
        else
        {
            _debounceTimer.Stop();
            _debounceTimer.Start();
        }
    }

    private async void TriggerLiveCountAsync()
    {
        if (_isClosing)
            return;

        string normalized = WildcardMatcher.NormalizePattern(PatternBox.Text);
        if (!WildcardMatcher.IsValidPattern(normalized))
            return;

        CancelActiveCount();
        var cts = new CancellationTokenSource();
        _countCts = cts;
        int myVersion = ++_countVersion;

        string textSnapshot = _sourceText;
        IReadOnlyList<SanitizedMatch> matchesSnapshot = _currentMatches;

        try
        {
            (int secretCount, int textCount) = await Task.Run(() =>
            {
                CancellationToken ct = cts.Token;
                int matchedSecrets = 0;
                ReadOnlySpan<char> patternSpan = normalized.AsSpan();

                for (int i = 0; i < matchesSnapshot.Count; i++)
                {
                    ct.ThrowIfCancellationRequested();
                    if (WildcardMatcher.IsMatch(matchesSnapshot[i].OriginalValue.AsSpan(), patternSpan))
                        matchedSecrets++;
                }

                int textMatches = WildcardMatcher.CountTextMatches(textSnapshot, normalized, ct);
                return (matchedSecrets, textMatches);
            }, cts.Token);

            if (_isClosing || cts.IsCancellationRequested || myVersion != _countVersion)
                return;

            SecretMatchCountText.Text = LocalizationService.Format("Loc.Wildcard.SecretMatchesFmt", secretCount);
            TextMatchCountText.Text = LocalizationService.Format("Loc.Wildcard.TextMatchesFmt", textCount);
        }
        catch (OperationCanceledException)
        {
        }
    }

    private void CancelActiveCount()
    {
        if (_countCts is not null)
        {
            try
            {
                _countCts.Cancel();
                _countCts.Dispose();
            }
            catch
            {
            }

            _countCts = null;
        }
    }

    private void ConfirmAction(WildcardRuleAction action)
    {
        string normalized = WildcardMatcher.NormalizePattern(PatternBox.Text);
        if (!WildcardMatcher.IsValidPattern(normalized))
            return;

        NormalizedPattern = normalized;
        SelectedAction = action;
        DialogResult = true;
        Close();
    }

    private void ExcludeSessionBtn_Click(object sender, RoutedEventArgs e) => ConfirmAction(WildcardRuleAction.ExcludeSession);

    private void AddAllowlistBtn_Click(object sender, RoutedEventArgs e) => ConfirmAction(WildcardRuleAction.AddToAllowlist);

    private void MaskSessionBtn_Click(object sender, RoutedEventArgs e) => ConfirmAction(WildcardRuleAction.MaskSession);

    private void AddBlacklistBtn_Click(object sender, RoutedEventArgs e) => ConfirmAction(WildcardRuleAction.AddToBlacklist);

    private void CancelBtn_Click(object sender, RoutedEventArgs e)
    {
        SelectedAction = WildcardRuleAction.None;
        DialogResult = false;
        Close();
    }
}
