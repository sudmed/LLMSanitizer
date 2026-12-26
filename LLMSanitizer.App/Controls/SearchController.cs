using System.Text.RegularExpressions;
using System.Windows.Threading;
using ICSharpCode.AvalonEdit;
using LLMSanitizer.App.Localization;

namespace LLMSanitizer.App.Controls;

/// <summary>
/// Область текстового поиска по панелям редактора.
/// </summary>
public enum SearchScope
{
    Left,
    Right,
    Both
}

/// <summary>
/// Одно найденное вхождение в целевом редакторе («ДО» или «ПОСЛЕ»).
/// </summary>
public readonly record struct SearchHit(bool IsRightPanel, int LineNumber, int Start, int Length);

/// <summary>
/// Контроллер состояния и движок поиска по тексту в стиле Notepad++
/// (регистр, целые слова, Regex с таймаутом 200 мс, зацикливание, области ДО/ПОСЛЕ/Обе панели).
/// Работает независимо от того, закреплена ли панель поиска в MainWindow или вынесена в FloatingSearchWindow.
/// </summary>
public sealed class SearchController
{
    private const int MaxMatchesPerPane = 20_000;
    private static readonly TimeSpan RegexTimeout = TimeSpan.FromMilliseconds(200);

    private readonly TextEditor _leftEditor;
    private readonly TextEditor _rightEditor;
    private readonly SearchHighlightTransformer _leftHighlighter;
    private readonly SearchHighlightTransformer _rightHighlighter;
    private readonly Action<SearchHit> _scrollToHit;
    private readonly DispatcherTimer _debouncedRefreshTimer;

    private enum RegexErrorKind
    {
        None,
        InvalidPattern,
        Timeout
    }

    private readonly List<SearchHit> _hits = [];
    private List<SearchMatchSpan> _leftSpans = [];
    private List<SearchMatchSpan> _rightSpans = [];
    private RegexErrorKind _regexErrorKind;
    private string? _regexErrorDetail;

    public string Query { get; set; } = string.Empty;
    public SearchScope Scope { get; set; } = SearchScope.Left;
    public bool MatchCase { get; set; }
    public bool WholeWord { get; set; }
    public bool UseRegex { get; set; }
    public bool WrapAround { get; set; } = true;
    public bool IsOpen { get; set; }
    public bool IsFloating { get; set; }

    public string? RegexError => _regexErrorKind switch
    {
        RegexErrorKind.InvalidPattern => LocalizationService.Format("Loc.Search.RegexInvalidFmt", _regexErrorDetail ?? string.Empty),
        RegexErrorKind.Timeout => LocalizationService.Get("Loc.Search.RegexTimeout"),
        _ => null
    };
    public int CurrentIndex { get; private set; } = -1;
    public int TotalCount => _hits.Count;

    public event Action? StateChanged;

    public SearchController(
        TextEditor leftEditor,
        TextEditor rightEditor,
        SearchHighlightTransformer leftHighlighter,
        SearchHighlightTransformer rightHighlighter,
        Action<SearchHit> scrollToHit)
    {
        _leftEditor = leftEditor;
        _rightEditor = rightEditor;
        _leftHighlighter = leftHighlighter;
        _rightHighlighter = rightHighlighter;
        _scrollToHit = scrollToHit;

        _debouncedRefreshTimer = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(120) };
        _debouncedRefreshTimer.Tick += (_, _) =>
        {
            _debouncedRefreshTimer.Stop();
            if (IsOpen)
                RefreshMatches(scrollToActive: false, resetIndex: false);
        };
    }

    public void ScheduleDebouncedRefresh()
    {
        if (!IsOpen)
            return;

        _debouncedRefreshTimer.Stop();
        _debouncedRefreshTimer.Start();
    }

    public void StopTimers()
    {
        _debouncedRefreshTimer.Stop();
    }

    public void ClearHighlights()
    {
        _debouncedRefreshTimer.Stop();
        _hits.Clear();
        _leftSpans = [];
        _rightSpans = [];
        CurrentIndex = -1;
        _regexErrorKind = RegexErrorKind.None;
        _regexErrorDetail = null;

        _leftHighlighter.Clear();
        _rightHighlighter.Clear();
        _leftEditor.TextArea.TextView.Redraw();
        _rightEditor.TextArea.TextView.Redraw();

        StateChanged?.Invoke();
    }

    public void RefreshMatches(bool scrollToActive, bool resetIndex = false)
    {
        _debouncedRefreshTimer.Stop();

        if (!IsOpen)
            return;

        _regexErrorKind = RegexErrorKind.None;
        _regexErrorDetail = null;

        if (string.IsNullOrEmpty(Query))
        {
            ClearHighlights();
            return;
        }

        Regex? compiledRegex = null;
        if (UseRegex)
        {
            RegexOptions options = RegexOptions.CultureInvariant | RegexOptions.Multiline;
            if (!MatchCase)
                options |= RegexOptions.IgnoreCase;

            try
            {
                compiledRegex = new Regex(Query, options, RegexTimeout);
            }
            catch (ArgumentException ex)
            {
                _hits.Clear();
                _leftSpans = [];
                _rightSpans = [];
                CurrentIndex = -1;
                _regexErrorKind = RegexErrorKind.InvalidPattern;
                _regexErrorDetail = ex.Message;

                _leftHighlighter.Clear();
                _rightHighlighter.Clear();
                _leftEditor.TextArea.TextView.Redraw();
                _rightEditor.TextArea.TextView.Redraw();

                StateChanged?.Invoke();
                return;
            }
        }

        bool searchLeft = Scope is SearchScope.Left or SearchScope.Both;
        bool searchRight = Scope is SearchScope.Right or SearchScope.Both;

        _hits.Clear();
        bool timedOut = false;

        _leftSpans = searchLeft
            ? CollectPaneMatches(_leftEditor, isRightPanel: false, compiledRegex, ref timedOut)
            : [];

        _rightSpans = searchRight
            ? CollectPaneMatches(_rightEditor, isRightPanel: true, compiledRegex, ref timedOut)
            : [];

        if (timedOut)
        {
            _regexErrorKind = RegexErrorKind.Timeout;
            _regexErrorDetail = null;
        }

        if (Scope == SearchScope.Both && _hits.Count > 1)
        {
            _hits.Sort(static (a, b) =>
            {
                int lineCmp = a.LineNumber.CompareTo(b.LineNumber);
                if (lineCmp != 0)
                    return lineCmp;

                int panelCmp = a.IsRightPanel.CompareTo(b.IsRightPanel);
                return panelCmp != 0 ? panelCmp : a.Start.CompareTo(b.Start);
            });
        }

        if (_hits.Count == 0)
        {
            CurrentIndex = -1;
            _leftHighlighter.SetMatches([], -1);
            _rightHighlighter.SetMatches([], -1);
            _leftEditor.TextArea.TextView.Redraw();
            _rightEditor.TextArea.TextView.Redraw();
            StateChanged?.Invoke();
            return;
        }

        if (resetIndex || CurrentIndex < 0 || CurrentIndex >= _hits.Count)
            CurrentIndex = 0;

        ApplyActiveHitVisuals(scrollToActive);
    }

    public void FindNext() => Navigate(delta: +1);

    public void FindPrevious() => Navigate(delta: -1);

    private void Navigate(int delta)
    {
        if (!IsOpen)
            return;

        if (_hits.Count == 0)
        {
            RefreshMatches(scrollToActive: true, resetIndex: true);
            return;
        }

        if (CurrentIndex < 0)
        {
            CurrentIndex = delta > 0 ? 0 : _hits.Count - 1;
        }
        else if (delta > 0)
        {
            if (CurrentIndex + 1 < _hits.Count)
                CurrentIndex++;
            else if (WrapAround)
                CurrentIndex = 0;
        }
        else
        {
            if (CurrentIndex - 1 >= 0)
                CurrentIndex--;
            else if (WrapAround)
                CurrentIndex = _hits.Count - 1;
        }

        ApplyActiveHitVisuals(scrollToActive: true);
    }

    private void ApplyActiveHitVisuals(bool scrollToActive)
    {
        if (CurrentIndex < 0 || CurrentIndex >= _hits.Count)
            return;

        SearchHit active = _hits[CurrentIndex];
        int leftActiveOffset = active.IsRightPanel ? -1 : active.Start;
        int rightActiveOffset = active.IsRightPanel ? active.Start : -1;

        _leftHighlighter.SetMatches(_leftSpans, leftActiveOffset);
        _rightHighlighter.SetMatches(_rightSpans, rightActiveOffset);

        _leftEditor.TextArea.TextView.Redraw();
        _rightEditor.TextArea.TextView.Redraw();

        StateChanged?.Invoke();

        if (scrollToActive)
            _scrollToHit(active);
    }

    private List<SearchMatchSpan> CollectPaneMatches(
        TextEditor editor,
        bool isRightPanel,
        Regex? regex,
        ref bool timedOut)
    {
        var paneSpans = new List<SearchMatchSpan>();
        string text = editor.Text;
        if (string.IsNullOrEmpty(text))
            return paneSpans;

        int docLen = editor.Document.TextLength;

        if (regex is not null)
        {
            try
            {
                foreach (Match m in regex.Matches(text))
                {
                    if (paneSpans.Count >= MaxMatchesPerPane)
                        break;

                    if (m.Length <= 0)
                        continue;

                    if (WholeWord && !IsWholeWordMatch(text, m.Index, m.Length))
                        continue;

                    paneSpans.Add(new SearchMatchSpan(m.Index, m.Length));
                    int lineNum = m.Index <= docLen ? editor.Document.GetLineByOffset(m.Index).LineNumber : 1;
                    _hits.Add(new SearchHit(isRightPanel, lineNum, m.Index, m.Length));
                }
            }
            catch (RegexMatchTimeoutException)
            {
                timedOut = true;
            }

            return paneSpans;
        }

        string query = Query;
        if (query.Length > text.Length)
            return paneSpans;

        StringComparison comparison = MatchCase
            ? StringComparison.Ordinal
            : StringComparison.OrdinalIgnoreCase;

        int pos = 0;
        while (pos <= text.Length - query.Length && paneSpans.Count < MaxMatchesPerPane)
        {
            int idx = text.IndexOf(query, pos, comparison);
            if (idx < 0)
                break;

            if (WholeWord && !IsWholeWordMatch(text, idx, query.Length))
            {
                pos = idx + 1;
                continue;
            }

            paneSpans.Add(new SearchMatchSpan(idx, query.Length));
            int lineNum = idx <= docLen ? editor.Document.GetLineByOffset(idx).LineNumber : 1;
            _hits.Add(new SearchHit(isRightPanel, lineNum, idx, query.Length));

            pos = idx + query.Length;
        }

        return paneSpans;
    }

    private static bool IsWholeWordMatch(string text, int start, int length)
    {
        int end = start + length;
        if (length <= 0 || start < 0 || end > text.Length)
            return false;

        bool startsWithWord = IsWordChar(text[start]);
        bool endsWithWord = IsWordChar(text[end - 1]);

        if (startsWithWord && start > 0 && IsWordChar(text[start - 1]))
            return false;

        if (endsWithWord && end < text.Length && IsWordChar(text[end]))
            return false;

        return true;
    }

    private static bool IsWordChar(char c) => char.IsLetterOrDigit(c) || c == '_';
}
