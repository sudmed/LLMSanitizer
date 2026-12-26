using System.Windows;
using System.Windows.Media;
using ICSharpCode.AvalonEdit.Document;
using ICSharpCode.AvalonEdit.Rendering;
using LLMSanitizer.Core.Engine;
using LLMSanitizer.Core.Models;

namespace LLMSanitizer.App.Controls;

/// <summary>
/// Диапазон inline-подсветки секрета в документе AvalonEdit.
/// </summary>
public readonly record struct HighlightSpan(int Start, int Length, SecretUiGroup UiGroup)
{
    public int End => Start + Length;
}

/// <summary>
/// Диапазон совпадения текстового поиска в документе AvalonEdit.
/// </summary>
public readonly record struct SearchMatchSpan(int Start, int Length)
{
    public int End => Start + Length;
}

/// <summary>
/// Высокопроизводительный раскрасчик секретов AvalonEdit (O(log N) бинарный поиск по видимым строкам).
/// В левой панели подсвечивает найденные секреты коралловым фоном,
/// в правой панели — плейсхолдеры/фейки пастельными цветами по категориям.
/// </summary>
public sealed class SanitizerColorizer : DocumentColorizingTransformer
{
    private readonly bool _isSourcePanel;
    private HighlightSpan[] _spans = [];

    private Brush _sourceBg = Brushes.LightCoral;
    private Brush _sourceFg = Brushes.DarkRed;

    private Brush _netBg = Brushes.LightBlue;
    private Brush _netFg = Brushes.DarkBlue;

    private Brush _tokBg = Brushes.Plum;
    private Brush _tokFg = Brushes.Indigo;

    private Brush _pwdBg = Brushes.NavajoWhite;
    private Brush _pwdFg = Brushes.SaddleBrown;

    private Brush _domBg = Brushes.LightGreen;
    private Brush _domFg = Brushes.DarkGreen;

    private Brush _skippedMarkerFg = Brushes.Gray;
    private Brush _activeLineBg = Brushes.Transparent;

    public int HighlightedLineNumber { get; set; } = -1;

    public SanitizerColorizer(bool isSourcePanel)
    {
        _isSourcePanel = isSourcePanel;
        RefreshThemeBrushes();
    }

    public void SetSpans(IReadOnlyList<HighlightSpan> sortedSpans)
    {
        if (sortedSpans is null || sortedSpans.Count == 0)
        {
            _spans = [];
            return;
        }

        var copy = new HighlightSpan[sortedSpans.Count];
        for (int i = 0; i < sortedSpans.Count; i++)
            copy[i] = sortedSpans[i];

        Array.Sort(copy, static (a, b) => a.Start.CompareTo(b.Start));
        _spans = copy;
    }

    public void RefreshThemeBrushes()
    {
        _sourceBg = ThemeBrushResolver.GetBrush("HighlightSourceBgBrush", _sourceBg);
        _sourceFg = ThemeBrushResolver.GetBrush("HighlightSourceFgBrush", _sourceFg);

        _netBg = ThemeBrushResolver.GetBrush("CatNetworkBgBrush", _netBg);
        _netFg = ThemeBrushResolver.GetBrush("CatNetworkFgBrush", _netFg);

        _tokBg = ThemeBrushResolver.GetBrush("CatTokenBgBrush", _tokBg);
        _tokFg = ThemeBrushResolver.GetBrush("CatTokenFgBrush", _tokFg);

        _pwdBg = ThemeBrushResolver.GetBrush("CatPasswordBgBrush", _pwdBg);
        _pwdFg = ThemeBrushResolver.GetBrush("CatPasswordFgBrush", _pwdFg);

        _domBg = ThemeBrushResolver.GetBrush("CatDomainBgBrush", _domBg);
        _domFg = ThemeBrushResolver.GetBrush("CatDomainFgBrush", _domFg);

        _skippedMarkerFg = ThemeBrushResolver.GetBrush("TextSecondaryBrush", _skippedMarkerFg);
        _activeLineBg = ThemeBrushResolver.GetBrush("ActiveLineBgBrush", _activeLineBg);
    }

    protected override void ColorizeLine(DocumentLine line)
    {
        if (line.Length == 0)
            return;

        int lineStart = line.Offset;
        int lineEnd = line.EndOffset;

        if (line.Length <= 80 && CurrentContext.Document.GetCharAt(lineStart) == '-')
        {
            string lineText = CurrentContext.Document.GetText(lineStart, line.Length);
            if (DiffViewBuilder.IsSkippedLinesMarker(lineText.AsSpan()))
            {
                ChangeLinePart(lineStart, lineEnd, element =>
                {
                    element.TextRunProperties.SetForegroundBrush(_skippedMarkerFg);
                    Typeface tf = element.TextRunProperties.Typeface;
                    element.TextRunProperties.SetTypeface(new Typeface(
                        tf.FontFamily,
                        FontStyles.Italic,
                        FontWeights.Normal,
                        tf.Stretch));
                });
                return;
            }
        }

        if (line.LineNumber == HighlightedLineNumber)
        {
            ChangeLinePart(lineStart, lineEnd, element =>
            {
                element.TextRunProperties.SetBackgroundBrush(_activeLineBg);
            });
        }

        HighlightSpan[] spans = _spans;
        if (spans.Length == 0)
            return;

        int idx = FindFirstIntersectingIndex(spans, lineStart);
        while (idx < spans.Length)
        {
            HighlightSpan span = spans[idx];
            if (span.Start >= lineEnd)
                break;

            int partStart = Math.Max(span.Start, lineStart);
            int partEnd = Math.Min(span.End, lineEnd);

            if (partEnd > partStart)
            {
                (Brush bg, Brush fg) = GetColorsForSpan(span.UiGroup);
                ChangeLinePart(partStart, partEnd, element =>
                {
                    element.TextRunProperties.SetBackgroundBrush(bg);
                    element.TextRunProperties.SetForegroundBrush(fg);
                });
            }

            idx++;
        }
    }

    private (Brush Bg, Brush Fg) GetColorsForSpan(SecretUiGroup group)
    {
        if (_isSourcePanel)
            return (_sourceBg, _sourceFg);

        return group switch
        {
            SecretUiGroup.Network => (_netBg, _netFg),
            SecretUiGroup.TokenOrUrl => (_tokBg, _tokFg),
            SecretUiGroup.Password => (_pwdBg, _pwdFg),
            _ => (_domBg, _domFg)
        };
    }

    private static int FindFirstIntersectingIndex(HighlightSpan[] spans, int lineStart)
    {
        int lo = 0;
        int hi = spans.Length - 1;
        int result = spans.Length;

        while (lo <= hi)
        {
            int mid = lo + ((hi - lo) >> 1);
            if (spans[mid].End > lineStart)
            {
                result = mid;
                hi = mid - 1;
            }
            else
            {
                lo = mid + 1;
            }
        }

        return result;
    }
}

/// <summary>
/// Лёгкий раскрасчик результатов поиска по тексту AvalonEdit (O(log N) по видимым строкам).
/// Подсвечивает все найденные вхождения золотистым фоном, а текущее активное совпадение — ярким оранжевым.
/// </summary>
public sealed class SearchHighlightTransformer : DocumentColorizingTransformer
{
    private SearchMatchSpan[] _spans = [];
    private Brush _matchBg = Brushes.Gold;
    private Brush _matchFg = Brushes.Black;
    private Brush _activeMatchBg = Brushes.DarkOrange;
    private Brush _activeMatchFg = Brushes.White;

    public int ActiveMatchOffset { get; set; } = -1;

    public SearchHighlightTransformer()
    {
        RefreshThemeBrushes();
    }

    public void SetMatches(IReadOnlyList<SearchMatchSpan> sortedMatches, int activeMatchOffset = -1)
    {
        ActiveMatchOffset = activeMatchOffset;

        if (sortedMatches is null || sortedMatches.Count == 0)
        {
            _spans = [];
            return;
        }

        var copy = new SearchMatchSpan[sortedMatches.Count];
        for (int i = 0; i < sortedMatches.Count; i++)
            copy[i] = sortedMatches[i];

        _spans = copy;
    }

    public void Clear()
    {
        _spans = [];
        ActiveMatchOffset = -1;
    }

    public void RefreshThemeBrushes()
    {
        _matchBg = ThemeBrushResolver.GetBrush("SearchMatchBgBrush", _matchBg);
        _matchFg = ThemeBrushResolver.GetBrush("SearchMatchFgBrush", _matchFg);
        _activeMatchBg = ThemeBrushResolver.GetBrush("SearchActiveMatchBgBrush", _activeMatchBg);
        _activeMatchFg = ThemeBrushResolver.GetBrush("SearchActiveMatchFgBrush", _activeMatchFg);
    }

    protected override void ColorizeLine(DocumentLine line)
    {
        SearchMatchSpan[] spans = _spans;
        if (spans.Length == 0 || line.Length == 0)
            return;

        int lineStart = line.Offset;
        int lineEnd = line.EndOffset;

        int idx = FindFirstIntersectingIndex(spans, lineStart);
        while (idx < spans.Length)
        {
            SearchMatchSpan span = spans[idx];
            if (span.Start >= lineEnd)
                break;

            int partStart = Math.Max(span.Start, lineStart);
            int partEnd = Math.Min(span.End, lineEnd);

            if (partEnd > partStart)
            {
                bool isActive = span.Start == ActiveMatchOffset;
                Brush bg = isActive ? _activeMatchBg : _matchBg;
                Brush fg = isActive ? _activeMatchFg : _matchFg;

                ChangeLinePart(partStart, partEnd, element =>
                {
                    element.TextRunProperties.SetBackgroundBrush(bg);
                    element.TextRunProperties.SetForegroundBrush(fg);
                    if (isActive)
                    {
                        Typeface tf = element.TextRunProperties.Typeface;
                        element.TextRunProperties.SetTypeface(new Typeface(
                            tf.FontFamily,
                            tf.Style,
                            FontWeights.Bold,
                            tf.Stretch));
                    }
                });
            }

            idx++;
        }
    }

    private static int FindFirstIntersectingIndex(SearchMatchSpan[] spans, int lineStart)
    {
        int lo = 0;
        int hi = spans.Length - 1;
        int result = spans.Length;

        while (lo <= hi)
        {
            int mid = lo + ((hi - lo) >> 1);
            if (spans[mid].End > lineStart)
            {
                result = mid;
                hi = mid - 1;
            }
            else
            {
                lo = mid + 1;
            }
        }

        return result;
    }
}

internal static class ThemeBrushResolver
{
    public static Brush GetBrush(string key, Brush fallback)
    {
        if (Application.Current?.TryFindResource(key) is Brush brush)
        {
            if (brush.CanFreeze && !brush.IsFrozen)
            {
                Brush clone = brush.Clone();
                clone.Freeze();
                return clone;
            }

            return brush;
        }

        return fallback;
    }
}