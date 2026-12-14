using System.Windows;
using System.Windows.Media;
using ICSharpCode.AvalonEdit.Document;
using ICSharpCode.AvalonEdit.Rendering;
using LLMSanitizer.Core.Models;

namespace LLMSanitizer.App.Controls;

/// <summary>
/// Диапазон inline-подсветки в документе AvalonEdit.
/// </summary>
public readonly record struct HighlightSpan(int Start, int Length, SecretUiGroup UiGroup)
{
    public int End => Start + Length;
}

/// <summary>
/// Высокопроизводительный раскрасчик текста AvalonEdit (O(log N) бинарный поиск по видимым строкам).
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
        _sourceBg = GetThemeBrush("HighlightSourceBgBrush", _sourceBg);
        _sourceFg = GetThemeBrush("HighlightSourceFgBrush", _sourceFg);

        _netBg = GetThemeBrush("CatNetworkBgBrush", _netBg);
        _netFg = GetThemeBrush("CatNetworkFgBrush", _netFg);

        _tokBg = GetThemeBrush("CatTokenBgBrush", _tokBg);
        _tokFg = GetThemeBrush("CatTokenFgBrush", _tokFg);

        _pwdBg = GetThemeBrush("CatPasswordBgBrush", _pwdBg);
        _pwdFg = GetThemeBrush("CatPasswordFgBrush", _pwdFg);

        _domBg = GetThemeBrush("CatDomainBgBrush", _domBg);
        _domFg = GetThemeBrush("CatDomainFgBrush", _domFg);

        _skippedMarkerFg = GetThemeBrush("TextSecondaryBrush", _skippedMarkerFg);
        _activeLineBg = GetThemeBrush("ActiveLineBgBrush", _activeLineBg);
    }

    protected override void ColorizeLine(DocumentLine line)
    {
        if (line.Length == 0)
            return;

        int lineStart = line.Offset;
        int lineEnd = line.EndOffset;

        // Подсветка разделителя "--- пропущено N строк ---" в режиме «Только отличия»
        string lineText = CurrentContext.Document.GetText(lineStart, Math.Min(line.Length, 20));
        if (lineText.StartsWith("--- пропущено ", StringComparison.Ordinal))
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

        // Мягкая подсветка текущей строки при навигации [▲ Пред.] / [▼ След.]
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

        // Бинарный поиск первого спана, у которого End > lineStart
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

    private static Brush GetThemeBrush(string key, Brush fallback)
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