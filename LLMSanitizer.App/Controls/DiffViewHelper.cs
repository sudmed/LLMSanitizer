using System.Text;
using LLMSanitizer.Core.Models;

namespace LLMSanitizer.App.Controls;

/// <summary>
/// Результат построения представления для редакторов (полный режим либо «Только отличия» ±2 строки контекста)
/// с точным пересчётом координат подсветки и маппингом номеров строк для навигации.
/// </summary>
public sealed class EditorViewData
{
    public required string LeftDisplayText { get; init; }
    public required string RightDisplayText { get; init; }
    public required IReadOnlyList<HighlightSpan> LeftHighlights { get; init; }
    public required IReadOnlyList<HighlightSpan> RightHighlights { get; init; }
    public required IReadOnlyDictionary<int, int> OriginalLineToDisplayLine { get; init; }
}

/// <summary>
/// Построитель синхронного представления «ДО / ПОСЛЕ» для режима «Только отличия».
/// </summary>
public static class DiffViewHelper
{
    private readonly record struct LineSlice(int Offset, int Length);

    public static EditorViewData BuildFullView(SanitizeResult result)
    {
        var leftSpans = new List<HighlightSpan>(result.Matches.Count);
        var rightSpans = new List<HighlightSpan>(result.Matches.Count);
        var lineMap = new Dictionary<int, int>();

        foreach (SanitizedMatch m in result.Matches)
        {
            if (!m.IsEnabled)
                continue;

            SecretUiGroup group = m.Category.GetUiGroup();
            leftSpans.Add(new HighlightSpan(m.OriginalStart, m.OriginalLength, group));
            rightSpans.Add(new HighlightSpan(m.ReplacedStart, m.ReplacedLength, group));
            lineMap.TryAdd(m.LineNumber, m.LineNumber);
        }

        return new EditorViewData
        {
            LeftDisplayText = result.OriginalText,
            RightDisplayText = result.SanitizedText,
            LeftHighlights = leftSpans,
            RightHighlights = rightSpans,
            OriginalLineToDisplayLine = lineMap
        };
    }

    public static EditorViewData BuildDiffOnlyView(SanitizeResult result, int contextLines = 2)
    {
        if (string.IsNullOrEmpty(result.OriginalText))
        {
            return new EditorViewData
            {
                LeftDisplayText = string.Empty,
                RightDisplayText = string.Empty,
                LeftHighlights = [],
                RightHighlights = [],
                OriginalLineToDisplayLine = new Dictionary<int, int>()
            };
        }

        if (result.ChangedLineNumbers.Count == 0)
        {
            string marker = $"--- пропущено {result.LineCount} строк (изменений не найдено) ---";
            return new EditorViewData
            {
                LeftDisplayText = marker,
                RightDisplayText = marker,
                LeftHighlights = [],
                RightHighlights = [],
                OriginalLineToDisplayLine = new Dictionary<int, int>()
            };
        }

        List<LineSlice> origLines = ParseLineSlices(result.OriginalText);
        List<LineSlice> sanLines = ParseLineSlices(result.SanitizedText);
        int lineCount = Math.Max(origLines.Count, sanLines.Count);

        var include = new bool[lineCount];
        foreach (int changedOneBased in result.ChangedLineNumbers)
        {
            int idx = changedOneBased - 1;
            int from = Math.Max(0, idx - contextLines);
            int to = Math.Min(lineCount - 1, idx + contextLines);
            for (int i = from; i <= to; i++)
                include[i] = true;
        }

        var leftSb = new StringBuilder();
        var rightSb = new StringBuilder();

        // Отображение 0-based индекса строки полного текста -> начальное смещение в отфильтрованном тексте (-1 если скрыта)
        var filteredOrigLineOffsets = new int[lineCount];
        var filteredSanLineOffsets = new int[lineCount];
        Array.Fill(filteredOrigLineOffsets, -1);
        Array.Fill(filteredSanLineOffsets, -1);

        var lineMap = new Dictionary<int, int>();
        int displayLineNumber = 0;
        int cursor = 0;

        while (cursor < lineCount)
        {
            if (include[cursor])
            {
                if (displayLineNumber > 0)
                {
                    leftSb.Append('\n');
                    rightSb.Append('\n');
                }

                displayLineNumber++;
                lineMap[cursor + 1] = displayLineNumber;

                filteredOrigLineOffsets[cursor] = leftSb.Length;
                if (cursor < origLines.Count)
                {
                    LineSlice s = origLines[cursor];
                    leftSb.Append(result.OriginalText, s.Offset, s.Length);
                }

                filteredSanLineOffsets[cursor] = rightSb.Length;
                if (cursor < sanLines.Count)
                {
                    LineSlice s = sanLines[cursor];
                    rightSb.Append(result.SanitizedText, s.Offset, s.Length);
                }

                cursor++;
            }
            else
            {
                int skipStart = cursor;
                while (cursor < lineCount && !include[cursor])
                    cursor++;

                int skipped = cursor - skipStart;
                string marker = $"--- пропущено {skipped} строк ---";

                if (displayLineNumber > 0)
                {
                    leftSb.Append('\n');
                    rightSb.Append('\n');
                }

                displayLineNumber++;
                leftSb.Append(marker);
                rightSb.Append(marker);
            }
        }

        // Пересчёт точных координат подсветки для всех активных замен
        var leftSpans = new List<HighlightSpan>(result.Matches.Count);
        var rightSpans = new List<HighlightSpan>(result.Matches.Count);

        foreach (SanitizedMatch m in result.Matches)
        {
            if (!m.IsEnabled)
                continue;

            SecretUiGroup group = m.Category.GetUiGroup();

            if (TryProjectSpan(origLines, filteredOrigLineOffsets, m.OriginalStart, m.OriginalEnd, out int lStart, out int lLen))
                leftSpans.Add(new HighlightSpan(lStart, lLen, group));

            if (TryProjectSpan(sanLines, filteredSanLineOffsets, m.ReplacedStart, m.ReplacedEnd, out int rStart, out int rLen))
                rightSpans.Add(new HighlightSpan(rStart, rLen, group));
        }

        return new EditorViewData
        {
            LeftDisplayText = leftSb.ToString(),
            RightDisplayText = rightSb.ToString(),
            LeftHighlights = leftSpans,
            RightHighlights = rightSpans,
            OriginalLineToDisplayLine = lineMap
        };
    }

    private static bool TryProjectSpan(
        List<LineSlice> sourceLines,
        int[] filteredLineOffsets,
        int startOffset,
        int endOffset,
        out int projectedStart,
        out int projectedLength)
    {
        projectedStart = 0;
        projectedLength = 0;

        if (sourceLines.Count == 0 || endOffset <= startOffset)
            return false;

        int startLineIdx = FindLineIndex(sourceLines, startOffset);
        int endLineIdx = FindLineIndex(sourceLines, Math.Max(startOffset, endOffset - 1));

        if (startLineIdx < 0 || endLineIdx < 0 ||
            startLineIdx >= filteredLineOffsets.Length ||
            endLineIdx >= filteredLineOffsets.Length)
        {
            return false;
        }

        int newStartBase = filteredLineOffsets[startLineIdx];
        int newEndBase = filteredLineOffsets[endLineIdx];
        if (newStartBase < 0 || newEndBase < 0)
            return false;

        int startCol = Math.Clamp(startOffset - sourceLines[startLineIdx].Offset, 0, sourceLines[startLineIdx].Length);
        int endCol = Math.Clamp(endOffset - sourceLines[endLineIdx].Offset, 0, sourceLines[endLineIdx].Length);

        projectedStart = newStartBase + startCol;
        int projectedEnd = newEndBase + endCol;
        projectedLength = projectedEnd - projectedStart;

        return projectedLength > 0;
    }

    private static int FindLineIndex(List<LineSlice> lines, int charOffset)
    {
        int lo = 0;
        int hi = lines.Count - 1;
        int best = 0;

        while (lo <= hi)
        {
            int mid = lo + ((hi - lo) >> 1);
            if (lines[mid].Offset <= charOffset)
            {
                best = mid;
                lo = mid + 1;
            }
            else
            {
                hi = mid - 1;
            }
        }

        return best;
    }

    private static List<LineSlice> ParseLineSlices(string text)
    {
        var list = new List<LineSlice>(Math.Max(16, text.Length / 48));
        int lineStart = 0;
        int i = 0;

        while (i < text.Length)
        {
            if (text[i] == '\r')
            {
                list.Add(new LineSlice(lineStart, i - lineStart));
                if (i + 1 < text.Length && text[i + 1] == '\n')
                    i += 2;
                else
                    i++;

                lineStart = i;
            }
            else if (text[i] == '\n')
            {
                list.Add(new LineSlice(lineStart, i - lineStart));
                i++;
                lineStart = i;
            }
            else
            {
                i++;
            }
        }

        list.Add(new LineSlice(lineStart, text.Length - lineStart));
        return list;
    }
}