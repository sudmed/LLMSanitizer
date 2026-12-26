using System.Text;
using LLMSanitizer.Core.Localization;
using LLMSanitizer.Core.Models;

namespace LLMSanitizer.Core.Engine;

/// <summary>
/// Формирует синхронизированное представление «Только отличия» (± N строк контекста
/// и разделителем «--- пропущено N строк ---») для обеих панелей редактора.
/// </summary>
public static class DiffViewBuilder
{
    public sealed record DiffView(string LeftFilteredText, string RightFilteredText);

    public static DiffView Build(SanitizeResult result, int contextLines = 2, string? language = null)
    {
        ArgumentNullException.ThrowIfNull(result);
        ArgumentOutOfRangeException.ThrowIfNegative(contextLines);

        if (string.IsNullOrEmpty(result.OriginalText))
            return new DiffView(string.Empty, string.Empty);

        if (result.ChangedLineNumbers.Count == 0)
        {
            string msg = FormatNoChangesMarker(result.LineCount, language);
            return new DiffView(msg, msg);
        }

        string[] origLines = SplitLinesPreserveContent(result.OriginalText);
        string[] sanLines = SplitLinesPreserveContent(result.SanitizedText);
        int lineCount = Math.Max(origLines.Length, sanLines.Length);

        var include = new bool[lineCount];
        foreach (int changedLineOneBased in result.ChangedLineNumbers)
        {
            int center = changedLineOneBased - 1;
            int from = Math.Max(0, center - contextLines);
            int to = Math.Min(lineCount - 1, center + contextLines);
            for (int i = from; i <= to; i++)
                include[i] = true;
        }

        var leftSb = new StringBuilder();
        var rightSb = new StringBuilder();
        bool hasOutput = false;
        int iLine = 0;

        while (iLine < lineCount)
        {
            if (include[iLine])
            {
                if (hasOutput)
                {
                    leftSb.AppendLine();
                    rightSb.AppendLine();
                }

                leftSb.Append(iLine < origLines.Length ? origLines[iLine] : string.Empty);
                rightSb.Append(iLine < sanLines.Length ? sanLines[iLine] : string.Empty);
                hasOutput = true;
                iLine++;
            }
            else
            {
                int skipStart = iLine;
                while (iLine < lineCount && !include[iLine])
                    iLine++;

                int skipped = iLine - skipStart;
                string marker = FormatSkippedLinesMarker(skipped, language);

                if (hasOutput)
                {
                    leftSb.AppendLine();
                    rightSb.AppendLine();
                }

                leftSb.Append(marker);
                rightSb.Append(marker);
                hasOutput = true;
            }
        }

        return new DiffView(leftSb.ToString(), rightSb.ToString());
    }

    /// <summary>
    /// Форматирует разделитель пропущенных строк для режима «Только отличия».
    /// </summary>
    public static string FormatSkippedLinesMarker(int skippedCount, string? language = null)
    {
        if (CoreLocalization.IsEnglish(language))
        {
            return skippedCount == 1
                ? "--- 1 line skipped ---"
                : $"--- {skippedCount} lines skipped ---";
        }

        return $"--- пропущено {skippedCount} строк ---";
    }

    /// <summary>
    /// Форматирует сообщение-разделитель, когда в тексте не найдено изменений.
    /// </summary>
    public static string FormatNoChangesMarker(int totalLines, string? language = null)
    {
        if (CoreLocalization.IsEnglish(language))
        {
            return totalLines == 1
                ? "--- 1 line skipped (no changes) ---"
                : $"--- {totalLines} lines skipped (no changes) ---";
        }

        return $"--- пропущено {totalLines} строк (изменений нет) ---";
    }

    /// <summary>
    /// Проверяет, является ли строка разделителем пропущенных строк (на русском или английском).
    /// </summary>
    public static bool IsSkippedLinesMarker(ReadOnlySpan<char> line)
    {
        if (!line.StartsWith("--- ", StringComparison.Ordinal) || !line.EndsWith(" ---", StringComparison.Ordinal))
            return false;

        if (line.StartsWith("--- пропущено ", StringComparison.Ordinal))
            return true;

        ReadOnlySpan<char> inner = line[4..^4];
        int digitCount = 0;
        while (digitCount < inner.Length && char.IsAsciiDigit(inner[digitCount]))
            digitCount++;

        if (digitCount == 0)
            return false;

        ReadOnlySpan<char> rest = inner[digitCount..];
        return rest.StartsWith(" line skipped", StringComparison.Ordinal)
            || rest.StartsWith(" lines skipped", StringComparison.Ordinal);
    }

    private static string[] SplitLinesPreserveContent(string text) =>
        text.Replace("\r\n", "\n", StringComparison.Ordinal)
            .Replace('\r', '\n')
            .Split('\n');
}