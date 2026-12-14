using System.Text;
using LLMSanitizer.Core.Models;

namespace LLMSanitizer.Core.Engine;

/// <summary>
/// Формирует синхронизированное представление «Только отличия» (± N строк контекста
/// и разделителем «--- пропущено N строк ---») для обеих панелей редактора.
/// </summary>
public static class DiffViewBuilder
{
    public sealed record DiffView(string LeftFilteredText, string RightFilteredText);

    public static DiffView Build(SanitizeResult result, int contextLines = 2)
    {
        ArgumentNullException.ThrowIfNull(result);
        ArgumentOutOfRangeException.ThrowIfNegative(contextLines);

        if (string.IsNullOrEmpty(result.OriginalText))
            return new DiffView(string.Empty, string.Empty);

        if (result.ChangedLineNumbers.Count == 0)
        {
            int total = result.LineCount;
            string msg = $"--- пропущено {total} строк (изменений нет) ---";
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
                string marker = $"--- пропущено {skipped} строк ---";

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

    private static string[] SplitLinesPreserveContent(string text) =>
        text.Replace("\r\n", "\n", StringComparison.Ordinal)
            .Replace('\r', '\n')
            .Split('\n');
}