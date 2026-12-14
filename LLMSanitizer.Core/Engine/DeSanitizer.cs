using System.Text;

namespace LLMSanitizer.Core.Engine;

/// <summary>
/// Восстанавливает замаскированные значения в ответах ИИ обратно в оригинальные значения.
/// Замены выполняются строго в порядке убывания длины ключа без цепных повторных подстановок.
/// </summary>
public static class DeSanitizer
{
    private readonly record struct ReplacementSpan(int Start, int Length, string OriginalValue);

    public static string Restore(string? sanitizedOrAiText, SessionVault vault)
    {
        ArgumentNullException.ThrowIfNull(vault);
        return Restore(sanitizedOrAiText, vault.GetReverseMappingsSnapshot());
    }

    public static string Restore(string? sanitizedOrAiText, IReadOnlyDictionary<string, string> reverseMappings)
    {
        if (string.IsNullOrEmpty(sanitizedOrAiText) || reverseMappings is null || reverseMappings.Count == 0)
            return sanitizedOrAiText ?? string.Empty;

        // Сортируем ключи строго по убыванию длины (чтобы <IP_LOCAL_10> или 10.255.0.10
        // обрабатывались раньше <IP_LOCAL_1> и 10.255.0.1)
        var orderedKeys = reverseMappings
            .Where(static kv => !string.IsNullOrEmpty(kv.Key))
            .OrderByDescending(static kv => kv.Key.Length)
            .ThenBy(static kv => kv.Key, StringComparer.Ordinal)
            .ToArray();

        if (orderedKeys.Length == 0)
            return sanitizedOrAiText;

        var occupied = new bool[sanitizedOrAiText.Length];
        var spans = new List<ReplacementSpan>();

        foreach ((string replacedKey, string originalValue) in orderedKeys)
        {
            int keyLen = replacedKey.Length;
            if (keyLen > sanitizedOrAiText.Length)
                continue;

            bool endsWithDigit = char.IsAsciiDigit(replacedKey[^1]);
            int searchFrom = 0;

            while (searchFrom <= sanitizedOrAiText.Length - keyLen)
            {
                int idx = sanitizedOrAiText.IndexOf(replacedKey, searchFrom, StringComparison.Ordinal);
                if (idx < 0)
                    break;

                int end = idx + keyLen;

                // Если ключ заканчивается на цифру (например 10.255.0.1 или REDACTED_TOKEN_1),
                // не заменяем его внутри более длинного числа (например 10.255.0.100).
                bool boundaryOk = true;
                if (endsWithDigit && end < sanitizedOrAiText.Length && char.IsAsciiDigit(sanitizedOrAiText[end]))
                    boundaryOk = false;

                if (boundaryOk && !IsRangeOccupied(occupied, idx, end))
                {
                    MarkOccupied(occupied, idx, end);
                    spans.Add(new ReplacementSpan(idx, keyLen, originalValue));
                    searchFrom = end;
                }
                else
                {
                    searchFrom = idx + 1;
                }
            }
        }

        if (spans.Count == 0)
            return sanitizedOrAiText;

        spans.Sort(static (a, b) => a.Start.CompareTo(b.Start));

        var sb = new StringBuilder(sanitizedOrAiText.Length + 64);
        int cursor = 0;
        foreach (ReplacementSpan span in spans)
        {
            if (span.Start > cursor)
                sb.Append(sanitizedOrAiText, cursor, span.Start - cursor);

            sb.Append(span.OriginalValue);
            cursor = span.Start + span.Length;
        }

        if (cursor < sanitizedOrAiText.Length)
            sb.Append(sanitizedOrAiText, cursor, sanitizedOrAiText.Length - cursor);

        return sb.ToString();
    }

    private static bool IsRangeOccupied(bool[] occupied, int start, int end)
    {
        for (int i = start; i < end; i++)
        {
            if (occupied[i])
                return true;
        }

        return false;
    }

    private static void MarkOccupied(bool[] occupied, int start, int end)
    {
        Array.Fill(occupied, true, start, end - start);
    }
}