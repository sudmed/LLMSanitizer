using System.Collections.Concurrent;
using System.Text;
using System.Text.RegularExpressions;

namespace LLMSanitizer.Core.Engine;

/// <summary>
/// Без-аллокационный движок сопоставления wildcard-шаблонов (поддерживается строго только «*»,
/// символ «?» трактуется как обычный литерал, сравнение всегда без учёта регистра)
/// и единый token-bounded поиск шаблонов по тексту для Чёрного списка и живого счётчика UI.
/// </summary>
public sealed class WildcardMatcher
{
    public const int MaxWildcardMatchLength = 256;

    private const int MaxCachedRegexes = 256;
    private static readonly TimeSpan RegexTimeout = TimeSpan.FromMilliseconds(200);

    // Запрещённые символы внутри «*»: пробельные и разделители токенов
    private const string TokenWildcardClassWithoutColon = @"[^\s""'<>()\[\]{},;/\\@?&=:]";
    private const string TokenWildcardClassWithColon = @"[^\s""'<>()\[\]{},;/\\@?&=]";

    private static readonly ConcurrentDictionary<string, Regex> RegexCache = new(StringComparer.Ordinal);

    private WildcardMatcher()
    {
    }

    /// <summary>
    /// Проверяет, содержит ли шаблон символ подстановки «*».
    /// </summary>
    public static bool HasWildcard(string? pattern) =>
        !string.IsNullOrEmpty(pattern) && pattern.Contains('*');

    /// <summary>
    /// Обрезает внешние пробелы и схлопывает подряд идущие звёздочки («***» -> «*»).
    /// </summary>
    public static string NormalizePattern(string? pattern)
    {
        if (string.IsNullOrWhiteSpace(pattern))
            return string.Empty;

        ReadOnlySpan<char> trimmed = pattern.AsSpan().Trim();
        if (trimmed.IsEmpty)
            return string.Empty;

        bool hasConsecutiveStars = false;
        for (int i = 1; i < trimmed.Length; i++)
        {
            if (trimmed[i] == '*' && trimmed[i - 1] == '*')
            {
                hasConsecutiveStars = true;
                break;
            }
        }

        if (!hasConsecutiveStars)
            return trimmed.Length == pattern.Length ? pattern : trimmed.ToString();

        var sb = new StringBuilder(trimmed.Length);
        bool prevStar = false;
        for (int i = 0; i < trimmed.Length; i++)
        {
            char c = trimmed[i];
            if (c == '*')
            {
                if (!prevStar)
                {
                    sb.Append('*');
                    prevStar = true;
                }
            }
            else
            {
                sb.Append(c);
                prevStar = false;
            }
        }

        return sb.ToString();
    }

    /// <summary>
    /// Проверяет, валиден ли шаблон: не пустой, не состоит из пробелов и содержит хотя бы один
    /// непробельный литеральный символ помимо «*».
    /// </summary>
    public static bool IsValidPattern(string? pattern)
    {
        if (string.IsNullOrWhiteSpace(pattern))
            return false;

        foreach (char c in pattern)
        {
            if (c != '*' && !char.IsWhiteSpace(c))
                return true;
        }

        return false;
    }

    /// <summary>
    /// Сопоставляет строку со значением шаблона («*» — ноль или более любых символов, без учёта регистра).
    /// </summary>
    public static bool IsMatch(string? input, string? pattern)
    {
        if (input is null || pattern is null)
            return false;

        return IsMatch(input.AsSpan(), pattern.AsSpan());
    }

    /// <summary>
    /// Без-аллокационный линейный алгоритм сопоставления (two-pointer iterative backtracking без Regex).
    /// Поддерживается строго «*», символ «?» трактуется как буквальный символ, сравнение без учёта регистра.
    /// </summary>
    public static bool IsMatch(ReadOnlySpan<char> input, ReadOnlySpan<char> pattern)
    {
        int i = 0;
        int p = 0;
        int starIdx = -1;
        int matchIdx = 0;

        while (i < input.Length)
        {
            if (p < pattern.Length && pattern[p] == '*')
            {
                while (p < pattern.Length && pattern[p] == '*')
                    p++;

                starIdx = p - 1;
                matchIdx = i;
            }
            else if (p < pattern.Length &&
                     char.ToUpperInvariant(input[i]) == char.ToUpperInvariant(pattern[p]))
            {
                i++;
                p++;
            }
            else if (starIdx != -1)
            {
                matchIdx++;
                i = matchIdx;
                p = starIdx + 1;
            }
            else
            {
                return false;
            }
        }

        while (p < pattern.Length && pattern[p] == '*')
            p++;

        return p == pattern.Length;
    }

    /// <summary>
    /// Находит все вхождения шаблона в исходном тексте по правилам Чёрного списка
    /// (единый источник правды для CustomRuleDetector и живого счётчика UI).
    /// </summary>
    public static void FindTextMatches(
        string text,
        string pattern,
        Action<int, int> onMatch,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(onMatch);

        if (string.IsNullOrEmpty(text) || string.IsNullOrEmpty(pattern))
            return;

        string normalized = NormalizePattern(pattern);
        if (!IsValidPattern(normalized))
            return;

        if (!HasWildcard(normalized))
        {
            FindLiteralMatches(text, normalized, onMatch, cancellationToken);
            return;
        }

        // Быстрый pre-check по самому длинному литеральному сегменту между «*»
        string longestLiteral = GetLongestLiteralSegment(normalized);
        if (longestLiteral.Length > 0 &&
            !text.Contains(longestLiteral, StringComparison.OrdinalIgnoreCase))
        {
            return;
        }

        Regex regex = GetOrCreateTokenWildcardRegex(normalized);

        try
        {
            foreach (Match m in regex.Matches(text))
            {
                cancellationToken.ThrowIfCancellationRequested();

                if (m.Length is > 0 and <= MaxWildcardMatchLength)
                {
                    onMatch(m.Index, m.Length);
                }
            }
        }
        catch (RegexMatchTimeoutException)
        {
        }
    }

    /// <summary>
    /// Подсчитывает количество совпадений шаблона в исходном тексте по тем же правилам,
    /// которые использует CustomRuleDetector для Чёрного списка.
    /// </summary>
    public static int CountTextMatches(
        string text,
        string pattern,
        CancellationToken cancellationToken = default)
    {
        int count = 0;
        FindTextMatches(text, pattern, (_, _) => count++, cancellationToken);
        return count;
    }

    private static void FindLiteralMatches(
        string text,
        string literal,
        Action<int, int> onMatch,
        CancellationToken cancellationToken)
    {
        int len = literal.Length;
        if (len == 0 || len > text.Length)
            return;

        int searchFrom = 0;
        while (searchFrom <= text.Length - len)
        {
            cancellationToken.ThrowIfCancellationRequested();

            int idx = text.IndexOf(literal, searchFrom, StringComparison.OrdinalIgnoreCase);
            if (idx < 0)
                break;

            onMatch(idx, len);
            searchFrom = idx + len;
        }
    }

    private static string GetLongestLiteralSegment(string normalizedPattern)
    {
        int bestStart = 0;
        int bestLen = 0;
        int segStart = 0;

        for (int i = 0; i <= normalizedPattern.Length; i++)
        {
            if (i == normalizedPattern.Length || normalizedPattern[i] == '*')
            {
                int segLen = i - segStart;
                if (segLen > bestLen)
                {
                    bestStart = segStart;
                    bestLen = segLen;
                }

                segStart = i + 1;
            }
        }

        return bestLen > 0 ? normalizedPattern.Substring(bestStart, bestLen) : string.Empty;
    }

    private static Regex GetOrCreateTokenWildcardRegex(string normalizedPattern)
    {
        if (RegexCache.TryGetValue(normalizedPattern, out Regex? cached))
            return cached;

        bool allowColonInsideWildcard = normalizedPattern.Contains(':');
        string wildcardAtom = allowColonInsideWildcard
            ? TokenWildcardClassWithColon + "*"
            : TokenWildcardClassWithoutColon + "*";

        var sb = new StringBuilder(normalizedPattern.Length * 2 + 32);
        int segStart = 0;

        for (int i = 0; i < normalizedPattern.Length; i++)
        {
            if (normalizedPattern[i] == '*')
            {
                if (i > segStart)
                {
                    sb.Append(Regex.Escape(normalizedPattern.Substring(segStart, i - segStart)));
                }

                sb.Append(wildcardAtom);
                segStart = i + 1;
            }
        }

        if (segStart < normalizedPattern.Length)
        {
            sb.Append(Regex.Escape(normalizedPattern[segStart..]));
        }

        var created = new Regex(
            sb.ToString(),
            RegexOptions.NonBacktracking | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant,
            RegexTimeout);

        if (RegexCache.Count >= MaxCachedRegexes)
        {
            RegexCache.Clear();
        }

        RegexCache.TryAdd(normalizedPattern, created);
        return created;
    }
}
