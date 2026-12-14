namespace LLMSanitizer.Core.Models;

/// <summary>
/// Сырое совпадение, найденное одним из детекторов в исходном тексте.
/// Диапазон полуоткрытый: [Start, End).
/// </summary>
public sealed class SecretMatch
{
    public int Start { get; }
    public int Length { get; }
    public int End => Start + Length;
    public string OriginalValue { get; }
    public SecretCategory Category { get; }
    public MatchPriority Priority { get; }
    public string? CustomPrefix { get; }

    public SecretMatch(
        int start,
        int length,
        string originalValue,
        SecretCategory category,
        MatchPriority priority,
        string? customPrefix = null)
    {
        if (start < 0)
            throw new ArgumentOutOfRangeException(nameof(start));
        if (length <= 0)
            throw new ArgumentOutOfRangeException(nameof(length));

        Start = start;
        Length = length;
        OriginalValue = originalValue ?? throw new ArgumentNullException(nameof(originalValue));
        Category = category;
        Priority = priority;
        CustomPrefix = string.IsNullOrWhiteSpace(customPrefix) ? null : NormalizePrefix(customPrefix);
    }

    public string EffectivePrefix => CustomPrefix ?? Category.GetDefaultPrefix();

    public static string NormalizePrefix(string prefix)
    {
        Span<char> buffer = stackalloc char[Math.Min(prefix.Length, 48)];
        int pos = 0;
        foreach (char c in prefix.Trim())
        {
            if (pos >= buffer.Length)
                break;

            if (char.IsAsciiLetterOrDigit(c))
            {
                buffer[pos++] = char.ToUpperInvariant(c);
            }
            else if (c is '_' or '-' or ' ')
            {
                if (pos > 0 && buffer[pos - 1] != '_')
                    buffer[pos++] = '_';
            }
        }

        while (pos > 0 && buffer[pos - 1] == '_')
            pos--;

        return pos > 0 ? new string(buffer[..pos]) : "CUSTOM";
    }
}

/// <summary>
/// Разрешённое совпадение после конвейера санитизации с точными позициями
/// как в исходном («ДО»), так и в очищенном («ПОСЛЕ») тексте.
/// </summary>
public sealed class SanitizedMatch
{
    public int OriginalStart { get; init; }
    public int OriginalLength { get; init; }
    public int OriginalEnd => OriginalStart + OriginalLength;

    public int ReplacedStart { get; init; }
    public int ReplacedLength { get; init; }
    public int ReplacedEnd => ReplacedStart + ReplacedLength;

    public int LineNumber { get; init; }
    public string OriginalValue { get; init; } = string.Empty;
    public string ReplacedValue { get; init; } = string.Empty;
    public SecretCategory Category { get; init; }
    public MatchPriority Priority { get; init; }
    public string VaultKey { get; init; } = string.Empty;
    public bool IsEnabled { get; init; } = true;
}