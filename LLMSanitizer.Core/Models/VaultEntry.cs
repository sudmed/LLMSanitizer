namespace LLMSanitizer.Core.Models;

/// <summary>
/// Запись сессионной таблицы соответствий («Карта замен»).
/// </summary>
public sealed class VaultEntry
{
    public string VaultKey { get; init; } = string.Empty;
    public SecretCategory Category { get; init; }
    public string CategoryDisplay => Category.GetDisplayName();
    public SecretUiGroup UiGroup => Category.GetUiGroup();
    public int Index { get; init; }
    public string Prefix { get; init; } = string.Empty;
    public string OriginalValue { get; init; } = string.Empty;
    public string PlaceholderValue { get; init; } = string.Empty;
    public string ValidSyntaxValue { get; init; } = string.Empty;
    public string ReplacedValue { get; init; } = string.Empty;
    public int Count { get; init; }
    public bool IsEnabled { get; set; } = true;
    public int FirstOriginalOffset { get; init; }
    public int FirstReplacedOffset { get; init; }
    public int FirstLineNumber { get; init; }

    /// <summary>
    /// Компактное представление оригинала для отображения в таблице (с обрезкой длинных PEM-блоков).
    /// </summary>
    public string DisplayOriginal
    {
        get
        {
            if (string.IsNullOrEmpty(OriginalValue))
                return string.Empty;

            string singleLine = OriginalValue
                .Replace("\r\n", " ↵ ", StringComparison.Ordinal)
                .Replace("\n", " ↵ ", StringComparison.Ordinal)
                .Replace("\r", " ↵ ", StringComparison.Ordinal);

            if (singleLine.Length <= 84)
                return singleLine;

            return string.Concat(singleLine.AsSpan(0, 40), " ... ", singleLine.AsSpan(singleLine.Length - 32));
        }
    }
}