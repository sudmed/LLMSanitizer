namespace LLMSanitizer.Core.Models;

/// <summary>
/// Итоговый результат работы конвейера санитизации.
/// </summary>
public sealed class SanitizeResult
{
    public string OriginalText { get; init; } = string.Empty;
    public string SanitizedText { get; init; } = string.Empty;
    public ReplacementStyle ReplacementStyle { get; init; }
    public IReadOnlyList<SanitizedMatch> Matches { get; init; } = [];
    public IReadOnlyList<VaultEntry> VaultEntries { get; init; } = [];
    public int TotalReplacementsCount { get; init; }
    public int UniqueReplacementsCount { get; init; }
    public int LineCount { get; init; }
    public double ElapsedMilliseconds { get; init; }
    public IReadOnlySet<int> ChangedLineNumbers { get; init; } = new HashSet<int>();

    public static SanitizeResult Empty(ReplacementStyle style = ReplacementStyle.Placeholders) => new()
    {
        OriginalText = string.Empty,
        SanitizedText = string.Empty,
        ReplacementStyle = style,
        Matches = [],
        VaultEntries = [],
        TotalReplacementsCount = 0,
        UniqueReplacementsCount = 0,
        LineCount = 0,
        ElapsedMilliseconds = 0,
        ChangedLineNumbers = new HashSet<int>()
    };
}