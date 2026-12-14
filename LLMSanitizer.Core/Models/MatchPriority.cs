namespace LLMSanitizer.Core.Models;

/// <summary>
/// Приоритет детектора для разрешения пересечений диапазонов (OverlapResolver).
/// ManualRule &gt; CustomRegex &gt; PemBlock &gt; KeyValueContext &gt; SpecificToken &gt; NetworkOrPii &gt; Entropy.
/// </summary>
public enum MatchPriority
{
    Entropy = 1,
    NetworkOrPii = 2,
    SpecificToken = 3,
    KeyValueContext = 4,
    PemBlock = 5,
    CustomRegex = 6,
    ManualRule = 7
}