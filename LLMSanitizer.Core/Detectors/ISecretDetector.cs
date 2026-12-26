using LLMSanitizer.Core.Engine;
using LLMSanitizer.Core.Models;

namespace LLMSanitizer.Core.Detectors;

/// <summary>
/// Контекст запуска детекторов для одного прохода конвейера.
/// </summary>
public sealed class DetectionContext
{
    public required string Input { get; init; }
    public required SanitizeOptions Options { get; init; }
    public required Allowlist Allowlist { get; init; }
    public required SessionVault Vault { get; init; }
    public required IReadOnlyList<(int Start, int End)> SafeAllowlistedUrlSpans { get; init; }
    public IReadOnlyList<string> AllowlistWildcards { get; init; } = [];
    public required CancellationToken CancellationToken { get; init; }

    /// <summary>
    /// Проверяет за O(log K), лежит ли диапазон [start, end) внутри безопасного URL из белого списка.
    /// </summary>
    public bool IsInsideSafeAllowlistedUrl(int start, int end)
    {
        IReadOnlyList<(int Start, int End)> spans = SafeAllowlistedUrlSpans;
        int count = spans.Count;
        if (count == 0)
            return false;

        int lo = 0;
        int hi = count - 1;
        int candidateIdx = -1;

        while (lo <= hi)
        {
            int mid = lo + ((hi - lo) >> 1);
            if (spans[mid].Start <= start)
            {
                candidateIdx = mid;
                lo = mid + 1;
            }
            else
            {
                hi = mid - 1;
            }
        }

        return candidateIdx >= 0 && end <= spans[candidateIdx].End;
    }

    public bool ShouldSkipValue(string value)
    {
        if (string.IsNullOrWhiteSpace(value))
            return true;

        if (Allowlist.IsAllowed(value))
            return true;

        if (Options.SessionExcludedValues.Contains(value))
            return true;

        if (AllowlistWildcards.Count > 0)
        {
            ReadOnlySpan<char> valueSpan = value.AsSpan();
            for (int i = 0; i < AllowlistWildcards.Count; i++)
            {
                if (WildcardMatcher.IsMatch(valueSpan, AllowlistWildcards[i].AsSpan()))
                    return true;
            }
        }

        return false;
    }
}

/// <summary>
/// Базовый интерфейс детектора конфиденциальных данных.
/// </summary>
public interface ISecretDetector
{
    void Detect(DetectionContext context, List<SecretMatch> results);
}