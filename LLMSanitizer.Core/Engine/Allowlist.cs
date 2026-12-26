namespace LLMSanitizer.Core.Engine;

/// <summary>
/// Белый список значений, IP-адресов и базовых системных/публичных доменов, которые не подлежат маскировке.
/// Для доменов проверка выполняется как по точному совпадению, так и по суффиксу поддоменов (например apple.com -> captive.apple.com).
/// </summary>
public sealed class Allowlist
{
    public static readonly IReadOnlyList<string> DefaultEntries =
    [
        "127.0.0.1",
        "0.0.0.0",
        "255.255.255.255",
        "::1",
        "8.8.8.8",
        "8.8.4.4",
        "1.1.1.1",
        "1.0.0.1",
        "9.9.9.9",
        "localhost",
        "example.com",
        "example.invalid",
        "apple.com",
        "captive.apple.com",
        "github.com",
        "google.com",
        "microsoft.com",
        "cloudflare.com",
        "openwrt.org",
        "ubuntu.com",
        "debian.org",
        "w3.org",
        "yandex.ru"
    ];

    private readonly HashSet<string> _exactSet;
    private readonly List<string> _domainSuffixes;
    private readonly List<string> _wildcardPatterns;

    public IReadOnlyList<string> WildcardPatterns => _wildcardPatterns;

    public Allowlist(IEnumerable<string>? items = null)
    {
        _exactSet = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        _domainSuffixes = [];
        _wildcardPatterns = [];

        foreach (string raw in items ?? DefaultEntries)
        {
            if (string.IsNullOrWhiteSpace(raw))
                continue;

            string trimmed = raw.Trim();

            // Шаблоны с «*» храним отдельно, чтобы не ломать точные совпадения, доменные суффиксы и UrlSafetyHelper
            if (WildcardMatcher.HasWildcard(trimmed))
            {
                string normalized = WildcardMatcher.NormalizePattern(trimmed);
                if (WildcardMatcher.IsValidPattern(normalized) &&
                    !_wildcardPatterns.Contains(normalized, StringComparer.OrdinalIgnoreCase))
                {
                    _wildcardPatterns.Add(normalized);
                }

                continue;
            }

            _exactSet.Add(trimmed);

            if (LooksLikeDomain(trimmed))
            {
                string cleanDomain = trimmed.TrimStart('.');
                string suffix = "." + cleanDomain;
                if (!_domainSuffixes.Contains(suffix, StringComparer.OrdinalIgnoreCase))
                    _domainSuffixes.Add(suffix);
            }
        }
    }

    public static List<string> GetDefaultItems() => [.. DefaultEntries];

    /// <summary>
    /// Проверяет точное вхождение значения в белый список (без учёта регистра).
    /// </summary>
    public bool IsAllowed(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
            return true;

        return _exactSet.Contains(value.Trim());
    }

    /// <summary>
    /// Проверяет совпадение значения секрета с любым wildcard-шаблоном Белого списка (без учёта регистра).
    /// </summary>
    public bool IsAllowedByWildcard(string? value)
    {
        if (string.IsNullOrEmpty(value) || _wildcardPatterns.Count == 0)
            return false;

        ReadOnlySpan<char> valueSpan = value.AsSpan();
        for (int i = 0; i < _wildcardPatterns.Count; i++)
        {
            if (WildcardMatcher.IsMatch(valueSpan, _wildcardPatterns[i].AsSpan()))
                return true;
        }

        return false;
    }

    /// <summary>
    /// Проверяет, разрешён ли указанный хост (точное совпадение либо поддомен разрешённого домена).
    /// </summary>
    public bool IsAllowedHost(string? host)
    {
        if (string.IsNullOrWhiteSpace(host))
            return false;

        string normalized = host.Trim();
        if (normalized.Length > 2 && normalized[0] == '[' && normalized[^1] == ']')
            normalized = normalized[1..^1];

        if (_exactSet.Contains(normalized))
            return true;

        foreach (string suffix in _domainSuffixes)
        {
            if (normalized.EndsWith(suffix, StringComparison.OrdinalIgnoreCase))
                return true;
        }

        return false;
    }

    private static bool LooksLikeDomain(string value)
    {
        if (value.Contains(':') || !value.Contains('.'))
            return false;

        bool hasLetter = false;
        foreach (char c in value)
        {
            if (char.IsAsciiLetter(c))
                hasLetter = true;
            else if (!char.IsAsciiDigit(c) && c != '.' && c != '-')
                return false;
        }

        return hasLetter;
    }
}