namespace LLMSanitizer.Core.Engine;

/// <summary>
/// Белый список значений и доменов, которые не подлежат маскировке.
/// </summary>
public sealed class Allowlist
{
    public static readonly IReadOnlyList<string> DefaultEntries =
    [
        "127.0.0.1",
        "0.0.0.0",
        "255.255.255.255",
        "::1",
        "localhost",
        "8.8.8.8",
        "8.8.4.4",
        "1.1.1.1",
        "1.0.0.1",
        "9.9.9.9",
        "captive.apple.com",
        "github.com",
        "google.com",
        "microsoft.com",
        "openwrt.org",
        "example.com",
        "example.invalid"
    ];

    private readonly HashSet<string> _exactSet;
    private readonly List<string> _domainSuffixes;

    public Allowlist(IEnumerable<string>? items = null)
    {
        _exactSet = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        _domainSuffixes = [];

        foreach (string raw in items ?? DefaultEntries)
        {
            if (string.IsNullOrWhiteSpace(raw))
                continue;

            string trimmed = raw.Trim();
            _exactSet.Add(trimmed);

            if (LooksLikeDomain(trimmed))
            {
                string cleanDomain = trimmed.TrimStart('.');
                _domainSuffixes.Add("." + cleanDomain);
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