using System.Text;
using LLMSanitizer.Core.Models;

namespace LLMSanitizer.Core.Engine;

/// <summary>
/// Предложенный авто-шаблон с маской «*» и кратким описанием для UI.
/// </summary>
public sealed record WildcardSuggestion(string Pattern, string Description);

/// <summary>
/// Генератор до 5 уникальных, валидных, нетривиальных wildcard-шаблонов («*»)
/// по значению секрета и (опционально) его категории.
/// </summary>
public sealed class WildcardTemplateGenerator
{
    public const int MaxSuggestions = 5;

    private WildcardTemplateGenerator()
    {
    }

    /// <summary>
    /// Генерирует до 5 уникальных валидных шаблонов для заданного значения и категории.
    /// </summary>
    public static IReadOnlyList<WildcardSuggestion> Generate(string? value, SecretCategory? category = null)
    {
        if (string.IsNullOrWhiteSpace(value))
            return [];

        string trimmed = value.Trim();
        var suggestions = new List<WildcardSuggestion>(MaxSuggestions);
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        void TryAdd(string rawPattern, string description)
        {
            if (suggestions.Count >= MaxSuggestions)
                return;

            string normalized = WildcardMatcher.NormalizePattern(rawPattern);
            if (!WildcardMatcher.HasWildcard(normalized) || !WildcardMatcher.IsValidPattern(normalized))
                return;

            if (seen.Add(normalized))
                suggestions.Add(new WildcardSuggestion(normalized, description));
        }

        bool matchedSpecific = false;

        // 1. IPv4 (например 10.20.30.45 -> 10.20.30.*, 10.20.*)
        if (TryParseIpv4Octets(trimmed, out string[] octets))
        {
            matchedSpecific = true;
            TryAdd($"{octets[0]}.{octets[1]}.{octets[2]}.*", "маска последнего октета");
            TryAdd($"{octets[0]}.{octets[1]}.*", "маска двух октетов");
        }
        // 2. Email (например user1@corp.ru -> *@corp.ru, user*@corp.ru)
        else if (TrySplitEmail(trimmed, out string localPart, out string emailDomain))
        {
            matchedSpecific = true;
            TryAdd($"*@{emailDomain}", "весь домен");

            string? emailPrefix = ExtractEmailPrefix(localPart);
            if (!string.IsNullOrEmpty(emailPrefix))
                TryAdd($"{emailPrefix}*@{emailDomain}", "префикс + домен");
        }
        // 3. Домены / хосты (например eu123.cdn77.icu -> *.cdn77.icu, eu*.cdn77.icu, *cdn77.icu*)
        else if (category is SecretCategory.Domain or SecretCategory.Host || LooksLikeDomain(trimmed))
        {
            string[] labels = trimmed.Split('.', StringSplitOptions.RemoveEmptyEntries);
            if (labels.Length >= 2 && LooksLikeDomainLabels(labels))
            {
                matchedSpecific = true;
                string parentDomain = string.Join('.', labels[1..]);

                if (labels.Length >= 3)
                    TryAdd($"*.{parentDomain}", "все поддомены");

                if (TryReplaceDigitsInLabel(labels[0], out string maskedLeftLabel))
                    TryAdd($"{maskedLeftLabel}.{parentDomain}", "шаблон поддомена");

                string baseDomain = labels.Length >= 3 ? parentDomain : trimmed;
                TryAdd($"*{baseDomain}*", "содержит базовый домен");
            }
            else if (category == SecretCategory.Host && TryReplaceDigitsInLabel(trimmed, out string maskedHost))
            {
                matchedSpecific = true;
                TryAdd(maskedHost, "шаблон хоста");
            }
        }

        // 4. UUID / токены с '-' или '_' (например 1665d2a4-637a-45d4-9b3f-b88063f940a9)
        if (!matchedSpecific && (trimmed.Contains('-') || trimmed.Contains('_')))
        {
            if (trimmed.Length >= 3)
                TryAdd($"{trimmed[..^1]}*", "без последнего символа");

            int firstSep = trimmed.IndexOfAny(['-', '_']);
            int lastSep = trimmed.LastIndexOfAny(['-', '_']);

            if (lastSep > 0 && lastSep < trimmed.Length - 1)
                TryAdd($"{trimmed[..(lastSep + 1)]}*", "до последнего разделителя");

            if (firstSep > 0 && firstSep < trimmed.Length - 1)
                TryAdd($"{trimmed[..(firstSep + 1)]}*", "по первому сегменту");

            if (lastSep > 0 && lastSep < trimmed.Length - 1)
                TryAdd($"*{trimmed[lastSep..]}", "по последнему сегменту");
        }

        // 5. Fallback / дополнение до 4–5 вариантов
        if (trimmed.Length >= 3)
            TryAdd($"{trimmed[..^1]}*", "без последнего символа");

        if (trimmed.Length >= 6)
        {
            int half = trimmed.Length / 2;
            TryAdd($"{trimmed[..half]}*", "первая половина");
            TryAdd($"*{trimmed[half..]}", "вторая половина");
        }

        TryAdd($"*{trimmed}*", "содержит подстроку");

        return suggestions;
    }

    private static bool TryParseIpv4Octets(string value, out string[] octets)
    {
        octets = [];
        string[] parts = value.Split('.');
        if (parts.Length != 4)
            return false;

        foreach (string part in parts)
        {
            if (part.Length is 0 or > 3 || !byte.TryParse(part, out _))
                return false;
        }

        octets = parts;
        return true;
    }

    private static bool TrySplitEmail(string value, out string localPart, out string domain)
    {
        localPart = string.Empty;
        domain = string.Empty;

        int atIdx = value.IndexOf('@');
        if (atIdx <= 0 || atIdx != value.LastIndexOf('@') || atIdx >= value.Length - 3)
            return false;

        string local = value[..atIdx];
        string dom = value[(atIdx + 1)..];
        if (!dom.Contains('.') || dom.StartsWith('.') || dom.EndsWith('.') || value.Contains(' '))
            return false;

        localPart = local;
        domain = dom;
        return true;
    }

    private static string? ExtractEmailPrefix(string localPart)
    {
        // Сначала пробуем отделить префикс до разделителя (., _, -)
        int sepIdx = localPart.IndexOfAny(['.', '_', '-']);
        if (sepIdx > 0 && sepIdx < localPart.Length - 1)
            return localPart[..sepIdx];

        // Иначе пробуем отделить буквенный префикс перед цифрами (например user1 -> user)
        int firstDigit = -1;
        for (int i = 0; i < localPart.Length; i++)
        {
            if (char.IsAsciiDigit(localPart[i]))
            {
                firstDigit = i;
                break;
            }
        }

        if (firstDigit > 0)
            return localPart[..firstDigit];

        return null;
    }

    private static bool LooksLikeDomain(string value)
    {
        if (value.Length < 4 || !value.Contains('.') || value.Contains('/') || value.Contains(':') || value.Contains('@'))
            return false;

        string[] labels = value.Split('.');
        return labels.Length >= 2 && LooksLikeDomainLabels(labels);
    }

    private static bool LooksLikeDomainLabels(string[] labels)
    {
        bool hasLetter = false;

        foreach (string label in labels)
        {
            if (label.Length == 0 || label[0] == '-' || label[^1] == '-')
                return false;

            foreach (char c in label)
            {
                if (char.IsAsciiLetter(c))
                    hasLetter = true;
                else if (!char.IsAsciiDigit(c) && c != '-')
                    return false;
            }
        }

        return hasLetter;
    }

    private static bool TryReplaceDigitsInLabel(string label, out string masked)
    {
        masked = string.Empty;
        bool hasLetter = false;
        bool hasDigit = false;

        foreach (char c in label)
        {
            if (char.IsAsciiLetter(c))
                hasLetter = true;
            else if (char.IsAsciiDigit(c))
                hasDigit = true;
        }

        if (!hasLetter || !hasDigit)
            return false;

        var sb = new StringBuilder(label.Length);
        bool inDigits = false;
        foreach (char c in label)
        {
            if (char.IsAsciiDigit(c))
            {
                if (!inDigits)
                {
                    sb.Append('*');
                    inDigits = true;
                }
            }
            else
            {
                sb.Append(c);
                inDigits = false;
            }
        }

        masked = sb.ToString();
        return masked.Length > 0 && WildcardMatcher.HasWildcard(masked);
    }
}
