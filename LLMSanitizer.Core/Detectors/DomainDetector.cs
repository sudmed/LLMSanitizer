using LLMSanitizer.Core.Models;

namespace LLMSanitizer.Core.Detectors;

/// <summary>
/// Слой 2 (Категория «Домены и внутренние хосты»):
/// Высокоскоростной однопроходный SIMD-сканер доменных имён без Regex backtracking:
/// - Внутренние/локальные зоны: *.local, *.lan, *.internal, *.corp, *.home, *.localdomain, *.arpa, *.intranet.
/// - Пользовательский список доменов (домен и все его поддомены).
/// - Опциональный режим «Маскировать все внешние домены (кроме белого списка)».
/// </summary>
public sealed class DomainDetector : ISecretDetector
{
    private static readonly HashSet<string> FileExtensionStopList = new(StringComparer.OrdinalIgnoreCase)
    {
        "json", "yaml", "yml", "xml", "conf", "cfg", "ini", "env", "txt", "log",
        "exe", "dll", "sys", "msi", "bat", "cmd", "ps1", "vbs",
        "html", "htm", "css", "scss", "less", "js", "mjs", "cjs", "ts", "tsx", "jsx",
        "cs", "csproj", "sln", "xaml", "java", "jar", "war", "kt", "cpp", "hpp",
        "sql", "db", "sqlite", "bak", "tmp", "old", "orig", "swp",
        "gz", "tgz", "xz", "bz2", "tar", "zip", "7z", "rar", "ipk", "apk", "deb", "rpm",
        "pem", "crt", "cer", "key", "pfx", "p12", "csr", "pub",
        "png", "jpg", "jpeg", "gif", "svg", "ico", "webp", "pdf",
        "service", "socket", "target", "timer", "mount", "uci", "lua", "php", "rb"
    };

    private static readonly HashSet<string> AmbiguousCodeTlds = new(StringComparer.OrdinalIgnoreCase)
    {
        "sh", "py", "rs", "pl", "md", "so", "go"
    };

    private static readonly HashSet<string> KnownPublicTlds = new(StringComparer.OrdinalIgnoreCase)
    {
        "com", "net", "org", "edu", "gov", "mil", "int",
        "io", "co", "ai", "dev", "app", "cloud", "tech", "xyz", "pw", "info", "biz", "me",
        "online", "site", "store", "pro", "top", "club", "link", "click", "live", "host",
        "space", "website", "fun", "icu", "vip", "work", "team", "systems", "network", "digital",
        "ru", "su", "by", "kz", "ua", "uz", "am", "ge", "az", "kg", "tj", "tm",
        "uk", "de", "fr", "nl", "eu", "it", "es", "ch", "at", "be", "se", "no", "fi", "dk",
        "cz", "sk", "hu", "ro", "bg", "gr", "pt", "ie", "tr", "il",
        "us", "ca", "au", "nz", "br", "ar", "mx", "cl", "pe",
        "cn", "hk", "tw", "jp", "kr", "sg", "in", "id", "my", "th", "vn", "ph",
        "cc", "tv", "gg", "fm", "to", "ly", "vc", "ws", "la", "is", "im",
        "sh", "py", "rs", "pl", "md", "so"
    };

    public void Detect(DetectionContext context, List<SecretMatch> results)
    {
        if (!context.Options.EnableDomains)
            return;

        string input = context.Input;
        if (string.IsNullOrEmpty(input))
            return;

        ReadOnlySpan<char> fullSpan = input.AsSpan();
        int firstDot = fullSpan.IndexOf('.');
        if (firstDot < 0)
            return;

        var internalZones = new List<string>(context.Options.InternalDomainZones.Count);
        foreach (string z in context.Options.InternalDomainZones)
        {
            if (!string.IsNullOrWhiteSpace(z))
                internalZones.Add(z.Trim().TrimStart('.'));
        }

        var customDomains = new List<string>(context.Options.CustomDomains.Count);
        foreach (string d in context.Options.CustomDomains)
        {
            if (!string.IsNullOrWhiteSpace(d))
                customDomains.Add(d.Trim().TrimStart('.'));
        }

        bool maskAllExternal = context.Options.MaskAllExternalDomains;
        if (!maskAllExternal && internalZones.Count == 0 && customDomains.Count == 0)
            return;

        int totalLen = fullSpan.Length;
        int pos = firstDot;

        while (pos < totalLen)
        {
            int relDot = fullSpan[pos..].IndexOf('.');
            if (relDot < 0)
                break;

            int dotIdx = pos + relDot;

            // Расширяемся влево и вправо по допустимым символам домена [A-Za-z0-9.-]
            int start = dotIdx;
            while (start > 0 && IsDomainTokenChar(fullSpan[start - 1]))
                start--;

            int end = dotIdx + 1;
            while (end < totalLen && IsDomainTokenChar(fullSpan[end]))
                end++;

            // Продвигаем pos сразу за весь токен — каждый IP/версия/многоуровневый домен посещается строго 1 раз!
            pos = end + 1;

            // Отсекаем ведущие и замыкающие точки/дефисы (например точка в конце предложения "router.lan.")
            while (start < end && fullSpan[start] is '.' or '-')
                start++;
            while (end > start && fullSpan[end - 1] is '.' or '-')
                end--;

            int len = end - start;
            if (len is < 4 or > 253)
                continue;

            ReadOnlySpan<char> domainSpan = fullSpan.Slice(start, len);

            // Быстрый отсев всех IPv4 и версий ПО (192.168.1.1, 1.2.3.4): последний символ — не буква!
            if (!char.IsAsciiLetter(domainSpan[^1]))
                continue;

            if (IsDomainBoundaryViolated(fullSpan, start, end))
                continue;

            int lastDotInDomain = domainSpan.LastIndexOf('.');
            if (lastDotInDomain <= 0)
                continue;

            ReadOnlySpan<char> tldSpan = domainSpan[(lastDotInDomain + 1)..];
            if (tldSpan.Length is < 2 or > 24 || !IsAllAsciiLetters(tldSpan))
                continue;

            bool isCustom = MatchesCustomDomainSpan(domainSpan, customDomains);
            bool isInternal = !isCustom && MatchesInternalZoneSpan(tldSpan, internalZones);

            if (!isCustom && !isInternal && !maskAllExternal)
                continue;

            if (!IsValidDomainLabels(domainSpan))
                continue;

            if (!isCustom && context.IsInsideSafeAllowlistedUrl(start, end))
                continue;

            string candidate = input.Substring(start, len);
            if (context.ShouldSkipValue(candidate))
                continue;

            if (!isCustom && context.Allowlist.IsAllowedHost(candidate))
                continue;

            if (isCustom || isInternal || IsLikelyExternalDomain(input, start, candidate, tldSpan.ToString()))
            {
                results.Add(new SecretMatch(start, len, candidate, SecretCategory.Domain, MatchPriority.NetworkOrPii));
            }
        }
    }

    private static bool IsDomainTokenChar(char c) =>
        char.IsAsciiLetterOrDigit(c) || c is '.' or '-';

    private static bool IsAllAsciiLetters(ReadOnlySpan<char> span)
    {
        for (int i = 0; i < span.Length; i++)
        {
            if (!char.IsAsciiLetter(span[i]))
                return false;
        }

        return true;
    }

    private static bool MatchesInternalZoneSpan(ReadOnlySpan<char> tldSpan, List<string> internalZones)
    {
        for (int i = 0; i < internalZones.Count; i++)
        {
            if (tldSpan.Equals(internalZones[i].AsSpan(), StringComparison.OrdinalIgnoreCase))
                return true;
        }

        return false;
    }

    private static bool MatchesCustomDomainSpan(ReadOnlySpan<char> candidate, List<string> customDomains)
    {
        for (int i = 0; i < customDomains.Count; i++)
        {
            ReadOnlySpan<char> dom = customDomains[i].AsSpan();
            if (candidate.Equals(dom, StringComparison.OrdinalIgnoreCase))
                return true;

            if (candidate.Length > dom.Length + 1 &&
                candidate[candidate.Length - dom.Length - 1] == '.' &&
                candidate.EndsWith(dom, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>
    /// Валидация меток доменного имени по RFC 1035 без аллокаций.
    /// </summary>
    public static bool IsValidDomainLabels(ReadOnlySpan<char> domain)
    {
        if (domain.Length is < 4 or > 253)
            return false;

        int labelLen = 0;
        bool hasDot = false;
        char prev = '\0';

        for (int i = 0; i < domain.Length; i++)
        {
            char c = domain[i];
            if (c == '.')
            {
                if (labelLen is 0 or > 63 || prev == '-')
                    return false;

                hasDot = true;
                labelLen = 0;
            }
            else if (char.IsAsciiLetterOrDigit(c))
            {
                labelLen++;
            }
            else if (c == '-')
            {
                if (labelLen == 0)
                    return false;
                labelLen++;
            }
            else
            {
                return false;
            }

            prev = c;
        }

        return hasDot && labelLen is >= 2 and <= 63 && prev != '-';
    }

    private static bool IsDomainBoundaryViolated(ReadOnlySpan<char> input, int start, int end)
    {
        // Символ '@' слева разрешён (например, хост после URI-кредов "user:pass@db01.prod.internal";
        // для Email более длинный матч "user@domain" автоматически побеждает в OverlapResolver)
        if (start > 0)
        {
            char prev = input[start - 1];
            if (char.IsAsciiLetterOrDigit(prev) || prev == '_')
                return true;
        }

        if (end < input.Length)
        {
            char next = input[end];
            if (char.IsAsciiLetterOrDigit(next) || next == '_')
                return true;
        }

        return false;
    }

    private static bool IsLikelyExternalDomain(string input, int start, string candidate, string tld)
    {
        if (FileExtensionStopList.Contains(tld))
            return false;

        if (!KnownPublicTlds.Contains(tld))
            return false;

        bool precededByScheme = start >= 3 && input[(start - 3)..start] == "://";

        if (AmbiguousCodeTlds.Contains(tld) && !precededByScheme)
        {
            int dotCount = 0;
            foreach (char c in candidate)
            {
                if (c == '.')
                    dotCount++;
            }

            if (dotCount < 2)
                return false;
        }

        if (!precededByScheme && char.IsAsciiLetterUpper(candidate[0]) && candidate.Any(char.IsAsciiLetterLower))
        {
            string[] labels = candidate.Split('.');
            if (labels.All(static l => l.Length > 0 && char.IsAsciiLetterUpper(l[0])))
                return false;
        }

        return true;
    }
}