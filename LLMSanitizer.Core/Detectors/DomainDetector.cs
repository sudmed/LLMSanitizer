using System.Text.RegularExpressions;
using LLMSanitizer.Core.Models;

namespace LLMSanitizer.Core.Detectors;

/// <summary>
/// Слой 2 (Категория «Домены и внутренние хосты»):
/// - Контекстные директивы /etc/resolv.conf: search / domain -&gt; внутренние домены сессии.
/// - Корпоративные префиксы многоуровневых доменов: int., internal., corp., intra., intranet., lan., ad., dc01., dc02.
/// - Внутренние/локальные зоны: *.local, *.lan, *.internal, *.corp, *.home, *.localdomain, *.arpa, *.intranet.
/// - Пользовательский список доменов (домен и все его поддомены).
/// - Имена хостов из shell-промптов и SSH-упоминаний (user@hostname[:#$~] -&gt; &lt;HOST_1&gt; / host1).
/// - Опциональный режим «Маскировать все внешние домены (кроме белого списка)».
/// </summary>
public sealed class DomainDetector : ISecretDetector
{
    private static readonly TimeSpan RegexTimeout = TimeSpan.FromMilliseconds(200);

    // Директивы /etc/resolv.conf: "search dom1 dom2" и "domain dom1"
    private static readonly Regex ResolvConfDirectiveRegex = new(
        @"^[ \t]*(?:search|domain)[ \t]+([^\r\n#;'""]+)",
        RegexOptions.Compiled | RegexOptions.Multiline | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant,
        RegexTimeout);

    private static readonly string[] CorporateSubdomainPrefixes =
    [
        "int.",
        "internal.",
        "corp.",
        "intra.",
        "intranet.",
        "lan.",
        "ad.",
        "dc01.",
        "dc02."
    ];

    public static readonly HashSet<string> FileExtensionStopList = new(StringComparer.OrdinalIgnoreCase)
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

        // 1. Извлекаем контекстные домены из директив /etc/resolv.conf (search / domain)
        ExtractResolvConfDomains(context);

        // 2. Извлекаем и маскируем внутренние хосты из shell-промптов и SSH-упоминаний (user@hostname[:#$~])
        if (input.Contains('@'))
        {
            context.CancellationToken.ThrowIfCancellationRequested();
            DetectShellPromptHosts(context, results);
        }

        // Распространяем ранее обнаруженные в сессии имена хостов (длиной >= 3) как отдельные слова
        PropagateDiscoveredHostnames(context, results);

        // 3. Основной однопроходный SIMD-сканер доменных имён с точкой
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

        var effectiveCustomDomains = new List<string>(context.Options.CustomDomains.Count + 4);
        foreach (string d in context.Options.CustomDomains)
        {
            if (!string.IsNullOrWhiteSpace(d))
                effectiveCustomDomains.Add(d.Trim().TrimStart('.'));
        }

        foreach (string discoveredDom in context.Vault.GetDiscoveredInternalDomainsSnapshot())
        {
            if (!effectiveCustomDomains.Contains(discoveredDom, StringComparer.OrdinalIgnoreCase))
                effectiveCustomDomains.Add(discoveredDom);
        }

        bool maskAllExternal = context.Options.MaskAllExternalDomains;

        int totalLen = fullSpan.Length;
        int pos = firstDot;

        while (pos < totalLen)
        {
            int relDot = fullSpan[pos..].IndexOf('.');
            if (relDot < 0)
                break;

            int dotIdx = pos + relDot;

            int start = dotIdx;
            while (start > 0 && IsDomainTokenChar(fullSpan[start - 1]))
                start--;

            int end = dotIdx + 1;
            while (end < totalLen && IsDomainTokenChar(fullSpan[end]))
                end++;

            pos = end + 1;

            while (start < end && fullSpan[start] is '.' or '-')
                start++;
            while (end > start && fullSpan[end - 1] is '.' or '-')
                end--;

            int len = end - start;
            if (len is < 4 or > 253)
                continue;

            ReadOnlySpan<char> domainSpan = fullSpan.Slice(start, len);

            // Быстрый отсев всех IPv4 и версий ПО (192.168.1.1, 1.2.3.4)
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

            bool isCustomOrContextual = MatchesCustomDomainSpan(domainSpan, effectiveCustomDomains);
            bool isInternalZone = !isCustomOrContextual && MatchesInternalZoneSpan(tldSpan, internalZones);
            bool isCorpPrefixed = !isCustomOrContextual && !isInternalZone && HasCorporateSubdomainPrefix(domainSpan, tldSpan);

            if (!isCustomOrContextual && !isInternalZone && !isCorpPrefixed && !maskAllExternal)
                continue;

            if (!IsValidDomainLabels(domainSpan))
                continue;

            if (!isCustomOrContextual && context.IsInsideSafeAllowlistedUrl(start, end))
                continue;

            string candidate = input.Substring(start, len);
            if (context.ShouldSkipValue(candidate))
                continue;

            if (!isCustomOrContextual && context.Allowlist.IsAllowedHost(candidate))
                continue;

            if (isCustomOrContextual || isInternalZone || isCorpPrefixed || IsLikelyExternalDomain(input, start, candidate, tldSpan.ToString()))
            {
                results.Add(new SecretMatch(start, len, candidate, SecretCategory.Domain, MatchPriority.NetworkOrPii));
            }
        }
    }

    private static void ExtractResolvConfDomains(DetectionContext context)
    {
        string input = context.Input;
        if (!input.Contains("search", StringComparison.OrdinalIgnoreCase) &&
            !input.Contains("domain", StringComparison.OrdinalIgnoreCase))
        {
            return;
        }

        try
        {
            foreach (Match m in ResolvConfDirectiveRegex.Matches(input))
            {
                string argsLine = m.Groups[1].Value.Trim();
                if (string.IsNullOrEmpty(argsLine) || !argsLine.Contains('.'))
                    continue;

                string[] tokens = argsLine.Split([' ', '\t'], StringSplitOptions.RemoveEmptyEntries);
                if (tokens.Length == 0)
                    continue;

                // В настоящем /etc/resolv.conf уже первый аргумент после search/domain является валидным доменом
                if (!IsResolvConfDomainToken(tokens[0]))
                    continue;

                foreach (string rawTok in tokens)
                {
                    string tok = rawTok.Trim().TrimEnd('.');
                    if (!IsResolvConfDomainToken(tok))
                        continue;

                    if (context.Allowlist.IsAllowedHost(tok) || context.ShouldSkipValue(tok))
                        continue;

                    context.Vault.AddDiscoveredInternalDomain(tok);
                }
            }
        }
        catch (RegexMatchTimeoutException)
        {
        }
    }

    private static bool IsResolvConfDomainToken(string token)
    {
        ReadOnlySpan<char> span = token.AsSpan().TrimEnd('.');
        if (!IsValidDomainLabels(span))
            return false;

        int lastDot = span.LastIndexOf('.');
        if (lastDot <= 0)
            return false;

        ReadOnlySpan<char> tld = span[(lastDot + 1)..];
        if (tld.Length is < 2 or > 24 || !IsAllAsciiLetters(tld))
            return false;

        return !FileExtensionStopList.Contains(tld.ToString());
    }

    private static bool HasCorporateSubdomainPrefix(ReadOnlySpan<char> domainSpan, ReadOnlySpan<char> tldSpan)
    {
        // Многоуровневый домен должен содержать минимум 2 точки (например int.company.ru или int.d-ks.domain.ru)
        int firstDot = domainSpan.IndexOf('.');
        int lastDot = domainSpan.LastIndexOf('.');
        if (firstDot <= 0 || firstDot == lastDot)
            return false;

        for (int i = 0; i < CorporateSubdomainPrefixes.Length; i++)
        {
            if (domainSpan.StartsWith(CorporateSubdomainPrefixes[i].AsSpan(), StringComparison.OrdinalIgnoreCase))
            {
                // Защита от имён файлов вида "int.config.json" или "internal.settings.xml"
                return !FileExtensionStopList.Contains(tldSpan.ToString());
            }
        }

        return false;
    }

    /// <summary>
    /// Обнаруживает имена хостов в shell-промптах и SSH/SCP-строках формата
    /// user@hostname: / user@hostname# / user@hostname$ / user@hostname~ / [user@hostname ~]$
    /// </summary>
    private static void DetectShellPromptHosts(DetectionContext context, List<SecretMatch> results)
    {
        string input = context.Input;
        int totalLen = input.Length;
        int pos = 0;

        while (pos < totalLen)
        {
            int atIdx = input.IndexOf('@', pos);
            if (atIdx < 0)
                break;

            pos = atIdx + 1;

            if (!TryParseShellUserAndHostAt(
                    input,
                    atIdx,
                    out _,
                    out _,
                    out int hostStart,
                    out int hostLen,
                    out bool hostHasDot))
            {
                continue;
            }

            // Если хост является многоуровневым FQDN с точкой (например user@srv.corp.local:),
            // его обработает основной доменный сканер как <DOMAIN_N>; короткие имена (front01) маскируем как <HOST_N>
            if (hostHasDot)
                continue;

            string host = input.Substring(hostStart, hostLen);
            if (host.Equals("localhost", StringComparison.OrdinalIgnoreCase))
                continue;

            if (context.ShouldSkipValue(host) || context.Allowlist.IsAllowedHost(host))
                continue;

            results.Add(new SecretMatch(hostStart, hostLen, host, SecretCategory.Host, MatchPriority.NetworkOrPii));

            if (host.Length >= 3)
            {
                context.Vault.AddDiscoveredHostname(host);
            }
        }
    }

    private static void PropagateDiscoveredHostnames(DetectionContext context, List<SecretMatch> results)
    {
        List<string> hosts = context.Vault.GetDiscoveredHostnamesSnapshot();
        if (hosts.Count == 0)
            return;

        string input = context.Input;

        foreach (string host in hosts)
        {
            if (host.Length < 3 || context.ShouldSkipValue(host) || context.Allowlist.IsAllowedHost(host))
                continue;

            int searchFrom = 0;
            while (searchFrom <= input.Length - host.Length)
            {
                int idx = input.IndexOf(host, searchFrom, StringComparison.OrdinalIgnoreCase);
                if (idx < 0)
                    break;

                int end = idx + host.Length;
                searchFrom = idx + 1;

                // Границы слова (и не часть FQDN с точкой, который маскируется целиком как Domain)
                if (idx > 0 && (IsHostnameWordAdjacent(input[idx - 1]) || input[idx - 1] == '.'))
                    continue;

                if (end < input.Length && (IsHostnameWordAdjacent(input[end]) || input[end] == '.'))
                    continue;

                if (context.IsInsideSafeAllowlistedUrl(idx, end))
                    continue;

                string actualSlice = input.Substring(idx, host.Length);
                results.Add(new SecretMatch(idx, host.Length, actualSlice, SecretCategory.Host, MatchPriority.NetworkOrPii));
                searchFrom = end;
            }
        }
    }

    private static bool IsHostnameWordAdjacent(char c) =>
        char.IsAsciiLetterOrDigit(c) || c is '_' or '-';

    /// <summary>
    /// Общий парсер конструкции shell-промпта / SSH вида user@hostname[:#$~] вокруг позиции '@'.
    /// Исключает URI-креды вида scheme://user:password@host:port.
    /// </summary>
    public static bool TryParseShellUserAndHostAt(
        string input,
        int atIdx,
        out int userStart,
        out int userLen,
        out int hostStart,
        out int hostLen,
        out bool hostHasDot)
    {
        userStart = 0;
        userLen = 0;
        hostStart = 0;
        hostLen = 0;
        hostHasDot = false;

        int totalLen = input.Length;
        if (atIdx <= 0 || atIdx >= totalLen - 1)
            return false;

        // 1. Извлекаем user слева от '@'
        int uStart = atIdx;
        while (uStart > 0 && IsShellUserChar(input[uStart - 1]))
            uStart--;

        int uLen = atIdx - uStart;
        if (uLen is < 1 or > 32)
            return false;

        // Первый символ имени пользователя — буква или '_'
        char firstUserChar = input[uStart];
        if (!char.IsAsciiLetter(firstUserChar) && firstUserChar != '_')
            return false;

        // Перед user НЕ должно быть ':' (исключает URI-креды "scheme://user:password@host") или других букв/цифр/точек
        if (uStart > 0)
        {
            char beforeUser = input[uStart - 1];
            if (char.IsAsciiLetterOrDigit(beforeUser) || beforeUser is ':' or '/' or '\\' or '@' or '%')
                return false;
        }

        // 2. Извлекаем hostname справа от '@'
        int hStart = atIdx + 1;
        int hEnd = hStart;
        bool hasLetterInHost = false;

        while (hEnd < totalLen && IsShellHostChar(input[hEnd]))
        {
            char hc = input[hEnd];
            if (hc == '.')
                hostHasDot = true;
            else if (char.IsAsciiLetter(hc))
                hasLetterInHost = true;

            hEnd++;
        }

        while (hEnd > hStart && input[hEnd - 1] is '.' or '-')
            hEnd--;

        int hLen = hEnd - hStart;
        if (hLen is < 2 or > 128 || !hasLetterInHost || input[hStart] is '.' or '-')
            return false;

        // 3. Проверяем суффикс shell-промпта или SSH/SCP после hostname:
        // '#', '$', '~', ':<путь_или_пробел_или_конец>' (НЕ ':port' с цифрой!), либо ' ~]$' / ' /dir]#'
        if (hEnd >= totalLen)
            return false;

        char suffix = input[hEnd];
        bool validPromptSuffix = false;

        if (suffix is '#' or '$' or '~')
        {
            validPromptSuffix = true;
        }
        else if (suffix == ':')
        {
            if (hEnd + 1 >= totalLen)
            {
                validPromptSuffix = true;
            }
            else
            {
                char afterColon = input[hEnd + 1];
                // В промпте/SCP после ':' идёт '/', '~', '#', '$', пробел или перевод строки (а в URI host:5432 идёт цифра порта!)
                if (afterColon is '/' or '~' or '#' or '$' or ' ' or '\t' or '\r' or '\n')
                    validPromptSuffix = true;
            }
        }
        else if (suffix is ' ' or '\t')
        {
            // Формат промпта "[root@front01 ~]$" или "[user@host /etc]#"
            int p = hEnd + 1;
            while (p < totalLen && input[p] is ' ' or '\t')
                p++;

            if (p < totalLen && input[p] is '~' or '/')
            {
                while (p < totalLen && input[p] is not (']' or '\r' or '\n'))
                    p++;

                if (p + 1 < totalLen && input[p] == ']' && input[p + 1] is '#' or '$')
                    validPromptSuffix = true;
            }
        }

        if (!validPromptSuffix)
            return false;

        userStart = uStart;
        userLen = uLen;
        hostStart = hStart;
        hostLen = hLen;
        return true;
    }

    private static bool IsShellUserChar(char c) =>
        char.IsAsciiLetterOrDigit(c) || c is '_' or '-' or '.';

    private static bool IsShellHostChar(char c) =>
        char.IsAsciiLetterOrDigit(c) || c is '-' or '.';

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