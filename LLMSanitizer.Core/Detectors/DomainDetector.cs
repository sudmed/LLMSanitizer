using System.Text.RegularExpressions;
using LLMSanitizer.Core.Models;

namespace LLMSanitizer.Core.Detectors;

/// <summary>
/// Слой 2 (Категория «Домены и внутренние хосты»):
/// Политика «Белый список прежде всего» (RFC 1123 + белый список TLD + защита от имён файлов, кода, JVM-флагов -D... и SQL схема.таблица):
/// - Маскирует все валидные доменные имена (2+ уровня, включая метки с ведущими цифрами 1ks и дефисами d-ks), кроме Allowlist.
/// - Контекстные директивы /etc/resolv.conf (search / domain) и корпоративные префиксы (int., corp., dc01. и др.).
/// - Имена хостов из shell-промптов и SSH-упоминаний (user@hostname[:#$~] -&gt; &lt;HOST_1&gt; / host1).
/// - Исключает имена файлов/путей, JSON/OTel поля *.id (trace.id, node.id), JVM-аргументы (-Djira.home=) и SQL-объекты.
/// </summary>
public sealed class DomainDetector : ISecretDetector
{
    private static readonly TimeSpan RegexTimeout = TimeSpan.FromMilliseconds(200);

    private static readonly Regex ResolvConfDirectiveRegex = new(
        @"^[ \t]*(?:search|domain)[ \t]+([^\r\n#;'""]+)",
        RegexOptions.Compiled | RegexOptions.Multiline | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant,
        RegexTimeout);

    private static readonly Regex SqlDirectKeywordPrefixRegex = new(
        @"(?:\b(?:CREATE|ALTER|DROP)\s+(?:OR\s+REPLACE\s+)?(?:TEMP(?:ORARY)?\s+|UNLOGGED\s+)?(?:TABLE|VIEW|MATERIALIZED\s+VIEW|SCHEMA|INDEX|UNIQUE\s+INDEX|SEQUENCE)(?:\s+IF\s+(?:NOT\s+)?EXISTS|\s+ONLY)?|\b(?:FROM|JOIN|INTO|UPDATE|COPY|TABLE|VIEW|SCHEMA|INDEX|REFERENCES|TRUNCATE)\b)\s+[""`]?$",
        RegexOptions.Compiled | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant,
        RegexTimeout);

    private static readonly Regex SqlStatementExpressionPrefixRegex = new(
        @"\b(?:SELECT\b[\s\S]*?\bFROM|JOIN\b|CREATE\s+(?:UNIQUE\s+)?INDEX\b|ALTER\s+TABLE\b|DELETE\s+FROM\b|UPDATE\b)[\s\S]*?(?:\b(?:ON|WHERE|AND|OR|BY|SET|HAVING)\s+|[=(,]\s*)[""`]?$",
        RegexOptions.Compiled | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant,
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
        "conf", "txt", "json", "yaml", "yml", "xml", "xaml", "cs", "csproj", "sln",
        "py", "js", "mjs", "cjs", "ts", "tsx", "jsx", "sh", "bash", "zsh",
        "exe", "dll", "sys", "msi", "bat", "cmd", "ps1", "vbs",
        "log", "md", "md5", "sha1", "sha256", "ini", "cfg", "properties", "bak", "tmp", "old", "orig", "swp",
        "zip", "gz", "tgz", "xz", "bz2", "tar", "7z", "rar", "ipk", "apk", "deb", "rpm",
        "png", "jpg", "jpeg", "gif", "svg", "ico", "webp", "bmp",
        "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "csv",
        "html", "htm", "css", "scss", "less", "sql", "db", "sqlite",
        "pem", "crt", "cer", "key", "pfx", "p12", "csr", "pub",
        "service", "socket", "target", "timer", "mount", "uci", "lua", "php", "rb",
        "java", "jar", "war", "kt", "cpp", "hpp", "c", "h", "rs", "go", "so", "id"
    };

    // Внимание: TLD "id" намеренно исключён, чтобы не ловить поля логов trace.id, span.id, agent.id, node.id
    private static readonly string[][] PublicTldsByFirstLetter = BuildTldLookup(
    [
        "com", "net", "org", "io", "dev", "app", "cloud", "co", "info", "biz",
        "me", "pro", "tech", "site", "online", "xyz", "top", "pw", "cc", "tv",
        "gg", "to", "ws", "edu", "gov", "int", "mil", "ai", "store", "club",
        "link", "click", "live", "host", "space", "website", "fun", "icu", "vip",
        "work", "team", "systems", "network", "digital", "agency", "media", "center",
        "support", "solutions", "services", "company", "group", "zone", "today", "world",

        "ru", "su", "by", "kz", "ua", "am", "ge", "uz", "az", "kg", "tj", "tm",
        "eu", "uk", "us", "de", "fr", "nl", "ch", "fi", "se", "no", "pl", "cz",
        "ca", "au", "jp", "cn", "kr", "in", "br", "sg", "hk", "tr", "ae", "il",
        "it", "es", "at", "be", "dk", "sk", "hu", "ro", "bg", "gr", "pt", "ie",
        "nz", "ar", "mx", "cl", "pe", "tw", "my", "th", "vn", "ph",
        "fm", "ly", "vc", "la", "is", "im", "ee", "lv", "lt", "rs",

        "local", "lan", "internal", "corp", "home", "localdomain", "arpa", "intranet", "private", "test"
    ]);

    public void Detect(DetectionContext context, List<SecretMatch> results)
    {
        if (!context.Options.EnableDomains)
            return;

        string input = context.Input;
        if (string.IsNullOrEmpty(input))
            return;

        ExtractResolvConfDomains(context);

        if (input.Contains('@'))
        {
            context.CancellationToken.ThrowIfCancellationRequested();
            DetectShellPromptHosts(context, results);
        }

        PropagateDiscoveredHostnames(context, results);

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

            if (!char.IsAsciiLetter(domainSpan[^1]))
                continue;

            // Игнорируем системные флаги JVM вида -Djira.home=/path, -Djava.io.tmpdir=...
            if (IsJvmDashDSystemProperty(fullSpan, start, domainSpan))
                continue;

            if (IsDomainBoundaryViolated(fullSpan, start, end))
                continue;

            int lastDotInDomain = domainSpan.LastIndexOf('.');
            if (lastDotInDomain <= 0)
                continue;

            ReadOnlySpan<char> tldSpan = domainSpan[(lastDotInDomain + 1)..];
            if (tldSpan.Length is < 2 or > 24 || !IsAllAsciiLetters(tldSpan))
                continue;

            if (IsSqlSchemaTableIdentifier(input, start, domainSpan))
                continue;

            bool isCustomOrContextual = MatchesCustomDomainSpan(domainSpan, effectiveCustomDomains);
            bool isInternalZone = !isCustomOrContextual && MatchesInternalZoneSpan(tldSpan, internalZones);
            bool isCorpPrefixed = !isCustomOrContextual && !isInternalZone && HasCorporateSubdomainPrefix(domainSpan);

            if (!isCustomOrContextual && !isInternalZone && !isCorpPrefixed)
            {
                if (!maskAllExternal)
                    continue;

                if (!IsValidExternalDomainCandidate(fullSpan, start, end, domainSpan, tldSpan))
                    continue;
            }

            if (!IsValidDomainLabels(domainSpan))
                continue;

            if (!isCustomOrContextual && context.IsInsideSafeAllowlistedUrl(start, end))
                continue;

            string candidate = input.Substring(start, len);
            if (context.ShouldSkipValue(candidate))
                continue;

            if (!isCustomOrContextual && context.Allowlist.IsAllowedHost(candidate))
                continue;

            results.Add(new SecretMatch(start, len, candidate, SecretCategory.Domain, MatchPriority.NetworkOrPii));
        }
    }

    /// <summary>
    /// Определяет JVM-флаги вида -Djira.home=..., -Duser.home=... (перед 'D' стоит '-', которому предшествует начало/пробел/кавычка).
    /// </summary>
    private static bool IsJvmDashDSystemProperty(ReadOnlySpan<char> fullSpan, int start, ReadOnlySpan<char> domainSpan)
    {
        if (domainSpan.Length < 5 || domainSpan[0] != 'D' || !char.IsAsciiLetter(domainSpan[1]))
            return false;

        if (start == 0 || fullSpan[start - 1] != '-')
            return false;

        if (start >= 2)
        {
            char beforeDash = fullSpan[start - 2];
            if (!char.IsWhiteSpace(beforeDash) && beforeDash is not ('"' or '\'' or '[' or '(' or '='))
                return false;
        }

        return true;
    }

    private static bool IsSqlSchemaTableIdentifier(string input, int start, ReadOnlySpan<char> domainSpan)
    {
        if (start < 4)
            return false;

        if (domainSpan.Contains('-'))
            return false;

        int stmtStart = Math.Max(0, start - 200);
        int lineStart = stmtStart;
        for (int i = start - 1; i >= stmtStart; i--)
        {
            char c = input[i];
            if (c == ';')
            {
                stmtStart = i + 1;
                if (lineStart < stmtStart)
                    lineStart = stmtStart;
                break;
            }
            if (c is '\r' or '\n' && lineStart == Math.Max(0, start - 200))
            {
                lineStart = i + 1;
            }
        }

        int linePrefixLen = start - lineStart;
        if (linePrefixLen >= 4)
        {
            string linePrefix = input.Substring(lineStart, linePrefixLen);
            if (SqlDirectKeywordPrefixRegex.IsMatch(linePrefix))
                return true;
        }

        int stmtPrefixLen = start - stmtStart;
        if (stmtPrefixLen >= 10)
        {
            string stmtPrefix = input.Substring(stmtStart, stmtPrefixLen);
            if (SqlStatementExpressionPrefixRegex.IsMatch(stmtPrefix))
                return true;
        }

        return false;
    }

    private static bool IsValidExternalDomainCandidate(
        ReadOnlySpan<char> fullSpan,
        int start,
        int end,
        ReadOnlySpan<char> domainSpan,
        ReadOnlySpan<char> tldSpan)
    {
        if (!IsAllLowercaseAsciiLetters(tldSpan))
        {
            int firstDot = domainSpan.IndexOf('.');
            int lastDot = domainSpan.LastIndexOf('.');
            if (firstDot == lastDot || !IsAllUppercaseOrDigitsOrDots(domainSpan))
                return false;
        }

        if (!IsKnownTldSpan(tldSpan))
            return false;

        if (end < fullSpan.Length && fullSpan[end] == '(')
            return false;

        if (start > 0)
        {
            char prev = fullSpan[start - 1];
            if (prev == '\\')
                return false;

            if (prev == '/')
            {
                bool isUrlDoubleSlash = start >= 2 && fullSpan[start - 2] == '/';
                if (!isUrlDoubleSlash)
                    return false;
            }
        }

        return true;
    }

    private static string[][] BuildTldLookup(string[] tlds)
    {
        var buckets = new List<string>[26];
        for (int i = 0; i < 26; i++)
            buckets[i] = [];

        foreach (string raw in tlds)
        {
            string lower = raw.Trim().ToLowerInvariant();
            if (lower.Length < 2 || FileExtensionStopList.Contains(lower))
                continue;

            int idx = lower[0] - 'a';
            if (idx is >= 0 and < 26 && !buckets[idx].Contains(lower, StringComparer.Ordinal))
                buckets[idx].Add(lower);
        }

        var result = new string[26][];
        for (int i = 0; i < 26; i++)
            result[i] = buckets[i].ToArray();

        return result;
    }

    private static bool IsKnownTldSpan(ReadOnlySpan<char> tldSpan)
    {
        if (tldSpan.IsEmpty)
            return false;

        int bucketIdx = char.ToLowerInvariant(tldSpan[0]) - 'a';
        if ((uint)bucketIdx >= 26)
            return false;

        string[] bucket = PublicTldsByFirstLetter[bucketIdx];
        for (int i = 0; i < bucket.Length; i++)
        {
            if (tldSpan.Equals(bucket[i].AsSpan(), StringComparison.OrdinalIgnoreCase))
                return true;
        }

        return false;
    }

    private static bool IsAllLowercaseAsciiLetters(ReadOnlySpan<char> span)
    {
        for (int i = 0; i < span.Length; i++)
        {
            if (!char.IsAsciiLetterLower(span[i]))
                return false;
        }

        return true;
    }

    private static bool IsAllUppercaseOrDigitsOrDots(ReadOnlySpan<char> span)
    {
        for (int i = 0; i < span.Length; i++)
        {
            char c = span[i];
            if (char.IsAsciiLetterLower(c))
                return false;
        }

        return true;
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

    private static bool HasCorporateSubdomainPrefix(ReadOnlySpan<char> domainSpan)
    {
        int firstDot = domainSpan.IndexOf('.');
        int lastDot = domainSpan.LastIndexOf('.');
        if (firstDot <= 0 || firstDot == lastDot)
            return false;

        ReadOnlySpan<char> tldSpan = domainSpan[(lastDot + 1)..];

        for (int i = 0; i < CorporateSubdomainPrefixes.Length; i++)
        {
            if (domainSpan.StartsWith(CorporateSubdomainPrefixes[i].AsSpan(), StringComparison.OrdinalIgnoreCase))
            {
                return !FileExtensionStopList.Contains(tldSpan.ToString());
            }
        }

        return false;
    }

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

        int uStart = atIdx;
        while (uStart > 0 && IsShellUserChar(input[uStart - 1]))
            uStart--;

        int uLen = atIdx - uStart;
        if (uLen is < 1 or > 32)
            return false;

        char firstUserChar = input[uStart];
        if (!char.IsAsciiLetter(firstUserChar) && firstUserChar != '_')
            return false;

        if (uStart > 0)
        {
            char beforeUser = input[uStart - 1];
            if (char.IsAsciiLetterOrDigit(beforeUser) || beforeUser is ':' or '/' or '\\' or '@' or '%')
                return false;
        }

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
                if (afterColon is '/' or '~' or '#' or '$' or ' ' or '\t' or '\r' or '\n')
                    validPromptSuffix = true;
            }
        }
        else if (suffix is ' ' or '\t')
        {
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
}