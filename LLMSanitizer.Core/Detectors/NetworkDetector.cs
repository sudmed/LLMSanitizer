using System.Net;
using System.Net.Sockets;
using System.Text.RegularExpressions;
using LLMSanitizer.Core.Models;

namespace LLMSanitizer.Core.Detectors;

/// <summary>
/// Слой 2 (Категория «IP и Сеть»):
/// - IPv4 (локальные/публичные, строгие октеты 0..255, анти-шум от версий ПО с обязательной границей слова, сохранение CIDR /8../32).
/// - IPv6 (полные и сокращённые с ::, IPAddress.TryParse, строгая защита от таймстемпов 14:32:10 и MAC).
/// - MAC-адреса (XX:XX:XX:XX:XX:XX и XX-XX-XX-XX-XX-XX).
/// Использует RegexOptions.NonBacktracking DFA для максимальной скорости и защиты от ReDoS.
/// </summary>
public sealed class NetworkDetector : ISecretDetector
{
    private static readonly TimeSpan RegexTimeout = TimeSpan.FromMilliseconds(200);

    // NonBacktracking DFA для IPv4 без ведущих нулей (0..255); границы проверяются за O(1) в C#
    private static readonly Regex Ipv4Regex = new(
        @"(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9][0-9]|[0-9])\.(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9][0-9]|[0-9])\.(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9][0-9]|[0-9])\.(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9][0-9]|[0-9])",
        RegexOptions.Compiled | RegexOptions.NonBacktracking | RegexOptions.CultureInvariant,
        RegexTimeout);

    // Строгая граница слова перед ключевыми словами версий ПО ("version 1.2.3.4", "ver. 1.2.3.4", "v. 1.2.3.4"),
    // чтобы не срабатывать ложно на окончание "ver" в словах "nameserver ", "server ", "resolver ", "driver "!
    private static readonly Regex VersionKeywordPrefixRegex = new(
        @"(?<![A-Za-z0-9_\-])(?:version|ver\.?|v\.|release|build|rev\.?|sdk|api[_-]?version)[\s:=""']+$",
        RegexOptions.Compiled | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant,
        RegexTimeout);

    // Полный IPv6 (ровно 8 хекстетов через 7 двоеточий) — NonBacktracking DFA мгновенно отсекает таймстемпы 14:32:10
    private static readonly Regex FullIpv6Regex = new(
        @"(?:[0-9A-Fa-f]{1,4}:){7}[0-9A-Fa-f]{1,4}",
        RegexOptions.Compiled | RegexOptions.NonBacktracking | RegexOptions.CultureInvariant,
        RegexTimeout);

    // Сокращённый IPv6 (обязательно содержит литерал "::")
    private static readonly Regex CompressedIpv6Regex = new(
        @"[0-9A-Fa-f:]*::[0-9A-Fa-f:.]*",
        RegexOptions.Compiled | RegexOptions.NonBacktracking | RegexOptions.CultureInvariant,
        RegexTimeout);

    // MAC-адреса с единообразным разделителем ':' или '-'
    private static readonly Regex MacRegex = new(
        @"(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}|(?:[0-9A-Fa-f]{2}-){5}[0-9A-Fa-f]{2}",
        RegexOptions.Compiled | RegexOptions.NonBacktracking | RegexOptions.CultureInvariant,
        RegexTimeout);

    public void Detect(DetectionContext context, List<SecretMatch> results)
    {
        if (!context.Options.EnableNetwork)
            return;

        string input = context.Input;
        if (string.IsNullOrEmpty(input))
            return;

        bool hasDot = input.Contains('.');
        bool hasColon = input.Contains(':');
        bool hasDash = input.Contains('-');

        if (hasDot)
        {
            context.CancellationToken.ThrowIfCancellationRequested();
            DetectIpv4(context, results);
        }

        if (hasColon)
        {
            context.CancellationToken.ThrowIfCancellationRequested();
            DetectIpv6(context, results);
        }

        if (hasColon || hasDash)
        {
            context.CancellationToken.ThrowIfCancellationRequested();
            DetectMac(context, results);
        }
    }

    private static void DetectIpv4(DetectionContext context, List<SecretMatch> results)
    {
        string input = context.Input;

        try
        {
            foreach (Match m in Ipv4Regex.Matches(input))
            {
                int start = m.Index;
                int len = m.Length;
                int end = start + len;

                // Проверка строгих границ: не часть более длинного числа/слова/версии v1.2.3.4 или 1.2.3.4.5
                if (start > 0 && IsIpv4AdjacentDisallowed(input[start - 1]))
                    continue;

                if (end < input.Length && IsIpv4AdjacentDisallowed(input[end]))
                    continue;

                if (context.IsInsideSafeAllowlistedUrl(start, end))
                    continue;

                string ipText = m.Value;
                if (context.ShouldSkipValue(ipText))
                    continue;

                if (IsSoftwareVersionContext(input, start, end))
                    continue;

                if (!TryParseIpv4Octets(ipText, out byte b0, out byte b1))
                    continue;

                if (b0 is 0 or 255)
                    continue;

                SecretCategory category = IsPrivateOrLocalIpv4(b0, b1)
                    ? SecretCategory.IpLocal
                    : SecretCategory.IpPublic;

                results.Add(new SecretMatch(start, len, ipText, category, MatchPriority.NetworkOrPii));
            }
        }
        catch (RegexMatchTimeoutException)
        {
        }
    }

    private static bool IsIpv4AdjacentDisallowed(char c) =>
        char.IsAsciiLetterOrDigit(c) || c == '.';

    private static bool IsSoftwareVersionContext(string input, int start, int end)
    {
        if (start > 0)
        {
            char prev = input[start - 1];
            if (prev is '-' or '_')
            {
                if (start >= 2 && char.IsAsciiLetterOrDigit(input[start - 2]))
                    return true;
            }
            else if (prev == '/')
            {
                if (start >= 2 && input[start - 2] != '/' && char.IsAsciiLetter(input[start - 2]))
                    return true;
            }
        }

        if (end < input.Length)
        {
            char next = input[end];
            if (next is '-' or '_' && end + 1 < input.Length && char.IsAsciiLetterOrDigit(input[end + 1]))
                return true;

            if (next == '.' && end + 1 < input.Length && char.IsAsciiLetterOrDigit(input[end + 1]))
                return true;
        }

        // Проверяем только текущую строку слева от IP (не пересекая перевод строки \r или \n)
        int lookbackStart = Math.Max(0, start - 32);
        for (int i = start - 1; i >= lookbackStart; i--)
        {
            if (input[i] is '\r' or '\n')
            {
                lookbackStart = i + 1;
                break;
            }
        }

        int lookbackLen = start - lookbackStart;
        if (lookbackLen >= 3)
        {
            string prefixSlice = input.Substring(lookbackStart, lookbackLen);
            if (VersionKeywordPrefixRegex.IsMatch(prefixSlice))
                return true;
        }

        return false;
    }

    private static bool TryParseIpv4Octets(string ip, out byte b0, out byte b1)
    {
        b0 = b1 = 0;
        Span<Range> parts = stackalloc Range[5];
        ReadOnlySpan<char> span = ip.AsSpan();
        int count = span.Split(parts, '.');
        if (count != 4)
            return false;

        return byte.TryParse(span[parts[0]], out b0) &&
               byte.TryParse(span[parts[1]], out b1) &&
               byte.TryParse(span[parts[2]], out _) &&
               byte.TryParse(span[parts[3]], out _);
    }

    private static bool IsPrivateOrLocalIpv4(byte b0, byte b1)
    {
        if (b0 == 10)
            return true;

        if (b0 == 172 && b1 is >= 16 and <= 31)
            return true;

        if (b0 == 192 && b1 == 168)
            return true;

        if (b0 == 100 && b1 is >= 64 and <= 127)
            return true;

        if (b0 == 169 && b1 == 254)
            return true;

        if (b0 == 127)
            return true;

        return false;
    }

    private static void DetectIpv6(DetectionContext context, List<SecretMatch> results)
    {
        string input = context.Input;

        if (input.Contains("::", StringComparison.Ordinal))
        {
            try
            {
                foreach (Match m in CompressedIpv6Regex.Matches(input))
                {
                    TryProcessIpv6Match(context, results, input, m.Index, m.Length, m.Value);
                }
            }
            catch (RegexMatchTimeoutException)
            {
            }
        }

        try
        {
            foreach (Match m in FullIpv6Regex.Matches(input))
            {
                TryProcessIpv6Match(context, results, input, m.Index, m.Length, m.Value);
            }
        }
        catch (RegexMatchTimeoutException)
        {
        }
    }

    private static void TryProcessIpv6Match(
        DetectionContext context,
        List<SecretMatch> results,
        string input,
        int start,
        int len,
        string candidate)
    {
        int end = start + len;

        if (start > 0 && (char.IsAsciiLetterOrDigit(input[start - 1]) || input[start - 1] == ':'))
            return;

        if (end < input.Length && (char.IsAsciiLetterOrDigit(input[end]) || input[end] == ':' ||
            (input[end] == '.' && end + 1 < input.Length && char.IsAsciiDigit(input[end + 1]))))
        {
            return;
        }

        if (candidate == "::" || context.IsInsideSafeAllowlistedUrl(start, end) || context.ShouldSkipValue(candidate))
            return;

        if (!IsValidNonNoisyIpv6(candidate))
            return;

        results.Add(new SecretMatch(start, len, candidate, SecretCategory.IpV6, MatchPriority.NetworkOrPii));
    }

    private static bool IsValidNonNoisyIpv6(string candidate)
    {
        int colonCount = 0;
        foreach (char c in candidate)
        {
            if (c == ':')
                colonCount++;
        }

        if (colonCount < 2)
            return false;

        if (!candidate.Contains("::", StringComparison.Ordinal) && colonCount == 7)
        {
            string[] parts = candidate.Split(':');
            if (parts.Length == 8 && parts.All(static p => p.Length == 2))
                return false;
        }

        if (!IPAddress.TryParse(candidate, out IPAddress? parsed))
            return false;

        if (parsed.AddressFamily != AddressFamily.InterNetworkV6)
            return false;

        if (parsed.Equals(IPAddress.IPv6None) || parsed.Equals(IPAddress.IPv6Any))
            return false;

        return true;
    }

    private static void DetectMac(DetectionContext context, List<SecretMatch> results)
    {
        string input = context.Input;

        try
        {
            foreach (Match m in MacRegex.Matches(input))
            {
                int start = m.Index;
                int end = start + m.Length;

                if (start > 0 && IsMacAdjacentDisallowed(input[start - 1]))
                    continue;

                if (end < input.Length && IsMacAdjacentDisallowed(input[end]))
                    continue;

                string mac = m.Value;
                if (IsBroadcastOrZeroMac(mac) || context.ShouldSkipValue(mac))
                    continue;

                results.Add(new SecretMatch(start, m.Length, mac, SecretCategory.Mac, MatchPriority.NetworkOrPii));
            }
        }
        catch (RegexMatchTimeoutException)
        {
        }
    }

    private static bool IsMacAdjacentDisallowed(char c) =>
        char.IsAsciiHexDigit(c) || c is ':' or '-';

    private static bool IsBroadcastOrZeroMac(string mac) =>
        mac.Equals("00:00:00:00:00:00", StringComparison.OrdinalIgnoreCase) ||
        mac.Equals("00-00-00-00-00-00", StringComparison.OrdinalIgnoreCase) ||
        mac.Equals("ff:ff:ff:ff:ff:ff", StringComparison.OrdinalIgnoreCase) ||
        mac.Equals("ff-ff-ff-ff-ff-ff", StringComparison.OrdinalIgnoreCase);
}