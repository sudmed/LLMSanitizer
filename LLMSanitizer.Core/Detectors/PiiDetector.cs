using System.Text.RegularExpressions;
using LLMSanitizer.Core.Detectors.Validators;
using LLMSanitizer.Core.Models;

namespace LLMSanitizer.Core.Detectors;

/// <summary>
/// Слой 2 (Категория «Email, телефоны и PII»):
/// - Email-адреса (быстрый SIMD-поиск по символу '@').
/// - Телефоны (международные +... и РФ-форматы +7, 8 (9XX)...).
/// - Банковские карты (13–19 цифр, обязательная проверка по алгоритму Луна).
/// - РФ-документы (опционально, по умолчанию выкл.): ИНН (10/12 цифр по ФНС) и СНИЛС (по ПФР).
/// </summary>
public sealed class PiiDetector : ISecretDetector
{
    private static readonly TimeSpan RegexTimeout = TimeSpan.FromMilliseconds(200);

    private static readonly Regex PhoneRegex = new(
        @"\+[1-9][0-9]{0,2}[ \-]?(\([0-9]{2,4}\)|[0-9]{2,4})([ \-]?[0-9]{2,4}){2,3}|" +
        @"\+[1-9][0-9]{9,14}|" +
        @"8[ \-]?(\([0-9]{3,4}\))[ \-]?[0-9]{3}[ \-]?[0-9]{2}[ \-]?[0-9]{2}|" +
        @"8[ \-]+9[0-9]{2}[ \-]+[0-9]{3}[ \-]+[0-9]{2}[ \-]+[0-9]{2}",
        RegexOptions.Compiled | RegexOptions.NonBacktracking | RegexOptions.CultureInvariant,
        RegexTimeout);

    // Компактный NonBacktracking DFA (~85 узлов): мгновенно отсекает даты вида 2026-12-14 без откатов
    private static readonly Regex BankCardCandidateRegex = new(
        @"[0-9]{13,19}|(?:[0-9]{4} ){3}[0-9]{1,7}|(?:[0-9]{4}-){3}[0-9]{1,7}|[0-9]{4} [0-9]{6} [0-9]{5}|[0-9]{4}-[0-9]{6}-[0-9]{5}",
        RegexOptions.Compiled | RegexOptions.NonBacktracking | RegexOptions.CultureInvariant,
        RegexTimeout);

    private static readonly Regex InnCandidateRegex = new(
        @"[0-9]{10}(?:[0-9]{2})?",
        RegexOptions.Compiled | RegexOptions.NonBacktracking | RegexOptions.CultureInvariant,
        RegexTimeout);

    private static readonly Regex SnilsCandidateRegex = new(
        @"[0-9]{3}-[0-9]{3}-[0-9]{3}[ \-][0-9]{2}",
        RegexOptions.Compiled | RegexOptions.NonBacktracking | RegexOptions.CultureInvariant,
        RegexTimeout);

    public void Detect(DetectionContext context, List<SecretMatch> results)
    {
        if (!context.Options.EnablePii)
            return;

        string input = context.Input;
        if (string.IsNullOrEmpty(input))
            return;

        if (context.Options.EnablePiiEmails)
        {
            context.CancellationToken.ThrowIfCancellationRequested();
            DetectEmailsFast(context, results);
        }

        if (context.Options.EnablePiiBankCards)
        {
            context.CancellationToken.ThrowIfCancellationRequested();
            DetectBankCards(context, results);
        }

        if (context.Options.EnablePiiPhones && (input.Contains('+') || input.Contains('8')))
        {
            context.CancellationToken.ThrowIfCancellationRequested();
            DetectPhones(context, results);
        }

        if (context.Options.EnablePiiRuDocuments)
        {
            context.CancellationToken.ThrowIfCancellationRequested();
            DetectRuDocuments(context, results);
        }
    }

    private static void DetectEmailsFast(DetectionContext context, List<SecretMatch> results)
    {
        string input = context.Input;
        ReadOnlySpan<char> fullSpan = input.AsSpan();
        int totalLen = fullSpan.Length;
        int pos = 0;

        while (pos < totalLen)
        {
            int relAt = fullSpan[pos..].IndexOf('@');
            if (relAt < 0)
                break;

            int atIdx = pos + relAt;
            pos = atIdx + 1;

            // Не перехватываем URI-креды вида "scheme://user:password@host" (у них слева от '@' есть ':')
            int localStart = atIdx;
            while (localStart > 0 && IsEmailLocalChar(fullSpan[localStart - 1]))
                localStart--;

            if (localStart == atIdx)
                continue;

            // Если непосредственно перед local-part стоит ':' (например "user:password@host"), это URI credentials, а не Email
            if (localStart > 0 && fullSpan[localStart - 1] == ':')
                continue;

            while (localStart < atIdx && fullSpan[localStart] == '.')
                localStart++;

            if (localStart == atIdx || fullSpan[atIdx - 1] == '.')
                continue;

            int domStart = atIdx + 1;
            int domEnd = domStart;
            while (domEnd < totalLen && IsEmailDomainChar(fullSpan[domEnd]))
                domEnd++;

            while (domEnd > domStart && fullSpan[domEnd - 1] is '.' or '-')
                domEnd--;

            if (domEnd - domStart < 4)
                continue;

            ReadOnlySpan<char> domSpan = fullSpan.Slice(domStart, domEnd - domStart);
            int lastDot = domSpan.LastIndexOf('.');
            if (lastDot <= 0)
                continue;

            ReadOnlySpan<char> tldSpan = domSpan[(lastDot + 1)..];
            if (tldSpan.Length is < 2 or > 24 || !IsAllLetters(tldSpan))
                continue;

            if (!DomainDetector.IsValidDomainLabels(domSpan))
                continue;

            if (domSpan.Equals("example.invalid", StringComparison.OrdinalIgnoreCase))
                continue;

            int emailLen = domEnd - localStart;
            string email = input.Substring(localStart, emailLen);
            if (context.ShouldSkipValue(email))
                continue;

            results.Add(new SecretMatch(localStart, emailLen, email, SecretCategory.Email, MatchPriority.NetworkOrPii));
            pos = domEnd;
        }
    }

    private static bool IsEmailLocalChar(char c) =>
        char.IsAsciiLetterOrDigit(c) || c is '.' or '_' or '%' or '+' or '-';

    private static bool IsEmailDomainChar(char c) =>
        char.IsAsciiLetterOrDigit(c) || c is '.' or '-';

    private static bool IsAllLetters(ReadOnlySpan<char> span)
    {
        for (int i = 0; i < span.Length; i++)
        {
            if (!char.IsAsciiLetter(span[i]))
                return false;
        }

        return true;
    }

    private static void DetectPhones(DetectionContext context, List<SecretMatch> results)
    {
        string input = context.Input;

        try
        {
            foreach (Match m in PhoneRegex.Matches(input))
            {
                int start = m.Index;
                int end = start + m.Length;

                if (start > 0 && (char.IsAsciiLetterOrDigit(input[start - 1]) || input[start - 1] is '+' or '.'))
                    continue;

                if (end < input.Length && (char.IsAsciiLetterOrDigit(input[end]) || input[end] is ':' or '.'))
                    continue;

                string phone = m.Value;
                int digitCount = 0;
                foreach (char c in phone)
                {
                    if (char.IsAsciiDigit(c))
                        digitCount++;
                }

                if (digitCount is < 10 or > 15)
                    continue;

                if (context.IsInsideSafeAllowlistedUrl(start, end) || context.ShouldSkipValue(phone))
                    continue;

                results.Add(new SecretMatch(start, m.Length, phone, SecretCategory.Phone, MatchPriority.NetworkOrPii));
            }
        }
        catch (RegexMatchTimeoutException)
        {
        }
    }

    private static void DetectBankCards(DetectionContext context, List<SecretMatch> results)
    {
        string input = context.Input;

        try
        {
            foreach (Match m in BankCardCandidateRegex.Matches(input))
            {
                int start = m.Index;
                int end = start + m.Length;

                if (start > 0 && IsNumericTokenAdjacent(input[start - 1]))
                    continue;

                if (end < input.Length && IsNumericTokenAdjacent(input[end]))
                    continue;

                if (!LuhnValidator.IsValid(input.AsSpan(start, m.Length)))
                    continue;

                string candidate = m.Value;
                if (context.ShouldSkipValue(candidate))
                    continue;

                results.Add(new SecretMatch(start, m.Length, candidate, SecretCategory.BankCard, MatchPriority.NetworkOrPii));
            }
        }
        catch (RegexMatchTimeoutException)
        {
        }
    }

    private static void DetectRuDocuments(DetectionContext context, List<SecretMatch> results)
    {
        string input = context.Input;

        try
        {
            foreach (Match m in SnilsCandidateRegex.Matches(input))
            {
                int start = m.Index;
                int end = start + m.Length;

                if (start > 0 && char.IsAsciiLetterOrDigit(input[start - 1]))
                    continue;

                if (end < input.Length && char.IsAsciiLetterOrDigit(input[end]))
                    continue;

                if (!SnilsValidator.IsValid(input.AsSpan(start, m.Length)))
                    continue;

                string candidate = m.Value;
                if (!context.ShouldSkipValue(candidate))
                {
                    results.Add(new SecretMatch(start, m.Length, candidate, SecretCategory.Snils, MatchPriority.NetworkOrPii));
                }
            }
        }
        catch (RegexMatchTimeoutException)
        {
        }

        try
        {
            foreach (Match m in InnCandidateRegex.Matches(input))
            {
                int start = m.Index;
                int end = start + m.Length;

                if (start > 0 && IsNumericTokenAdjacent(input[start - 1]))
                    continue;

                if (end < input.Length && IsNumericTokenAdjacent(input[end]))
                    continue;

                if (!InnValidator.IsValid(input.AsSpan(start, m.Length)))
                    continue;

                string candidate = m.Value;
                if (!context.ShouldSkipValue(candidate))
                {
                    results.Add(new SecretMatch(start, m.Length, candidate, SecretCategory.Inn, MatchPriority.NetworkOrPii));
                }
            }
        }
        catch (RegexMatchTimeoutException)
        {
        }
    }

    private static bool IsNumericTokenAdjacent(char c) =>
        char.IsAsciiLetterOrDigit(c) || c is '_' or '-' or '.';
}